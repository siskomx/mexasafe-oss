# Install a verified payload and leave the service stopped for provisioning.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding(DefaultParameterSetName = 'Fresh')]
param(
    [Parameter(Mandatory)]
    [string] $PayloadDirectory,

    [Parameter(Mandatory)]
    [ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')]
    [string] $ExpectedVersion,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string] $SignerSha256,

    [Parameter(Mandatory)]
    [PSCredential] $ServiceCredential,

    [Parameter(Mandatory, ParameterSetName = 'Fresh')]
    [string] $PolicyPath,

    [Parameter(Mandatory, ParameterSetName = 'Fresh')]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string] $PolicySha256,

    [Parameter(Mandatory, ParameterSetName = 'Retained')]
    [switch] $UseRetainedState,

    [switch] $Interactive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force
$companionTool = Join-Path $PSScriptRoot 'CompanionAccount.psm1'
$createdCompanions = [Collections.Generic.List[System.Security.Principal.SecurityIdentifier]]::new()

function Assert-RetainedInstallIdentity {
    param([byte[]] $Identity, [string] $RetiredHash, [string] $ServiceImage, [string] $ServiceSid)

    if ($RetiredHash -cnotmatch '\A[0-9A-F]{64}\z') {
        throw 'The retained release manifest identity is missing or invalid.'
    }
    if ((Read-BrokerIdentityRecord $Identity $ServiceImage) -cne $ServiceSid) {
        throw 'The retained vault requires its original Windows service account.'
    }
}

function Assert-RetainedManifest {
    param([string] $Stage, [string] $RetiredHash)

    $manifest = Join-Path $Stage 'ReleaseManifest.psd1'
    if ((Get-FileHash -LiteralPath $manifest -Algorithm SHA256).Hash -cne $RetiredHash) {
        throw 'Reactivation requires the exact signed manifest from the retired release.'
    }
}

$architecture = Get-NativeReleaseArchitecture
$account = [System.Security.Principal.NTAccount]::new($ServiceCredential.UserName)
$serviceSid = $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
if ($serviceSid -notmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-([0-9]+)\z' -or [uint32] $Matches[1] -lt 1000) {
    throw 'Supply a provisioned dedicated Windows service account.'
}

$programFiles = Get-ProtectedProgramFiles
$destination = Join-Path $programFiles 'Mexasafe'
$serviceImage = Join-Path $destination 'vault-service.exe'
$source = Get-ReleasePayloadDirectory $PayloadDirectory
$retained = $UseRetainedState.IsPresent
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64
)
$stagePath = Join-Path $programFiles ('Mexasafe.install.' + [guid]::NewGuid().ToString('N'))
$stageCreated = $false
$placed = $false
$registryStarted = $false
$serviceCreated = $false
$companionRuntimeCreated = $false
$driverRegistered = $false
$restoreTaskRegistered = $false
$winfspTaskRegistered = $false
$explorerRegistered = $false
$existing = $null
$mutex = [System.Threading.Mutex]::new($false, 'Global\MexasafeMaintenance')
$ownsMutex = $false
try {
    try {
        $ownsMutex = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $ownsMutex = $true
    }
    if (-not $ownsMutex) {
        throw 'Another Mexasafe maintenance operation is active.'
    }
    if ((Test-Path -LiteralPath $destination) -or
        (Test-Path -LiteralPath (Join-Path $programFiles 'Mexasafe.repair.previous')) -or
        (Test-Path -LiteralPath (Join-Path $programFiles 'Mexasafe.update.previous')) -or
        $null -ne (Get-Service -Name Mexasafe -ErrorAction SilentlyContinue)) {
        throw 'Existing Mexasafe installation requires a maintenance workflow.'
    }
    $existing = $machine.OpenSubKey('SOFTWARE\Mexasafe', $retained)
    if ($retained) {
        if ($null -eq $existing -or $null -ne $existing.GetValue('BrokerIdentity')) {
            throw 'The machine does not have a completed Mexasafe uninstall to reactivate.'
        }
        Assert-ProtectedRegistryKey $existing (Get-DiscoveryRegistryDacl)
        $retiredHash = $existing.GetValue('RetiredManifestSha256')
        Assert-RetainedInstallIdentity ($existing.GetValue('RetainedBrokerIdentity')) $retiredHash $serviceImage $serviceSid
        Assert-ReleaseStateAllowsMaintenance $existing $retiredHash
        $policyKey = $existing.OpenSubKey('BrokerPolicy')
        if ($null -eq $policyKey) {
            throw 'The retained broker policy is missing.'
        }
        try {
            Assert-ProtectedRegistryKey $policyKey "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;${ServiceSid})"
            $policy = $policyKey.GetValue('Configuration')
            if ($policy -isnot [byte[]]) {
                throw 'The retained broker policy is invalid.'
            }
        } finally {
            $policyKey.Dispose()
        }
    } else {
        if ($null -ne $existing) {
            throw 'Existing Mexasafe machine registration requires a maintenance workflow.'
        }
        $policy = Read-InstallPolicy $PolicyPath $PolicySha256
    }

    $privateDacl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    $stage = New-InstallDirectory $stagePath $privateDacl
    $stageCreated = $true
    $payload = New-InstallDirectory (Join-Path $stage 'payload') $privateDacl
    $names = @(Copy-ReleasePayloadToStage $source $payload)
    & (Join-Path $PSScriptRoot 'Test-ReleasePayload.ps1') -PayloadDirectory $payload `
        -ExpectedVersion $ExpectedVersion -Architecture $architecture -SignerSha256 $SignerSha256
    $format = (Read-ReleasePayloadManifest $payload).Format
    Assert-InstallPolicyImages $policy $destination $format
    $requiresCompanion = $format -ge 5 -and (Test-MexasafePolicyUsesCompanion $policy)
    $requiresRuntime = $format -ge 5 -and
        ($requiresCompanion -or (Test-MexasafePolicyUsesReleaseBrowser $policy $destination) -or
            (Test-MexasafePolicyUsesSignedInWorkspaceDesktop $policy))
    if ($requiresCompanion -and -not (Test-Path -LiteralPath $companionTool -PathType Leaf)) {
        throw 'Installing a companion app policy requires the release companion maintenance module.'
    }

    if ($retained) {
        Assert-RetainedManifest $payload $retiredHash
    } else {
        $stagedPolicy = Join-Path $stage 'broker-policy.tsv'
        [System.IO.File]::WriteAllBytes($stagedPolicy, $policy)
    }
    if ($Interactive -and -not (Confirm-MexasafeMaintenance Install)) { return }
    $publish = New-InstallDirectory (Join-Path $stage 'publish') (Get-PublishedReleaseDacl)
    Copy-InstallPayload $payload $publish $names -Published
    [System.IO.Directory]::Move($publish, $destination)
    $placed = $true
    Assert-PublishedReleaseDirectory $destination
    $registryStarted = $true
    & (Join-Path $destination 'Write-DiscoveryMetadata.ps1') -ServiceImage $serviceImage -ServiceOwnerSid $serviceSid
    if (-not $retained) {
        & (Join-Path $destination 'Write-BrokerPolicy.ps1') -PolicyPath $stagedPolicy -ServiceOwnerSid $serviceSid
    }
    if ($requiresCompanion) {
        Import-Module $companionTool
        $companionKey = $machine.OpenSubKey('SOFTWARE\Mexasafe', $true)
        try {
            Assert-ProtectedRegistryKey $companionKey (Get-DiscoveryRegistryDacl)
            foreach ($operatorSid in Get-MexasafeCompanionOperators $policy) {
                $pair = Initialize-MexasafeCompanionAccount $companionKey $operatorSid
                if ($pair.Created) { $createdCompanions.Add($operatorSid) }
            }
        } finally { $companionKey.Dispose() }
    }
    Set-ReleaseApplicationDigests $machine $serviceSid $payload
    & (Join-Path $destination 'Register-AuditEventSource.ps1')

    $serviceParameters = @{}
    if ($requiresRuntime) {
        Register-MexasafeCompanionRuntime $serviceImage $serviceSid
        $companionRuntimeCreated = $true
    }
    if ($format -eq 4) {
        Register-WorkspaceDriver $machine $payload
        $driverRegistered = $true
        # Reload any exact package left by an earlier attempt so the port reads this installation SID.
        Set-WorkspaceDriverLoaded $false
        $serviceParameters.DependsOn = @('MexasafeWorkspace')
    }
    New-Service -Name Mexasafe -DisplayName Mexasafe -BinaryPathName ('"' + $serviceImage + '"') `
        -Credential $ServiceCredential -StartupType Disabled @serviceParameters | Out-Null
    $serviceCreated = $true
    $serviceAcl = 'D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;LCRC;;;AU)'
    & $sc sdset Mexasafe $serviceAcl | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw 'Failed to protect the Mexasafe service control permissions.'
    }
    if ($driverRegistered) {
        Set-WorkspaceDriverLoaded $true
        Register-WorkspaceRestoreTask $destination
        $restoreTaskRegistered = $true
    }
    if ($format -ge 5 -and (Test-MexasafePolicyUsesWinFsp $policy)) {
        # ADR 0799: load the WinFsp driver now and at every boot; the service account cannot.
        $winfspDriver = Get-WinFspDriverService
        Start-WinFspDriver $winfspDriver
        Register-WinFspDriverTask $winfspDriver
        $winfspTaskRegistered = $true
    }
    if ($format -ge 5) {
        Set-MexasafeExplorerRegistration $destination
        $explorerRegistered = $true
    }
    Set-Service -Name Mexasafe -StartupType Manual
    if ($retained) {
        try {
            $existing.DeleteValue('RetiredManifestSha256', $false)
            $existing.DeleteValue('ReviewedReleaseUpdate', $false)
            $existing.DeleteValue('RetainedBrokerIdentity', $false)
            $existing.Flush()
        } catch {
            Write-Warning 'Mexasafe was reactivated. Retained uninstall markers could not be cleared.' -WarningAction Continue
        }
    }
} catch {
    # The service has never run. Retained broker policy stays in place on rollback.
    if ($explorerRegistered) {
        Set-MexasafeExplorerRegistration $destination -Remove
    }
    if ($serviceCreated) {
        & $sc delete Mexasafe | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning 'A disabled Mexasafe service registration remains.'
            throw
        }
    }
    if ($companionRuntimeCreated) {
        Remove-MexasafeCompanionRuntime $serviceImage
    }
    if ($restoreTaskRegistered) {
        Unregister-WorkspaceRestoreTask
    }
    if ($winfspTaskRegistered) {
        Unregister-WinFspDriverTask
    }
    if ($driverRegistered) {
        try {
            Set-WorkspaceDriverLoaded $false
        } catch {
            Write-Warning 'Could not unload the workspace minifilter while rolling back the installation.'
        }
    }
    if ($createdCompanions.Count -ne 0) {
        $companionKey = $machine.OpenSubKey('SOFTWARE\Mexasafe', $true)
        try {
            foreach ($operatorSid in $createdCompanions) {
                Remove-MexasafeCompanionAccount $companionKey $operatorSid
            }
        } finally { $companionKey.Dispose() }
    }
    if ($registryStarted) {
        if ($retained) {
            $existing.DeleteValue('BrokerIdentity', $false)
            $existing.DeleteValue('ReleaseServiceDigest', $false)
            $existing.Flush()
        } else {
            $rollbackKey = $machine.OpenSubKey('SOFTWARE\Mexasafe')
            if ($rollbackKey) {
                try {
                    if ($null -ne $rollbackKey.GetValue('CompanionComLaunchPolicy')) {
                        Write-Warning 'The companion COM launch policy still requires rollback. Its ownership record was retained.' -WarningAction Continue
                        throw
                    }
                } finally { $rollbackKey.Dispose() }
            }
            $machine.DeleteSubKeyTree('SOFTWARE\Mexasafe', $false)
        }
    }
    if ($placed) {
        [System.IO.Directory]::Delete($destination, $true)
    }
    throw
} finally {
    if ($null -ne $existing) { $existing.Dispose() }
    $machine.Dispose()
    if ($ownsMutex) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
    if ($stageCreated) {
        [System.IO.Directory]::Delete($stagePath, $true)
    }
}
