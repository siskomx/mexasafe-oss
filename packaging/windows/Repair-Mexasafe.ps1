# Repair an existing installation from the same signed release.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $PayloadDirectory,

    [Parameter(Mandatory)]
    [ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')]
    [string] $ExpectedVersion,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string] $SignerSha256,

    [switch] $Interactive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force

function Publish-RepairImage {
    param([string] $Prepared, [string] $Destination, [string] $Previous, [string] $Stage)

    if (Test-Path -LiteralPath $Destination) {
        $saveTo = if (Test-Path -LiteralPath $Previous) { Join-Path $Stage 'displaced' } else { $Previous }
        [System.IO.Directory]::Move($Destination, $saveTo)
    }
    [System.IO.Directory]::Move($Prepared, $Destination)
}

function Restore-RepairImage {
    param([string] $Destination, [string] $Previous, [string] $Stage, [bool] $Published)

    if ($Published) {
        [System.IO.Directory]::Move($Destination, (Join-Path $Stage 'failed'))
    }
    if (-not (Test-Path -LiteralPath $Destination)) {
        [System.IO.Directory]::Move($Previous, $Destination)
    }
}

function Get-OrBeginWorkspaceRepair {
    param(
        [Microsoft.Win32.RegistryKey] $Key,
        [Microsoft.Win32.RegistryKey] $StartupKey,
        [string] $ApprovedHash,
        [bool] $WasRunning
    )

    $record = $Key.GetValue('WorkspaceRepairState')
    if ($null -eq $record) {
        $mode = Get-MexasafeServiceStartupMode $StartupKey
        $running = [int] $WasRunning
        $record = @('1', $ApprovedHash, $mode, $running) -join "`t"
        $Key.SetValue('WorkspaceRepairState', $record, [Microsoft.Win32.RegistryValueKind]::String)
        $Key.Flush()
    } else {
        $pattern = '\A1\t' + [regex]::Escape($ApprovedHash) + '\t(auto|delayed-auto|demand|disabled)\t([01])\z'
        if ($record -isnot [string] -or $record -cnotmatch $pattern) {
            throw 'Resume the pending workspace repair with its original approved release.'
        }
        $mode = $Matches[1]
        $running = [int] $Matches[2]
    }
    [pscustomobject] @{ Mode = $mode; WasRunning = $running -eq 1 }
}

$architecture = Get-NativeReleaseArchitecture
$programFiles = Get-ProtectedProgramFiles
$destination = Join-Path $programFiles 'Mexasafe'
$previous = Join-Path $programFiles 'Mexasafe.repair.previous'
$source = Get-ReleasePayloadDirectory $PayloadDirectory
$serviceImage = Join-Path $destination 'vault-service.exe'
$servicePath = '"' + $serviceImage + '"'
$stagePath = Join-Path $programFiles ('Mexasafe.repair.' + [guid]::NewGuid().ToString('N'))
$mutex = [System.Threading.Mutex]::new($false, 'Global\MexasafeMaintenance')
$ownsMutex = $false
$stageCreated = $false
$published = $false
$swapping = $false
$machine = $null
$key = $null
$startupKey = $null
$workspaceRepair = $null
$service = $null
try {
    try {
        $ownsMutex = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $ownsMutex = $true
    }
    if (-not $ownsMutex) {
        throw 'Another Mexasafe maintenance operation is active.'
    }
    if (Test-Path -LiteralPath (Join-Path $programFiles 'Mexasafe.update.previous')) {
        throw 'Complete the pending Mexasafe update before performing maintenance.'
    }
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64
    )
    $key = $machine.OpenSubKey('SOFTWARE\Mexasafe', $true)
    if ($null -eq $key) { throw 'The Mexasafe machine registration is missing.' }
    Assert-ProtectedRegistryKey $key (Get-DiscoveryRegistryDacl)
    Assert-ReleaseStateAllowsMaintenance $key
    Assert-NoPendingRestorePolicy $key
    $serviceSid = Read-BrokerIdentityRecord ($key.GetValue('BrokerIdentity')) $serviceImage
    $registration = Get-CimInstance -ClassName Win32_Service -Filter "Name='Mexasafe'"
    if ($null -eq $registration -or $registration.PathName -ine $servicePath) {
        throw 'The service registration does not identify the installed release.'
    }
    $service = Get-Service -Name Mexasafe
    if ($service.Status -notin @('Running', 'Stopped')) {
        throw 'Wait until the Mexasafe service finishes changing state.'
    }
    $wasRunning = $service.Status -eq 'Running'
    if (-not (Test-Path -LiteralPath $destination) -and -not (Test-Path -LiteralPath $previous)) {
        throw 'The installed release and its repair backup are both missing.'
    }

    $privateDacl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    $stage = New-InstallDirectory $stagePath $privateDacl
    $stageCreated = $true
    $payload = New-InstallDirectory (Join-Path $stage 'payload') $privateDacl
    $names = @(Copy-ReleasePayloadToStage $source $payload)
    & (Join-Path $PSScriptRoot 'Test-ReleasePayload.ps1') -PayloadDirectory $payload `
        -ExpectedVersion $ExpectedVersion -Architecture $architecture -SignerSha256 $SignerSha256
    $approved = (Get-FileHash -LiteralPath (Join-Path $payload 'ReleaseManifest.psd1') -Algorithm SHA256).Hash
    Assert-ReleaseStateAllowsMaintenance $key $approved
    foreach ($path in @($destination, $previous)) {
        if (Test-Path -LiteralPath $path) {
            Assert-PublishedReleaseDirectory $path
            Assert-InstalledReleaseInventory $path $approved
        }
    }

    $format = (Read-ReleasePayloadManifest $payload).Format
    $companionTool = Join-Path $PSScriptRoot 'CompanionAccount.psm1'
    $requiresCompanion = $false
    $requiresRuntime = $false
    if ($format -ge 5) {
        $policy = Read-MexasafeInstalledBrokerPolicy $key $serviceSid
        $requiresCompanion = Test-MexasafePolicyUsesCompanion $policy
        $requiresRuntime = $requiresCompanion -or (Test-MexasafePolicyUsesReleaseBrowser $policy $destination) -or
            (Test-MexasafePolicyUsesSignedInWorkspaceDesktop $policy)
    }
    if ($requiresCompanion -and -not (Test-Path -LiteralPath $companionTool -PathType Leaf)) {
        throw 'Repairing a companion app policy requires the release companion maintenance module.'
    }
    $workspace = $format -eq 4
    if ($workspace) {
        Assert-WorkspaceDriverRebootComplete $key
        $startupKey = $machine.OpenSubKey('SYSTEM\CurrentControlSet\Services\Mexasafe', $true)
        if ($null -eq $startupKey) { throw 'The Mexasafe service registration is missing.' }
        Assert-WorkspaceBrokerDependency $startupKey
    } else {
        Assert-NoPendingWorkspaceRepair $key
    }

    $interrupted = (Test-Path -LiteralPath $previous) -or
        ($workspace -and $null -ne $key.GetValue('WorkspaceRepairState'))
    if ($Interactive -and -not (Confirm-MexasafeMaintenance Repair -InterruptedRepair:$interrupted)) { return }
    & (Join-Path $payload 'Register-AuditEventSource.ps1')
    $publish = New-InstallDirectory (Join-Path $stage 'publish') (Get-PublishedReleaseDacl)
    Copy-InstallPayload $payload $publish $names -Published
    if ($workspace) {
        $workspaceRepair = Get-OrBeginWorkspaceRepair $key $startupKey $approved $wasRunning
        Set-MexasafeServiceStartupMode $startupKey 'disabled'
    }
    Stop-MexasafeService $service
    Stop-MexasafeCompanionRuntime $serviceImage
    if ($requiresCompanion) {
        Import-Module $companionTool
        Initialize-MexasafeInstalledCompanionAccounts $key $serviceSid
    }
    $swapping = $true
    Publish-RepairImage $publish $destination $previous $stage
    $published = $true
    Assert-PublishedReleaseDirectory $destination
    if ($workspace) {
        & (Join-Path $payload 'Write-DiscoveryMetadata.ps1') -ServiceImage $serviceImage -ServiceOwnerSid $serviceSid
        Register-WorkspaceDriver $machine $payload -Repair
        Set-WorkspaceDriverLoaded $false
        Set-WorkspaceDriverLoaded $true
    }
    Set-ReleaseApplicationDigests $machine $serviceSid $payload
    if ($requiresRuntime) {
        Register-MexasafeCompanionRuntime $serviceImage $serviceSid -IfMissing
    }
    if ($format -ge 5) {
        Set-MexasafeExplorerRegistration $destination
        # ADR 0799: re-register after a WinFsp upgrade renamed its driver.
        Sync-WinFspDriverTask $policy
    }
    if ($workspace) {
        Set-MexasafeServiceStartupMode $startupKey $workspaceRepair.Mode
        $wasRunning = $workspaceRepair.WasRunning -and $workspaceRepair.Mode -cne 'disabled'
    }
    if ($wasRunning) {
        $service.Start()
        $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
    }
    $swapping = $false
    [System.IO.Directory]::Move($previous, (Join-Path $stage 'retired'))
    if ($workspace) {
        $key.DeleteValue('WorkspaceRepairState', $false)
        $key.Flush()
    }
} catch {
    if ($swapping -and (Test-Path -LiteralPath $previous)) {
        if ($null -ne $workspaceRepair) {
            Set-MexasafeServiceStartupMode $startupKey 'disabled'
        }
        if ($published) {
            Stop-MexasafeService $service
        }
        Restore-RepairImage $destination $previous $stage $published
    }
    throw
} finally {
    if ($null -ne $service) { $service.Dispose() }
    if ($null -ne $startupKey) { $startupKey.Dispose() }
    if ($null -ne $key) { $key.Dispose() }
    if ($null -ne $machine) { $machine.Dispose() }
    if ($ownsMutex) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
    if ($stageCreated) { [System.IO.Directory]::Delete($stagePath, $true) }
}
