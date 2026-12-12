# Remove the Windows service and installed program files, retaining vault state.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string] $InstalledManifestSha256,

    [switch] $Interactive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force

function Assert-RetentionState {
    param(
        [byte[]] $ActiveIdentity,
        [byte[]] $RetainedIdentity,
        [string] $RetiredHash,
        [string] $ApprovedHash,
        [string] $InstalledImage
    )

    if ($RetiredHash -and $RetiredHash -cne $ApprovedHash) {
        throw 'Existing uninstall state belongs to a different approved release.'
    }
    if ($ActiveIdentity -and $RetainedIdentity -and
        [Convert]::ToBase64String($ActiveIdentity) -cne [Convert]::ToBase64String($RetainedIdentity)) {
        throw 'Active and retained broker identities differ.'
    }
    if (-not $ActiveIdentity -and -not $RetainedIdentity) {
        throw 'The protected broker identity is missing.'
    }
    [byte[]] $identity = if ($ActiveIdentity) { $ActiveIdentity } else { $RetainedIdentity }
    $null = Read-BrokerIdentityRecord $identity $InstalledImage
}

function Save-MexasafeRetirement {
    param($RegistryKey, [byte[]] $ActiveIdentity, [string] $ApprovedHash)

    if ($ActiveIdentity) {
        $RegistryKey.SetValue('RetainedBrokerIdentity', $ActiveIdentity, [Microsoft.Win32.RegistryValueKind]::Binary)
    }
    $RegistryKey.SetValue('RetiredManifestSha256', $ApprovedHash, [Microsoft.Win32.RegistryValueKind]::String)
    $RegistryKey.Flush()
    $RegistryKey.DeleteValue('BrokerIdentity', $false)
    $RegistryKey.DeleteValue('ReleaseServiceDigest', $false)
    $RegistryKey.DeleteValue('ReviewedReleaseUpdate', $false)
    $RegistryKey.Flush()
}

function Remove-ServiceRegistration {
    param($Registration)

    if ($Registration.State -ne 'Stopped') {
        $service = Get-Service -Name Mexasafe
        try {
            Stop-MexasafeService $service
        } finally {
            $service.Dispose()
        }
    }
    $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    & $sc delete Mexasafe | Out-Null
    # An absent service or one already marked for deletion can result
    # from retrying after an interrupted uninstall.
    if ($LASTEXITCODE -notin @(0, 1060, 1072)) {
        throw 'Could not mark the Mexasafe service for removal.'
    }
    $elapsed = [System.Diagnostics.Stopwatch]::StartNew()
    do {
        if ($null -eq (Get-CimInstance -ClassName Win32_Service -Filter "Name='Mexasafe'" -OperationTimeoutSec 3)) {
            return
        }
        Start-Sleep -Milliseconds 250
    } while ($elapsed.Elapsed.TotalSeconds -lt 30)
    throw 'Mexasafe service removal is still pending. Close open service handles and retry.'
}

$null = Get-NativeReleaseArchitecture
$programFiles = Get-ProtectedProgramFiles
$destination = Join-Path $programFiles 'Mexasafe'
$previous = Join-Path $programFiles 'Mexasafe.repair.previous'
$serviceImage = Join-Path $destination 'vault-service.exe'
$servicePath = '"' + $serviceImage + '"'
$approved = $InstalledManifestSha256.ToUpperInvariant()
$mutex = [System.Threading.Mutex]::new($false, 'Global\MexasafeMaintenance')
$ownsMutex = $false
$machine = $null
$key = $null
$stage = $null
try {
    try {
        $ownsMutex = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $ownsMutex = $true
    }
    if (-not $ownsMutex) {
        throw 'Another Mexasafe maintenance operation is active.'
    }
    if (Test-Path -LiteralPath $previous) {
        throw 'Finish the interrupted Mexasafe repair before uninstalling.'
    }
    if (Test-Path -LiteralPath (Join-Path $programFiles 'Mexasafe.update.previous')) {
        throw 'Complete the pending Mexasafe update before performing maintenance.'
    }
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64
    )
    $key = $machine.OpenSubKey('SOFTWARE\Mexasafe', $true)
    if ($null -eq $key) {
        throw 'The Mexasafe machine registration is missing.'
    }
    Assert-ProtectedRegistryKey $key (Get-DiscoveryRegistryDacl)
    Assert-NoPendingWorkspaceRepair $key
    Assert-NoPendingRestorePolicy $key
    Assert-ReleaseStateAllowsMaintenance $key $approved
    $active = $key.GetValue('BrokerIdentity')
    $retained = $key.GetValue('RetainedBrokerIdentity')
    $retired = $key.GetValue('RetiredManifestSha256')
    Assert-RetentionState $active $retained $retired $approved $serviceImage

    $registration = Get-CimInstance -ClassName Win32_Service -Filter "Name='Mexasafe'"
    if ($null -ne $registration -and $registration.PathName -ine $servicePath) {
        throw 'The service registration does not identify the installed release.'
    }
    if (-not (Test-Path -LiteralPath $destination)) {
        if ($null -eq $registration -and -not $active -and $retired -ceq $approved) {
            return
        }
        throw 'The verified program directory is missing.'
    }
    Assert-PublishedReleaseDirectory $destination
    Assert-InstalledReleaseInventory $destination $approved
    if ($Interactive -and -not $PSBoundParameters.ContainsKey('Confirm')) {
        # The interactive dialog supplies the confirmation. Explicit -Confirm and
        # -WhatIf still follow the normal ShouldProcess path.
        $ConfirmPreference = 'None'
    }
    if (-not $PSCmdlet.ShouldProcess('Mexasafe service and installed program files', 'Uninstall and retain vault state')) {
        return
    }

    $workspaceRegistered = $false
    $format = (Read-ReleasePayloadManifest $destination).Format
    $workspace = $format -eq 4
    if ($workspace) {
        $driver = $machine.OpenSubKey('SYSTEM\CurrentControlSet\Services\MexasafeWorkspace')
        if ($null -ne $driver) {
            try {
                Assert-InstalledWorkspaceDriver $driver $destination
                $workspaceRegistered = $true
            } finally {
                $driver.Dispose()
            }
        }
    }
    $companionTool = Join-Path $PSScriptRoot 'CompanionAccount.psm1'
    $companionCleanup = $null
    if (Test-Path -LiteralPath $companionTool -PathType Leaf) {
        $companionModule = Import-Module $companionTool -PassThru
        $companionCleanup = $companionModule.ExportedFunctions['Remove-MexasafeCompanionAccounts']
        if ($null -eq $companionCleanup) {
            throw 'The companion maintenance module does not export the required uninstall command.'
        }
    } elseif ($key.GetSubKeyNames() -contains 'CompanionAccounts' -or
        $key.GetValueNames() -contains 'CompanionComLaunchPolicy') {
        throw 'Uninstalling companion state requires the release companion maintenance module.'
    }
    if ($Interactive -and -not (Confirm-MexasafeMaintenance Uninstall)) { return }
    if ($null -ne $registration) {
        Remove-ServiceRegistration $registration
    }
    Remove-MexasafeCompanionRuntime $serviceImage
    if ($format -ge 5) { Set-MexasafeExplorerRegistration $destination -Remove }
    if ($null -ne $companionCleanup) { & $companionCleanup $key }
    if ($workspaceRegistered) { Set-WorkspaceDriverLoaded $false }
    if ($workspace) { Unregister-WorkspaceRestoreTask }
    Unregister-WinFspDriverTask
    Save-MexasafeRetirement $key $active $approved

    $stagePath = Join-Path $programFiles ('Mexasafe.uninstall.' + [guid]::NewGuid().ToString('N'))
    $stage = New-InstallDirectory $stagePath 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    [System.IO.Directory]::Move($destination, (Join-Path $stage 'retired'))
} finally {
    if ($null -ne $key) { $key.Dispose() }
    if ($null -ne $machine) { $machine.Dispose() }
    if ($ownsMutex) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
    if ($null -ne $stage) { [System.IO.Directory]::Delete($stage, $true) }
}
