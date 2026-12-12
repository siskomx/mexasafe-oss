# Prepare the installed service's workspace and explicitly selected fresh storage.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding()]
param(
    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string] $VaultId,

    [switch] $ProvisionLedger,

    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string] $CollectionId,

    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string] $CollectionKeyId,

    [ValidateRange(1, 86400)]
    [int] $TimeoutSeconds = 300
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force

if (($ProvisionLedger -or $CollectionId -or $CollectionKeyId) -and -not $VaultId) {
    throw 'Supply the vault ID for ledger or collection provisioning.'
}
if ([bool] $CollectionId -ne [bool] $CollectionKeyId) {
    throw 'Supply both the collection ID and its key generation ID.'
}

$null = Get-NativeReleaseArchitecture
$destination = Join-Path (Get-ProtectedProgramFiles) 'Mexasafe'
$serviceImage = Join-Path $destination 'vault-service.exe'
$mutex = [System.Threading.Mutex]::new($false, 'Global\MexasafeMaintenance')
$ownsMutex = $false
$machine = $null
$key = $null
try {
    try {
        $ownsMutex = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $ownsMutex = $true
    }
    if (-not $ownsMutex) { throw 'Another Mexasafe maintenance operation is active.' }

    Assert-PublishedReleaseDirectory $destination
    $null = Get-ReleasePayloadFile $destination 'vault-service.exe'
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64
    )
    $key = $machine.OpenSubKey('SOFTWARE\Mexasafe')
    if ($null -eq $key) { throw 'The protected Mexasafe installation is missing.' }
    Assert-ProtectedRegistryKey $key (Get-DiscoveryRegistryDacl)
    $owner = Read-BrokerIdentityRecord ($key.GetValue('BrokerIdentity')) $serviceImage
    Assert-ReleaseStateAllowsMaintenance $key
    Assert-NoPendingWorkspaceRepair $key
    Assert-NoPendingRestorePolicy $key
    if ((Read-ReleasePayloadManifest $destination).Format -eq 4) {
        Assert-WorkspaceDriverRebootComplete $key
    }

    $maintenance = @{
        Machine = $machine
        ServiceOwnerSid = $owner
        ServiceImage = $serviceImage
        TimeoutSeconds = $TimeoutSeconds
    }
    Invoke-MexasafeScopedMaintenance @maintenance -Command 'provision-workspace'
    Write-Output 'Protected workspace confirmed.'
    if ($ProvisionLedger) {
        Invoke-MexasafeScopedMaintenance @maintenance -Command 'provision-ledger' -ScopeId $VaultId
        Write-Output 'New vault ledger confirmed.'
    }
    if ($CollectionId) {
        Invoke-MexasafeScopedMaintenance @maintenance -Command 'provision-collection' -ScopeId $VaultId `
            -CollectionId $CollectionId -CollectionKeyId $CollectionKeyId
        Write-Output 'New collection store confirmed.'
    }
    Invoke-MexasafeScopedMaintenance @maintenance -Command 'verify-installation'
    Write-Output 'Installed broker configuration verified. The Windows service is stopped.'
} finally {
    if ($null -ne $key) { $key.Dispose() }
    if ($null -ne $machine) { $machine.Dispose() }
    if ($ownsMutex) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
