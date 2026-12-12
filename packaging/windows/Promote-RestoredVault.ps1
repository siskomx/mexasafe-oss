# Promote the exact reviewed restore policy after validation under the installed service account.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string] $VaultId,

    [Parameter(Mandatory)]
    [string] $PolicyPath,

    [Parameter(Mandatory)]
    [ValidatePattern('\A(?!0{64}\z)[0-9a-fA-F]{64}\z')]
    [string] $PolicySha256,

    [switch] $StartService
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force

$null = Get-NativeReleaseArchitecture
$destination = Join-Path (Get-ProtectedProgramFiles) 'Mexasafe'
$serviceImage = Join-Path $destination 'vault-service.exe'
$mutex = [System.Threading.Mutex]::new($false, 'Global\MexasafeMaintenance')
$ownsMutex = $false
$machine = $null
$key = $null
$policyKey = $null
$service = $null
$staged = $false
$promoted = $false
$previous = $null

try {
    try {
        $ownsMutex = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $ownsMutex = $true
    }
    if (-not $ownsMutex) { throw 'Another Mexasafe maintenance operation is active.' }
    Assert-PublishedReleaseDirectory $destination
    $format = (Read-ReleasePayloadManifest $destination).Format
    if ($format -notin 4, 5) {
        throw 'Restore policy promotion requires a workspace-enabled Mexasafe release.'
    }
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64
    )
    $key = $machine.OpenSubKey('SOFTWARE\Mexasafe')
    if ($null -eq $key) { throw 'The protected Mexasafe installation is missing.' }
    Assert-ProtectedRegistryKey $key (Get-DiscoveryRegistryDacl)
    Assert-NoPendingWorkspaceRepair $key
    Assert-ReleaseStateAllowsMaintenance $key
    $owner = Read-BrokerIdentityRecord ($key.GetValue('BrokerIdentity')) $serviceImage
    $policyKey = $key.OpenSubKey('BrokerPolicy', $true)
    if ($null -eq $policyKey) { throw 'The protected broker policy is missing.' }
    Assert-ProtectedRegistryKey $policyKey "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;${owner})"
    $null = Get-StoppedMexasafeService $serviceImage

    $policy = Read-InstallPolicy $PolicyPath $PolicySha256
    if ($format -ge 5) {
        Assert-InstallPolicyImages $policy $destination $format
    }
    $previous = $policyKey.GetValue('RestoreCandidate')
    if ($null -ne $previous -and $previous -isnot [byte[]]) {
        throw 'The pending restore policy record is invalid.'
    }
    $policyKey.SetValue('RestoreCandidate', $policy, [Microsoft.Win32.RegistryValueKind]::Binary)
    $staged = $true
    $policyKey.Flush()

    Invoke-MexasafeScopedMaintenance -Machine $machine -ServiceOwnerSid $owner `
        -ServiceImage $serviceImage -Command 'verify-restored-policy' `
        -ScopeId $VaultId -TimeoutSeconds 300 -PolicySha256 $PolicySha256

    $candidate = $policyKey.GetValue('RestoreCandidate')
    if ($candidate -isnot [byte[]] -or
        [Convert]::ToBase64String($candidate) -cne [Convert]::ToBase64String($policy)) {
        throw 'The staged restore policy changed after verification.'
    }
    $null = Get-StoppedMexasafeService $serviceImage
    $policyKey.SetValue('Configuration', $candidate, [Microsoft.Win32.RegistryValueKind]::Binary)
    $promoted = $true
    $policyKey.Flush()
    $policyKey.DeleteValue('RestoreCandidate', $false)
    $policyKey.Flush()

    $active = $policyKey.GetValue('Configuration')
    if ($active -isnot [byte[]] -or
        [Convert]::ToBase64String($active) -cne [Convert]::ToBase64String($candidate) -or
        $null -ne $policyKey.GetValue('RestoreCandidate')) {
        throw 'The final restore policy could not be confirmed. Review the protected configuration before starting the service.'
    }

    $result = [pscustomobject] @{
        VaultId = $VaultId.ToLowerInvariant()
        Result = 'RestorePolicyPromoted'
        ServiceState = 'NotStartedByTool'
        Access = 'FreshVerificationRequired'
        ConfirmedUtc = [DateTime]::UtcNow
    }
    if ($StartService) {
        try {
            $null = Get-StoppedMexasafeService $serviceImage
            $service = [System.ServiceProcess.ServiceController]::new('Mexasafe')
            $service.Start()
            $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(120))
            $registration = Get-CimInstance -ClassName Win32_Service -Filter "Name='Mexasafe'" -OperationTimeoutSec 5
            if ($null -eq $registration -or $registration.PathName -ine ('"' + $serviceImage + '"') -or
                $registration.State -ne 'Running' -or $registration.ProcessId -eq 0) {
                throw 'Windows could not confirm that the installed broker is running.'
            }
            $result.ServiceState = 'Running'
            $result.ConfirmedUtc = [DateTime]::UtcNow
        } catch {
            $result.ServiceState = 'Unconfirmed'
            Write-Output $result
            throw 'Restore policy was promoted. Normal startup was unconfirmed. Check the Mexasafe service before requesting access.'
        }
    }
    Write-Output $result
} catch {
    if ($staged -and -not $promoted) {
        if ($null -eq $previous) {
            $policyKey.DeleteValue('RestoreCandidate', $false)
        } else {
            $policyKey.SetValue('RestoreCandidate', $previous, [Microsoft.Win32.RegistryValueKind]::Binary)
        }
        $policyKey.Flush()
    }
    throw
} finally {
    if ($null -ne $service) { $service.Dispose() }
    if ($null -ne $policyKey) { $policyKey.Dispose() }
    if ($null -ne $key) { $key.Dispose() }
    if ($null -ne $machine) { $machine.Dispose() }
    if ($ownsMutex) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
