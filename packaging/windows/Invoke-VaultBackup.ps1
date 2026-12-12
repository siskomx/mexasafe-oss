# Create, pull, or verify a backup, retain collection replicas, or stage recovery.
#requires -Version 5.1
#requires -PSEdition Desktop

[CmdletBinding(DefaultParameterSetName = 'Maintenance')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Maintenance')]
    [ValidateSet('Create', 'Verify', 'StageRestore', IgnoreCase = $false)]
    [string] $Action,

    [Parameter(Mandatory, ParameterSetName = 'Maintenance')]
    [Parameter(Mandatory, ParameterSetName = 'Pull')]
    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string] $VaultId,

    [Parameter(Mandatory, ParameterSetName = 'Pull')]
    [switch] $Pull,

    [Parameter(Mandatory, ParameterSetName = 'Pull')]
    [string] $SourceArchive,

    [Parameter(Mandatory, ParameterSetName = 'Pull')]
    [string] $DestinationArchive,

    [Parameter(Mandatory, ParameterSetName = 'Pull')]
    [ValidatePattern('\A(?!0{64}\z)[0-9a-fA-F]{64}\z')]
    [string] $ExpectedCheckpointSha256,

    [Parameter(Mandatory, ParameterSetName = 'Pull')]
    [Parameter(Mandatory, ParameterSetName = 'Replicas')]
    [string] $BackupToolPath,

    [Parameter(Mandatory, ParameterSetName = 'Replicas')]
    [switch] $PullReplicas,

    [Parameter(Mandatory, ParameterSetName = 'Replicas')]
    [string] $ReplicaQueue,

    [Parameter(Mandatory, ParameterSetName = 'Replicas')]
    [string] $ReplicaArchiveRoot,

    [Parameter(Mandatory, ParameterSetName = 'Replicas')]
    [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
    [string] $SignerSlot,

    [Parameter(Mandatory, ParameterSetName = 'Replicas')]
    [ValidatePattern('\A0[23][0-9a-fA-F]{64}\z')]
    [string] $SignerPublicKey,

    [Parameter(ParameterSetName = 'Replicas')]
    [switch] $ScanOnce,

    [Parameter(ParameterSetName = 'Maintenance')]
    [ValidateRange(1, 86400)]
    [int] $TimeoutSeconds = 1800
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($PSCmdlet.ParameterSetName -in 'Pull', 'Replicas') {
    $tool = Get-Item -LiteralPath $BackupToolPath -Force
    if ($tool -isnot [IO.FileInfo] -or $tool.Name -ine 'vault-service.exe' -or ($tool.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Select vault-service.exe from the verified release for the backup host.'
    }
}

if ($PSCmdlet.ParameterSetName -eq 'Replicas') {
    $queue = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReplicaQueue)
    $archive = Get-Item -LiteralPath $ReplicaArchiveRoot -Force
    if ($archive -isnot [IO.DirectoryInfo] -or $archive.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Select an existing protected archive directory on the backup host.'
    }
    $reported = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $available = $true
    do {
        try {
            $attempts = @(Get-ChildItem -LiteralPath $queue -Directory -Filter '*.ready' |
                Where-Object { $_.Name -cmatch '\A[0-9a-f]{32}\.ready\z' -and
                    -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })
            $available = $true
        } catch {
            if ($ScanOnce) { throw }
            if ($available) { Write-Warning 'The endpoint replica queue is unavailable.' }
            $available = $false
            Start-Sleep -Milliseconds 500
            continue
        }
        $reported.IntersectWith([string[]] @($attempts | ForEach-Object Name))
        foreach ($attempt in $attempts) {
            if ($reported.Contains($attempt.Name)) { continue }
            $destination = Join-Path $archive.FullName $attempt.Name.Substring(0, 32)
            & $tool.FullName pull-collection-replica $SignerSlot $SignerPublicKey $attempt.FullName $destination --return-receipt
            if ($LASTEXITCODE -eq 0) {
                $null = $reported.Add($attempt.Name)
            } elseif ($ScanOnce) {
                throw "The replica pull exited $LASTEXITCODE."
            }
        }
        if (-not $ScanOnce) { Start-Sleep -Milliseconds 250 }
    } until ($ScanOnce)
    return
}

if ($PSCmdlet.ParameterSetName -eq 'Pull') {
    $source = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SourceArchive)
    $archive = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DestinationArchive)
    & $tool.FullName pull-vault-backup $VaultId $ExpectedCheckpointSha256 $source $archive
    if ($LASTEXITCODE -ne 0) { throw "The backup pull exited $LASTEXITCODE." }
    [pscustomobject]@{ VaultId = $VaultId.ToLowerInvariant(); Result = 'BackupPulled'; ConfirmedUtc = [DateTime]::UtcNow }
    return
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Installed maintenance requires an elevated administrator session.'
    }
} finally { $identity.Dispose() }
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force

$null = Get-NativeReleaseArchitecture
$destination = Join-Path (Get-ProtectedProgramFiles) 'Mexasafe'
$serviceImage = Join-Path $destination 'vault-service.exe'
$command = switch -CaseSensitive ($Action) {
    'Create' { 'backup-vault' }
    'Verify' { 'verify-vault-backup' }
    'StageRestore' { 'restore-vault' }
}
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
    Assert-NoPendingWorkspaceRepair $key
    Assert-NoPendingRestorePolicy $key
    Assert-ReleaseStateAllowsMaintenance $key

    Invoke-MexasafeScopedMaintenance -Machine $machine -ServiceOwnerSid $owner -ServiceImage $serviceImage -Command $command `
        -ScopeId $VaultId -TimeoutSeconds $TimeoutSeconds
    $result = switch -CaseSensitive ($Action) {
        'Create' { 'BackupPublished' }
        'Verify' { 'BackupVerified' }
        'StageRestore' { 'RestoreStaged' }
    }
    [pscustomobject] @{
        VaultId = $VaultId.ToLowerInvariant()
        Result = $result
        ConfirmedUtc = [DateTime]::UtcNow
    }
} finally {
    if ($null -ne $key) { $key.Dispose() }
    if ($null -ne $machine) { $machine.Dispose() }
    if ($ownsMutex) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
