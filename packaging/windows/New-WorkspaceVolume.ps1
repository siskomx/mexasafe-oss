# Provision or reattach a private workspace volume.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding(DefaultParameterSetName = 'New')]
param(
    [Parameter(Mandatory, ParameterSetName = 'New')]
    [Parameter(Mandatory, ParameterSetName = 'Restore')]
    [string] $ServiceOwnerSid,

    [Parameter(Mandatory, ParameterSetName = 'Restore')]
    [guid] $RestoreWorkspaceId,

    [Parameter(Mandatory, ParameterSetName = 'Boot')]
    [switch] $RestoreInstalledWorkspaces
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force
Import-Module (Join-Path $PSHOME 'Modules\Storage\Storage.psd1') -Force

function Get-WorkspaceImageDisk {
    param($Attachment)

    $disks = @($Attachment | Get-Disk)
    if ($disks.Count -ne 1) { throw 'The workspace image did not resolve to one disk.' }
    $disk = $disks[0]
    if (-not $Attachment.Attached -or $Attachment.DevicePath -ine ('\\.\PhysicalDrive' + $disk.Number) -or
        $disk.IsBoot -or $disk.IsSystem -or $disk.IsReadOnly -or $disk.IsOffline -or
        $disk.Size -ne 128MB -or $disk.BusType -notin @('File Backed Virtual', 'FileBackedVirtual')) {
        throw 'The attached disk does not match the private workspace image.'
    }
    $disk
}

function Confirm-WorkspaceAccessPaths {
    param($Partition, [string] $VolumeRoot, [string] $PrivateMount)

    $paths = @($Partition.AccessPaths)
    if ($Partition.DriveLetter -match '\A[A-Z]\z' -or -not $Partition.NoDefaultDriveLetter -or
        $paths -inotcontains $VolumeRoot -or $paths -inotcontains $PrivateMount -or
        @($paths | Where-Object { $_ -ine $PrivateMount -and $_ -ine $VolumeRoot }).Count -ne 0) {
        throw 'The workspace partition has an unexpected access path.'
    }
}

$volumePattern = '\A\\\\\?\\Volume\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}\\\z'

$parent = Get-ProtectedProgramFiles
$privateDacl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'

function Read-WorkspaceIdentity {
    param([string] $Directory, [string] $ServiceOwnerSid)

    $directory = Get-ReleasePayloadDirectory $directory
    Assert-ProtectedReleaseDirectory (Get-Item -LiteralPath $directory -Force)
    $directoryAcl = [System.Security.AccessControl.DirectorySecurity]::new()
    $directoryAcl.SetSecurityDescriptorSddlForm($privateDacl, $sections)
    if ([System.IO.Directory]::GetAccessControl($directory, $sections).GetSecurityDescriptorSddlForm($sections) -cne
        $directoryAcl.GetSecurityDescriptorSddlForm($sections)) {
        throw 'The workspace image directory must have its original private ACL.'
    }
    $identity = Get-ReleasePayloadFile $directory 'WorkspaceVolume.psd1'
    if ($identity.Length -gt 2048) { throw 'The workspace identity record is too large.' }
    $record = Import-PowerShellDataFile -LiteralPath $identity.FullName
    $diskId = [guid]::Empty
    $partitionId = [guid]::Empty
    if ($record.Count -ne 5 -or $record.Format -isnot [int] -or $record.Format -ne 1 -or
        $record.ServiceOwnerSid -cne $ServiceOwnerSid -or $record.VolumeRoot -cnotmatch $volumePattern -or
        $record.DiskId -isnot [string] -or
        -not [guid]::TryParseExact($record.DiskId, 'D', [ref] $diskId) -or $diskId -eq [guid]::Empty -or
        $record.PartitionId -isnot [string] -or
        -not [guid]::TryParseExact($record.PartitionId, 'D', [ref] $partitionId) -or $partitionId -eq [guid]::Empty) {
        throw 'The protected workspace identity record is invalid.'
    }

    $record
}

function Restore-InstalledWorkspaceVolumes {
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64
    )
    $mutex = [System.Threading.Mutex]::new($false, 'Global\MexasafeMaintenance')
    $ownsMutex = $false
    $key = $null
    $policyKey = $null
    try {
        try {
            $ownsMutex = $mutex.WaitOne(0)
        } catch [System.Threading.AbandonedMutexException] {
            $ownsMutex = $true
        }
        if (-not $ownsMutex) { throw 'Another Mexasafe maintenance operation is active.' }
        $key = $machine.OpenSubKey('SOFTWARE\Mexasafe')
        if ($null -eq $key) { return }
        Assert-ProtectedRegistryKey $key (Get-DiscoveryRegistryDacl)
        $identity = $key.GetValue('BrokerIdentity')
        if ($null -eq $identity) { return }
        $installedImage = Join-Path $parent 'Mexasafe\vault-service.exe'
        $sid = Read-BrokerIdentityRecord $identity $installedImage
        $policyKey = $key.OpenSubKey('BrokerPolicy')
        if ($null -eq $policyKey) { throw 'The protected broker policy is missing.' }
        Assert-ProtectedRegistryKey $policyKey "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;${sid})"
        $policy = $policyKey.GetValue('Configuration')
        if ($policy -isnot [byte[]] -or $policy.Length -gt 262144) { throw 'The broker policy is invalid.' }
        $lines = [System.Text.UTF8Encoding]::new($false, $true).GetString($policy) -split '\r?\n'
        $roots = @{}
        foreach ($line in $lines) {
            if (-not $line.StartsWith("workspace-volume`t", [StringComparison]::Ordinal)) { continue }
            $root = $line.Substring("workspace-volume`t".Length)
            if ($root -cnotmatch $volumePattern -or $roots.ContainsKey($root) -or $roots.Count -ge 64) {
                throw 'The broker policy contains an invalid workspace volume list.'
            }
            $roots[$root] = $null
        }
        if ($roots.Count -eq 0) { return }

        foreach ($item in Get-ChildItem -LiteralPath $parent -Directory -Force -Filter 'Mexasafe.workspace.*') {
            if ($item.Name -cnotmatch '\AMexasafe\.workspace\.([0-9a-f]{32})\z') { continue }
            $id = [guid]::ParseExact($Matches[1], 'N')
            try {
                $record = Read-WorkspaceIdentity $item.FullName $sid
            } catch {
                # Broken or retired images are never mounted by the boot task.
                continue
            }
            $root = $record.VolumeRoot
            if (-not $roots.ContainsKey($root)) { continue }
            if ($null -ne $roots[$root]) { throw 'More than one workspace image claims a configured volume.' }
            $roots[$root] = $id
        }
        $failed = $false
        foreach ($root in $roots.Keys) {
            if ($null -eq $roots[$root]) {
                Write-Warning "No provisioned image was found for workspace volume $root."
                $failed = $true
                continue
            }
            try {
                & $PSCommandPath -ServiceOwnerSid $sid -RestoreWorkspaceId $roots[$root] | Out-Null
            } catch {
                Write-Warning "Workspace volume $root could not be verified and reattached."
                $failed = $true
            }
        }
        if ($failed) { throw 'One or more configured workspace volumes could not be restored.' }
    } finally {
        if ($null -ne $policyKey) { $policyKey.Dispose() }
        if ($null -ne $key) { $key.Dispose() }
        $machine.Dispose()
        if ($ownsMutex) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

if ($RestoreInstalledWorkspaces) {
    Restore-InstalledWorkspaceVolumes
    return
}

$owner = [System.Security.Principal.SecurityIdentifier]::new($ServiceOwnerSid)
if ($owner.Value -cne $ServiceOwnerSid -or
    $owner.Value -notmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-([0-9]+)\z' -or
    [uint32] $Matches[1] -lt 1000) {
    throw 'Supply the installed dedicated service account SID.'
}

$restore = $PSCmdlet.ParameterSetName -ceq 'Restore'
$workspaceId = if ($restore) { $RestoreWorkspaceId } else { [guid]::NewGuid() }
$directory = Join-Path $parent ('Mexasafe.workspace.' + $workspaceId.ToString('N'))
$image = Join-Path $directory 'workspace.vhdx'
$mount = Join-Path $directory 'mount'
$accessPath = $mount + '\'
$placeholder = Join-Path $mount 'MexasafeWorkspacePlaceholder'
$rootAcl = [System.Security.AccessControl.DirectorySecurity]::new()
$rootAcl.SetSecurityDescriptorSddlForm(
    "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x001600a0;;;$ServiceOwnerSid)", $sections)
$fileAcl = [System.Security.AccessControl.FileSecurity]::new()
$fileAcl.SetSecurityDescriptorSddlForm(
    "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x00160080;;;$ServiceOwnerSid)", $sections)

if ($restore) {
    $record = Read-WorkspaceIdentity $directory $ServiceOwnerSid
    $diskId = [guid] $record.DiskId
    $partitionId = [guid] $record.PartitionId

    Get-ReleasePayloadFile $directory 'workspace.vhdx' | Out-Null
    $attachment = Get-DiskImage -ImagePath $image
    $attachedHere = $false
    $restored = $false
    try {
        if (-not $attachment.Attached) {
            $attachedHere = $true
            $attachment = Mount-DiskImage -ImagePath $image -NoDriveLetter -PassThru
        }
        $disk = Get-WorkspaceImageDisk $attachment
        if ($disk.PartitionStyle -ne 'GPT' -or -not $disk.Guid -or [guid] $disk.Guid -ne $diskId) {
            throw 'The workspace image must retain its original GPT disk identity.'
        }
        $partitions = @(Get-Partition -DiskNumber $disk.Number)
        $selected = @($partitions | Where-Object { $_.Guid -and [guid] $_.Guid -eq $partitionId })
        if ($selected.Count -ne 1) { throw 'The original workspace partition is missing.' }
        $partition = $selected[0]
        $reservedType = [guid] 'e3c9e316-0b5c-4db8-817d-f92df00215ae'
        foreach ($other in $partitions) {
            if ($other.PartitionNumber -ne $partition.PartitionNumber -and
                (([guid] $other.GptType) -ne $reservedType -or
                @($other.AccessPaths | Where-Object { $_ }).Count -ne 0)) {
                throw 'The workspace image has an unexpected additional partition.'
            }
        }
        $volume = Get-Volume -Partition $partition
        if ($null -eq $volume -or $volume.FileSystem -ne 'NTFS' -or $volume.Path -ine $record.VolumeRoot -or
            $partition.DriveLetter -match '\A[A-Z]\z' -or -not $partition.NoDefaultDriveLetter) {
            throw 'The reattached image did not report the original private NTFS volume.'
        }
        $paths = @($partition.AccessPaths)
        if (@($paths | Where-Object { $_ -ine $accessPath -and $_ -ine $volume.Path }).Count -ne 0) {
            throw 'The reattached workspace partition has an unexpected access path.'
        }
        if ($paths -inotcontains $accessPath) {
            $mountDirectory = Get-ReleasePayloadDirectory $mount
            if (@(Get-ChildItem -LiteralPath $mountDirectory -Force).Count -ne 0) {
                throw 'The private workspace mount directory is not empty.'
            }
            $partition | Add-PartitionAccessPath -AccessPath $accessPath
            $partition = Get-Partition -DiskNumber $partition.DiskNumber -PartitionNumber $partition.PartitionNumber
        }
        Confirm-WorkspaceAccessPaths $partition $record.VolumeRoot $accessPath
        $file = Get-ReleasePayloadFile $mount 'MexasafeWorkspacePlaceholder' -AllowEmpty
        if ($file.Length -ne 0) { throw 'The workspace placeholder must still be empty.' }
        if ([System.IO.Directory]::GetAccessControl($accessPath, $sections).GetSecurityDescriptorSddlForm($sections) -cne
            $rootAcl.GetSecurityDescriptorSddlForm($sections) -or
            [System.IO.File]::GetAccessControl($placeholder, $sections).GetSecurityDescriptorSddlForm($sections) -cne
            $fileAcl.GetSecurityDescriptorSddlForm($sections)) {
            throw 'The workspace volume and placeholder must retain their original private ACLs.'
        }
        $restored = $true
        [pscustomobject] @{
            WorkspaceId = $workspaceId
            VolumeRoot = $record.VolumeRoot
            ImagePath = $image
            PrivateMount = $accessPath
        }
    } finally {
        if ($attachedHere -and -not $restored) {
            Dismount-DiskImage -ImagePath $image -ErrorAction SilentlyContinue | Out-Null
        }
    }
    return
}

$null = New-InstallDirectory $directory $privateDacl
$commands = Join-Path $directory 'create-disk.txt'
$diskpart = Join-Path ([Environment]::SystemDirectory) 'diskpart.exe'
$ready = $false

try {
    if ($image.IndexOfAny([char[]] @('"', "`r", "`n")) -ge 0) {
        throw 'Invalid workspace image path.'
    }
    # This DiskPart script creates a new image file and never selects or formats a disk.
    $command = 'create vdisk file="' + $image + '" maximum=128 type=expandable'
    [System.IO.File]::WriteAllLines($commands, [string[]] @($command), [System.Text.Encoding]::Unicode)
    & $diskpart /s $commands | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not [System.IO.File]::Exists($image)) {
        throw 'Could not create the fresh workspace disk image.'
    }
    Remove-Item -LiteralPath $commands

    $attached = Mount-DiskImage -ImagePath $image -NoDriveLetter -PassThru
    $disk = Get-WorkspaceImageDisk $attached
    if ($disk.PartitionStyle -ne 'RAW') { throw 'The new workspace image is not a raw disk.' }

    $initialized = Initialize-Disk -InputObject $disk -PartitionStyle GPT -PassThru
    $partition = $initialized | New-Partition -UseMaximumSize
    $partition | Set-Partition -NoDefaultDriveLetter $true
    if ($partition.DriveLetter -match '\A[A-Z]\z') {
        throw 'The workspace partition unexpectedly has a drive letter.'
    }
    $volume = Format-Volume -Partition $partition -FileSystem NTFS -NewFileSystemLabel 'Mexasafe Workspace' -Confirm:$false
    if ($volume.FileSystem -ne 'NTFS' -or $volume.Path -cnotmatch $volumePattern -or
        $volume.DriveLetter -match '\A[A-Z]\z') {
        throw 'The workspace volume did not report its private NTFS GUID path.'
    }
    [System.IO.Directory]::CreateDirectory($mount) | Out-Null
    $partition | Add-PartitionAccessPath -AccessPath $accessPath
    $mountedPartition = Get-Partition -DiskNumber $partition.DiskNumber -PartitionNumber $partition.PartitionNumber
    if ($mountedPartition.Guid -ne $partition.Guid) { throw 'The workspace partition changed during provisioning.' }
    Confirm-WorkspaceAccessPaths $mountedPartition $volume.Path $accessPath

    [System.IO.Directory]::SetAccessControl($accessPath, $rootAcl)
    $actualAcl = [System.IO.Directory]::GetAccessControl($accessPath, $sections)
    if ($actualAcl.GetSecurityDescriptorSddlForm($sections) -cne
        $rootAcl.GetSecurityDescriptorSddlForm($sections)) {
        throw 'The workspace volume root did not retain its private access rules.'
    }

    $file = [System.IO.File]::Open($placeholder, 'CreateNew', 'Write', 'None')
    try {
        $file.Flush($true)
    } finally {
        $file.Dispose()
    }
    [System.IO.File]::SetAccessControl($placeholder, $fileAcl)
    $actualFileAcl = [System.IO.File]::GetAccessControl($placeholder, $sections)
    if ($actualFileAcl.GetSecurityDescriptorSddlForm($sections) -cne
        $fileAcl.GetSecurityDescriptorSddlForm($sections)) {
        throw 'The workspace placeholder did not retain its private access rules.'
    }
    $icacls = Join-Path ([Environment]::SystemDirectory) 'icacls.exe'
    & $icacls $accessPath /setintegritylevel L | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw 'The workspace root could not be labeled for low-integrity access.'
    }
    & $icacls $placeholder /setintegritylevel L | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw 'The empty workspace placeholder could not be labeled for low-integrity access.'
    }

    $diskId = [guid] (Get-Disk -Number $mountedPartition.DiskNumber).Guid
    $partitionId = [guid] $mountedPartition.Guid
    if ($diskId -eq [guid]::Empty -or $partitionId -eq [guid]::Empty) {
        throw 'The workspace disk and partition must have stable GPT identities.'
    }
    $identity = @(
        '@{'
        '    Format = 1'
        "    ServiceOwnerSid = '$ServiceOwnerSid'"
        "    DiskId = '$diskId'"
        "    PartitionId = '$partitionId'"
        "    VolumeRoot = '$($volume.Path)'"
        '}'
        ''
    )
    Write-NewReleaseDataFile (Join-Path $directory 'WorkspaceVolume.psd1') $identity | Out-Null
    $ready = $true
    [pscustomobject] @{
        WorkspaceId = $workspaceId
        VolumeRoot = [string] $volume.Path
        ImagePath = $image
        PrivateMount = $accessPath
    }
} finally {
    if (-not $ready) {
        if ([System.IO.File]::Exists($image)) {
            Dismount-DiskImage -ImagePath $image -ErrorAction SilentlyContinue | Out-Null
        }
        # Preserve the private staging directory for diagnosis. Its image contains no vault data.
        Remove-Item -LiteralPath $commands -ErrorAction SilentlyContinue
    }
}
