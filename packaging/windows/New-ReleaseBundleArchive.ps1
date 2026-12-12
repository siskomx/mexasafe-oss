# Archive an independently verified Windows release for distribution.
#requires -Version 5.1
#requires -PSEdition Desktop

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $BundleDirectory,

    [Parameter(Mandatory)]
    [string] $ArchivePath,

    [Parameter(Mandatory)]
    [ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')]
    [string] $ExpectedVersion,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string] $SignerSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force
$directory = Get-ReleasePayloadDirectory $BundleDirectory
$archivePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArchivePath)
$archiveDirectory = Get-ReleasePayloadDirectory ([System.IO.Path]::GetDirectoryName($archivePath))
$separator = [System.IO.Path]::DirectorySeparatorChar
if ($archiveDirectory.Equals($directory, [StringComparison]::OrdinalIgnoreCase) -or
    $archiveDirectory.StartsWith($directory.TrimEnd($separator) + $separator, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The archive destination must be outside the verified bundle.'
}
if (Test-Path -LiteralPath $archivePath) { throw 'The release archive destination already exists.' }

$rootManifest = Get-ReleasePayloadFile $directory 'ReleaseBundle.psd1'
$rootLock = [System.IO.File]::Open($rootManifest.FullName, 'Open', 'Read', 'Read')
try {
    $rootHash = (Get-FileHash -InputStream $rootLock -Algorithm SHA256).Hash
    $data = Import-PowerShellDataFile -LiteralPath $rootManifest.FullName
    if ($data.Format -notin 3, 5, 6) {
        throw 'Only release formats 3, 5 and 6 can be archived for distribution.'
    }
    & (Join-Path $PSScriptRoot 'Test-ReleaseBundle.ps1') -BundleDirectory $directory `
        -ExpectedVersion $ExpectedVersion -SignerSha256 $SignerSha256
} finally {
    $rootLock.Dispose()
}
$omitApplicationProfileTool = $data.Format -eq 5 -and $data.Tools -is [hashtable] -and
    'Test-ApplicationProfile.ps1' -cnotin $data.Tools.Keys
$omitCompanionAccountTool = $data.Format -eq 5 -and $data.Tools -is [hashtable] -and
    'CompanionAccount.psm1' -cnotin $data.Tools.Keys
$omitBackupTools = $data.Format -eq 5 -and $data.Tools -is [hashtable] -and
    'Invoke-VaultBackup.ps1' -cnotin $data.Tools.Keys -and 'Promote-RestoredVault.ps1' -cnotin $data.Tools.Keys
$inventory = Get-ReleaseBundleInventory $directory -Format $data.Format -IncludesManifest `
    -OmitApplicationProfileTool:$omitApplicationProfileTool `
    -OmitCompanionAccountTool:$omitCompanionAccountTool -OmitBackupTools:$omitBackupTools

function Add-VerifiedArchiveFile {
    param($Zip, [string] $EntryPath, [System.IO.FileInfo] $File, [string] $ExpectedHash)

    $source = [System.IO.File]::Open($File.FullName, 'Open', 'Read', 'Read')
    try {
        if ((Get-FileHash -InputStream $source -Algorithm SHA256).Hash -cne $ExpectedHash) {
            throw "The bundle changed before archiving: $EntryPath"
        }
        $source.Position = 0
        $entry = $Zip.CreateEntry($EntryPath, [System.IO.Compression.CompressionLevel]::Optimal)
        $entry.LastWriteTime = [DateTimeOffset]::new(2000, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
        $destination = $entry.Open()
        try {
            $source.CopyTo($destination)
        } finally {
            $destination.Dispose()
        }
    } finally {
        $source.Dispose()
    }
}

Add-Type -AssemblyName System.IO.Compression
$temporary = Join-Path $archiveDirectory ('.mexasafe-' + [guid]::NewGuid().ToString('N') + '.tmp')
$output = [System.IO.File]::Open($temporary, 'CreateNew', 'ReadWrite', 'None')
try {
    try {
        $zip = [System.IO.Compression.ZipArchive]::new($output, 'Create', $true)
        try {
            Add-VerifiedArchiveFile $zip 'ReleaseBundle.psd1' $rootManifest $rootHash
            foreach ($architecture in $inventory.Architectures.Keys) {
                $manifest = $inventory.Architectures[$architecture]
                $manifestHash = $data.Architectures[$architecture]
                $manifestLock = [System.IO.File]::Open($manifest.FullName, 'Open', 'Read', 'Read')
                try {
                    Add-VerifiedArchiveFile $zip "$architecture/ReleaseManifest.psd1" $manifest $manifestHash
                    $payload = Read-ReleasePayloadManifest $manifest.DirectoryName
                } finally {
                    $manifestLock.Dispose()
                }
                foreach ($name in Get-ReleasePayloadNames $payload.Format) {
                    $file = Get-ReleasePayloadFile $manifest.DirectoryName $name
                    Add-VerifiedArchiveFile $zip "$architecture/$name" $file $payload.Files[$name]
                }
            }
            foreach ($group in Get-ReleaseBundleGroups $data.Format `
                    -OmitApplicationProfileTool:$omitApplicationProfileTool -OmitCompanionAccountTool:$omitCompanionAccountTool `
                    -OmitBackupTools:$omitBackupTools) {
                foreach ($name in $group.Names) {
                    $groupName = $group.Name
                    Add-VerifiedArchiveFile $zip "$($group.Path)/$name" $inventory[$groupName][$name] $data[$groupName][$name]
                }
            }
        } finally {
            $zip.Dispose()
        }
        $output.Flush($true)
        $output.Position = 0
        $archiveHash = (Get-FileHash -InputStream $output -Algorithm SHA256).Hash
    } finally {
        $output.Dispose()
    }
    [System.IO.File]::Move($temporary, $archivePath)
} finally {
    [System.IO.File]::Delete($temporary)
}

[pscustomobject] @{ Version = $ExpectedVersion; Path = $archivePath; Sha256 = $archiveHash }
