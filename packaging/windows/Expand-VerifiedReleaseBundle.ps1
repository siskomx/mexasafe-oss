# Extract only approved release entries and verify before publishing the directory.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $ArchivePath,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string] $ArchiveSha256,

    [Parameter(Mandatory)]
    [string] $BundleDirectory,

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
Add-Type -AssemblyName System.IO.Compression

$bundle = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BundleDirectory)
$parent = Get-ReleasePayloadDirectory ([System.IO.Path]::GetDirectoryName($bundle))
Assert-ProtectedReleaseDirectory (Get-Item -LiteralPath $parent -Force)
if (Test-Path -LiteralPath $bundle) { throw 'The release bundle destination already exists.' }

function Expand-ReleaseEntry {
    param([System.IO.Compression.ZipArchiveEntry] $Entry, [string] $Destination)

    if ($Entry.Length -le 0) { throw "Empty release archive entry: $($Entry.FullName)" }
    $source = $Entry.Open()
    try {
        $output = [System.IO.File]::Open($Destination, 'CreateNew', 'Write', 'None')
        try {
            $source.CopyTo($output)
            if ($output.Length -ne $Entry.Length) { throw "Invalid release archive length: $($Entry.FullName)" }
            $output.Flush($true)
        } finally {
            $output.Dispose()
        }
    } finally {
        $source.Dispose()
    }
}

$file = Get-Item -LiteralPath $ArchivePath -Force
if ($file -isnot [System.IO.FileInfo] -or ($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
    throw 'The release archive must be a regular filesystem file.'
}
$source = [System.IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
$stage = $null
try {
    if ((Get-FileHash -InputStream $source -Algorithm SHA256).Hash -ine $ArchiveSha256) {
        throw 'The release archive SHA-256 does not match the approved digest.'
    }
    $source.Position = 0
    $zip = [System.IO.Compression.ZipArchive]::new($source, 'Read', $true)
    try {
        $entries = [System.Collections.Generic.Dictionary[string,System.IO.Compression.ZipArchiveEntry]]::new([StringComparer]::Ordinal)
        foreach ($entry in $zip.Entries) {
            if ($entries.ContainsKey($entry.FullName)) { throw 'The release archive contains duplicate entries.' }
            $entries.Add($entry.FullName, $entry)
        }

        $rootName = 'ReleaseBundle.psd1'
        if (-not $entries.ContainsKey($rootName) -or $entries[$rootName].Length -gt 65536) {
            throw 'The release archive must contain a bounded bundle manifest.'
        }
        $privateDacl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
        $stagePath = Join-Path $parent ('.mexasafe-expand-' + [guid]::NewGuid().ToString('N'))
        $stage = New-InstallDirectory $stagePath $privateDacl
        Expand-ReleaseEntry $entries[$rootName] (Join-Path $stage $rootName)
        $manifest = Get-ReleasePayloadFile $stage $rootName
        Assert-ReleaseSignature $manifest $SignerSha256
        $data = Import-PowerShellDataFile -LiteralPath $manifest.FullName
        if ($data.Format -isnot [int] -or $data.Format -notin @(1, 2, 3, 4, 5, 6) -or
            $data.Version -isnot [string] -or $data.Version -cne $ExpectedVersion) {
            throw 'The signed bundle manifest does not match the expected release.'
        }

        $payloadFormat = Get-ReleaseBundlePayloadFormat $data.Format
        $folders = [ordered] @{
            x64 = @(Get-ReleasePayloadNames $payloadFormat) + 'ReleaseManifest.psd1'
            ARM64 = @(Get-ReleasePayloadNames $payloadFormat) + 'ReleaseManifest.psd1'
        }
        $omitStartupTool = $data.Format -eq 4 -and $data.Tools -is [hashtable] -and
            'Prepare-MexasafeStartup.ps1' -cnotin $data.Tools.Keys
        $omitApplicationProfileTool = $data.Format -eq 5 -and $data.Tools -is [hashtable] -and
            'Test-ApplicationProfile.ps1' -cnotin $data.Tools.Keys
        $omitCompanionAccountTool = $data.Format -eq 5 -and $data.Tools -is [hashtable] -and
            'CompanionAccount.psm1' -cnotin $data.Tools.Keys
        $omitBackupTools = $data.Format -eq 5 -and $data.Tools -is [hashtable] -and
            'Invoke-VaultBackup.ps1' -cnotin $data.Tools.Keys -and 'Promote-RestoredVault.ps1' -cnotin $data.Tools.Keys
        foreach ($group in Get-ReleaseBundleGroups $data.Format -OmitStartupTool:$omitStartupTool `
                -OmitApplicationProfileTool:$omitApplicationProfileTool -OmitCompanionAccountTool:$omitCompanionAccountTool `
                -OmitBackupTools:$omitBackupTools) {
            $folders[$group.Path] = $group.Names
        }
        $expected = @($rootName)
        foreach ($folder in $folders.Keys) {
            $expected += @($folders[$folder] | ForEach-Object { "$folder/$_" })
        }
        if ($entries.Count -ne $expected.Count) { throw 'Unexpected release archive inventory.' }
        foreach ($name in $expected) {
            if (-not $entries.ContainsKey($name)) { throw "Missing release archive entry: $name" }
        }
        foreach ($folder in $folders.Keys) {
            $destination = Join-Path $stage $folder
            [System.IO.Directory]::CreateDirectory($destination) | Out-Null
            foreach ($name in $folders[$folder]) {
                Expand-ReleaseEntry $entries["$folder/$name"] (Join-Path $destination $name)
            }
        }
    } finally {
        $zip.Dispose()
    }

    & (Join-Path $PSScriptRoot 'Test-ReleaseBundle.ps1') -BundleDirectory $stage `
        -ExpectedVersion $ExpectedVersion -SignerSha256 $SignerSha256
    [System.IO.Directory]::Move($stage, $bundle)
    $stage = $null
} finally {
    $source.Dispose()
    if ($null -ne $stage) { [System.IO.Directory]::Delete($stage, $true) }
}

Get-Item -LiteralPath $bundle
