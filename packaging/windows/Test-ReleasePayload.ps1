# Verify a protected, staged Windows payload against trusted release inputs.
#requires -Version 5.1
#requires -PSEdition Desktop

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $PayloadDirectory,

    [Parameter(Mandatory)]
    [ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')]
    [string] $ExpectedVersion,

    [Parameter(Mandatory)]
    [ValidateSet('x64', 'ARM64', IgnoreCase = $false)]
    [string] $Architecture,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string] $SignerSha256
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force

$directory = Get-ReleasePayloadDirectory $PayloadDirectory
$manifestName = 'ReleaseManifest.psd1'
$manifest = Get-ReleasePayloadFile $directory $manifestName
if ($manifest.Length -gt 65536) {
    throw 'The release manifest is too large.'
}
Assert-ReleaseSignature $manifest $SignerSha256
$data = Import-PowerShellDataFile -LiteralPath $manifest.FullName
if ($data.Count -ne 4 -or $data.Format -isnot [int] -or $data.Format -notin @(1, 2, 3, 4, 5, 6) -or
    $data.Version -isnot [string] -or $data.Version -cne $ExpectedVersion -or
    $data.Architecture -isnot [string] -or $data.Architecture -cne $Architecture -or
    $data.Files -isnot [hashtable]) {
    throw 'The signed release manifest does not match the expected release.'
}
$required = @(Get-ReleasePayloadNames $data.Format)
if ($data.Files.Count -ne $required.Count) { throw 'The signed release payload inventory is incomplete.' }

$items = @(Get-ChildItem -LiteralPath $directory -Force)
if ($items.Count -ne ($required.Count + 1)) {
    throw 'Unexpected entries in the release payload.'
}
$driverFiles = @()
if ($data.Format -eq 4) { $driverFiles = @(Get-WorkspaceDriverFileNames) }
foreach ($name in $required) {
    if ($name -cnotin $data.Files.Keys -or $data.Files[$name] -isnot [string] -or
        $data.Files[$name] -cnotmatch '\A[0-9A-F]{64}\z') {
        throw "Missing or invalid signed hash: $name"
    }
    $file = Get-ReleasePayloadFile $directory $name
    $actual = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    if ($actual -cne $data.Files[$name]) {
        throw "Release payload hash mismatch: $name"
    }
    if ($name -cnotin $driverFiles) { Assert-ReleaseSignature $file $SignerSha256 }
    if ([IO.Path]::GetExtension($name) -cin @('.exe', '.dll')) {
        Assert-ReleaseArchitecture $file $Architecture
    }
}
if ($data.Format -eq 4) {
    Assert-WorkspaceDriverPackage $directory $Architecture $ExpectedVersion -VerifyCatalog
}
