<#
.SYNOPSIS
Builds a test-signed x64 install kit for owner testing. Not a release.

.DESCRIPTION
Copies the format 6 x64 payload and the release tools, signs every file with a
self-signed test certificate from the current user's store, timestamps them, and
writes ReleaseManifest.psd1 with the release tooling. The kit installs only on a
machine that trusts the test certificate. Production releases use the approved
release signing process instead (New-SignedReleaseArchive.ps1).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $BuildDirectory,
    [Parameter(Mandatory)] [string] $ExplorerDll,
    [Parameter(Mandatory)] [string] $KitDirectory,
    [Parameter(Mandatory)] [ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+\z')] [string] $Version,
    [Parameter(Mandatory)] [ValidatePattern('\A[0-9A-Fa-f]{40}\z')] [string] $Thumbprint,
    [uri] $TimestampServer = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'
$packaging = Join-Path $PSScriptRoot '..\..\packaging\windows' | Resolve-Path | ForEach-Object Path
Import-Module (Join-Path $packaging 'ReleasePayload.psm1') -Force
$certificate = Get-Item -LiteralPath "Cert:\CurrentUser\My\$Thumbprint"
if (-not $certificate.HasPrivateKey) { throw 'The test signing certificate has no private key.' }
if (Test-Path -LiteralPath $KitDirectory) { throw 'The kit directory already exists.' }

$format = 6
$payload = New-Item -ItemType Directory -Path (Join-Path $KitDirectory 'x64') -Force
$tools = New-Item -ItemType Directory -Path (Join-Path $KitDirectory 'tools') -Force
foreach ($name in Get-ReleasePayloadNames $format) {
    $source = switch ([IO.Path]::GetExtension($name)) {
        '.exe' { Join-Path $BuildDirectory $name }
        '.dll' { $ExplorerDll }
        default { Join-Path $packaging $name }
    }
    Copy-Item -LiteralPath $source -Destination (Join-Path $payload.FullName $name)
}
foreach ($group in Get-ReleaseBundleGroups $format) {
    foreach ($name in $group.Names) {
        Copy-Item -LiteralPath (Join-Path $packaging $name) -Destination (Join-Path $tools.FullName $name)
    }
}

function Set-TestSignature([string] $Path) {
    $result = Set-AuthenticodeSignature -LiteralPath $Path -Certificate $certificate -HashAlgorithm SHA256 `
        -TimestampServer $TimestampServer.AbsoluteUri
    if ($null -eq $result.SignerCertificate -or $null -eq $result.TimeStamperCertificate) {
        throw "Signing or timestamping failed: $Path ($($result.StatusMessage))"
    }
}
foreach ($file in Get-ChildItem -LiteralPath $payload.FullName, $tools.FullName -File) {
    Set-TestSignature $file.FullName
}
& (Join-Path $packaging 'New-ReleaseManifest.ps1') -PayloadDirectory $payload.FullName -Version $Version -Architecture x64 -Format $format
Set-TestSignature (Join-Path $payload.FullName 'ReleaseManifest.psd1')

[ordered]@{
    Version = $Version
    Format = $format
    Architecture = 'x64'
    SignerSha256 = Get-ReleaseCertificateSha256 $certificate
    ManifestSha256 = (Get-FileHash -LiteralPath (Join-Path $payload.FullName 'ReleaseManifest.psd1')).Hash
    TestSigned = $true
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $KitDirectory 'kit.json') -Encoding UTF8
Get-Content -LiteralPath (Join-Path $KitDirectory 'kit.json')
