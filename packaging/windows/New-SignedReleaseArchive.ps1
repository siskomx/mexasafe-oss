# Sign one approved Windows release on the release signing station.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $UnsignedBundleDirectory,

    [Parameter(Mandatory)]
    [string] $ArchivePath,

    [Parameter(Mandatory)]
    [ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')]
    [string] $Version,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string] $SignerSha256,

    [Parameter(Mandatory)]
    [uri] $TimestampServer,

    [ValidateSet(3, 5, 6)]
    [int] $Format = 3
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force

if (-not $TimestampServer.IsAbsoluteUri -or $TimestampServer.Scheme -notin @('http', 'https') -or
    $TimestampServer.UserInfo) {
    throw 'Supply the approved timestamp service URL.'
}

$unsigned = Get-ReleasePayloadDirectory $UnsignedBundleDirectory
Assert-ProtectedReleaseDirectory (Get-Item -LiteralPath $unsigned -Force)
$archive = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArchivePath)
$parent = Get-ReleasePayloadDirectory ([System.IO.Path]::GetDirectoryName($archive))
Assert-ProtectedReleaseDirectory (Get-Item -LiteralPath $parent -Force)
if ($parent.Equals($unsigned, [StringComparison]::OrdinalIgnoreCase) -or
    $parent.StartsWith($unsigned.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Choose an archive destination outside the unsigned bundle.'
}
if (Test-Path -LiteralPath $archive) { throw 'The release archive destination already exists.' }

$architectures = @('x64', 'ARM64')
$groups = @(Get-ReleaseBundleGroups $Format)
if (@(Get-ChildItem -LiteralPath $unsigned -Force).Count -ne ($architectures.Count + $groups.Count)) {
    throw 'Unexpected entries in the unsigned release bundle.'
}

function Copy-UnsignedGroup {
    param([string] $From, [string] $To, [string[]] $Names)

    $source = Get-ReleasePayloadDirectory $From
    Assert-ProtectedReleaseDirectory (Get-Item -LiteralPath $source -Force)
    if (@(Get-ChildItem -LiteralPath $source -Force).Count -ne $Names.Count) {
        throw 'Unexpected entries in the unsigned release group.'
    }
    [System.IO.Directory]::CreateDirectory($To) | Out-Null
    Copy-InstallPayload $source $To $Names
}

function Sign-ReleaseFile {
    param([string] $Directory, [string] $Name)

    $file = Get-ReleasePayloadFile $Directory $Name
    Set-AuthenticodeSignature -LiteralPath $file.FullName -Certificate $certificate `
        -HashAlgorithm SHA256 -IncludeChain NotRoot -TimestampServer $TimestampServer.AbsoluteUri | Out-Null
    Assert-ReleaseSignature $file $SignerSha256
}

$store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
try {
    $openFlags = [System.Security.Cryptography.X509Certificates.OpenFlags]
    $store.Open($openFlags::ReadOnly -bor $openFlags::OpenExistingOnly)
    $certificates = @($store.Certificates | Where-Object {
        if (-not $_.HasPrivateKey -or (Get-ReleaseCertificateSha256 $_) -ine $SignerSha256) { return $false }
        $signingUsage = $_.Extensions | Where-Object {
            $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] -and
            $_.EnhancedKeyUsages.Value -contains '1.3.6.1.5.5.7.3.3'
        }
        $null -ne $signingUsage
    })
} finally { $store.Dispose() }
if ($certificates.Count -ne 1) { throw 'The approved signing certificate must be available to this Windows account.' }
$certificate = $certificates[0]

$workPath = Join-Path $parent ('.mexasafe-sign-' + [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $workPath) { throw 'The signing workspace already exists.' }
$stage = New-InstallDirectory $workPath 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$payloadNames = @(Get-ReleasePayloadNames $Format)
try {
    foreach ($architecture in $architectures) {
        $payload = Join-Path $stage $architecture
        Copy-UnsignedGroup (Join-Path $unsigned $architecture) $payload $payloadNames
        foreach ($name in $payloadNames) {
            if ([IO.Path]::GetExtension($name) -cin @('.exe', '.dll')) {
                Assert-ReleaseArchitecture (Get-ReleasePayloadFile $payload $name) $architecture
            }
        }
    }
    foreach ($group in $groups) {
        Copy-UnsignedGroup (Join-Path $unsigned $group.Path) (Join-Path $stage $group.Path) $group.Names
    }

    foreach ($architecture in $architectures) {
        $payload = Join-Path $stage $architecture
        foreach ($name in $payloadNames) {
            Sign-ReleaseFile $payload $name
        }
        & (Join-Path $PSScriptRoot 'New-ReleaseManifest.ps1') -PayloadDirectory $payload `
            -Version $Version -Architecture $architecture -Format $Format | Out-Null
        Sign-ReleaseFile $payload 'ReleaseManifest.psd1'
    }
    foreach ($group in $groups) {
        foreach ($name in $group.Names) { Sign-ReleaseFile (Join-Path $stage $group.Path) $name }
    }
    & (Join-Path $PSScriptRoot 'New-ReleaseBundleManifest.ps1') -BundleDirectory $stage `
        -Version $Version -Format $Format | Out-Null
    Sign-ReleaseFile $stage 'ReleaseBundle.psd1'
    & (Join-Path $PSScriptRoot 'New-ReleaseBundleArchive.ps1') -BundleDirectory $stage -ArchivePath $archive `
        -ExpectedVersion $Version -SignerSha256 $SignerSha256
} finally {
    try {
        [System.IO.Directory]::Delete($stage, $true)
    } catch {
        Write-Warning "Could not remove the protected signing workspace at $stage."
    }
}
