<#
.SYNOPSIS
Builds a test-signed or explicitly release-signed mexasafe-setup.exe (format 7).

.DESCRIPTION
Signs the seven x64 payload images with a self-signed test certificate from the
current user's store, writes and signs ReleaseManifest.psd1 (format 7), builds
vault-setup with that payload embedded and signs the resulting installer. Every
signature is timestamped. The installer runs only where the test certificate is
trusted. The installer also carries the public test certificate, which setup
trusts when --signer-sha256 names it, and with -WinFspMsi the unmodified
WinFsp installer it runs when WinFsp is missing (ADR 0819). Production
releases are signed through the approved release signer.
For production pass -ProductionSignerSha256 and an approved -TimestampServer.
This mode verifies every signature and excludes the test trust payload.
This build-side script is not part of the release.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $BuildDirectory,
    [Parameter(Mandatory)] [string] $ExplorerDll,
    [Parameter(Mandatory)] [string] $OutputDirectory,
    [Parameter(Mandatory)] [ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')] [string] $Version,
    [Parameter(Mandatory)] [ValidatePattern('\A[0-9A-Fa-f]{40}\z')] [string] $Thumbprint,
    [uri] $TimestampServer = 'http://timestamp.digicert.com',
    [string] $WinFspMsi,
    [ValidatePattern('\A[0-9A-Fa-f]{64}\z')] [string] $ProductionSignerSha256
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$certificate = Get-Item -LiteralPath "Cert:\CurrentUser\My\$Thumbprint"
if (-not $certificate.HasPrivateKey) { throw 'The test signing certificate has no private key.' }
$production = $PSBoundParameters.ContainsKey('ProductionSignerSha256')
if ($env:MEXASAFE_SETUP_TEST_SIGNER -or $env:MEXASAFE_SETUP_PAYLOAD -or $env:MEXASAFE_SETUP_WINFSP) {
    throw 'Start with a clean setup build environment.'
}
if ($production) {
    Import-Module (Join-Path $repo 'packaging\windows\ReleasePayload.psm1') -Force
    if (!$PSBoundParameters.ContainsKey('TimestampServer') -or !$TimestampServer.IsAbsoluteUri -or
        $TimestampServer.Scheme -notin 'http','https' -or $TimestampServer.UserInfo) {
        throw 'Supply the approved timestamp service URL.'
    }
    $usage = @($certificate.Extensions | Where-Object {
        $_ -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension] -and
        $_.EnhancedKeyUsages.Value -contains '1.3.6.1.5.5.7.3.3'
    })
    if ((Get-ReleaseCertificateSha256 $certificate) -ine $ProductionSignerSha256 -or
        $certificate.Subject -eq $certificate.Issuer -or $certificate.Subject -match 'Mexasafe Test Signing' -or
        !$certificate.Verify() -or !$usage.Count) {
        throw 'A trusted code signing certificate matching the approved production pin is required.'
    }
}
if (Test-Path -LiteralPath $OutputDirectory) { throw 'The output directory already exists.' }
$payload = New-Item -ItemType Directory -Path (Join-Path $OutputDirectory 'payload')

# Same order as vault-setup's manifest::PAYLOAD_NAMES.
$names = 'vault-service.exe', 'vault-approval.exe', 'vault-cli.exe', 'vault-desktop.exe',
    'vault-sqlite-connector.exe', 'MexasafeExplorer.dll', 'vault-profile-runtime.exe'

function Set-SetupSignature([string] $Path) {
    $result = Set-AuthenticodeSignature -LiteralPath $Path -Certificate $certificate -HashAlgorithm SHA256 `
        -TimestampServer $TimestampServer.AbsoluteUri
    if ($production) {
        Assert-ReleaseSignature (Get-Item -LiteralPath $Path) $ProductionSignerSha256
    }
    if ($null -eq $result.SignerCertificate -or $null -eq $result.TimeStamperCertificate) {
        throw "Signing or timestamping failed: $Path ($($result.StatusMessage))"
    }
}

$lines = @('@{', '    Format = 7', "    Version = '$Version'", "    Architecture = 'x64'", '    Files = @{')
foreach ($name in $names) {
    $source = if ($name -ceq 'MexasafeExplorer.dll') { $ExplorerDll } else { Join-Path $BuildDirectory $name }
    $target = Join-Path $payload.FullName $name
    Copy-Item -LiteralPath $source -Destination $target
    Set-SetupSignature $target
    $lines += "        '$name' = '$((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash)'"
}
$lines += @('    }', '}', '')
$manifest = Join-Path $payload.FullName 'ReleaseManifest.psd1'
[IO.File]::WriteAllText($manifest, ($lines -join "`r`n"), [Text.Encoding]::ASCII)
Set-SetupSignature $manifest

try {
    if (!$production) {
        $signerCer = Join-Path $OutputDirectory 'test-signer.cer'
        [IO.File]::WriteAllBytes($signerCer, $certificate.RawData)
        $env:MEXASAFE_SETUP_TEST_SIGNER = $signerCer
    }
    $env:MEXASAFE_SETUP_PAYLOAD = $payload.FullName
    if ($WinFspMsi) { $env:MEXASAFE_SETUP_WINFSP = (Resolve-Path -LiteralPath $WinFspMsi).Path }
    # Cargo reports progress on stderr, which Windows PowerShell 5.1 would treat as an error.
    $ErrorActionPreference = 'Continue'
    & cargo build --manifest-path (Join-Path $repo 'Cargo.toml') --locked --release --target x86_64-pc-windows-msvc -p vault-setup 2>&1 |
        Write-Host
    $ErrorActionPreference = 'Stop'
    if ($LASTEXITCODE) { throw "cargo build exited $LASTEXITCODE" }
} finally {
    $env:MEXASAFE_SETUP_PAYLOAD = $null
    $env:MEXASAFE_SETUP_TEST_SIGNER = $null
    $env:MEXASAFE_SETUP_WINFSP = $null
}
$setup = Join-Path $OutputDirectory "mexasafe-setup-$Version-x64.exe"
Copy-Item -LiteralPath (Join-Path $repo 'target\x86_64-pc-windows-msvc\release\mexasafe-setup.exe') -Destination $setup
Set-SetupSignature $setup

$sha = [Security.Cryptography.SHA256]::Create()
try { $signer = [BitConverter]::ToString($sha.ComputeHash($certificate.RawData)).Replace('-', '') } finally { $sha.Dispose() }
[ordered]@{
    Version = $Version
    Format = 7
    Architecture = 'x64'
    Setup = Split-Path -Leaf $setup
    SetupSha256 = (Get-FileHash -LiteralPath $setup).Hash
    SignerSha256 = $signer
    ManifestSha256 = (Get-FileHash -LiteralPath $manifest).Hash
    TestSigned = !$production
    WinFspIncluded = [bool] $WinFspMsi
} | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $OutputDirectory 'setup.json') -Encoding UTF8
Get-Content -LiteralPath (Join-Path $OutputDirectory 'setup.json')
