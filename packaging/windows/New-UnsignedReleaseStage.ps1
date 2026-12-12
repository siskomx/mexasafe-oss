# Assemble both Windows release payloads before signing.
#requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $X64BuildDirectory,

    [Parameter(Mandatory)]
    [string] $Arm64BuildDirectory,

    [Parameter(Mandatory)]
    [string] $BundleDirectory,

    [switch] $ExplorerNamespace
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force

$builds = [ordered] @{
    x64 = Get-ReleasePayloadDirectory $X64BuildDirectory
    ARM64 = Get-ReleasePayloadDirectory $Arm64BuildDirectory
}
$format = if ($ExplorerNamespace) { 6 } else { 3 }
$bundle = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BundleDirectory)
$parent = Get-ReleasePayloadDirectory ([System.IO.Path]::GetDirectoryName($bundle))
if (Test-Path -LiteralPath $bundle) { throw 'The unsigned release destination already exists.' }

$executables = @()
$provisioners = @()
foreach ($name in Get-ReleasePayloadNames $format) {
    if ([IO.Path]::GetExtension($name) -cin @('.exe', '.dll')) {
        $executables += $name
    } else {
        $provisioners += $name
    }
}
$stage = Join-Path $parent ('.mexasafe-build-' + [guid]::NewGuid().ToString('N'))
New-Item -Path $stage -ItemType Directory | Out-Null
try {
    foreach ($architecture in $builds.Keys) {
        $payload = Join-Path $stage $architecture
        [System.IO.Directory]::CreateDirectory($payload) | Out-Null
        Copy-InstallPayload $builds[$architecture] $payload $executables
        foreach ($name in $executables) {
            Assert-ReleaseArchitecture (Get-ReleasePayloadFile $payload $name) $architecture
        }
        Copy-InstallPayload $PSScriptRoot $payload $provisioners
    }
    foreach ($group in Get-ReleaseBundleGroups $format) {
        $destination = Join-Path $stage $group.Path
        [System.IO.Directory]::CreateDirectory($destination) | Out-Null
        Copy-InstallPayload $PSScriptRoot $destination $group.Names
    }
    [System.IO.Directory]::Move($stage, $bundle)
    $stage = $null
} finally {
    if ($null -ne $stage) { [System.IO.Directory]::Delete($stage, $true) }
}

Get-Item -LiteralPath $bundle
