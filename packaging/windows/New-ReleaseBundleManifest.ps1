# Bind both Windows payload architectures and the release tools to one version.
#requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $BundleDirectory,

    [Parameter(Mandatory)]
    [ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')]
    [string] $Version,

    [ValidateSet(3, 5, 6)]
    [int] $Format = 3
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force
$directory = Get-ReleasePayloadDirectory $BundleDirectory
$inventory = Get-ReleaseBundleInventory $directory -Format $Format

$lines = @('@{', "    Format = $Format", "    Version = '$Version'")
foreach ($group in $inventory.Keys) {
    $lines += "    $group = @{"
    foreach ($name in $inventory[$group].Keys) {
        $file = $inventory[$group][$name]
        if ($group -ceq 'Architectures') {
            if ($file.Length -gt 65536) { throw "The $name release manifest is too large." }
            $data = Import-PowerShellDataFile -LiteralPath $file.FullName
            if ($data.Format -ne (Get-ReleaseBundlePayloadFormat $Format) -or $data.Version -cne $Version -or $data.Architecture -cne $name) {
                throw "The $name manifest disagrees with the bundle release."
            }
        }
        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        $lines += "        '$name' = '$hash'"
    }
    $lines += '    }'
}
$lines += @('}', '')
Write-NewReleaseDataFile (Join-Path $directory 'ReleaseBundle.psd1') $lines
