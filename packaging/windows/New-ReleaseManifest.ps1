# Generate the manifest only after signing the payload files.
#requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $PayloadDirectory,

    [Parameter(Mandatory)]
    [ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')]
    [string] $Version,

    [Parameter(Mandatory)]
    [ValidateSet('x64', 'ARM64', IgnoreCase = $false)]
    [string] $Architecture,

    [ValidateSet(3, 5, 6)]
    [int] $Format = 3
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force
$directory = Get-ReleasePayloadDirectory $PayloadDirectory
$required = @(Get-ReleasePayloadNames $Format)
foreach ($entry in Get-ChildItem -LiteralPath $directory -Force) {
    if ($entry.Name -cnotin $required) {
        throw 'Unexpected entries in the editor-free Windows payload.'
    }
}

$lines = @('@{', "    Format = $Format", "    Version = '$Version'", "    Architecture = '$Architecture'", '    Files = @{')
foreach ($name in $required) {
    $file = Get-ReleasePayloadFile $directory $name
    if ([IO.Path]::GetExtension($name) -cin @('.exe', '.dll')) {
        Assert-ReleaseArchitecture $file $Architecture
    }
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    $lines += "        '$name' = '$hash'"
}
$lines += @('    }', '}', '')
Write-NewReleaseDataFile (Join-Path $directory 'ReleaseManifest.psd1') $lines
