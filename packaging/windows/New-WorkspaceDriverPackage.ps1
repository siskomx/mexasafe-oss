# Prepare one architecture's minifilter package for driver signing.
#requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $BuildDirectory,

    [Parameter(Mandatory)]
    [string] $OutputDirectory,

    [Parameter(Mandatory)]
    [ValidateSet('x64', 'ARM64', IgnoreCase = $false)]
    [string] $Architecture,

    [Parameter(Mandatory)]
    [ValidatePattern('\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\z')]
    [string] $Version,

    [Parameter(Mandatory)]
    [ValidatePattern('\A13[0-9]{4}(\.[0-9]+)?\z')]
    [string] $AssignedAltitude,

    [Parameter(Mandatory)]
    [ValidatePattern('\A[0-9]{4}-[0-9]{2}-[0-9]{2}\z')]
    [string] $DriverDate,

    [Parameter(Mandatory)]
    [string] $Inf2CatPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force

$parts = $Version.Split('.')
if ($Version -ceq '0.0.0') {
    throw 'Supply the version of the driver release candidate.'
}
foreach ($part in $parts) {
    if ($part.Length -gt 5 -or [uint32] $part -gt 65535) {
        throw 'Each driver version component must fit in an unsigned 16-bit value.'
    }
}
$culture = [System.Globalization.CultureInfo]::InvariantCulture
$date = [datetime]::ParseExact($DriverDate, 'yyyy-MM-dd', $culture)
if ($date -gt [datetime]::UtcNow.Date) {
    throw 'The driver date cannot be in the future.'
}
$driverVersion = $Version + '.0'
$driverDateInf = $date.ToString('MM/dd/yyyy', $culture)
$infArch = if ($Architecture -ceq 'x64') { 'amd64' } else { 'arm64' }
$catalogTarget = if ($Architecture -ceq 'x64') { '10_GE_X64' } else { '10_GE_ARM64' }

$tool = Get-Item -LiteralPath $Inf2CatPath
if ($tool -isnot [System.IO.FileInfo] -or $tool.Name -ine 'Inf2Cat.exe' -or
    ($tool.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
    throw 'Inf2CatPath must identify the Windows Driver Kit catalog tool.'
}
$build = Get-ReleasePayloadDirectory $BuildDirectory
$driver = Get-ReleasePayloadFile $build 'MexasafeWorkspace.sys'
Assert-ReleaseArchitecture $driver $Architecture

$output = [System.IO.Path]::GetFullPath($OutputDirectory)
if ([System.IO.Directory]::Exists($output) -or [System.IO.File]::Exists($output)) {
    throw 'The driver package output path must be new.'
}
[System.IO.Directory]::CreateDirectory($output) | Out-Null
[System.IO.File]::Copy($driver.FullName, (Join-Path $output $driver.Name))
$template = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'native\windows-workspace\MexasafeWorkspace.inf.in'
$lines = foreach ($line in [System.IO.File]::ReadAllLines($template)) {
    $line.Replace('@ARCH@', $infArch).Replace('@DATE@', $driverDateInf).Replace(
        '@VERSION@', $driverVersion).Replace('@ALTITUDE@', $AssignedAltitude)
}
Write-NewReleaseDataFile (Join-Path $output 'MexasafeWorkspace.inf') @($lines + '') | Out-Null

& $tool.FullName "/driver:$output" "/os:$catalogTarget"
if ($LASTEXITCODE -ne 0) {
    throw 'The Windows Driver Kit rejected the workspace package.'
}
Get-ReleasePayloadFile $output 'MexasafeWorkspace.cat' | Out-Null
Get-Item -LiteralPath $output
