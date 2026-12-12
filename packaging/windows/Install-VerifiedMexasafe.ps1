# Install the native payload from an approved signed release archive.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding(DefaultParameterSetName = 'Fresh')]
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
    [string] $SignerSha256,

    [Parameter(Mandatory)]
    [PSCredential] $ServiceCredential,

    [Parameter(Mandatory, ParameterSetName = 'Fresh')]
    [string] $PolicyPath,

    [Parameter(Mandatory, ParameterSetName = 'Fresh')]
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')]
    [string] $PolicySha256,

    [Parameter(Mandatory, ParameterSetName = 'Retained')]
    [switch] $UseRetainedState
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Force

$architecture = Get-NativeReleaseArchitecture
$verified = & (Join-Path $PSScriptRoot 'Expand-VerifiedReleaseBundle.ps1') `
    -ArchivePath $ArchivePath -ArchiveSha256 $ArchiveSha256 -BundleDirectory $BundleDirectory `
    -ExpectedVersion $ExpectedVersion -SignerSha256 $SignerSha256

$install = @{
    PayloadDirectory = Join-Path $verified.FullName $architecture
    ExpectedVersion = $ExpectedVersion
    SignerSha256 = $SignerSha256
    ServiceCredential = $ServiceCredential
    Interactive = $true
}
if ($PSCmdlet.ParameterSetName -eq 'Retained') {
    $install.UseRetainedState = $UseRetainedState
} else {
    $install.PolicyPath = $PolicyPath
    $install.PolicySha256 = $PolicySha256
}
& (Join-Path $PSScriptRoot 'Install-Mexasafe.ps1') @install
