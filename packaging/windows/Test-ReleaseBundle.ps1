# Run from trusted verification tools against a separate protected release stage.
#requires -Version 5.1
#requires -PSEdition Desktop

[CmdletBinding()]
param(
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
$directory = Get-ReleasePayloadDirectory $BundleDirectory
$manifest = Get-ReleasePayloadFile $directory 'ReleaseBundle.psd1'
if ($manifest.Length -gt 65536) { throw 'The release bundle manifest is too large.' }
Assert-ReleaseSignature $manifest $SignerSha256
$data = Import-PowerShellDataFile -LiteralPath $manifest.FullName
if ($data.Format -isnot [int] -or $data.Format -notin @(1, 2, 3, 4, 5, 6) -or
    $data.Version -isnot [string] -or $data.Version -cne $ExpectedVersion) {
    throw 'The signed bundle manifest does not match the expected release.'
}
$omitStartupTool = $data.Format -eq 4 -and $data.Tools -is [hashtable] -and
    'Prepare-MexasafeStartup.ps1' -cnotin $data.Tools.Keys
$omitApplicationProfileTool = $data.Format -eq 5 -and $data.Tools -is [hashtable] -and
    'Test-ApplicationProfile.ps1' -cnotin $data.Tools.Keys
$omitCompanionAccountTool = $data.Format -eq 5 -and $data.Tools -is [hashtable] -and
    'CompanionAccount.psm1' -cnotin $data.Tools.Keys
$omitBackupTools = $data.Format -eq 5 -and $data.Tools -is [hashtable] -and
    'Invoke-VaultBackup.ps1' -cnotin $data.Tools.Keys -and 'Promote-RestoredVault.ps1' -cnotin $data.Tools.Keys
$inventory = Get-ReleaseBundleInventory $directory -Format $data.Format -IncludesManifest `
    -OmitStartupTool:$omitStartupTool -OmitApplicationProfileTool:$omitApplicationProfileTool `
    -OmitCompanionAccountTool:$omitCompanionAccountTool -OmitBackupTools:$omitBackupTools
$payloadFormat = Get-ReleaseBundlePayloadFormat $data.Format
if ($data.Count -ne ($inventory.Count + 2)) { throw 'Unexpected signed bundle manifest entries.' }
foreach ($group in $inventory.Keys) {
    $files = $data[$group]
    if ($files -isnot [hashtable] -or $files.Count -ne $inventory[$group].Count) {
        throw "Invalid release bundle inventory: $group"
    }
    foreach ($name in $inventory[$group].Keys) {
        $file = $inventory[$group][$name]
        if ($name -cnotin $files.Keys -or $files[$name] -isnot [string] -or
            $files[$name] -cnotmatch '\A[0-9A-F]{64}\z' -or
            (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -cne $files[$name]) {
            throw "Release bundle hash mismatch: $group/$name"
        }
        if ($group -ceq 'Tools') {
            Assert-ReleaseSignature $file $SignerSha256
        }
        if ($group -ceq 'Architectures') {
            & (Join-Path $PSScriptRoot 'Test-ReleasePayload.ps1') -PayloadDirectory $file.DirectoryName `
                -ExpectedVersion $ExpectedVersion -Architecture $name -SignerSha256 $SignerSha256
            if ((Read-ReleasePayloadManifest $file.DirectoryName).Format -ne $payloadFormat) {
                throw "The $name payload format does not match the signed bundle format."
            }
        }
    }
}
