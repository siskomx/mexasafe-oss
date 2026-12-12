<#
.SYNOPSIS
Points the L-row Sandbox harnesses at a Sandbox built by New-QualificationSandbox.ps1.

.DESCRIPTION
Rewrites the Sandbox id in each runner and the baseline policy digest in each guest
fixture script, then refreshes the fixture hashes in the case manifest. Reads the id and
digest from the build receipts in -WorkRoot; changes nothing else.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $WorkRoot = 'C:\MexasafeTest\qualification-sandbox',
    [string[]] $Runners = @(
        'C:\MexasafeTest\universal-com-headless-20261205\dokany\Run-InstalledComGate.ps1',
        'C:\MexasafeTest\universal-com-headless-20261205\winfsp\Run-InstalledComGate.ps1',
        'C:\MexasafeTest\universal-l1-20261205\Run-NativeBroker.ps1'),
    [string[]] $FixtureFolders = @(
        'C:\MexasafeTest\acrobat-volume-identity-live-x64\input\universal-com-dokany',
        'C:\MexasafeTest\acrobat-volume-identity-live-x64\input\universal-com-winfsp',
        'C:\MexasafeTest\acrobat-volume-identity-live-x64\input\universal-l1'),
    [string] $CaseManifest = 'C:\MexasafeTest\universal-com-headless-20261205\manifest.json'
)
$ErrorActionPreference = 'Stop'
$id = (Get-Content -Raw -LiteralPath "$WorkRoot\sandbox.json" | ConvertFrom-Json).Id
$guest = Get-Content -Raw -LiteralPath "$WorkRoot\qual-guest.json" | ConvertFrom-Json
if ($id -cnotmatch '\A[0-9a-f-]{36}\z' -or !$guest.Passed -or $guest.PolicySha256 -cnotmatch '\A[0-9A-F]{64}\z') {
    throw 'The Sandbox build receipts are missing or failed.'
}
function Update-File([string]$Path, [string]$Pattern, [string]$Replacement) {
    $text = [IO.File]::ReadAllText($Path)
    $next = [regex]::Replace($text, $Pattern, $Replacement)
    if ($next -cne $text -and $PSCmdlet.ShouldProcess($Path, 'repin')) {
        [IO.File]::WriteAllText($Path, $next, [Text.UTF8Encoding]::new($false))
        Write-Host "Updated $Path"
    }
}
foreach ($runner in $Runners) { Update-File $runner "\`$id='[0-9a-f-]{36}'" "`$id='$id'" }
foreach ($folder in $FixtureFolders) {
    foreach ($file in Get-ChildItem -LiteralPath $folder -Filter *.ps1) {
        Update-File $file.FullName "(\`$prior(?:Digest)?)='[0-9A-F]{64}'" "`$1='$($guest.PolicySha256)'"
    }
}
$manifest = Get-Content -Raw -LiteralPath $CaseManifest | ConvertFrom-Json
foreach ($file in @($manifest.Cases | ForEach-Object { $_.Files })) {
    $file.Sha256 = (Get-FileHash -LiteralPath $file.Path).Hash
}
if ($PSCmdlet.ShouldProcess($CaseManifest, 'refresh fixture hashes')) {
    $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $CaseManifest -Encoding UTF8
}
