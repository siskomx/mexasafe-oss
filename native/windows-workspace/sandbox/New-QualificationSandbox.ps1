<#
.SYNOPSIS
Builds the disposable Windows Sandbox used for launcher and COM qualification (L1, L2, L4).

.DESCRIPTION
Starts a fresh offline Windows Sandbox, keeps its window connected so the guest input
desktop is Default (a Sandbox without a connected client reports Winlogon), turns on UAC
and restarts the guest, then runs Initialize-QualificationGuest.ps1 as System.

All inputs are synthetic, pinned by SHA-256 and checked on the host and again in the guest.
Writes sandbox.json (the new Sandbox id) and copies the guest receipts to -WorkRoot.
Do not restart the host while the Sandbox is in use: Windows Sandbox does not survive it.
#>
[CmdletBinding()]
param(
    [string] $WorkRoot = 'C:\MexasafeTest\qualification-sandbox',
    [string] $HarnessRoot = 'C:\MexasafeTest\acrobat-volume-identity-live-x64',
    [string] $ReleaseStage = 'C:\MexasafeTest\unsigned-format5-x64-c0e9dbd\qualification-stage',
    [string] $DokanyMsi = 'C:\MexasafeTest\crosslink-installed-import-x64\candidate\Dokan_x64-2.3.1.1000.msi',
    [string] $WinFspMsi = 'C:\MexasafeTest\acrobat-volume-identity-live-x64\input\universal-com-winfsp.msi',
    [string] $BrokerFixture = 'C:\MexasafeTest\software-key-fixture-x64-952ed3f\broker-companion-fixture.exe',
    [string] $CompanionFixture = 'C:\MexasafeTest\crosslink-installed-import-x64\candidate\Manage-CompanionFixture.ps1'
)
$ErrorActionPreference = 'Stop'
$pins = [ordered]@{
    ReleaseManifest = '2B2AAD8D5C107AE53BFC9E902DE179BF6C5D1DE40C3C5E4E52C73EB122002BB6'
    Dokany = '69FF8CB37BFEC3A75921C85FFD1C6370B50A9EC4ECEF2CF3A009D488DCBF5465'
    WinFsp = '36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19'
    BrokerFixture = '0ED6CCCC6D93A97AFEA70482E541A903142CBD87DA99BAFE22E117AFB37571C8'
}
function Assert-Pin([string]$Path, [string]$Sha256) {
    if ((Get-FileHash -LiteralPath $Path).Hash -cne $Sha256) { throw "Pin mismatch: $Path" }
}
function Invoke-Wsb {
    $output = & wsb.exe @args --raw
    if ($LASTEXITCODE) { throw "wsb $($args[0]) exited $LASTEXITCODE`: $output" }
    $output
}
function Invoke-Guest([string]$RunAs, [string]$Command) {
    # A guest that is still starting writes to stderr; with redirected output, Windows
    # PowerShell 5.1 would turn that into a terminating error under 'Stop'.
    $ErrorActionPreference = 'Continue'
    $output = & wsb.exe exec --id $script:id --run-as $RunAs --command $Command --raw 2>$null
    if ($LASTEXITCODE) { return $null }
    try { [int](($output -join "`n") | ConvertFrom-Json).ExitCode } catch { $null }
}
function Invoke-GuestScript([string]$Script) {
    $code = Invoke-Guest System "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\QualSetup\$Script"
    if ($null -eq $code) { throw "The Sandbox did not run $Script." }
    $code
}
function Connect-Window {
    if (!(Get-Process -Name WindowsSandboxRemoteSession -ErrorAction SilentlyContinue)) {
        Start-Process -FilePath wsb.exe -ArgumentList @('connect', '--id', $script:id) -WindowStyle Hidden
    }
}
function Wait-Operator([int]$Seconds) {
    $until = [datetime]::UtcNow.AddSeconds($Seconds)
    while ([datetime]::UtcNow -lt $until) {
        Connect-Window
        if ((Invoke-Guest ExistingLogin 'cmd.exe /c exit 0') -eq 0) { return }
        Start-Sleep -Seconds 5
    }
    throw 'The Sandbox operator session did not become ready.'
}

$assert = @{
    "$ReleaseStage\x64\ReleaseManifest.psd1" = $pins.ReleaseManifest
    $DokanyMsi = $pins.Dokany
    $WinFspMsi = $pins.WinFsp
    $BrokerFixture = $pins.BrokerFixture
}
foreach ($entry in $assert.GetEnumerator()) { Assert-Pin $entry.Key $entry.Value }
if (@((Invoke-Wsb list | ConvertFrom-Json).WindowsSandboxEnvironments).Count) {
    throw 'Another Windows Sandbox is running; stop it first.'
}
# With no Sandbox running, any remaining client window is stale; it would stop Connect-Window
# from connecting the new Sandbox.
Get-Process -Name WindowsSandboxRemoteSession -ErrorAction SilentlyContinue | Stop-Process -Force

$setup = Join-Path $WorkRoot 'setup'
$output = Join-Path $HarnessRoot 'output'
if (Test-Path -LiteralPath $setup) { Remove-Item -LiteralPath $setup -Recurse -Force }
$null = New-Item -ItemType Directory -Force -Path $setup, $output
Copy-Item -LiteralPath "$PSScriptRoot\Enable-QualificationUac.ps1", "$PSScriptRoot\Initialize-QualificationGuest.ps1", $CompanionFixture -Destination $setup
# The installer's own module registers the WinFsp boot task in the guest (ADR 0799).
Copy-Item -LiteralPath "$PSScriptRoot\..\..\..\packaging\windows\ReleasePayload.psm1" -Destination $setup
Copy-Item -LiteralPath $DokanyMsi -Destination "$setup\dokany.msi"
Copy-Item -LiteralPath $WinFspMsi -Destination "$setup\winfsp.msi"
Copy-Item -LiteralPath $BrokerFixture -Destination "$setup\broker-fixture.exe"
$pins | ConvertTo-Json | Set-Content -LiteralPath "$setup\pins.json"

# Guest harnesses refuse stale receipts; keep earlier ones aside instead of deleting them.
$stale = @(Get-ChildItem -LiteralPath $output -Force)
if ($stale.Count) {
    $archive = Join-Path $HarnessRoot ('output-archive-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $null = New-Item -ItemType Directory -Path $archive
    $stale | Move-Item -Destination $archive
    Write-Host "Moved $($stale.Count) earlier receipts to $archive"
}

$map = {
    param($HostFolder, $SandboxFolder, $ReadOnly)
    "<MappedFolder><HostFolder>$HostFolder</HostFolder><SandboxFolder>$SandboxFolder</SandboxFolder><ReadOnly>$ReadOnly</ReadOnly></MappedFolder>"
}
$config = @"
<Configuration>
  <Networking>Disable</Networking><VGpu>Disable</VGpu><ClipboardRedirection>Disable</ClipboardRedirection><AudioInput>Disable</AudioInput>
  <MappedFolders>
    $(& $map $ReleaseStage 'C:\TestRelease' 'true')
    $(& $map $setup 'C:\QualSetup' 'true')
    $(& $map "$HarnessRoot\input" 'C:\AcrobatVolumeIdentityInput' 'true')
    $(& $map $output 'C:\AcrobatVolumeIdentityOutput' 'false')
  </MappedFolders>
</Configuration>
"@
[IO.File]::WriteAllText((Join-Path $WorkRoot 'qualification.wsb'), $config, [Text.UTF8Encoding]::new($false))

$script:id = (Invoke-Wsb start --config $config | ConvertFrom-Json).Id
[ordered]@{ Id = $script:id; Started = (Get-Date).ToUniversalTime().ToString('o') } |
    ConvertTo-Json | Set-Content -LiteralPath (Join-Path $WorkRoot 'sandbox.json')
Write-Host "Sandbox $script:id started; connecting its window."
Wait-Operator 300

if ((Invoke-GuestScript 'Enable-QualificationUac.ps1') -ne 0) { throw 'UAC activation failed; see qual-uac.json.' }
if ((Get-Content -Raw -LiteralPath "$output\qual-uac.json" | ConvertFrom-Json).Restarting) {
    Write-Host 'Guest restarting for UAC.'
    Start-Sleep -Seconds 30
    Wait-Operator 600
}
$code = Invoke-GuestScript 'Initialize-QualificationGuest.ps1'
Copy-Item -LiteralPath "$output\qual-guest.json", "$output\qual-uac.json" -Destination $WorkRoot -ErrorAction SilentlyContinue
$receipt = Get-Content -Raw -LiteralPath "$output\qual-guest.json" | ConvertFrom-Json
if ($code -ne 0 -or !$receipt.Passed) { throw "Guest setup failed at '$($receipt.Phase)': $($receipt.Error)" }
[pscustomobject]@{
    Sandbox = $script:id
    PolicySha256 = $receipt.PolicySha256
    ServiceSha256 = $receipt.ServiceSha256
    FixtureSha256 = $receipt.FixtureSha256
    Companion = $receipt.Companion.Account
    Dokany = $receipt.Dokany
}
