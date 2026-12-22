<#
.SYNOPSIS
Installs a test-signed mexasafe-setup.exe (New-TestSignedSetup.ps1) on a fresh Windows
Sandbox, checks the running broker as the operator, and uninstalls it with the same exe.

.DESCRIPTION
The Sandbox is offline and disposable. The test certificate is trusted only inside it.
Turns on UAC first so the operator check runs with a standard, filtered token.
Writes setup-install.json, setup-status.txt and setup-uninstall.json to -WorkRoot\output.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $SetupDirectory,
    [Parameter(Mandatory)] [string] $Certificate,
    [string] $WorkRoot = 'C:\MexasafeTest\setup-sandbox',
    # With a signed WinFsp MSI, run the one-step `mexasafe-setup setup` instead.
    [string] $WinFspMsi,
    # With -WinFspMsi: run configure, switch to this software-key fixture test binary
    # and create the Mexasafe folder as the operator with vault-cli folder-setup.
    [string] $FixtureExe
)
$ErrorActionPreference = 'Stop'
function Invoke-Wsb {
    $output = & wsb.exe @args --raw
    if ($LASTEXITCODE) { throw "wsb $($args[0]) exited $LASTEXITCODE`: $output" }
    $output
}
function Invoke-Guest([string]$RunAs, [string]$Command, [string]$Directory = 'C:\') {
    $ErrorActionPreference = 'Continue'
    $output = & wsb.exe exec --id $script:id --run-as $RunAs -d $Directory --command $Command --raw 2>$null
    if ($LASTEXITCODE) { return $null }
    try { [int](($output -join "`n") | ConvertFrom-Json).ExitCode } catch { $null }
}
function Wait-Operator([int]$Seconds) {
    $until = [datetime]::UtcNow.AddSeconds($Seconds)
    while ([datetime]::UtcNow -lt $until) {
        if (!(Get-Process -Name WindowsSandboxRemoteSession -ErrorAction SilentlyContinue)) {
            Start-Process -FilePath wsb.exe -ArgumentList @('connect', '--id', $script:id) -WindowStyle Hidden
        }
        if ((Invoke-Guest ExistingLogin 'cmd.exe /c exit 0') -eq 0) { return }
        Start-Sleep -Seconds 5
    }
    throw 'The Sandbox operator session did not become ready.'
}
function Invoke-GuestStep([string]$Arguments) {
    Invoke-Guest System "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\TestSetupScripts\$Arguments"
}

if (@((Invoke-Wsb list | ConvertFrom-Json).WindowsSandboxEnvironments).Count) {
    throw 'Another Windows Sandbox is running; stop it first.'
}
Get-Process -Name WindowsSandboxRemoteSession -ErrorAction SilentlyContinue | Stop-Process -Force
if (Test-Path -LiteralPath $WorkRoot) { Remove-Item -LiteralPath $WorkRoot -Recurse -Force }
$setup = New-Item -ItemType Directory -Path "$WorkRoot\setup"
$output = New-Item -ItemType Directory -Path "$WorkRoot\output"
$kitCopy = New-Item -ItemType Directory -Path "$WorkRoot\setup-exe"
Copy-Item -Path "$SetupDirectory\*" -Destination $kitCopy -Recurse
Copy-Item -LiteralPath $Certificate -Destination "$kitCopy\mexasafe-test-signing.cer"
if ($WinFspMsi) { Copy-Item -LiteralPath $WinFspMsi -Destination "$kitCopy\winfsp.msi" }
if ($FixtureExe) {
    if (!$WinFspMsi) { throw '-FixtureExe requires -WinFspMsi.' }
    Copy-Item -LiteralPath $FixtureExe -Destination "$kitCopy\vault-service-fixture.exe"
}
Copy-Item -LiteralPath "$PSScriptRoot\Enable-QualificationUac.ps1", "$PSScriptRoot\Invoke-SetupGuest.ps1", "$PSScriptRoot\Test-BackupGuest.ps1",
    "$PSScriptRoot\..\..\..\packaging\windows\Write-DiscoveryMetadata.ps1" -Destination $setup
# Enable-QualificationUac.ps1 writes its receipt to the qualification output path.
$config = @"
<Configuration>
  <Networking>Disable</Networking><VGpu>Disable</VGpu><ClipboardRedirection>Disable</ClipboardRedirection><AudioInput>Disable</AudioInput>
  <MappedFolders>
    <MappedFolder><HostFolder>$kitCopy</HostFolder><SandboxFolder>C:\TestSetup</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$setup</HostFolder><SandboxFolder>C:\TestSetupScripts</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$output</HostFolder><SandboxFolder>C:\TestSetupOutput</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>$output</HostFolder><SandboxFolder>C:\AcrobatVolumeIdentityOutput</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
</Configuration>
"@
$script:id = (Invoke-Wsb start --config $config | ConvertFrom-Json).Id
Write-Host "Sandbox $script:id started."
try {
    Wait-Operator 300
    if ((Invoke-GuestStep 'Enable-QualificationUac.ps1') -ne 0) { throw 'UAC activation failed.' }
    if ((Get-Content -Raw -LiteralPath "$output\qual-uac.json" | ConvertFrom-Json).Restarting) {
        Start-Sleep -Seconds 30
        Wait-Operator 600
    }
    $install = Invoke-GuestStep ('Invoke-SetupGuest.ps1 -Step Install' + $(if ($WinFspMsi) { ' -OneStep' }))
    $receipt = Get-Content -Raw -LiteralPath "$output\setup-install.json" | ConvertFrom-Json
    if ($install -ne 0 -or !$receipt.Passed) { throw "Install failed at '$($receipt.Phase)': $($receipt.Error)" }
    # Windows PowerShell 5.1 mangles embedded quotes in native arguments; run from the
    # install directory instead of quoting its path.
    $status = Invoke-Guest ExistingLogin 'cmd.exe /c vault-cli.exe service-status > C:\TestSetupOutput\setup-status.txt 2>&1' 'C:\Program Files\Mexasafe'
    $folder = $null
    if ($FixtureExe) {
        $configure = Invoke-GuestStep 'Invoke-SetupGuest.ps1 -Step Configure'
        $configured = Get-Content -Raw -LiteralPath "$output\setup-configure.json" | ConvertFrom-Json
        if ($configure -ne 0 -or !$configured.Passed) { throw "Configure failed at '$($configured.Phase)': $($configured.Error)" }
        $ids = Get-Content -Raw -LiteralPath "$output\setup-ids.json" | ConvertFrom-Json
        $scope = "$($ids.Vault) $($ids.Collection)"
        $folder = [ordered]@{
            SetupExit = Invoke-Guest ExistingLogin "cmd.exe /c vault-cli.exe folder-setup $scope C:\MexasafeRecovery\package.mxrec < R:\unlock.key > C:\TestSetupOutput\folder-setup.txt 2>&1" 'C:\Program Files\Mexasafe'
            StatusExit = Invoke-Guest ExistingLogin "cmd.exe /c vault-cli.exe folder-setup-status $scope > C:\TestSetupOutput\folder-status.txt 2>&1" 'C:\Program Files\Mexasafe'
        }
        $folder.Setup = Get-Content -Raw -LiteralPath "$output\folder-setup.txt" -ErrorAction SilentlyContinue
        $folder.Status = Get-Content -Raw -LiteralPath "$output\folder-status.txt" -ErrorAction SilentlyContinue
        if ($folder.SetupExit -ne 0 -or $folder.StatusExit -ne 0) { throw 'Folder setup or status failed.' }
        $backup = Invoke-Guest ExistingLogin 'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\TestSetupScripts\Test-BackupGuest.ps1'
        if ($backup -ne 0) { throw "Backup checks failed ($backup). See backup-checks.txt." }
        $folder.BackupChecks = Get-Content -LiteralPath "$output\backup-checks.txt"
    }
    $uninstall = Invoke-GuestStep 'Invoke-SetupGuest.ps1 -Step Uninstall'
    [pscustomobject]@{
        Sandbox = $script:id
        Install = $receipt.Passed
        ServiceStatusExit = $status
        ServiceStatus = (Get-Content -Raw -LiteralPath "$output\setup-status.txt" -ErrorAction SilentlyContinue)
        Folder = $folder
        Uninstall = $uninstall -eq 0
    }
} finally {
    Invoke-Wsb stop --id $script:id | Out-Null
}
