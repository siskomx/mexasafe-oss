# Run once as the signed-in operator in Test-SetupInstall's disposable Sandbox.
$ErrorActionPreference = 'Stop'
if ($env:USERNAME -ne 'WDAGUtilityAccount' -or
    !(Test-Path 'C:\Program Files\Mexasafe\enable-setup-layout-fixture')) {
    throw 'Expected the disposable setup-layout fixture.'
}
$vault = (Get-Content C:\TestSetupOutput\setup-ids.json -Raw | ConvertFrom-Json).Vault
if ($vault -notmatch '^[a-f0-9]{32}$') { throw 'Invalid test vault.' }
$root = Join-Path $env:USERPROFILE 'BackupTest'
$null = New-Item -ItemType Directory -Path $root
$settings = Join-Path $env:LOCALAPPDATA 'Mexasafe'
$null = New-Item -ItemType Directory -Path $settings -Force
[IO.File]::WriteAllText("$settings\$vault-targets", "cloud" + [char]9 + $root + [char]10)
$program = 'C:\Program Files\Mexasafe'
$run = Start-Process "$program\vault-desktop.exe" -ArgumentList '--scheduled-backup', $vault -PassThru
if (!$run.WaitForExit(90000) -or $run.ExitCode -ne 0) { throw 'Scheduled backup failed or timed out.' }
$copies = @(Get-ChildItem $root -Directory)
if ($copies.Count -ne 1) { throw 'Expected one backup.' }
$copy = $copies[0].FullName
$digest = [IO.File]::ReadAllText("$copy.sha256").Trim()
$check = 'R:\Mexasafe-backup-check.txt'
function Assert-BackupCheck($Name, $InputFile, $Folder, $VaultId, $ExpectedExit, $Message) {
    $ErrorActionPreference = 'Continue'
    $output = & "$program\vault-service.exe" check-backup-copy $InputFile $Folder $digest $VaultId 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    $text = ($output | ForEach-Object { $_.ToString() }) -join ' '
    "$Name [$code] $text" | Add-Content C:\TestSetupOutput\backup-checks.txt
    if ($code -ne $ExpectedExit -or !$text.Contains($Message)) { throw "$Name failed ($code) $text" }
}
# Change only a copy of the reference and a separate copy of the archive.
$missing = "$root\missing.txt"
[IO.File]::WriteAllText($missing, [IO.File]::ReadAllText($check).Replace('Mexasafe-backup-unlock.key', 'absent.key'))
Assert-BackupCheck MissingKey $missing $copy $vault 1 'Its keys could not be opened.'
$other = $(if ($vault[0] -eq '1') { '2' } else { '1' }) + $vault.Substring(1)
Assert-BackupCheck WrongVault $check $copy $other 1 'does not match the selected vault'
$damaged = "$root\damaged"
Copy-Item -LiteralPath $copy -Destination $damaged -Recurse
$db = @(Get-ChildItem $damaged -Recurse -File -Filter vault.db)
if ($db.Count -ne 1) { throw 'Expected one collection database.' }
[IO.File]::AppendAllText($db[0].FullName, 'changed')
Assert-BackupCheck DamagedCopy $check $damaged $vault 1 'The backup copy did not restore.'
Assert-BackupCheck Original $check $copy $vault 0 'The backup copy restores completely.'
