# Run the workspace tests as a standard Windows user.
# GitHub's runners are elevated. The service refuses elevated programs, and
# files made by an elevated administrator belong to Administrators, so the
# tests need the kind of account that Mexasafe's owners use.
# Only for disposable machines: it creates a temporary local account.
param(
    [string[]] $CargoArguments = @('--workspace'),
    # JSON lines from `cargo test --no-run`; omit to build here.
    [string] $Built
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
if ($Built) { $lines = Get-Content -LiteralPath $Built } else {
    $lines = & cargo test --locked --no-run --message-format json-render-diagnostics @CargoArguments
    if ($LASTEXITCODE) { throw "Building the tests exited $LASTEXITCODE." }
}
$tests = @($lines | ForEach-Object { $_ | ConvertFrom-Json } |
    Where-Object { $_.reason -eq 'compiler-artifact' -and $_.profile.test -and $_.executable })
if (!$tests.Count) { throw 'Cargo built no tests.' }

$name = 'mexasafe-ci'
$bytes = New-Object byte[] 24
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$password = ConvertTo-SecureString ('aA1!' + [Convert]::ToBase64String($bytes)) -AsPlainText -Force
$null = New-LocalUser -Name $name -Password $password -AccountNeverExpires
$logs = Join-Path ([IO.Path]::GetTempPath()) "mexasafe-tests-$([guid]::NewGuid().ToString('N'))"
$null = New-Item -ItemType Directory -Path $logs
$failed = @()
try {
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $name
    & icacls.exe $root /grant "${name}:(OI)(CI)M" /Q | Out-Null
    if ($LASTEXITCODE) { throw "icacls exited $LASTEXITCODE." }
    $credential = New-Object Management.Automation.PSCredential("$env:COMPUTERNAME\$name", $password)
    $number = 0
    foreach ($test in $tests) {
        $number++
        $label = "$($test.target.name) ($($test.target.kind -join ', '))"
        $process = Start-Process -FilePath $test.executable -Credential $credential -LoadUserProfile -PassThru `
            -WorkingDirectory (Split-Path $test.manifest_path) `
            -RedirectStandardOutput "$logs\$number.out" -RedirectStandardError "$logs\$number.err"
        $null = $process.Handle # Keeps ExitCode readable after the process ends.
        $done = $process.WaitForExit(900000)
        if (!$done) { $process.Kill() }
        "::group::$label"
        Get-Content -LiteralPath "$logs\$number.out", "$logs\$number.err"
        '::endgroup::'
        if (!$done -or $process.ExitCode) {
            $failed += $label
            "FAILED: $label exited $(if ($done) { $process.ExitCode } else { 'after 15 minutes' })"
        }
    }
} finally {
    Remove-LocalUser -Name $name
    Remove-Item -LiteralPath $logs -Recurse -Force -ErrorAction SilentlyContinue
}
if ($failed) { throw "$($failed.Count) of $($tests.Count) test programs failed: $($failed -join '; ')" }
"All $($tests.Count) test programs passed."
