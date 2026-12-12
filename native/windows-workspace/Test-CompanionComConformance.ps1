param(
    [Parameter(Mandatory)][string] $CaseManifest,
    [ValidateSet('dokany','winfsp','both')][string] $Provider = 'both'
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1') -Force
$manifest = Get-Content -LiteralPath $CaseManifest -Raw | ConvertFrom-Json
if ($manifest.Schema -ne 1 -or $manifest.DisposableSandbox -ne $true -or
    $manifest.Isolation -cne 'contained' -or $manifest.Identity -cne 'companion' -or
    $manifest.ChangesStationRights -ne $false) {
    throw 'Expected a disposable Contained companion fixture with unchanged station rights.'
}
$selected = @($manifest.Cases | Where-Object { $Provider -ceq 'both' -or $_.Provider -ceq $Provider })
if (!$selected.Count) { throw 'No selected provider case.' }
foreach ($case in $selected) {
    if ($case.Provider -cnotin @('dokany','winfsp') -or $case.Files.Count -eq 0) {
        throw 'Invalid provider fixture.'
    }
    foreach ($file in $case.Files) {
        if ((Get-FileHash -LiteralPath $file.Path).Hash -cne $file.Sha256) {
            throw "Fixture changed: $($file.Path)"
        }
    }
    $global:LASTEXITCODE = 0
    & $case.Runner
    if ($LASTEXITCODE -ne 0) { throw "Fixture runner failed: $($case.Provider)" }
    $verdict = Get-Content -LiteralPath $case.Verdict -Raw | ConvertFrom-Json
    $expected = if ($case.Provider -ceq 'dokany') { 'dokany' } else { 'winfsp-local' }
    if (!$verdict.Passed -or !$verdict.ProtectedComDelivery -or
        $verdict.Closure.WorkspaceProvider -cne $expected -or
        $verdict.Closure.launch_context -cne 'contained-companion-desktop' -or
        [uint64]$verdict.Closure.data_reads -eq 0 -or
        [uint64]$verdict.Closure.open_denials -ne 0 -or
        @($verdict.ClientExit | Where-Object Status -ceq '0x00000000').Count -ne 1 -or
        [uint32]$verdict.Helper.ProcessId -eq 0) {
        throw "Protected COM activation/admission failed: $($case.Provider); see $($case.Verdict)"
    }
    Write-Output "PASS $($case.Provider): contained companion COM helper read, software-key revocation and authenticated original"
}
