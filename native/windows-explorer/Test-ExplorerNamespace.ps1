param([switch]$BuildOnly, [switch]$BuildEditFixtures, [switch]$TestReplaceByRename, [switch]$BuildLogonFixture)

$ErrorActionPreference = 'Stop'
$cxx = (Get-Command cl.exe -ErrorAction Stop).Source
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$build = Join-Path $repo ('target/explorer-namespace/' + [guid]::NewGuid().ToString('N'))
$null = New-Item -Path $build -ItemType Directory -Force
$module = Join-Path $build 'MexasafeExplorer.dll'
$fixture = Join-Path $build 'MexasafeExplorerFixture.dll'
$test = Join-Path $build 'explorer_namespace_test.exe'
$exports = Join-Path $PSScriptRoot 'exports.def'

Push-Location -LiteralPath $build
try {
    & $cxx /nologo /std:c++17 /W4 /WX /EHsc /MT /LD (Join-Path $PSScriptRoot 'explorer_namespace.cpp') (Join-Path $PSScriptRoot 'explorer_client.cpp') "/Fe:$module" /link "/DEF:$exports" "/MANIFEST:EMBED,ID=2" ole32.lib oleaut32.lib shell32.lib shlwapi.lib user32.lib uuid.lib advapi32.lib bcrypt.lib comctl32.lib
    if ($LASTEXITCODE -ne 0) { throw 'Explorer namespace build failed.' }
    & $cxx /nologo /std:c++17 /W4 /WX /EHsc /MT /D MEXASAFE_EXPLORER_FIXTURE /LD (Join-Path $PSScriptRoot 'explorer_namespace.cpp') (Join-Path $PSScriptRoot 'explorer_namespace_fixture.cpp') "/Fe:$fixture" /link "/DEF:$exports" "/MANIFEST:EMBED,ID=2" ole32.lib oleaut32.lib shell32.lib shlwapi.lib user32.lib uuid.lib bcrypt.lib comctl32.lib
    if ($LASTEXITCODE -ne 0) { throw 'Explorer namespace transport fixture build failed.' }
    & $cxx /nologo /std:c++17 /W4 /WX /EHsc /MT /D MEXASAFE_EXPLORER_CLIENT_TEST (Join-Path $PSScriptRoot 'explorer_namespace_test.cpp') (Join-Path $PSScriptRoot 'explorer_client.cpp') "/Fe:$test" /link "/MANIFEST:EMBED,ID=1" ole32.lib shell32.lib user32.lib uuid.lib advapi32.lib bcrypt.lib comctl32.lib
    if ($LASTEXITCODE -ne 0) { throw 'Explorer namespace fixture build failed.' }
    if ($BuildEditFixtures) {
        foreach ($name in 'InPlaceEdit','ReplaceEdit','HandoffHelper') {
            $replace = [int]($name -eq 'ReplaceEdit')
            $helper = [int]($name -eq 'HandoffHelper')
            $rename = [int]$TestReplaceByRename.IsPresent
            & $cxx /nologo /W4 /WX /O2 /MT "/DREPLACE_SAVE=$replace" "/DTEST_REPLACE_BY_RENAME=$rename" "/DHANDOFF_HELPER=$helper" (Join-Path $PSScriptRoot 'explorer_edit_fixture.c') "/Fe:$name.exe" /link /SUBSYSTEM:WINDOWS /ENTRY:wmainCRTStartup advapi32.lib
            if ($LASTEXITCODE -ne 0) { throw "Explorer app fixture $name failed to build." }
        }
    }
    if ($BuildLogonFixture) {
        & $cxx /nologo /W4 /WX /O2 /MT (Join-Path $PSScriptRoot 'explorer_logon_fixture.c') '/Fe:ExplorerLogonProbe.exe' /link advapi32.lib
        if ($LASTEXITCODE -ne 0) { throw 'Explorer Windows logon probe failed to build.' }
    }
    if ($BuildOnly) {
        Write-Output $build
    } else {
        & $test $module $fixture
        if ($LASTEXITCODE -ne 0) { throw 'Explorer namespace COM fixture failed.' }
    }
} finally {
    Pop-Location
}
