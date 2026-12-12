# Guest step 1 (System): turn on UAC so the Sandbox operator gets a filtered
# medium token, then restart the guest. A second run after the restart only
# records the result.
$ErrorActionPreference = 'Stop'
$out = 'C:\AcrobatVolumeIdentityOutput'
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') {
    throw 'Run as System in the disposable qualification Sandbox.'
}
$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$before = Get-ItemPropertyValue -LiteralPath $key -Name EnableLUA
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
$restart = $before -ne 1
if ($restart) {
    Set-ItemProperty -LiteralPath $key -Name EnableLUA -Value 1
    if ((Get-ItemPropertyValue -LiteralPath $key -Name EnableLUA) -ne 1) { throw 'EnableLUA did not update.' }
}
[ordered]@{ Boot = $boot; EnableLuaBefore = $before; EnableLUA = 1; Restarting = $restart } |
    ConvertTo-Json | Set-Content -LiteralPath "$out\qual-uac.json"
if ($restart) {
    & "$env:windir\System32\shutdown.exe" /r /t 5 /c 'Mexasafe qualification Sandbox UAC activation'
    exit $LASTEXITCODE
}
