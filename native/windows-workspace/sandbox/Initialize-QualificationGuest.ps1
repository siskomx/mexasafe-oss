# Guest step 2 (System): build the disposable launcher/COM qualification
# baseline that the L-row harnesses expect. Run once on a fresh Sandbox after
# Enable-QualificationUac.ps1 and its restart. Writes qual-guest.json and
# integration-preflight.json to the mapped output folder.
#
# Baseline: pinned unsigned release in Program Files\Mexasafe under
# NT SERVICE\Mexasafe; lab policy root 4dc1...; one synthetic operator,
# registration and enrollment; signed Dokany and WinFsp; the pinned broker
# fixture as the service image with matching digest pins; the companion pair
# and MexasafeCompanion service. Both services end stopped.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$setup = 'C:\QualSetup'
$out = 'C:\AcrobatVolumeIdentityOutput'
$tool = 'C:\TestRelease\tools'
$payload = 'C:\TestRelease\x64'
$package = 'C:\Program Files\Mexasafe'
$service = "$package\vault-service.exe"
$fixture = "$package\crosslink-import-optimized.exe"
$fixtureCommand = '"' + $fixture + '" --exact host::installed_office_software_key_fixture --ignored --nocapture'
$sc = "$env:windir\System32\sc.exe"
$pins = Get-Content -Raw -LiteralPath "$setup\pins.json" | ConvertFrom-Json
$result = [ordered]@{ Passed = $false; Phase = 'verify fresh guest' }
$machine = $null

function Invoke-Sc {
    & $sc @args | Out-Host
    if ($LASTEXITCODE) { throw "SCM command $($args[0]) exited $LASTEXITCODE" }
}
function Assert-Pin([string]$Path, [string]$Sha256) {
    if ((Get-FileHash -LiteralPath $Path).Hash -cne $Sha256) { throw "Pin mismatch: $Path" }
}
function Install-Msi([string]$Source, [string]$Sha256, [string]$Name) {
    Assert-Pin $Source $Sha256
    if ((Get-AuthenticodeSignature -LiteralPath $Source).Status -ne 'Valid') { throw "Unsigned installer: $Source" }
    $local = Join-Path $env:windir "Temp\$Name.msi"
    [IO.File]::Copy($Source, $local, $true)
    Assert-Pin $local $Sha256
    $run = Start-Process msiexec.exe -WindowStyle Hidden -Wait -PassThru -ArgumentList @(
        '/i', $local, '/qn', '/norestart', '/l*v', "$out\qual-$Name-msi.log")
    if ($run.ExitCode) { throw "$Name MSI exited $($run.ExitCode)" }
}
function Set-ServiceDigestPins([string]$Sha256, [string]$Owner) {
    $bytes = [byte[]]::new(32)
    for ($i = 0; $i -lt 32; $i++) { $bytes[$i] = [Convert]::ToByte($Sha256.Substring($i * 2, 2), 16) }
    foreach ($entry in @(
            @{ Path = 'SOFTWARE\Mexasafe'; Dacl = (Get-DiscoveryRegistryDacl) }
            @{ Path = 'SOFTWARE\Mexasafe\BrokerPolicy'; Dacl = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;$Owner)" })) {
        $key = $machine.OpenSubKey($entry.Path, $true)
        try {
            Assert-ProtectedRegistryKey $key $entry.Dacl
            $key.SetValue('ReleaseServiceDigest', $bytes, [Microsoft.Win32.RegistryValueKind]::Binary)
        } finally { $key.Dispose() }
    }
}

try {
    $uac = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18' -or $uac -ne 1 -or
        (Get-Service Mexasafe -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath $package)) {
        throw 'Expected a fresh Sandbox with UAC on, run as System.'
    }
    Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1') -Force
    Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1') -Force
    Import-Module "$tool\ReleasePayload.psm1" -Force

    $result.Phase = 'verify standard interactive operator'
    Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class QualOperatorToken {
    [DllImport("wtsapi32.dll", SetLastError=true)] public static extern bool WTSQueryUserToken(uint session, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError=true)] public static extern bool GetTokenInformation(IntPtr token, int kind, out uint value, uint length, out uint used);
    [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr value);
}
'@
    # Explorer can lag the logon after the UAC restart.
    $until = [datetime]::UtcNow.AddSeconds(180)
    do {
        $sessions = @(Get-Process -Name explorer -ErrorAction SilentlyContinue | Where-Object SessionId -ne 0 |
                Select-Object -ExpandProperty SessionId -Unique)
        if ($sessions.Count) { break }
        Start-Sleep -Seconds 5
    } while ([datetime]::UtcNow -lt $until)
    if ($sessions.Count -ne 1) { throw 'Expected one Sandbox Explorer session; connect the Sandbox window.' }
    $token = [IntPtr]::Zero
    if (![QualOperatorToken]::WTSQueryUserToken($sessions[0], [ref]$token)) {
        throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
    }
    try {
        $operatorToken = [ordered]@{}
        foreach ($entry in ([ordered]@{ Session = 12; ElevationType = 18; Elevation = 20; IsAppContainer = 29 }).GetEnumerator()) {
            $value = [uint32]0; $used = [uint32]0
            if (![QualOperatorToken]::GetTokenInformation($token, $entry.Value, [ref]$value, 4, [ref]$used)) {
                throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
            }
            $operatorToken[$entry.Key] = $value
        }
    } finally { $null = [QualOperatorToken]::CloseHandle($token) }
    $result.OperatorToken = $operatorToken
    if ($operatorToken.Elevation -ne 0 -or $operatorToken.IsAppContainer -ne 0) {
        throw 'The Sandbox operator token is elevated; UAC is not in effect.'
    }

    $result.Phase = 'harden release ancestors'
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $result.HardenedPaths = @()
    foreach ($entry in @(@{ Path = 'C:\'; Mask = 0x500d0140 }, @{ Path = 'C:\Program Files'; Mask = 0x500d0156 })) {
        $acl = Get-Acl -LiteralPath $entry.Path
        $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.AccessControlType -eq 'Allow' -and
                ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and
                ($_.FileSystemRights -band $entry.Mask) -and $_.IdentityReference.Value -notin $trusted })
        if (!$rules.Count) { continue }
        if (@($rules | Where-Object IsInherited).Count) { throw "Unexpected inherited writer on $($entry.Path)" }
        foreach ($rule in $rules) {
            $null = $acl.RemoveAccessRuleSpecific($rule)
            $mask = [Security.AccessControl.FileSystemRights]([int]$rule.FileSystemRights -band (-bnot [int]$entry.Mask))
            if ($mask -ne 0) {
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                        $rule.IdentityReference, $mask, $rule.InheritanceFlags, $rule.PropagationFlags, 'Allow'))
            }
        }
        if (!('QualFolderSecurity' -as [type])) {
            Add-Type @'
using System.Runtime.InteropServices;
public static class QualFolderSecurity {
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    public static extern bool SetFileSecurity(string path, uint information, byte[] descriptor);
}
'@
        }
        if (![QualFolderSecurity]::SetFileSecurity($entry.Path, 4, $acl.GetSecurityDescriptorBinaryForm())) {
            throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
        }
        $result.HardenedPaths += $entry.Path
    }
    $null = Get-ProtectedProgramFiles

    $result.Phase = 'publish pinned release payload'
    Assert-Pin "$payload\ReleaseManifest.psd1" $pins.ReleaseManifest
    $manifest = Import-PowerShellDataFile -LiteralPath "$payload\ReleaseManifest.psd1"
    $null = New-InstallDirectory $package (Get-PublishedReleaseDacl)
    Copy-InstallPayload $payload $package @(Get-ReleasePayloadNames 5) -Published
    Copy-Item -LiteralPath "$payload\ReleaseManifest.psd1" -Destination $package
    foreach ($name in $manifest.Files.Keys) { Assert-Pin (Join-Path $package $name) $manifest.Files[$name] }

    $result.Phase = 'register broker service'
    $null = New-Service -Name Mexasafe -BinaryPathName ('"' + $service + '"') -StartupType Manual
    Invoke-Sc config Mexasafe 'obj=' 'NT SERVICE\Mexasafe'
    Invoke-Sc sidtype Mexasafe unrestricted
    $owner = [Security.Principal.NTAccount]::new('NT SERVICE\Mexasafe').Translate([Security.Principal.SecurityIdentifier]).Value
    & "$package\Write-DiscoveryMetadata.ps1" -ServiceImage $service -ServiceOwnerSid $owner
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')

    $result.Phase = 'publish lab policy and provision storage'
    $run = '4d' + 'c1' * 15
    $lab = 'C:\ProgramData\MexasafeFolderFirstLab'
    $root = Join-Path $lab $run
    $null = [IO.Directory]::CreateDirectory($lab)
    $null = New-InstallDirectory $root "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$owner)"
    $vault = '04' * 16; $collection = '05' * 16; $generation = '09' * 16; $principal = '03' * 16
    $operator = (Get-LocalUser -Name 'WDAGUtilityAccount').SID
    $tab = [char]9
    $utf8 = [Text.UTF8Encoding]::new($false)
    $policyPath = "$root\policy.tsv"
    $rows = @(
        ('MexasafeBrokerPolicy', '1' -join $tab)
        ('prompt', ('02' * 16), "$package\vault-approval.exe" -join $tab)
        ('workspace', "$root\Workspace" -join $tab)
        ('monitor', '2', '500', '100' -join $tab)
        ('user', $operator.Value, $principal, 'Synthetic qualification operator' -join $tab)
        ('vault', $vault, "$root\Ledger" -join $tab)
        ('collection', $vault, $collection, "$root\Dedicated\Store.db" -join $tab))
    [IO.File]::WriteAllLines($policyPath, [string[]]$rows, $utf8)
    & "$package\Write-BrokerPolicy.ps1" -PolicyPath $policyPath -ServiceOwnerSid $owner
    Set-ReleaseApplicationDigests $machine $owner $package
    & "$package\Register-AuditEventSource.ps1"
    $maintenance = @{ Machine = $machine; ServiceOwnerSid = $owner; ServiceImage = $service; TimeoutSeconds = 35 }
    Invoke-MexasafeScopedMaintenance @maintenance -Command 'provision-workspace'
    Invoke-MexasafeScopedMaintenance @maintenance -Command 'provision-ledger' -ScopeId $vault
    Invoke-MexasafeScopedMaintenance @maintenance -Command 'provision-collection' -ScopeId $vault -CollectionId $collection -CollectionKeyId $generation

    $result.Phase = 'add synthetic registration and enrollment'
    $existing = @(Get-ChildItem 'Cert:\CurrentUser\My' | Where-Object Subject -CEQ 'CN=Mexasafe Synthetic Qualification Root')
    if ($existing.Count) { throw 'The synthetic registration root already exists.' }
    $cert = New-SelfSignedCertificate -Type Custom -Subject 'CN=Mexasafe Synthetic Qualification Root' -CertStoreLocation 'Cert:\CurrentUser\My' `
        -KeyAlgorithm RSA -KeyLength 2048 -KeyUsage CertSign -TextExtension '2.5.29.19={critical}{text}ca=1'
    $rows += @(
        ('registration', $vault, 'Synthetic qualification workspace', 'mexasafe-folder-first-fixture.test', ('01' * 16), [Convert]::ToBase64String($cert.RawData) -join $tab)
        ('enrollment', $principal, $vault, ('06' * 16) -join $tab))
    [IO.File]::WriteAllLines($policyPath, [string[]]$rows, $utf8)
    & "$package\Write-BrokerPolicy.ps1" -PolicyPath $policyPath -ServiceOwnerSid $owner

    $result.Phase = 'install signed workspace drivers'
    Install-Msi "$setup\dokany.msi" $pins.Dokany 'dokany'
    Install-Msi "$setup\winfsp.msi" $pins.WinFsp 'winfsp'
    $dokan = Get-CimInstance Win32_SystemDriver -Filter "Name='dokan2'"
    if ($dokan.State -ne 'Running' -or (Get-AuthenticodeSignature "$env:windir\System32\Drivers\dokan2.sys").Status -ne 'Valid') {
        throw 'The signed Dokany driver is not running.'
    }
    $result.Dokany = (Get-Item "$env:windir\System32\dokan2.dll").VersionInfo.FileVersion
    $result.WinFsp = @(Get-ChildItem 'C:\Program Files (x86)\WinFsp\bin\winfsp-x64.dll' -ErrorAction Stop | ForEach-Object { $_.VersionInfo.FileVersion })

    $result.Phase = 'load WinFsp driver and register its boot task'
    # Same path as Install-Mexasafe.ps1 for a WinFsp policy (ADR 0799).
    Import-Module (Join-Path $setup 'ReleasePayload.psm1') -Force
    $winfspDriver = Get-WinFspDriverService
    Start-WinFspDriver $winfspDriver
    Unregister-WinFspDriverTask
    Register-WinFspDriverTask $winfspDriver
    $result.WinFspDriver = $winfspDriver

    $result.Phase = 'select pinned broker fixture'
    Assert-Pin "$setup\broker-fixture.exe" $pins.BrokerFixture
    [IO.File]::Copy("$setup\broker-fixture.exe", $fixture, $false)
    Assert-Pin $fixture $pins.BrokerFixture
    foreach ($marker in 'folder-first-fixture-id', 'enable-installed-office-software-key', 'enable-folder-first-import-fixture') {
        [IO.File]::WriteAllText((Join-Path $package $marker), $run)
    }
    $current = Get-CimInstance Win32_Service -Filter "Name='Mexasafe'"
    $change = Invoke-CimMethod -InputObject $current -MethodName Change -Arguments @{ PathName = $fixtureCommand }
    if ($change.ReturnValue) { throw "SCM image change returned $($change.ReturnValue)." }
    & "$package\Write-DiscoveryMetadata.ps1" -ServiceImage $fixture -ServiceOwnerSid $owner
    Set-ServiceDigestPins $pins.BrokerFixture $owner

    $result.Phase = 'create companion pair and runtime service'
    $pair = @{}
    & "$setup\Manage-CompanionFixture.ps1" -Action Prepare -Fixture $pair -Operator $operator -Image $fixture -ServiceSid $owner
    $result.Companion = [ordered]@{ Created = $pair.Pair.Created; Account = $pair.Pair.AccountName; Sid = "$($pair.Pair.CompanionSid)" }

    $result.Phase = 'record stopped baseline'
    $services = @(foreach ($name in 'Mexasafe', 'MexasafeCompanion') {
            $s = Get-CimInstance Win32_Service -Filter "Name='$name'"
            if ($s.State -ne 'Stopped') { throw "$name is $($s.State)." }
            [ordered]@{ Name = $s.Name; State = $s.State; PathName = $s.PathName; StartName = $s.StartName; ProcessId = $s.ProcessId }
        })
    $policyKey = $machine.OpenSubKey('SOFTWARE\Mexasafe\BrokerPolicy')
    try {
        $bytes = [byte[]]$policyKey.GetValue('Configuration')
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $result.PolicySha256 = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') } finally { $sha.Dispose() }
        $valueNames = $policyKey.GetValueNames()
    } finally { $policyKey.Dispose() }
    [ordered]@{
        Services = $services
        Dokany = @(Get-CimInstance Win32_SystemDriver -Filter "Name='dokan2'" | Select-Object Name, State)
        Policy = [ordered]@{ Available = $true; ValueNames = $valueNames }
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath "$out\integration-preflight.json"
    $result.ServiceSha256 = (Get-FileHash $service).Hash
    $result.FixtureSha256 = (Get-FileHash $fixture).Hash
    $result.Passed = $true
} catch {
    $result.Error = $_.Exception.Message
    $result.Trace = $_.ScriptStackTrace
} finally {
    if ($machine) { $machine.Dispose() }
    $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$out\qual-guest.json"
}
if (!$result.Passed) { exit 1 }
