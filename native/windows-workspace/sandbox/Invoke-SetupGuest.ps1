# Guest step (System) for Test-SetupInstall.ps1. -Step Install trusts the test
# certificate, creates a dedicated service account, checks that a tampered copy
# of mexasafe-setup.exe is refused, installs with mexasafe-setup.exe, provisions
# storage, runs verify-installation and starts the service. -Step Uninstall
# removes it with mexasafe-setup.exe. -OneStep installs the kit's winfsp.msi and
# runs `mexasafe-setup setup` instead of the manual account, policy and
# provisioning steps. -Step Configure attaches a VHD as the recovery-key volume,
# runs `mexasafe-setup configure`, then switches the service to the software-key
# fixture (vault-service-fixture.exe in the kit) on the same installed layout.
# Disposable Sandbox only.
param([Parameter(Mandatory)] [ValidateSet('Install', 'Configure', 'Uninstall')] [string] $Step, [switch] $OneStep)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$kit = 'C:\TestSetup'
$out = 'C:\TestSetupOutput'
$package = 'C:\Program Files\Mexasafe'
$info = Get-Content -Raw -LiteralPath "$kit\setup.json" | ConvertFrom-Json
$setup = "$kit\$($info.Setup)"
$result = [ordered]@{ Step = $Step; Passed = $false; Phase = 'start' }

function Invoke-Setup {
    param([string[]] $Arguments, [string] $InputText)
    $ErrorActionPreference = 'Continue'
    $text = if ($PSBoundParameters.ContainsKey('InputText')) { $InputText | & $setup @Arguments 2>&1 } else { & $setup @Arguments 2>&1 }
    [pscustomobject]@{ Exit = $LASTEXITCODE; Output = ($text | Out-String).Trim() }
}

try {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'Run as System.' }
    if ($Step -eq 'Uninstall') {
        $result.Phase = 'stop service'
        Stop-Service Mexasafe -ErrorAction SilentlyContinue
        $result.Phase = 'uninstall'
        $run = Invoke-Setup @('uninstall')
        $result.Uninstall = $run
        if ($run.Exit) { throw "mexasafe-setup uninstall exited $($run.Exit)" }
        $result.ServiceRemoved = $null -eq (Get-Service Mexasafe -ErrorAction SilentlyContinue)
        $result.ProgramRemoved = !(Test-Path -LiteralPath $package)
        if (!$result.ServiceRemoved -or !$result.ProgramRemoved) { throw 'Uninstall left the service or program files.' }
        $result.Passed = $true
        return
    }

    if ($Step -eq 'Configure') {
        $result.Phase = 'attach recovery volume'
        $script = "$env:windir\Temp\recovery-volume.txt"
        [IO.File]::WriteAllLines($script, [string[]]@(
                'create vdisk file="C:\recovery.vhdx" maximum=64 type=expandable'
                'select vdisk file="C:\recovery.vhdx"', 'attach vdisk', 'create partition primary',
                'format fs=ntfs quick label=Recovery', 'assign letter=R'))
        $text = & diskpart.exe /s $script 2>&1
        if ($LASTEXITCODE -or !(Test-Path R:\)) { throw "diskpart exited $LASTEXITCODE`: $text" }
        $null = New-Item -ItemType Directory -Path C:\MexasafeRecovery

        $result.Phase = 'configure'
        # SYSTEM configures the vault for the signed-in Sandbox operator.
        $run = Invoke-Setup @('configure', '--protected-folder', 'C:\Users\WDAGUtilityAccount\Documents\Mexasafe',
            '--recovery-key', 'R:\unlock.key', '--recovery-package', 'C:\MexasafeRecovery\package.mxrec')
        $result.Configure = $run
        if ($run.Exit) { throw "mexasafe-setup configure exited $($run.Exit)" }
        $result.ConfiguredServiceState = (Get-Service Mexasafe).Status.ToString()
        if ($result.ConfiguredServiceState -ne 'Running') { throw "Configured service is $($result.ConfiguredServiceState)." }
        $vault = [regex]::Match($run.Output, 'Vault ([0-9a-f]{32})').Groups[1].Value
        $collection = [regex]::Match($run.Output, 'Collection ([0-9a-f]{32})').Groups[1].Value
        if (!$vault -or !$collection) { throw 'configure did not report the vault and collection.' }
        [ordered]@{ Vault = $vault; Collection = $collection } | ConvertTo-Json | Set-Content -LiteralPath "$out\setup-ids.json"

        $result.Phase = 'switch to software-key fixture'
        Stop-Service Mexasafe
        $fixture = "$package\vault-service-fixture.exe"
        [IO.File]::Copy("$kit\vault-service-fixture.exe", $fixture, $false)
        foreach ($marker in 'enable-installed-office-software-key', 'enable-folder-first-import-fixture', 'enable-setup-layout-fixture') {
            [IO.File]::WriteAllText((Join-Path $package $marker), 'setup')
        }
        $current = Get-CimInstance Win32_Service -Filter "Name='Mexasafe'"
        $command = '"' + $fixture + '" --exact host::installed_office_software_key_fixture --ignored --nocapture'
        $change = Invoke-CimMethod -InputObject $current -MethodName Change -Arguments @{ PathName = $command }
        if ($change.ReturnValue) { throw "SCM image change returned $($change.ReturnValue)." }
        $owner = (Get-LocalUser -Name 'MexasafeService').SID.Value
        & 'C:\TestSetupScripts\Write-DiscoveryMetadata.ps1' -ServiceImage $fixture -ServiceOwnerSid $owner
        $hex = (Get-FileHash -LiteralPath $fixture).Hash
        $digest = [byte[]]::new(32)
        for ($i = 0; $i -lt 32; $i++) { $digest[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
        foreach ($key in 'HKLM:\SOFTWARE\Mexasafe', 'HKLM:\SOFTWARE\Mexasafe\BrokerPolicy') {
            Set-ItemProperty -LiteralPath $key -Name ReleaseServiceDigest -Value $digest -Type Binary
        }

        $result.Phase = 'grant the operator its recovery files'
        $operator = (Get-LocalUser -Name 'WDAGUtilityAccount').SID.Value
        foreach ($file in 'R:\unlock.key', 'C:\MexasafeRecovery\package.mxrec',
                'R:\Mexasafe-backup-unlock.key', 'C:\MexasafeRecovery\Mexasafe-backup.mxrec',
                'R:\Mexasafe-backup-check.txt') {
            $text = & icacls.exe $file /grant "*${operator}:R" 2>&1
            if ($LASTEXITCODE) { throw "icacls $file exited $LASTEXITCODE`: $text" }
        }

        $result.Phase = 'start software-key fixture'
        Start-Service Mexasafe
        (Get-Service Mexasafe).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
        Start-Sleep -Seconds 5
        $result.FixtureState = (Get-Service Mexasafe).Status.ToString()
        if ($result.FixtureState -ne 'Running') { throw "Fixture service is $($result.FixtureState)." }
        $result.Passed = $true
        return
    }
    $result.Phase = 'trust test certificate'
    foreach ($store in 'Root', 'TrustedPublisher') {
        $text = & certutil.exe -f -addstore $store "$kit\mexasafe-test-signing.cer" 2>&1
        if ($LASTEXITCODE) { throw "certutil $store exited $LASTEXITCODE`: $text" }
    }

    $result.Phase = 'harden Sandbox release ancestors'
    # Windows Sandbox grants extra writers on C:\ and Program Files that a normal
    # Windows install does not; remove them as the qualification guest does.
    $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    Add-Type @'
using System.Runtime.InteropServices;
public static class SetupFolderSecurity {
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    public static extern bool SetFileSecurity(string path, uint information, byte[] descriptor);
}
'@
    foreach ($entry in @(@{ Path = 'C:\'; Mask = 0x500d0140 }, @{ Path = 'C:\Program Files'; Mask = 0x500d0156 })) {
        $acl = Get-Acl -LiteralPath $entry.Path
        $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
                $_.AccessControlType -eq 'Allow' -and !$_.IsInherited -and
                ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0 -and
                ($_.FileSystemRights -band $entry.Mask) -and $_.IdentityReference.Value -notin $trusted })
        if (!$rules.Count) { continue }
        foreach ($rule in $rules) {
            $null = $acl.RemoveAccessRuleSpecific($rule)
            $mask = [Security.AccessControl.FileSystemRights]([int]$rule.FileSystemRights -band (-bnot [int]$entry.Mask))
            if ($mask -ne 0) {
                $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                        $rule.IdentityReference, $mask, $rule.InheritanceFlags, $rule.PropagationFlags, 'Allow'))
            }
        }
        if (![SetupFolderSecurity]::SetFileSecurity($entry.Path, 4, $acl.GetSecurityDescriptorBinaryForm())) {
            throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
        }
    }

    $result.Phase = 'refuse tampered installer'
    $tampered = "$env:windir\Temp\tampered-setup.exe"
    $bytes = [IO.File]::ReadAllBytes($setup)
    $bytes[$bytes.Length / 2] = $bytes[$bytes.Length / 2] -bxor 0xff
    [IO.File]::WriteAllBytes($tampered, $bytes)
    $ErrorActionPreference = 'Continue'
    $text = & $tampered info 2>&1
    $ErrorActionPreference = 'Stop'
    $result.TamperedInfo = ($text | Out-String).Trim()
    if ($result.TamperedInfo -notmatch 'Signature: ') { throw 'A tampered installer reported a valid signature.' }

    if ($OneStep) {
        $result.Phase = 'install WinFsp'
        $run = Start-Process msiexec.exe -WindowStyle Hidden -Wait -PassThru -ArgumentList @(
            '/i', "$kit\winfsp.msi", '/qn', '/norestart', '/l*v', "$out\setup-winfsp-msi.log")
        if ($run.ExitCode) { throw "WinFsp MSI exited $($run.ExitCode)" }

        $result.Phase = 'one-step setup'
        $run = Invoke-Setup @('setup', '--owner', "$env:COMPUTERNAME\WDAGUtilityAccount",
            '--signer-sha256', $info.SignerSha256, '--expected-version', $info.Version)
        $result.Setup = $run
        if ($run.Exit) { throw "mexasafe-setup setup exited $($run.Exit)" }
        $result.Account = (Get-LocalUser -Name 'MexasafeService').Enabled
        $result.Scripts = @(Get-ChildItem -LiteralPath $package -File -Recurse | Where-Object Extension -in '.ps1', '.psm1').Count
        if ($result.Scripts) { throw 'The installed release contains PowerShell scripts.' }
    } else {
    $result.Phase = 'create dedicated service account'
    $random = [byte[]]::new(24); [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
    $plain = 'Aa1!' + [Convert]::ToBase64String($random)
    $user = New-LocalUser -Name 'mexasafesvc' -Password (ConvertTo-SecureString $plain -AsPlainText -Force) `
        -PasswordNeverExpires -UserMayNotChangePassword -Description 'Mexasafe setup test service account'
    $svcSid = $user.SID.Value
    $inf = "$env:windir\Temp\setup-rights.inf"
    & secedit.exe /export /cfg $inf /areas USER_RIGHTS | Out-Null
    $lines = Get-Content -LiteralPath $inf
    foreach ($right in 'SeServiceLogonRight', 'SeIncreaseQuotaPrivilege', 'SeAssignPrimaryTokenPrivilege') {
        $index = [array]::FindIndex([string[]]$lines, [Predicate[string]] { param($l) $l -like "$right *" })
        if ($index -ge 0) { $lines[$index] += ",*$svcSid" } else { $lines += "$right = *$svcSid" }
    }
    Set-Content -LiteralPath $inf -Value $lines -Encoding Unicode
    & secedit.exe /configure /db "$env:windir\Temp\setup-rights.sdb" /cfg $inf /areas USER_RIGHTS | Out-Null
    if ($LASTEXITCODE) { throw "secedit exited $LASTEXITCODE" }

    $result.Phase = 'write policy'
    $root = 'C:\ProgramData\MexasafeSetupTest'
    $null = New-Item -ItemType Directory -Path $root
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$svcSid)")
    Set-Acl -LiteralPath $root -AclObject $acl
    $vault = '04' * 16; $collection = '05' * 16; $generation = '09' * 16; $principal = '03' * 16
    $operator = (Get-LocalUser -Name 'WDAGUtilityAccount').SID.Value
    $tab = [char]9
    $policyPath = "$env:windir\Temp\setup-policy.tsv"
    [IO.File]::WriteAllLines($policyPath, [string[]]@(
            ('MexasafeBrokerPolicy', '1' -join $tab)
            ('prompt', ('02' * 16), "$package\vault-approval.exe" -join $tab)
            ('workspace', "$root\Workspace" -join $tab)
            ('monitor', '2', '500', '100' -join $tab)
            ('user', $operator, $principal, 'Setup test operator' -join $tab)
            ('vault', $vault, "$root\Ledger" -join $tab)
            ('collection', $vault, $collection, "$root\Dedicated\Store.db" -join $tab)), [Text.UTF8Encoding]::new($false))

    $result.Phase = 'install with mexasafe-setup'
    $run = Invoke-Setup @('install', '--service-account', "$env:COMPUTERNAME\mexasafesvc", '--policy', $policyPath,
        '--policy-sha256', (Get-FileHash -LiteralPath $policyPath).Hash, '--signer-sha256', $info.SignerSha256,
        '--expected-version', $info.Version, '--password-stdin') $plain
    $result.Install = $run
    if ($run.Exit) { throw "mexasafe-setup install exited $($run.Exit)" }
    $result.Installed = @(Get-ChildItem -LiteralPath $package -File | ForEach-Object {
            "$($_.Name)=$((Get-AuthenticodeSignature $_.FullName).Status)" })
    $result.Scripts = @(Get-ChildItem -LiteralPath $package -File -Recurse | Where-Object Extension -in '.ps1', '.psm1').Count
    if ($result.Scripts) { throw 'The installed release contains PowerShell scripts.' }

    $result.Phase = 'provision and verify'
    foreach ($command in @(@('provision-workspace'), @('provision-ledger', $vault),
            @('provision-collection', $vault, $collection, $generation), @('verify-installation'))) {
        $run = Invoke-Setup (@('maintain') + $command)
        if ($run.Exit) { throw "maintain $($command[0]) exited $($run.Exit): $($run.Output)" }
    }

    }

    $result.Phase = 'start service'
    Start-Service Mexasafe
    (Get-Service Mexasafe).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
    Start-Sleep -Seconds 5
    $result.ServiceState = (Get-Service Mexasafe).Status.ToString()
    if ($result.ServiceState -ne 'Running') { throw "Service is $($result.ServiceState)." }
    $result.Passed = $true
} catch {
    $result.Error = $_.Exception.Message
    $result.Trace = $_.ScriptStackTrace
    foreach ($name in 'office-fixture-startup.txt', 'office-fixture-launch-privileges.txt') {
        $path = "C:\ProgramData\Mexasafe\$name"
        if (Test-Path -LiteralPath $path) { $result[$name] = Get-Content -Raw -LiteralPath $path }
    }
} finally {
    $result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$out\setup-$($Step.ToLower()).json"
}
if (!$result.Passed) { exit 1 }
