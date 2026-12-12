# Guest step (System) for Test-TestKitInstall.ps1. -Step Install trusts the
# test certificate, creates a dedicated service account, installs the kit with
# the release installer, provisions storage, runs verify-installation and starts
# the service. -Step Uninstall removes it with the release uninstaller.
# Disposable Sandbox only: it trusts the test certificate machine-wide.
param([Parameter(Mandatory)] [ValidateSet('Install', 'Uninstall')] [string] $Step)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$kit = 'C:\TestKit'
$out = 'C:\TestKitOutput'
$package = 'C:\Program Files\Mexasafe'
$info = Get-Content -Raw -LiteralPath "$kit\kit.json" | ConvertFrom-Json
$result = [ordered]@{ Step = $Step; Passed = $false; Phase = 'start' }
$machine = $null
try {
    if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'Run as System.' }
    Import-Module "$kit\tools\ReleasePayload.psm1" -Force
    if ($Step -eq 'Uninstall') {
        $result.Phase = 'stop service'
        Stop-Service Mexasafe -ErrorAction SilentlyContinue
        $result.Phase = 'uninstall'
        & "$kit\tools\Uninstall-Mexasafe.ps1" -InstalledManifestSha256 $info.ManifestSha256 -Confirm:$false
        $result.ServiceRemoved = $null -eq (Get-Service Mexasafe -ErrorAction SilentlyContinue)
        $result.ProgramRemoved = !(Test-Path -LiteralPath $package)
        if (!$result.ServiceRemoved -or !$result.ProgramRemoved) { throw 'Uninstall left the service or program files.' }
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
public static class KitFolderSecurity {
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
        if (![KitFolderSecurity]::SetFileSecurity($entry.Path, 4, $acl.GetSecurityDescriptorBinaryForm())) {
            throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())
        }
    }

    $result.Phase = 'create dedicated service account'
    $bytes = [byte[]]::new(24); [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $password = ConvertTo-SecureString ('Aa1!' + [Convert]::ToBase64String($bytes)) -AsPlainText -Force
    $user = New-LocalUser -Name 'mexasafesvc' -Password $password -PasswordNeverExpires -UserMayNotChangePassword `
        -Description 'Mexasafe test-kit service account'
    $svcSid = $user.SID.Value
    $inf = "$env:windir\Temp\kit-rights.inf"
    $db = "$env:windir\Temp\kit-rights.sdb"
    & secedit.exe /export /cfg $inf /areas USER_RIGHTS | Out-Null
    $lines = Get-Content -LiteralPath $inf
    foreach ($right in 'SeServiceLogonRight', 'SeIncreaseQuotaPrivilege', 'SeAssignPrimaryTokenPrivilege') {
        $index = [array]::FindIndex([string[]]$lines, [Predicate[string]] { param($l) $l -like "$right *" })
        if ($index -ge 0) { $lines[$index] += ",*$svcSid" } else { $lines += "$right = *$svcSid" }
    }
    Set-Content -LiteralPath $inf -Value $lines -Encoding Unicode
    & secedit.exe /configure /db $db /cfg $inf /areas USER_RIGHTS | Out-Null
    if ($LASTEXITCODE) { throw "secedit exited $LASTEXITCODE" }
    $credential = [PSCredential]::new("$env:COMPUTERNAME\mexasafesvc", $password)

    $result.Phase = 'write policy'
    $root = 'C:\ProgramData\MexasafeTestKit'
    $null = New-InstallDirectory $root "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;$svcSid)"
    $vault = '04' * 16; $collection = '05' * 16; $generation = '09' * 16; $principal = '03' * 16
    $operator = (Get-LocalUser -Name 'WDAGUtilityAccount').SID.Value
    $tab = [char]9
    $policyPath = "$env:windir\Temp\kit-policy.tsv"
    [IO.File]::WriteAllLines($policyPath, [string[]]@(
            ('MexasafeBrokerPolicy', '1' -join $tab)
            ('prompt', ('02' * 16), "$package\vault-approval.exe" -join $tab)
            ('workspace', "$root\Workspace" -join $tab)
            ('monitor', '2', '500', '100' -join $tab)
            ('user', $operator, $principal, 'Test kit operator' -join $tab)
            ('vault', $vault, "$root\Ledger" -join $tab)
            ('collection', $vault, $collection, "$root\Dedicated\Store.db" -join $tab)), [Text.UTF8Encoding]::new($false))
    $policySha = (Get-FileHash -LiteralPath $policyPath).Hash

    $result.Phase = 'install signed kit'
    & "$kit\tools\Install-Mexasafe.ps1" -PayloadDirectory "$kit\x64" -ExpectedVersion $info.Version `
        -SignerSha256 $info.SignerSha256 -ServiceCredential $credential -PolicyPath $policyPath -PolicySha256 $policySha
    $result.Signatures = @(Get-ChildItem -LiteralPath $package -File | Where-Object Extension -in '.exe', '.dll' |
            ForEach-Object { "$($_.Name)=$((Get-AuthenticodeSignature $_.FullName).Status)" })

    $result.Phase = 'provision storage'
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $maintenance = @{ Machine = $machine; ServiceOwnerSid = $svcSid; ServiceImage = "$package\vault-service.exe"; TimeoutSeconds = 60 }
    Invoke-MexasafeScopedMaintenance @maintenance -Command 'provision-workspace'
    Invoke-MexasafeScopedMaintenance @maintenance -Command 'provision-ledger' -ScopeId $vault
    Invoke-MexasafeScopedMaintenance @maintenance -Command 'provision-collection' -ScopeId $vault -CollectionId $collection -CollectionKeyId $generation

    $result.Phase = 'verify installation'
    Invoke-MexasafeScopedMaintenance @maintenance -Command 'verify-installation'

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
} finally {
    if ($machine) { $machine.Dispose() }
    $result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$out\kit-$($Step.ToLower()).json"
}
if (!$result.Passed) { exit 1 }
