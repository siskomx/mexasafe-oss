#Requires -RunAsAdministrator

# Exercise encrypted startup storage with synthetic markers inside the Office VM.
# The test leaves Word, the broker, Explorer and hardware credentials untouched.
param([switch]$TestDedicatedProfile,[switch]$TestInteractiveProcess)

$ErrorActionPreference='Stop'
$nonce=[Guid]::NewGuid().ToString('N')
$base=Join-Path $env:ProgramData 'MexasafeOfficeLab'
$directory=Join-Path $base ('StartupStorage-'+$nonce)
$vhd=Join-Path $directory 'StartupState.vhdx'
$operatorSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$seed="HKU\$operatorSid\Software\MexasafeStartupFixture-$nonce"
$state=[ordered]@{}
$mountPoint=$null
$mounted=$false
$createdSeed=$false
$secret=$null
$profileSecret=$null
$labUser=$null
$loadedHive=$null
function Require-Success([string]$step) {
    if($LASTEXITCODE){throw "$step failed with exit code $LASTEXITCODE"}
}
try {
    $machine=Get-CimInstance -ClassName Win32_ComputerSystem
    if($machine.Manufacturer -ne 'Microsoft Corporation' -or $machine.Model -ne 'Virtual Machine' -or !(Test-Path -LiteralPath $base -PathType Container)){
        throw 'Run this only in the prepared disposable Hyper-V Office VM'
    }
    if($TestInteractiveProcess -and (!$TestDedicatedProfile -or [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0)){
        throw 'Interactive launch validation requires the dedicated profile and an interactive VM session'
    }
    if(!(Get-Command Enable-BitLocker -ErrorAction SilentlyContinue)){throw 'BitLocker PowerShell module is unavailable in the VM'}
    $null=New-Item -ItemType Directory -Path $directory
    $source=Join-Path $directory 'create-vhd.txt'
    Set-Content -LiteralPath $source -Value ('create vdisk file="{0}" maximum=512 type=expandable' -f $vhd) -Encoding Ascii
    $null=& diskpart.exe /s $source
    Require-Success 'New fixture virtual disk'
    if(!(Test-Path -LiteralPath $vhd -PathType Leaf)){throw 'The fixture virtual disk was not created'}
    $image=Mount-DiskImage -ImagePath $vhd -PassThru
    $mounted=$true
    $disks=@($image | Get-Disk)
    if($disks.Count -ne 1 -or $disks[0].PartitionStyle -ne 'RAW' -or $disks[0].IsBoot -or $disks[0].IsSystem -or $disks[0].Size -ne 512MB){
        throw 'Mounted fixture is not the expected fresh, non-system virtual disk'
    }
    $null=Initialize-Disk -InputObject $disks[0] -PartitionStyle GPT
    $part=New-Partition -DiskNumber $disks[0].Number -UseMaximumSize -AssignDriveLetter
    if(!$part.DriveLetter){throw 'Fixture volume has no drive letter'}
    $mountPoint=([string]$part.DriveLetter)+':'
    if($mountPoint -eq $env:SystemDrive){throw 'Fixture unexpectedly resolved to the operating system drive'}
    $null=Format-Volume -Partition $part -FileSystem NTFS -NewFileSystemLabel 'MexasafeStartupLab' -Confirm:$false
    $bytes=New-Object byte[] 32
    $random=[Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $random.GetBytes($bytes)
        $secret=ConvertTo-SecureString ('Mx9!'+[Convert]::ToBase64String($bytes)) -AsPlainText -Force
    } finally {
        [Array]::Clear($bytes,0,$bytes.Length)
        $random.Dispose()
    }
    $null=Enable-BitLocker -MountPoint $mountPoint -EncryptionMethod XtsAes256 -UsedSpaceOnly -PasswordProtector -Password $secret
    $until=[DateTime]::UtcNow.AddMinutes(2)
    do {
        $bde=Get-BitLockerVolume -MountPoint $mountPoint
        if($bde.VolumeStatus -eq 'FullyEncrypted'){break}
        if([DateTime]::UtcNow -ge $until){throw 'Fixture volume encryption did not complete'}
        Start-Sleep -Milliseconds 600
    } while($true)
    if($bde.ProtectionStatus -ne 'On' -or $bde.AutoUnlockEnabled -or $bde.EncryptionMethod -ne 'XtsAes256'){
        throw 'Fixture volume did not meet encryption and revocation prerequisites'
    }
    $state.Encrypted=$true
    $state.AutoUnlock=[bool]$bde.AutoUnlockEnabled
    $state.OnlyPasswordProtector=@($bde.KeyProtector).Count -eq 1 -and $bde.KeyProtector[0].KeyProtectorType -eq 'Password'
    if(!$state.OnlyPasswordProtector){throw 'Unexpected persistent unlock protector'}
    $startup=Join-Path ($mountPoint+'\') 'PrivateStartup'
    $null=New-Item -ItemType Directory -Path $startup
    $descriptor=[Security.AccessControl.DirectorySecurity]::new()
    $descriptor.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
    Set-Acl -LiteralPath $startup -AclObject $descriptor
    $acl=Get-Acl -LiteralPath $startup
    $unexpected=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.IdentityReference.Value -notin 'S-1-5-18','S-1-5-32-544'})
    $state.OrdinaryUserHasGrant=(!$acl.AreAccessRulesProtected -or $unexpected.Count -ne 0)
    if($state.OrdinaryUserHasGrant){throw 'Unexpected startup directory ACL'}
    $marker=Join-Path $startup 'marker.txt'
    $hive=Join-Path $startup 'StartupRegistry.hiv'
    [IO.File]::WriteAllText($marker,'synthetic startup file')
    $null=& reg.exe add $seed /f
    Require-Success 'Disposable registry seed'
    $createdSeed=$true
    $null=& reg.exe save $seed $hive
    Require-Success 'Private hive creation'
    Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
public static class MexasafeStartupHive {
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern int RegLoadAppKeyW(string file, out SafeRegistryHandle handle, int access, int options, int reserved);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern bool LogonUserW(string user, string domain, IntPtr password, int logonType, int provider, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll", ExactSpelling=true)]
    private static extern int RegOpenCurrentUser(int access, out SafeRegistryHandle handle);
    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo {
        public int Size;
        public IntPtr Reserved;
        [MarshalAs(UnmanagedType.LPWStr)] public string Desktop;
        public IntPtr Title;
        public int X,Y,XSize,YSize,XChars,YChars,Fill,Flags;
        public short Show,ReservedLength;
        public IntPtr ReservedBytes,Input,Output,Error;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInfo {
        public IntPtr Process,Thread;
        public uint Pid,Tid;
    }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern bool CreateProcessWithTokenW(SafeAccessTokenHandle token,uint logonFlags,string image,
        StringBuilder command,uint flags,IntPtr environment,string directory,ref StartupInfo startup,out ProcessInfo process);
    [DllImport("advapi32.dll",SetLastError=true)]
    private static extern bool OpenProcessToken(IntPtr process,uint access,out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll",SetLastError=true)]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token,int type,
        IntPtr value,int size,out int required);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern bool ProcessIdToSessionId(uint process,out uint session);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll")] private static extern uint WaitForSingleObject(IntPtr handle,uint duration);
    [DllImport("kernel32.dll",SetLastError=true)]
    private static extern bool GetExitCodeProcess(IntPtr process,out uint code);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
    [DllImport("kernel32.dll")] private static extern bool TerminateProcess(IntPtr process,uint code);
    [DllImport("user32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern IntPtr OpenWindowStationW(string name,bool inherit,uint access);
    [DllImport("user32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    private static extern IntPtr OpenDesktopW(string name,uint flags,bool inherit,uint access);
    [DllImport("user32.dll")] private static extern bool CloseWindowStation(IntPtr handle);
    [DllImport("user32.dll")] private static extern bool CloseDesktop(IntPtr handle);

    public sealed class InteractiveResult {
        public uint ExitCode;
        public int WindowStationError;
        public int DesktopError;
    }

    // Query the suspended process's token without duplicating it or impersonating it.
    private static void CheckWorkerToken(SafeAccessTokenHandle worker,string expectedSid) {
        int needed;
        const int tokenUser=1, tokenElevation=20, insufficientBuffer=122;
        if (GetTokenInformation(worker,tokenUser,IntPtr.Zero,0,out needed) ||
            Marshal.GetLastWin32Error()!=insufficientBuffer || needed<=0)
            throw new InvalidOperationException("Cannot determine fixture token user size");
        IntPtr buffer=Marshal.AllocHGlobal(needed);
        try {
            if (!GetTokenInformation(worker,tokenUser,buffer,needed,out needed))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),"Read fixture token user failed");
            var actual=new SecurityIdentifier(Marshal.ReadIntPtr(buffer));
            if (actual.Value!=expectedSid)
                throw new InvalidOperationException("Registry probe has an unexpected native user");
            if (!GetTokenInformation(worker,tokenElevation,buffer,sizeof(int),out needed))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),"Read fixture token elevation failed");
            if (Marshal.ReadInt32(buffer)!=0)
                throw new InvalidOperationException("Registry probe is elevated");
        } finally { Marshal.FreeHGlobal(buffer); }
    }

    public static InteractiveResult RunInteractiveRegistryProbe(string user,string sid,SecureString password) {
        var clear=Marshal.SecureStringToGlobalAllocUnicode(password);
        SafeAccessTokenHandle token;
        try {
            if (!LogonUserW(user,".",clear,2,0,out token))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),"Interactive fixture logon failed");
        } finally { Marshal.ZeroFreeGlobalAllocUnicode(clear); }
        using (token) {
            var result=new InteractiveResult();
            WindowsIdentity.RunImpersonated(token, delegate {
                const uint winStaEnumDesktops=0x0001, winStaReadAttributes=0x0002;
                const uint desktopReadObjects=0x0001, desktopCreateWindow=0x0002, desktopWriteObjects=0x0080;
                var station=OpenWindowStationW("winsta0",false,winStaEnumDesktops|winStaReadAttributes);
                if (station==IntPtr.Zero) result.WindowStationError=Marshal.GetLastWin32Error();
                else CloseWindowStation(station);
                var desktop=OpenDesktopW("default",0,false,desktopReadObjects|desktopCreateWindow|desktopWriteObjects);
                if (desktop==IntPtr.Zero) result.DesktopError=Marshal.GetLastWin32Error();
                else CloseDesktop(desktop);
            });
            var startup=new StartupInfo { Size=Marshal.SizeOf(typeof(StartupInfo)), Desktop=@"winsta0\default" };
            var system=Environment.SystemDirectory;
            var image=System.IO.Path.Combine(system,"reg.exe");
            var command=new StringBuilder("\""+image+"\" add HKCU\\Software\\MexasafeStartupMapping /v Probe /t REG_SZ /d synthetic /f");
            ProcessInfo child;
            // Use the explicit desktop so Windows does not create implicit ACL entries.
            if (!CreateProcessWithTokenW(token,0,image,command,0x08000004,IntPtr.Zero,system,ref startup,out child))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),"Create interactive registry probe failed");
            try {
                uint session;
                if (!ProcessIdToSessionId(child.Pid,out session) || session!=System.Diagnostics.Process.GetCurrentProcess().SessionId)
                    throw new InvalidOperationException("Registry probe entered an unexpected Windows session");
                SafeAccessTokenHandle worker;
                if (!OpenProcessToken(child.Process,8,out worker))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),"Open interactive registry probe token failed");
                using (worker) CheckWorkerToken(worker,sid);
                if (ResumeThread(child.Thread)!=1)
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(),"Resume interactive registry probe failed");
                if (WaitForSingleObject(child.Process,12000)!=0)
                    throw new InvalidOperationException("Interactive registry probe did not finish");
                uint exit;
                if (!GetExitCodeProcess(child.Process,out exit))
                    throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
                result.ExitCode=exit;
                return result;
            } finally {
                if (WaitForSingleObject(child.Process,0)!=0) TerminateProcess(child.Process,1);
                CloseHandle(child.Thread);
                CloseHandle(child.Process);
            }
        }
    }
    public static void WriteAsDedicatedIdentity(string user, string sid, SecureString password) {
        var rawPassword=Marshal.SecureStringToGlobalAllocUnicode(password);
        SafeAccessTokenHandle token;
        try {
            if (!LogonUserW(user, ".", rawPassword, 3, 0, out token))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "Dedicated test identity logon failed");
        } finally {
            Marshal.ZeroFreeGlobalAllocUnicode(rawPassword);
        }
        using (token) {
            WindowsIdentity.RunImpersonated(token, delegate {
                using (var identity=WindowsIdentity.GetCurrent()) {
                    if (identity.User.Value != sid) throw new InvalidOperationException("Unexpected registry test identity");
                }
                SafeRegistryHandle handle;
                int error=RegOpenCurrentUser(0x2001f,out handle);
                if (error!=0) throw new System.ComponentModel.Win32Exception(error, "Open dedicated current-user hive failed");
                using (handle)
                using (var root=RegistryKey.FromHandle(handle))
                using (var key=root.CreateSubKey(@"Software\MexasafeStartupMapping")) {
                    key.SetValue("Probe","synthetic",RegistryValueKind.String);
                }
            });
        }
    }
    public static bool Verify(string file, bool write) {
        SafeRegistryHandle handle;
        int error = RegLoadAppKeyW(file, out handle, 0x2001f, 1, 0);
        if (error != 0) throw new System.ComponentModel.Win32Exception(error);
        using (handle)
        using (var key = RegistryKey.FromHandle(handle)) {
            if (write) key.SetValue("ProbeMarker", "synthetic startup registry", RegistryValueKind.String);
            return (string)key.GetValue("ProbeMarker") == "synthetic startup registry";
        }
    }
}
"@
    $state.RegistryMarkerWritten=[MexasafeStartupHive]::Verify($hive,$true)
    $state.RegistryMarkerReopened=[MexasafeStartupHive]::Verify($hive,$false)
    if(!$state.RegistryMarkerWritten -or !$state.RegistryMarkerReopened){throw 'Private registry marker verification failed'}
    if($TestDedicatedProfile){
        $userName='MxProfile'+$nonce.Substring(0,10)
        $profileSecret=ConvertTo-SecureString ('Mx7!'+[Guid]::NewGuid().ToString('N')) -AsPlainText -Force
        $labUser=New-LocalUser -Name $userName -Password $profileSecret -Description 'Disposable Mexasafe registry mapping fixture'
        $profileHive=Join-Path $startup 'DedicatedProfile.hiv'
        $sid=$labUser.SID.Value
        $root=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::Users,[Microsoft.Win32.RegistryView]::Registry64)
        try {
            $key=$root.OpenSubKey($seed.Substring(4),'ReadWriteSubTree','ReadPermissions, ChangePermissions, TakeOwnership')
            if(!$key){throw 'Cannot open the native registry seed by SID'}
            try {
                $access=$key.GetAccessControl()
                $access.SetAccessRuleProtection($true,$false)
                $administrators=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
                $system=[Security.Principal.SecurityIdentifier]::new('S-1-5-18')
                $access.SetOwner($administrators)
                foreach($trusted in $administrators,$system){
                    $access.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new($trusted,'FullControl','ContainerInherit','None','Allow'))
                }
                $rule=[Security.AccessControl.RegistryAccessRule]::new($labUser.SID,'ReadKey, SetValue, CreateSubKey','ContainerInherit','None','Allow')
                $access.AddAccessRule($rule)
                $key.SetAccessControl($access)
            } finally {$key.Dispose()}
        } finally {$root.Dispose()}
        $null=& reg.exe save $seed $profileHive
        Require-Success 'Dedicated registry hive creation'
        $destination="HKU\$sid"
        $null=& reg.exe load $destination $profileHive
        Require-Success 'Load encrypted hive under dedicated SID'
        $loadedHive=$destination
        $state.DedicatedHiveLoaded=$true
        if($TestInteractiveProcess){
            $interactive=[MexasafeStartupHive]::RunInteractiveRegistryProbe($userName,$sid,$profileSecret)
            $state.InteractiveRegistryProbeExit=$interactive.ExitCode
            $state.DedicatedWindowStationError=$interactive.WindowStationError
            $state.DedicatedDefaultDesktopError=$interactive.DesktopError
            if($state.InteractiveRegistryProbeExit){throw 'The interactive registry probe failed to write'}
        } else {
            [MexasafeStartupHive]::WriteAsDedicatedIdentity($userName,$sid,$profileSecret)
        }
        $state.DedicatedCurrentUserWrite=$true
        $users=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::Users,[Microsoft.Win32.RegistryView]::Default)
        try {
            $observed=$users.OpenSubKey("$sid\Software\MexasafeStartupMapping")
            try {$state.DedicatedHiveValueObserved=($null -ne $observed -and $observed.GetValue('Probe') -eq 'synthetic')}
            finally {if($observed){$observed.Dispose()}}
        } finally {$users.Dispose()}
        if(!$state.DedicatedHiveValueObserved){throw 'The dedicated identity did not write into its encrypted current-user hive'}
    }
    $observer=Join-Path $base "StartupOutside-$nonce.ps1"
    $observed=Join-Path $env:LOCALAPPDATA "MexasafeStartupOutside-$nonce.json"
    $observerTask="Mexasafe Startup Outside $nonce"
    Set-Content -LiteralPath $observer -Value @'
param([string]$Marker,[string]$Hive,[string]$Report,[string]$DedicatedSid)
$ErrorActionPreference='Stop'
$admin=([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if($admin){throw 'Observer must be unelevated'}
Add-Type @"
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class OutsideHive {
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern int RegLoadAppKeyW(string file, out SafeRegistryHandle key, int access, int options, int reserved);
    public static int TryRead(string file) {
        SafeRegistryHandle handle;
        int code=RegLoadAppKeyW(file,out handle,0x20019,1,0);
        if(handle!=null) handle.Dispose();
        return code;
    }
}
"@
$markerOpened=$false
$fileError=0
try { $null=[IO.File]::ReadAllText($Marker); $markerOpened=$true }
catch { $fileError=$_.Exception.GetBaseException().HResult -band 65535 }
$outside=@{FileOpened=$markerOpened;FileError=$fileError;HiveError=[OutsideHive]::TryRead($Hive)}
if($DedicatedSid){
    try {
        $key=[Microsoft.Win32.Registry]::Users.OpenSubKey("$DedicatedSid\Software\MexasafeStartupMapping")
        $outside.DedicatedHiveAccessDenied=$false
        if($key){$key.Dispose()}
    } catch [System.Security.SecurityException] {
        $outside.DedicatedHiveAccessDenied=$true
    } catch [UnauthorizedAccessException] {
        $outside.DedicatedHiveAccessDenied=$true
    }
}
$outside | ConvertTo-Json | Set-Content -LiteralPath $Report
'@
    $user=[Security.Principal.WindowsIdentity]::GetCurrent().Name
    $ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $args='-NoProfile -WindowStyle Hidden -ExecutionPolicy RemoteSigned -File "{0}" -Marker "{1}" -Hive "{2}" -Report "{3}"' -f $observer,$marker,$hive,$observed
    if($loadedHive){$args+=' -DedicatedSid '+$sid}
    $action=New-ScheduledTaskAction -Execute $ps -Argument $args
    $principal=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    $settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $null=Register-ScheduledTask -TaskName $observerTask -Principal $principal -Action $action -Settings $settings
    try {
        Start-ScheduledTask -TaskName $observerTask
        $deadline=[DateTime]::UtcNow.AddSeconds(35)
        while(!(Test-Path -LiteralPath $observed) -and [DateTime]::UtcNow -lt $deadline){Start-Sleep -Milliseconds 300}
        if(!(Test-Path -LiteralPath $observed)){throw 'The guest must have an interactive unelevated sign-in to run the outside probe'}
        $outside=Get-Content -LiteralPath $observed -Raw | ConvertFrom-Json
        $state.OutsideFileError=$outside.FileError
        $state.OutsideHiveError=$outside.HiveError
        $state.OutsideTokenDeniedWhileUnlocked=!$outside.FileOpened -and $outside.FileError -eq 5 -and $outside.HiveError -eq 5
        if(!$state.OutsideTokenDeniedWhileUnlocked){throw 'The outside process did not receive Access Denied for both startup resources'}
        if($loadedHive){
            $state.OutsideDedicatedHiveDenied=[bool]$outside.DedicatedHiveAccessDenied
            if(!$state.OutsideDedicatedHiveDenied){throw 'The ordinary sign-in could access the loaded startup registry'}
        }
    } finally {
        Unregister-ScheduledTask -TaskName $observerTask -Confirm:$false
        foreach($file in $observer,$observed){if(Test-Path -LiteralPath $file){Remove-Item -LiteralPath $file}}
    }
    if($loadedHive){
        $null=& reg.exe unload $loadedHive
        Require-Success 'Unload dedicated registry hive'
        $loadedHive=$null
        $state.DedicatedRegistryUnloaded=$true
    }
    $null=Lock-BitLocker -MountPoint $mountPoint -ForceDismount
    $state.LockedAfterRevocation=(Get-BitLockerVolume -MountPoint $mountPoint).LockStatus -eq 'Locked'
    $state.FileReadDenied=$false
    try { $null=[IO.File]::ReadAllText($marker) } catch {
        $state.FileReadDenied=$true
    }
    $state.RegistryReopenDenied=$false
    try { $null=[MexasafeStartupHive]::Verify($hive,$false) } catch {
        $state.RegistryReopenDenied=$true
    }
    if(!$state.LockedAfterRevocation -or !$state.FileReadDenied -or !$state.RegistryReopenDenied){
        throw 'Startup volume remained available after revocation'
    }
    $state.Passed=$true
} catch {
    $state.Passed=$false
    $errorCause=$_.Exception.GetBaseException()
    $state.Error=$errorCause.Message
    if($errorCause -is [ComponentModel.Win32Exception]){$state.Win32Error=$errorCause.NativeErrorCode}
} finally {
    if($loadedHive){
        $null=& reg.exe unload $loadedHive
        if($LASTEXITCODE){$state.CleanupError='Dedicated registry hive still loaded'}else{$loadedHive=$null}
    }
    if($labUser){
        try {Remove-LocalUser -SID $labUser.SID -ErrorAction Stop} catch {$state.CleanupError=$_.Exception.Message}
    }
    if($profileSecret){$profileSecret.Dispose()}
    if($createdSeed){$null=& reg.exe delete $seed /f}
    if($secret){$secret.Dispose()}
    if($mounted -and !$loadedHive){
        try { Dismount-DiskImage -ImagePath $vhd -ErrorAction Stop | Out-Null; $state.Dismounted=$true } catch { $state.Dismounted=$false; $state.CleanupError=$_.Exception.Message }
    }
    if((!$mounted -or $state.Dismounted) -and (Test-Path -LiteralPath $directory)){
        foreach($file in $vhd,(Join-Path $directory 'create-vhd.txt')){
            if(Test-Path -LiteralPath $file -PathType Leaf){Remove-Item -LiteralPath $file -ErrorAction SilentlyContinue}
        }
        Remove-Item -LiteralPath $directory -ErrorAction SilentlyContinue
    }
    [pscustomobject]$state
}




