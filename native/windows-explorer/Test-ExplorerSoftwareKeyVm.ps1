#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$VmName,
    [Parameter(Mandatory)][pscredential]$GuestCredential,
    [Parameter(Mandatory)][string]$NativeBuild,
    [Parameter(Mandatory)][string]$ServiceFixture,
    [switch]$ChildFirst,
    [switch]$TestHelper,
    [switch]$HelperCrash,
    [string]$PickerFixture,
    [switch]$MainWindow,
    [string]$ReleaseModule
)
$ErrorActionPreference='Stop'
$s=$null
$stage=$null
$result=$null
$stageCleanupError=$null
$stageCleanup='Incomplete'
$repo=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$reportDir=Join-Path $repo ('target/explorer-namespace/vm-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -Path $reportDir -ItemType Directory -Force
$out=Join-Path $reportDir 'result.json'
try {
    $fixtures='MexasafeExplorer.dll','explorer_namespace_test.exe','InPlaceEdit.exe','ReplaceEdit.exe','ExplorerLogonProbe.exe'
    if($TestHelper -or $HelperCrash -or $PickerFixture){$fixtures+='HandoffHelper.exe'}
    if($MainWindow -and !$PickerFixture){throw 'The main-window test needs the desktop fixture executable'}
    if($PickerFixture -and !(Test-Path -LiteralPath $PickerFixture -PathType Leaf)){throw "Missing fixture $PickerFixture"}
    if($ReleaseModule -and !(Test-Path -LiteralPath $ReleaseModule -PathType Leaf)){throw "Missing module $ReleaseModule"}
    foreach($path in @($ServiceFixture)+@($fixtures|ForEach-Object {Join-Path $NativeBuild $_})){
        if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw "Missing fixture $path"}
    }
    $s=New-PSSession -VMName $VmName -Credential $GuestCredential
    $stage=Invoke-Command -Session $s -ScriptBlock {
        if((Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
            (Get-Service Mexasafe -ErrorAction SilentlyContinue) -or
            (Test-Path 'HKLM:\SOFTWARE\Mexasafe')){
            throw 'Expected the disposable VM with no existing Mexasafe installation'
        }
        $path=(New-Item -ItemType Directory -Path (Join-Path $env:ProgramFiles ('MexasafeExplorerBroker-'+[guid]::NewGuid().ToString('N')))).FullName
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $acl=[Security.AccessControl.DirectorySecurity]::new()
        $acl.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;$sid)")
        Set-Acl -LiteralPath $path -AclObject $acl
        $signal=(New-Item -ItemType Directory -Path (Join-Path $path 'signal')).FullName
        $acl.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;$sid)")
        Set-Acl -LiteralPath $signal -AclObject $acl
        $null=New-Item -ItemType File -Path (Join-Path $path 'enable-explorer-fixture')
        $path
    }
    Copy-Item -LiteralPath $ServiceFixture -ToSession $s -Destination (Join-Path $stage 'MexasafeExplorerServiceFixture.exe')
    foreach($name in $fixtures){
        Copy-Item -LiteralPath (Join-Path $NativeBuild $name) -ToSession $s -Destination $stage
    }
    if($PickerFixture){
        Copy-Item -LiteralPath $PickerFixture -ToSession $s -Destination (Join-Path $stage 'DesktopPickerFixture.exe')
    }
    if($ReleaseModule){
        Copy-Item -LiteralPath $ReleaseModule -ToSession $s -Destination (Join-Path $stage 'ReleasePayload.psm1')
    }
    Invoke-Command -Session $s -ArgumentList $stage,($ChildFirst.IsPresent),($TestHelper.IsPresent),($HelperCrash.IsPresent),([bool]$PickerFixture),($MainWindow.IsPresent) -ScriptBlock {
        param($stage,$childFirst,$testHelper,$helperCrash,$testPicker,$mainWindow)
        $images=@($stage,(Join-Path $stage 'InPlaceEdit.exe'),(Join-Path $stage 'ReplaceEdit.exe'))
        if($testHelper -or $helperCrash -or $testPicker){
            $images+=Join-Path $stage 'HandoffHelper.exe'
            [IO.File]::WriteAllText((Join-Path $stage 'enable-handoff-helper'),'enabled')
        }
        if($helperCrash){
            [IO.File]::WriteAllText((Join-Path $stage 'helper-crash-before-replace'),'enabled')
        }
        if($testPicker){
            [IO.File]::WriteAllText((Join-Path $stage 'enable-handoff-picker'),'enabled')
        }
        if($mainWindow){
            [IO.File]::WriteAllText((Join-Path $stage 'enable-main-window-picker'),'enabled')
        }
        foreach($item in $images){
            & icacls.exe $item /grant '*S-1-15-2-1:(RX)' /Q | Out-Null
            if($LASTEXITCODE){throw 'Cannot grant the isolated fixture access to its own executable'}
        }
        [IO.File]::WriteAllText((Join-Path $stage 'enable-explorer-edits'),'enabled')
        if($childFirst -or $mainWindow){[IO.File]::WriteAllText((Join-Path $stage 'explorer-edit-child-first'),'enabled')}
        $dokanRoot=Join-Path $env:ProgramFiles 'Dokan\DokanLibrary-2.3.1'
        $dokan=Get-ChildItem -LiteralPath $dokanRoot -Filter dokan2.dll -File -Recurse | Where-Object FullName -notmatch '\\x86\\' | Select-Object -First 1
        if(!$dokan){throw 'Expected the installed Dokany x64 runtime'}
        Copy-Item -LiteralPath $dokan.FullName -Destination $stage
        Copy-Item -LiteralPath (Join-Path ${env:ProgramFiles(x86)} 'WinFsp\bin\winfsp-x64.dll') -Destination $stage
    }
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'Test-ExplorerSoftwareKeyConsoleGuest.ps1') -ToSession $s -Destination $stage
    $result=Invoke-Command -Session $s -ArgumentList $stage -ScriptBlock {
        param($stage)
        $state=[ordered]@{Passed=$false;ServiceStarted=$false;ServiceRemoved=$false}
        $created=$false
        $taskCreated=$false
        $discoveryCreated=$false
        $machineNamespace=$false
        $previousExecutionPolicy=$null
        $machine=$null
        $discoveryPath='SOFTWARE\Mexasafe'
        $task='Mexasafe '+[IO.Path]::GetFileName($stage)
        $errorFile=Join-Path $stage 'explorer-fixture-error'
        $secondary=$null
        $secondaryCredential=Join-Path $stage 'signal\cross-logon.credential.xml'
        $startedAt=Get-Date
        try {
            if(Get-Service Mexasafe -ErrorAction SilentlyContinue){throw 'Mexasafe service name is already occupied'}
            $label='MxLogon'+[guid]::NewGuid().ToString('N').Substring(0,12)
            $secret=ConvertTo-SecureString ('aZ9!'+[guid]::NewGuid().ToString('N')) -AsPlainText -Force
            try{
                $secondary=New-LocalUser -Name $label -Password $secret -Description 'Disposable Mexasafe cross-logon fixture'
                [Management.Automation.PSCredential]::new("$env:computername\$label",$secret)|Export-Clixml -LiteralPath $secondaryCredential
            }finally{$secret.Dispose()}
            $sid=$secondary.SID.Value
            [IO.File]::WriteAllText((Join-Path $stage 'secondary-user.sid'),$sid)
            foreach($path in $stage,(Join-Path $stage 'ExplorerLogonProbe.exe')){
                & icacls.exe $path /grant "*${sid}:(RX)" /Q | Out-Null
                if($LASTEXITCODE){throw 'Could not give the disposable account access to its probe'}
            }
            $binary=Join-Path $stage 'MexasafeExplorerServiceFixture.exe'
            $releaseModule=Join-Path $stage 'ReleasePayload.psm1'
            if(Test-Path -LiteralPath $releaseModule){
                $previousExecutionPolicy=Get-ExecutionPolicy -Scope Process
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned -Force
                Import-Module $releaseModule -Force
                $published=New-InstallDirectory (Join-Path $stage 'namespace') (Get-PublishedReleaseDacl)
                Copy-InstallPayload $stage $published @('MexasafeExplorer.dll') -Published
                Set-MexasafeExplorerRegistration $published
                $machineNamespace=$true
                Set-MexasafeExplorerRegistration $published
                $state.MachineNamespaceWrongOwnerDenied=$false
                try{
                    Set-MexasafeExplorerRegistration (Join-Path $stage 'unrelated') -Remove
                }catch{
                    if($_.Exception.Message -notlike '*belongs to a different registration*'){throw}
                    $state.MachineNamespaceWrongOwnerDenied=$true
                }
                if(!$state.MachineNamespaceWrongOwnerDenied){throw 'Namespace removal accepted the wrong image path'}
            }
            if(Test-Path -LiteralPath (Join-Path $stage 'enable-handoff-picker')){
                $machine=[Microsoft.Win32.RegistryKey]::OpenBaseKey(
                    [Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
                $existing=$machine.OpenSubKey($discoveryPath)
                if($existing){$existing.Dispose();throw 'Mexasafe discovery is already configured'}
                $security=[Security.AccessControl.RegistrySecurity]::new()
                $security.SetSecurityDescriptorSddlForm('O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)(A;;KR;;;AC)')
                $key=$machine.CreateSubKey($discoveryPath,[Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
                    [Microsoft.Win32.RegistryOptions]::None,$security)
                $discoveryCreated=$true
                try{
                    $pathBytes=[Text.Encoding]::UTF8.GetBytes($binary)
                    # The disposable SCM fixture runs as LocalSystem.
                    $record=[byte[]](@(0x4d,0x58,0x49,0x4e,0x53,0x54,0,1)+
                        [BitConverter]::GetBytes([uint32]$pathBytes.Length)+$pathBytes+[Text.Encoding]::UTF8.GetBytes('S-1-5-18'))
                    $sha=[Security.Cryptography.SHA256]::Create()
                    try{
                        $file=[IO.File]::OpenRead($binary)
                        try{$digest=$sha.ComputeHash($file)}finally{$file.Dispose()}
                    }finally{$sha.Dispose()}
                    $key.SetValue('BrokerIdentity',$record,[Microsoft.Win32.RegistryValueKind]::Binary)
                    $key.SetValue('ReleaseServiceDigest',$digest,[Microsoft.Win32.RegistryValueKind]::Binary)
                    $key.Flush()
                }finally{$key.Dispose()}
            }
            $args='"{0}" --exact host::explorer_fixture::explorer_software_key_service_fixture --ignored --nocapture' -f $binary
            $null=New-Service -Name Mexasafe -BinaryPathName $args -StartupType Manual
            $created=$true
            Start-Service Mexasafe -ErrorAction Stop
            $state.ServiceStarted=(Get-Service Mexasafe).Status -eq 'Running'
            if(!$state.ServiceStarted){throw 'Fixture did not enter the SCM Running state'}
            $runner=Join-Path $stage 'Test-ExplorerSoftwareKeyConsoleGuest.ps1'
            $ps=Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $action=New-ScheduledTaskAction -Execute $ps -Argument ('-NoProfile -STA -ExecutionPolicy RemoteSigned -WindowStyle Hidden -File "{0}" -Stage "{1}"' -f $runner,$stage)
            $actor=[Security.Principal.WindowsIdentity]::GetCurrent().Name
            $principal=New-ScheduledTaskPrincipal -UserId $actor -LogonType Interactive -RunLevel Limited
            $null=Register-ScheduledTask -TaskName $task -Action $action -Principal $principal
            $taskCreated=$true
            Start-ScheduledTask -TaskName $task
            $report=Join-Path $stage 'signal\registered-result.json'
            $until=(Get-Date).AddSeconds(130)
            while((Get-Date) -lt $until -and !(Test-Path -LiteralPath $report)){Start-Sleep -Milliseconds 250}
            if(!(Test-Path -LiteralPath $report)){throw ('No console test result. Task result '+(Get-ScheduledTaskInfo $task).LastTaskResult)}
            $state.Console=Get-Content -LiteralPath $report -Raw|ConvertFrom-Json
            $state.Passed=$state.Console.Passed -and $state.Console.OtherProcessDenied -and $state.Console.CrossLogonWorkspaceDenied
        } catch{
            $state.Error=$_.Exception.Message
            if($created){$state.ServiceExit=(Get-CimInstance Win32_Service -Filter "Name='Mexasafe'").ExitCode}
        } finally {
            $childReport=Join-Path $stage 'explorer-fixture-child'
            if(Test-Path -LiteralPath $childReport){$state.ChildEndpoint=[IO.File]::ReadAllText($childReport)}
            $trace=Join-Path $stage 'explorer-fixture-child-trace'
            if(Test-Path -LiteralPath $trace){$state.ChildTrace=[IO.File]::ReadAllText($trace)}
            $trace=Join-Path $stage 'explorer-fixture-root-trace'
            if(Test-Path -LiteralPath $trace){$state.RootTrace=[IO.File]::ReadAllText($trace)}
            $editError=Join-Path $stage 'explorer-fixture-edit-error'
            if(Test-Path -LiteralPath $editError){$state.EditError=[IO.File]::ReadAllText($editError)}
            if($taskCreated){
                $taskDeadline=(Get-Date).AddSeconds(5)
                while((Get-ScheduledTask -TaskName $task).State -eq 'Running' -and (Get-Date) -lt $taskDeadline){
                    Start-Sleep -Milliseconds 150
                }
                if((Get-ScheduledTask -TaskName $task).State -eq 'Running'){
                    Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
                }
                Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
                $state.TaskRemoved=!(Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)
            }
            if($created){
                Stop-Service Mexasafe -ErrorAction SilentlyContinue
                $null=& sc.exe delete Mexasafe
                $state.ServiceRemoved=$LASTEXITCODE -eq 0
            }
            if($machineNamespace){
                Set-MexasafeExplorerRegistration $published -Remove
                Set-MexasafeExplorerRegistration $published -Remove
                $clsid='{B3388149-0DA0-4680-BA45-FD97E6E14977}'
                $state.MachineNamespaceRemoved=!(Test-Path -LiteralPath "HKLM:\SOFTWARE\Classes\CLSID\$clsid") -and
                    !(Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\$clsid")
                $state.Passed=$state.Passed -and $state.MachineNamespaceRemoved
            }
            if($null -ne $previousExecutionPolicy){
                Set-ExecutionPolicy -Scope Process -ExecutionPolicy $previousExecutionPolicy -Force
            }
            if(Test-Path -LiteralPath $errorFile){$state.ServiceError=[IO.File]::ReadAllText($errorFile)}
            if($secondary){
                if(Test-Path -LiteralPath $secondaryCredential){Remove-Item -LiteralPath $secondaryCredential -ErrorAction SilentlyContinue}
                Remove-LocalUser -SID $secondary.SID -ErrorAction SilentlyContinue
                $state.SecondaryAccountRemoved=!(Get-LocalUser -SID $secondary.SID -ErrorAction SilentlyContinue) -and !(Test-Path -LiteralPath $secondaryCredential)
                $state.Passed=$state.Passed -and $state.SecondaryAccountRemoved
            }
            if($machine){
                try{
                    if($discoveryCreated){
                        $machine.DeleteSubKey($discoveryPath)
                        $state.DiscoveryRemoved=!(Test-Path 'HKLM:\SOFTWARE\Mexasafe')
                        $state.Passed=$state.Passed -and $state.DiscoveryRemoved
                    }
                }finally{$machine.Dispose()}
            }
            $state.Passed=$state.Passed -and $state.ServiceRemoved -and $state.TaskRemoved -and $state.Console.RegistrationRemoved
            $state.DeliveryDiagnostics=@(Get-WinEvent -FilterHashtable @{LogName='Application';Id=4205;StartTime=$startedAt} -ErrorAction SilentlyContinue |
                Where-Object ProviderName -eq 'MexasafeApplications' |
                Select-Object -First 6 | ForEach-Object {$_.Properties[2].Value})
        }
        [pscustomobject]$state
    }
    foreach($phase in 'locked','unlocked'){
        $snapshot=Join-Path $stage "signal\$phase-window.png"
        if(Invoke-Command -Session $s -ArgumentList $snapshot -ScriptBlock {param($file) Test-Path -LiteralPath $file}){
            Copy-Item -FromSession $s -LiteralPath $snapshot -Destination (Join-Path $reportDir "$phase.png")
        }
    }
} catch{
    @{Passed=$false;Error=$_.Exception.Message}|ConvertTo-Json|Set-Content -LiteralPath $out
    throw
} finally {
    if($s){
        if($stage){
            try {
                $stageCleanup=[string](Invoke-Command -Session $s -ArgumentList $stage -ScriptBlock {
                    param($stage)
                    $path=[IO.Path]::GetFullPath($stage)
                    if((Split-Path -Parent $path) -ine $env:ProgramFiles -or
                        (Split-Path -Leaf $path) -notmatch '^MexasafeExplorerBroker-[0-9a-f]{32}$' -or
                        (Get-Service Mexasafe -ErrorAction SilentlyContinue) -or
                        (Get-ScheduledTask -TaskName ('Mexasafe '+[IO.Path]::GetFileName($path)) -ErrorAction SilentlyContinue)){
                        return 'Incomplete'
                    }
                    $signal=Join-Path $path 'signal'
                    $namespace=Join-Path $path 'namespace'
                    $subdirs=@($signal)
                    if(Test-Path -LiteralPath $namespace){$subdirs+=$namespace}
                    foreach($dir in @($path)+$subdirs){
                        $info=Get-Item -LiteralPath $dir -Force
                        if(!$info.PSIsContainer -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)){
                            return 'Incomplete'
                        }
                    }
                    foreach($dir in $subdirs+@($path)){
                        Get-ChildItem -LiteralPath $dir -File -Force | Where-Object {
                            !($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
                        } | ForEach-Object {Remove-Item -LiteralPath $_.FullName -ErrorAction SilentlyContinue}
                        if(!(Get-ChildItem -LiteralPath $dir -Force)){[IO.Directory]::Delete($dir)}
                    }
                    if(!(Test-Path -LiteralPath $path)){return 'Removed'}
                    $remaining=@(Get-ChildItem -LiteralPath $path -Force)
                    $deleteOnRestart=@($path)
                    if($remaining.Count -eq 1 -and $remaining[0].FullName -ceq $namespace -and $remaining[0].PSIsContainer){
                        $remaining=@(Get-ChildItem -LiteralPath $namespace -Force)
                        $deleteOnRestart=@($namespace,$path)
                    }
                    if($remaining.Count -ne 1 -or $remaining[0].Name -cne 'MexasafeExplorer.dll' -or
                        $remaining[0].PSIsContainer -or ($remaining[0].Attributes -band [IO.FileAttributes]::ReparsePoint)){
                        return 'Incomplete'
                    }
                    # Explorer can keep the DLL mapped after closing the fixture window.
                    Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
public static class ExplorerFixtureCleanup {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(string path, string destination, int flags);
    public static int DeleteOnRestart(string path) {
        const int delayUntilReboot = 4;
        return MoveFileEx(path, null, delayUntilReboot) ? 0 : Marshal.GetLastWin32Error();
    }
}
'@
                    foreach($item in @($remaining[0].FullName)+$deleteOnRestart){
                        $errorCode=[ExplorerFixtureCleanup]::DeleteOnRestart($item)
                        if($errorCode){
                            throw [ComponentModel.Win32Exception]::new($errorCode)
                        }
                    }
                    'RestartPending'
                })
            } catch {
                $stageCleanupError=$_.Exception.Message
            }
        }
        Remove-PSSession $s
    }
}
$result | Add-Member -NotePropertyName StageCleanup -NotePropertyValue $stageCleanup
$result | Add-Member -NotePropertyName StageCleanupError -NotePropertyValue $stageCleanupError
$result.Passed=$result.Passed -and ($stageCleanup -in 'Removed','RestartPending')
$result|Select-Object Passed,ServiceStarted,ServiceRemoved,TaskRemoved,SecondaryAccountRemoved,DiscoveryRemoved,MachineNamespaceWrongOwnerDenied,MachineNamespaceRemoved,StageCleanup,StageCleanupError,Error,ServiceExit,ServiceError,EditError,DeliveryDiagnostics,ChildEndpoint,ChildTrace,RootTrace,Console|ConvertTo-Json -Depth 7|Set-Content -LiteralPath $out
Write-Output $out
if(!$result.Passed){throw "Explorer VM test failed. See $out"}
