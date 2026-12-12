param([Parameter(Mandatory)][string]$Stage)
$ErrorActionPreference='Stop'
$Stage=[IO.Path]::GetFullPath($Stage)
if($Stage -ine $PSScriptRoot -or (Split-Path -Parent $Stage) -ine $env:ProgramFiles -or
    (Split-Path -Leaf $Stage) -notmatch '^MexasafeExplorerBroker-[0-9a-f]{32}$' -or
    !(Test-Path -LiteralPath (Join-Path $Stage 'enable-explorer-fixture'))){
    throw 'Use Test-ExplorerSoftwareKeyVm.ps1 to stage this console fixture in a disposable VM.'
}
$guid='{B3388149-0DA0-4680-BA45-FD97E6E14977}'
$computer='{20D04FE0-3AEA-1069-A2D8-08002B30309D}'
$class="HKCU:\Software\Classes\CLSID\$guid"
$namespace="HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\$guid"
$machineNamespace=Test-Path -LiteralPath (Join-Path $Stage 'namespace\MexasafeExplorer.dll')
$dll=Join-Path $Stage $(if($machineNamespace){'namespace\MexasafeExplorer.dll'}else{'MexasafeExplorer.dll'})
$reportDir=Join-Path $Stage 'signal'
$marker=Join-Path $reportDir 'disconnect-explorer-fixture'
$result=[ordered]@{Passed=$false; Checkpoint='start'}
$window=$null
$secondaryWitness=$null
$dualApproval=Test-Path -LiteralPath (Join-Path $Stage 'secondary-user.sid')
$testHelper=Test-Path -LiteralPath (Join-Path $Stage 'enable-handoff-helper')
$helperCrash=Test-Path -LiteralPath (Join-Path $Stage 'helper-crash-before-replace')
$testPicker=Test-Path -LiteralPath (Join-Path $Stage 'enable-handoff-picker')
$mainPicker=Test-Path -LiteralPath (Join-Path $Stage 'enable-main-window-picker')
$secondaryPidFile=Join-Path $reportDir 'secondary.pid'
$secondaryDisconnect=Join-Path $reportDir 'disconnect-secondary'
$rootFile='readme.txt'
$childFile='notes.bin'
$madeClass=$false
$madeNamespace=$false
$editFixtures=Test-Path -LiteralPath (Join-Path $Stage 'enable-explorer-edits')
$childFirst=Test-Path -LiteralPath (Join-Path $Stage 'explorer-edit-child-first')
try {
    if((Test-Path -LiteralPath $class) -or (Test-Path -LiteralPath $namespace)){
        throw 'The disposable Explorer fixture requires an unregistered namespace'
    }
    if($machineNamespace){
        $label='Mexasafe'
        $server="HKLM:\SOFTWARE\Classes\CLSID\$guid\InProcServer32"
        $entry="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\$guid"
        $result.MachineNamespaceSeen=(Get-Item -LiteralPath $server).GetValue('') -ceq $dll -and
            (Test-Path -LiteralPath $entry)
        if(!$result.MachineNamespaceSeen){throw 'Explorer did not have the expected machine registration'}
    }else{
        $label='Mexasafe VM Fixture'
        $null=New-Item -Path $class -Force -Value $label
        $madeClass=$true
        $server="$class\InProcServer32"
        $null=New-Item -Path $server -Value $dll
        $null=New-ItemProperty -Path $server -Name ThreadingModel -Value Apartment
        $folder="$class\ShellFolder"
        $null=New-Item -Path $folder
        $null=New-ItemProperty -Path $folder -Name Attributes -PropertyType DWord -Value 0xa8000000
        $null=New-Item -Path $namespace -Force -Value $label
        $madeNamespace=$true
    }
    $result.Checkpoint='registered'
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class ExplorerFixtureWindow {
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr hwnd);
    [StructLayout(LayoutKind.Sequential)] public struct RECT {public int Left, Top, Right, Bottom;}
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr hwnd, out RECT rect);
    private delegate bool EnumCallback(IntPtr window, IntPtr context);
    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumCallback callback, IntPtr context);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr window, StringBuilder title, int length);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetClassName(IntPtr window, StringBuilder name, int length);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr window, uint message, UIntPtr value, IntPtr data);
    [DllImport("user32.dll")] private static extern IntPtr GetMenu(IntPtr window);
    [DllImport("user32.dll")] private static extern IntPtr GetSubMenu(IntPtr menu, int index);
    [DllImport("user32.dll")] private static extern uint GetMenuState(IntPtr menu, uint id, uint flags);
    [DllImport("user32.dll")] private static extern IntPtr GetDlgItem(IntPtr window, int id);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr SendMessageTimeout(
        IntPtr window, uint message, UIntPtr size, StringBuilder text, uint flags, uint timeout, out UIntPtr result);
    public static bool HandoffEnabled(IntPtr window) {
        IntPtr menu = GetSubMenu(GetMenu(window), 0);
        return menu != IntPtr.Zero && (GetMenuState(menu, 144, 0) & 3) == 0;
    }
    public static string ControlText(IntPtr window, int id) {
        IntPtr control = GetDlgItem(window, id);
        if (control == IntPtr.Zero) return "";
        StringBuilder text = new StringBuilder(1024);
        UIntPtr result;
        SendMessageTimeout(control, 13, (UIntPtr)text.Capacity, text, 2, 250, out result);
        return text.ToString();
    }
    public static IntPtr FindWindowForProcess(uint process, IntPtr previous, string windowClass) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((window, context) => {
            uint candidate;
            GetWindowThreadProcessId(window, out candidate);
            if (candidate != process || window == previous) return true;
            StringBuilder title = new StringBuilder(40);
            GetWindowText(window, title, title.Capacity);
            if (title.ToString() != "Mexasafe") return true;
            StringBuilder type = new StringBuilder(40);
            GetClassName(window, type, type.Capacity);
            if (type.ToString() != windowClass) return true;
            found = window;
            return false;
        }, IntPtr.Zero);
        return found;
    }
}
"@
    function Submit-HelperThroughPicker {
        $receiptPath=Join-Path $Stage 'picker.source'
        if(!$mainPicker){
            $until=(Get-Date).AddSeconds(5)
            while((Get-Date) -lt $until -and !(Test-Path -LiteralPath $receiptPath)){Start-Sleep -Milliseconds 100}
            if(!(Test-Path -LiteralPath $receiptPath)){throw 'The broker did not publish the picker source receipt'}
        }
        $picker=$null
        $stdout=$null
        $stderr=$null
        try {
            $start=[Diagnostics.ProcessStartInfo]::new()
            $start.FileName=Join-Path $Stage 'DesktopPickerFixture.exe'
            $testName=if($mainPicker){'window::live_workspace_handoff_main_window_fixture'}else{'dialogs::live_workspace_handoff_picker_fixture'}
            $start.Arguments="--exact $testName --ignored --nocapture"
            $start.UseShellExecute=$false
            $start.CreateNoWindow=$true
            $start.RedirectStandardOutput=$true
            $start.RedirectStandardError=$true
            if(!$mainPicker){$start.EnvironmentVariables['MEXASAFE_PICKER_FIXTURE_SOURCE']=$receiptPath}
            $picker=[Diagnostics.Process]::Start($start)
            $stdout=$picker.StandardOutput.ReadToEndAsync()
            $stderr=$picker.StandardError.ReadToEndAsync()
            $previous=[IntPtr]::Zero
            $clickButton=1126
            $clickRadio=1134
            $main=[IntPtr]::Zero
            if($mainPicker){
                $sourceSave=Join-Path $Stage "$rootFile.committed"
                $until=(Get-Date).AddSeconds(18)
                do {
                    $main=[ExplorerFixtureWindow]::FindWindowForProcess($picker.Id,[IntPtr]::Zero,'MexasafeDesktop')
                    $saved=$main -ne [IntPtr]::Zero -and
                        [ExplorerFixtureWindow]::ControlText($main,108).Contains('Vault save confirmed') -and
                        (Test-Path -LiteralPath $sourceSave)
                    if($saved -or $picker.HasExited){break}
                    Start-Sleep -Milliseconds 150
                }while((Get-Date) -lt $until)
                if(!$saved){
                    $result.MainWindowSourceStatus=[ExplorerFixtureWindow]::ControlText($main,108)
                    throw 'The main window did not confirm a verified source save'
                }
                $result.MainWindowSourceSaveConfirmed=$true
                $result.InPlaceCommitted=$true
            }
            foreach($accept in $false,$true){
                if($mainPicker){
                    $until=(Get-Date).AddSeconds(8)
                    while((Get-Date) -lt $until -and ![ExplorerFixtureWindow]::HandoffEnabled($main)){Start-Sleep -Milliseconds 100}
                    if(![ExplorerFixtureWindow]::HandoffEnabled($main) -or
                        ![ExplorerFixtureWindow]::PostMessage($main,0x0111,[UIntPtr]::new([uint32]144),[IntPtr]::Zero)){
                        throw 'The monitored source did not enable the main-window handoff command'
                    }
                }
                $until=(Get-Date).AddSeconds(18)
                do{
                    $dialog=[ExplorerFixtureWindow]::FindWindowForProcess($picker.Id,$previous,'#32770')
                    if($dialog -ne [IntPtr]::Zero -or $picker.HasExited){break}
                    Start-Sleep -Milliseconds 150
                }while((Get-Date) -lt $until)
                if($dialog -eq [IntPtr]::Zero){throw 'The desktop picker did not open'}
                $button=2
                if($accept){
                    $button=1200
                    if(![ExplorerFixtureWindow]::PostMessage($dialog,$clickRadio,[UIntPtr]::new([uint32]1301),[IntPtr]::Zero)){throw 'Could not select editing in the picker'}
                }
                if(![ExplorerFixtureWindow]::PostMessage($dialog,$clickButton,[UIntPtr]::new([uint32]$button),[IntPtr]::Zero)){throw 'Could not close the picker'}
                $previous=$dialog
            }
            if($mainPicker){
                $until=(Get-Date).AddSeconds(16)
                while((Get-Date) -lt $until -and
                    ![ExplorerFixtureWindow]::ControlText($main,146).Contains('Vault save confirmed')){
                    Start-Sleep -Milliseconds 150
                }
                $result.MainWindowHelperSaveConfirmed=[ExplorerFixtureWindow]::ControlText($main,146).Contains('Vault save confirmed')
                if(!$result.MainWindowHelperSaveConfirmed){
                    $result.MainWindowHelperStatus=[ExplorerFixtureWindow]::ControlText($main,146)
                    throw 'The main window did not confirm the helper save'
                }
                if(![ExplorerFixtureWindow]::PostMessage($main,0x0010,[UIntPtr]::Zero,[IntPtr]::Zero)){throw 'Could not close the desktop fixture window'}
            }
            if(!$picker.WaitForExit(10000)){throw 'The desktop picker did not finish submitting its edit choice'}
            if($picker.ExitCode -ne 0 -or $stdout.Result -notmatch '(?m)^test result: ok\. 1 passed;'){
                throw ('The desktop picker test failed with exit code '+$picker.ExitCode)
            }
        } catch {
            $result.PickerError=$_.Exception.Message
            foreach($capture in $stdout,$stderr){
                if($capture -and $capture.Status -eq 'RanToCompletion'){
                    $result.PickerError+=[Environment]::NewLine+$capture.Result
                }
            }
            throw
        } finally {
            if($picker){
                if(!$picker.HasExited){$picker.Kill();$picker.WaitForExit()}
                $picker.Dispose()
            }
        }
    }
    $keys=New-Object -ComObject WScript.Shell
    function Find-VisibleItem($Window,$Name) {
        try {
            $items=$Window.Document.Folder.Items()
            for($i=0;$i -lt $items.Count;$i++){
                $item=$items.Item($i)
                if($item.Name -eq $Name){return $item}
            }
        } catch {}
        return $null
    }
    function Select-FixtureItem($Name) {
        $deadline=(Get-Date).AddSeconds(10)
        do{
            $item=Find-VisibleItem $window $Name
            if($item){break}
            Start-Sleep -Milliseconds 200
        }while((Get-Date) -lt $deadline)
        if(!$item){throw "The Explorer folder did not list $Name"}
        $handle=[IntPtr]::new([long]$window.HWND)
        if([ExplorerFixtureWindow]::GetForegroundWindow() -ne $handle){
            $null=[ExplorerFixtureWindow]::SetForegroundWindow($handle)
        }
        if([ExplorerFixtureWindow]::GetForegroundWindow() -ne $handle){
            throw 'The disposable Explorer window is not foreground'
        }
        $until=(Get-Date).AddSeconds(8)
        do {
            $item=Find-VisibleItem $window $Name
            if($item){$window.Document.SelectItem($item,29)}
            Start-Sleep -Milliseconds 450
            $selection=$window.Document.SelectedItems()
            if($selection.Count -eq 1 -and $selection.Item(0).Name -eq $Name){return $handle}
        }while((Get-Date) -lt $until)
        throw "The Explorer view did not select $Name" 
    }
    $shell=New-Object -ComObject Shell.Application
    $previous=@($shell.Windows() | ForEach-Object {[uint64]$_.HWND})
    $path="shell:::$computer\::$guid"
    Start-Process -FilePath (Join-Path $env:windir 'explorer.exe') -ArgumentList ('/n,'+$path)
    $deadline=(Get-Date).AddSeconds(25)
    while((Get-Date) -lt $deadline -and !$window){
        foreach($candidate in $shell.Windows()){
            if([uint64]$candidate.HWND -in $previous){continue}
            try {
                if($candidate.Document.Folder.Self.Name -eq $label -or
                    (Find-VisibleItem $candidate 'Schedules')){
                    $window=$candidate
                    break
                }
            }catch{}
        }
        if(!$window){Start-Sleep -Milliseconds 300}
    }
    if(!$window){throw 'No new window opened at the disposable Explorer root'}
    $result.Checkpoint='root'
    $deadline=(Get-Date).AddSeconds(15)
    while((Get-Date) -lt $deadline -and !(Find-VisibleItem $window 'Schedules')){Start-Sleep -Milliseconds 250}
    if(!(Find-VisibleItem $window 'Schedules')){
        $result.RootItems=@($window.Document.Folder.Items() | ForEach-Object {$_.Name})
        $result.RootTitle=$window.LocationName
    }
    function Open-Item($Name,$NextName) {
        $result.LastItemPath=(Find-VisibleItem $window $Name).Path
        $handle=Select-FixtureItem $Name
        if([ExplorerFixtureWindow]::GetForegroundWindow() -ne $handle){throw 'Explorer lost the foreground'}
        $start=Get-Date
        $keys.SendKeys('{ENTER}')
        $until=(Get-Date).AddSeconds(22)
        while((Get-Date) -lt $until){
            if($window.LocationName -eq $Name -and (Find-VisibleItem $window $NextName)){
                $result.NavigationSeconds=[Math]::Round(((Get-Date)-$start).TotalSeconds,2)
                return
            }
            Start-Sleep -Milliseconds 400
        }
        $result.AlternateWindows=@($shell.Windows() | ForEach-Object {$_.LocationName})
        $result.LastWindowTitle=$window.LocationName
        throw "Opening $Name did not show $NextName in the same Explorer window"
    }
    if(!(Find-VisibleItem $window $rootFile)){throw 'The authenticated root did not list the synthetic root document'}
    if($dualApproval -and (Find-VisibleItem $window 'survivor')){throw 'The first user saw the second user''s protected file'}
    $control=Join-Path $Stage 'explorer_namespace_test.exe'
    $controlOut=Join-Path $reportDir 'control.txt'
    $controlErr=Join-Path $reportDir 'control-error.txt'
    $process=Start-Process -FilePath $control -ArgumentList ('"{0}"' -f $dll) -Wait -PassThru -WindowStyle Hidden -RedirectStandardOutput $controlOut -RedirectStandardError $controlErr
    $result.OtherProcessDenied=$process.ExitCode -eq 0 -and (Get-Content -LiteralPath $controlOut -Raw).Contains('locked root')
    if(!$result.OtherProcessDenied){throw 'A non-Explorer control did not return the locked view'}
    function Edit-FixtureItem($Name){
        $handle=Select-FixtureItem $Name
        if([ExplorerFixtureWindow]::GetForegroundWindow() -ne $handle){throw 'Explorer lost the foreground before opening the file'}
        $result.LastEditLocation=$window.LocationName
        $result.LastEditItem=$Name
        $keys.SendKeys('{ENTER}')
        $proof=Join-Path $Stage "$Name.committed"
        $until=(Get-Date).AddSeconds(18)
        while((Get-Date) -lt $until -and !(Test-Path -LiteralPath $proof)){
            $errorPath=Join-Path $Stage 'explorer-fixture-edit-error'
            if(Test-Path -LiteralPath $errorPath){throw (Get-Content -LiteralPath $errorPath -Raw)}
            Start-Sleep -Milliseconds 250
        }
        if(!(Test-Path -LiteralPath $proof)){throw "No verified broker save for $Name"}
    }
    if($editFixtures -and !$childFirst){Edit-FixtureItem $rootFile;$result.InPlaceCommitted=$true}
    $watchedItem=$childFile
    try{
        Open-Item 'Schedules' $childFile
        $result.Checkpoint='child'
    } catch {
        $result.ChildError=$_.Exception.Message
        $watchedItem=$rootFile
        if(!(Find-VisibleItem $window $watchedItem)){throw}
    }
    if($editFixtures){
        if($result.ChildError){throw $result.ChildError}
        Edit-FixtureItem $childFile
        $result.ReplacementCommitted=$true
        if($childFirst){
            $window.GoBack()
            if(!$mainPicker){
                Edit-FixtureItem $rootFile
                $result.InPlaceCommitted=$true
            }
            $watchedItem=$rootFile
        }
        $firstFile=if($childFirst){$childFile}else{$rootFile}
        $secondFile=if($childFirst){$rootFile}else{$childFile}
        $knownPaths=(Join-Path $Stage "mount-a\$firstFile"),(Join-Path $Stage "mount-b\$secondFile")
        if($testHelper){
            if($testPicker){
                Submit-HelperThroughPicker
                $result.PickerSubmitted=$true
            }else{
                [IO.File]::WriteAllText((Join-Path $reportDir 'start-helper'),'start')
            }
            $helperOutcome=if($helperCrash){'helper.crash-verified'}else{'helper.committed'}
            $helperSave=Join-Path $Stage $helperOutcome
            $until=(Get-Date).AddSeconds(12)
            while((Get-Date) -lt $until -and !(Test-Path -LiteralPath $helperSave)){
                $failure=Join-Path $Stage 'explorer-fixture-error'
                if(Test-Path -LiteralPath $failure){throw [IO.File]::ReadAllText($failure)}
                Start-Sleep -Milliseconds 150
            }
            if(!(Test-Path -LiteralPath $helperSave)){throw "The helper did not produce $helperOutcome"}
            $helperPath=Join-Path $Stage "mount-c\$rootFile"
            if($helperCrash){
                $result.HelperCrashPreservedRevision=$true
                foreach($path in $helperPath,"$helperPath.fixture-draft"){
                    try{
                        $opened=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]'ReadWrite,Delete')
                        $opened.Dispose()
                        throw 'The crashed helper still had an accessible workspace path'
                    }catch [UnauthorizedAccessException],[IO.FileNotFoundException],[IO.DirectoryNotFoundException]{}
                }
                $result.HelperCrashPathsDenied=$true
            }else{
                $result.HelperCommitted=$true
            }
        }
        if($machineNamespace -and !(Find-VisibleItem $window $watchedItem)){
            $window.Refresh()
            $result.RefreshedAfterWorkspaceSave=$true
        }
        foreach($knownPath in $knownPaths){
            $denied=$false
            try{
                $unauthorized=[IO.File]::Open($knownPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]'ReadWrite,Delete')
                $unauthorized.Dispose()
            }catch [UnauthorizedAccessException]{$denied=$true}
            if(!$denied){throw 'An unapproved process opened a protected path directly'}
        }
        $result.DirectWorkspaceDenied=$true
        if($testHelper -and !$helperCrash){
            try {
                $unauthorized=[IO.File]::Open($helperPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]'ReadWrite,Delete')
                $unauthorized.Dispose()
                throw 'The console process opened the helper mount directly'
            } catch [UnauthorizedAccessException] {
                $result.HelperDirectReadDenied=$true
            }
        }
        $secondaryCredential=Join-Path $reportDir 'cross-logon.credential.xml'
        if(Test-Path -LiteralPath $secondaryCredential){
            $probe=Join-Path $Stage 'ExplorerLogonProbe.exe'
            $first=(& $probe)|ConvertFrom-Json
            if($LASTEXITCODE -ne 0 -or !$first){throw 'The active console token probe failed'}
            $creds=Import-Clixml -LiteralPath $secondaryCredential
            $start=[Diagnostics.ProcessStartInfo]::new()
            $start.FileName=$probe
            $start.Arguments=('"{0}" "{1}"' -f $knownPaths[0],$knownPaths[1])
            $start.WorkingDirectory=$env:windir
            $start.UseShellExecute=$false
            $start.CreateNoWindow=$true
            $start.RedirectStandardOutput=$true
            $start.Domain=$env:computername
            $start.UserName=$creds.UserName.Split('\')[-1]
            $start.Password=$creds.Password
            $secondaryProcess=$null
            try{
                $secondaryProcess=[Diagnostics.Process]::Start($start)
                if(!$secondaryProcess -or !$secondaryProcess.WaitForExit(10000) -or $secondaryProcess.ExitCode -ne 0){throw 'The independent Windows logon probe failed'}
                $second=$secondaryProcess.StandardOutput.ReadToEnd()|ConvertFrom-Json
                $result.DistinctWindowsLogon=$second.User -ne $first.User -and $second.AuthenticationId -ne $first.AuthenticationId -and $second.Interactive -and $second.Unelevated -and $second.Session -eq $first.Session
                $result.CrossLogonOpenCodes=@($second.FirstOpen,$second.SecondOpen)
                $result.CrossLogonWorkspaceDenied=$result.DistinctWindowsLogon -and $second.FirstOpen -eq 5 -and $second.SecondOpen -eq 5
                if(!$result.CrossLogonWorkspaceDenied){throw 'The independent Windows logon did not deny both protected opens'}
                if($dualApproval){
                    $start.Arguments='--hold'
                    $secondaryWitness=[Diagnostics.Process]::Start($start)
                    $line=$secondaryWitness.StandardOutput.ReadLineAsync()
                    if(!$line.Wait(5000) -or !$line.Result){throw 'The secondary logon token witness failed'}
                    $holder=$line.Result|ConvertFrom-Json
                    if($holder.User -ne $second.User -or $holder.AuthenticationId -eq $first.AuthenticationId -or
                        !$holder.Interactive -or !$holder.Unelevated -or $holder.Session -ne $first.Session){
                        throw 'The token witness was not in the expected independent Windows logon'
                    }
                    [IO.File]::WriteAllText("$secondaryPidFile.pending",$secondaryWitness.Id.ToString())
                    [IO.File]::Move("$secondaryPidFile.pending",$secondaryPidFile)
                    $readyPath=Join-Path $Stage 'secondary-ready'
                    $until=(Get-Date).AddSeconds(12)
                    while((Get-Date) -lt $until -and !(Test-Path -LiteralPath $readyPath)){Start-Sleep -Milliseconds 100}
                    $result.SecondaryOpenedBeforeRevocation=Test-Path -LiteralPath $readyPath
                    if(!$result.SecondaryOpenedBeforeRevocation){throw 'The second user did not open an approved edit session'}
                }
            }finally{
                if($secondaryProcess){
                    if(!$secondaryProcess.HasExited){$secondaryProcess.Kill();$secondaryProcess.WaitForExit()}
                    $secondaryProcess.Dispose()
                }
                $creds.Password.Dispose()
            }
        }
    }
    function Save-FixtureWindow($viewHandle,$name){
        if([ExplorerFixtureWindow]::GetForegroundWindow() -ne $viewHandle){return}
        Add-Type -AssemblyName System.Drawing
        $rect=[ExplorerFixtureWindow+RECT]::new()
        if([ExplorerFixtureWindow]::GetWindowRect($viewHandle,[ref]$rect)){
            $bitmap=[Drawing.Bitmap]::new(($rect.Right-$rect.Left),($rect.Bottom-$rect.Top))
            $graphics=[Drawing.Graphics]::FromImage($bitmap)
            try{
                $graphics.CopyFromScreen($rect.Left,$rect.Top,0,0,$bitmap.Size)
                $bitmap.Save((Join-Path $reportDir $name),[Drawing.Imaging.ImageFormat]::Png)
            }finally{$graphics.Dispose();$bitmap.Dispose()}
        }
    }
    $result.BeforeLockLocation=$window.LocationName
    $contentsDeadline=(Get-Date).AddSeconds(4)
    while((Get-Date) -lt $contentsDeadline -and !(Find-VisibleItem $window $watchedItem)){
        Start-Sleep -Milliseconds 150
    }
    $result.VisibleBeforeLock=[bool](Find-VisibleItem $window $watchedItem)
    if(!$result.VisibleBeforeLock){
        $result.ItemsBeforeLock=@($window.Document.Folder.Items() | ForEach-Object {$_.Name})
        throw 'The protected document was not listed before disconnect'
    }
    $viewHandle=[IntPtr]::new([long]$window.HWND)
    Start-Sleep -Seconds 2
    Save-FixtureWindow $viewHandle 'unlocked-window.png'
    if($testHelper -and !$helperCrash){
        [IO.File]::WriteAllText((Join-Path $reportDir 'revoke-helper-source'),'revoke')
        $helperExit=Join-Path $Stage 'helper.job-empty'
        $until=(Get-Date).AddSeconds(4)
        while((Get-Date) -lt $until -and !(Test-Path -LiteralPath $helperExit)){Start-Sleep -Milliseconds 100}
        $result.HelperJobEmpty=Test-Path -LiteralPath $helperExit
        $result.HelperSourceRevoked=Test-Path -LiteralPath (Join-Path $Stage 'helper.source-revoked')
        $result.HelperClosedBeforeKeyRemoval=$result.HelperJobEmpty -and $result.HelperSourceRevoked -and
            !(Test-Path -LiteralPath (Join-Path $Stage 'explorer-fixture-locked'))
        if(!$result.HelperClosedBeforeKeyRemoval){throw 'Revoking the source did not close the helper before key removal'}
    }
    $null=New-Item -ItemType File -Path $marker
    $until=(Get-Date).AddSeconds(12)
    while((Get-Date) -lt $until -and (Find-VisibleItem $window $watchedItem)){Start-Sleep -Milliseconds 350}
    Start-Sleep -Seconds 4
    $result.AfterLockLocation=$window.LocationName
    $result.SelectionCleared=$window.Document.SelectedItems().Count -eq 0
    $result.RefreshedWithoutManualAction=!(Find-VisibleItem $window $watchedItem)
    $result.RootItemsAfterLock=@($window.Document.Folder.Items() | ForEach-Object {$_.Name})
    $result.Checkpoint='locked'
    $result.RootObservedLock=Test-Path -LiteralPath (Join-Path $Stage 'explorer-fixture-locked')
    $result.ChildObservedLock=Test-Path -LiteralPath ($marker+'.child-observed')
    $result.WatchedItem=$watchedItem
    $result.VisibleAfterLock=[bool](Find-VisibleItem $window $watchedItem)
    $result.ChildWindowStillPresent=[ExplorerFixtureWindow]::IsWindow($viewHandle)
    $result.ClearedOrClosed=$result.RootObservedLock -and
        !$result.VisibleAfterLock -and
        ($result.RefreshedWithoutManualAction -or !$result.ChildWindowStillPresent)
    $result.Passed=$result.ClearedOrClosed -and !$result.ChildError
    if($editFixtures){
        $result.BothJobsEmpty=(Test-Path -LiteralPath (Join-Path $Stage "$rootFile.job-empty")) -and (Test-Path -LiteralPath (Join-Path $Stage "$childFile.job-empty"))
        $result.Passed=$result.Passed -and $result.InPlaceCommitted -and $result.ReplacementCommitted -and $result.BothJobsEmpty -and $result.DirectWorkspaceDenied
    }
    if($helperCrash){
        $result.Passed=$result.Passed -and $result.HelperCrashPreservedRevision -and $result.HelperCrashPathsDenied
    }elseif($testHelper){
        $result.Passed=$result.Passed -and $result.HelperCommitted -and $result.HelperDirectReadDenied -and $result.HelperClosedBeforeKeyRemoval
    }
    if($dualApproval){
        $passedFirst=$result.Passed
        $result.Passed=$false
        $commit=Join-Path $Stage 'survivor.committed'
        $until=(Get-Date).AddSeconds(22)
        while((Get-Date) -lt $until -and !(Test-Path -LiteralPath $commit)){Start-Sleep -Milliseconds 150}
        $result.SecondaryCommittedAfterRevocation=$result.RootObservedLock -and (Test-Path -LiteralPath $commit)
        if(!$result.SecondaryCommittedAfterRevocation){throw 'The second user did not commit a verified save after the first user locked'}
        [IO.File]::WriteAllText($secondaryDisconnect,'disconnect')
        $emptyJob=Join-Path $Stage 'survivor.job-empty'
        $until=(Get-Date).AddSeconds(8)
        while((Get-Date) -lt $until -and !(Test-Path -LiteralPath $emptyJob)){Start-Sleep -Milliseconds 150}
        $result.SecondaryJobEmpty=Test-Path -LiteralPath $emptyJob
        $secondarySlot=if($testHelper -and !$helperCrash){'mount-d'}else{'mount-c'}
        $revokedPaths=$knownPaths + (Join-Path $Stage "$secondarySlot\survivor")
        if($testHelper){$revokedPaths+=$helperPath}
        foreach($path in $revokedPaths){
            try{
                $reopened=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]'ReadWrite,Delete')
                $reopened.Dispose()
                throw 'A protected path reopened for editing after revocation'
            }catch [UnauthorizedAccessException],[IO.FileNotFoundException],[IO.DirectoryNotFoundException]{}
        }
        $result.RevokedPathsDenied=$true
        $result.Passed=$passedFirst -and $result.SecondaryOpenedBeforeRevocation -and $result.SecondaryJobEmpty -and $result.RevokedPathsDenied
    }
    $trace=$marker+'.trace'
    if(Test-Path -LiteralPath $trace){$result.Trace=@(Get-Content -LiteralPath $trace | ForEach-Object {[string]$_})}
    Save-FixtureWindow $viewHandle 'locked-window.png'
} catch{
    $result.Passed=$false
    $result.Error=$_.Exception.Message
} finally{
    if($window){try{$window.Quit()}catch{}}
    if($secondaryWitness){
        if(!$secondaryWitness.HasExited){$secondaryWitness.Kill();$secondaryWitness.WaitForExit()}
        $secondaryWitness.Dispose()
    }
    foreach($signal in $marker,($marker+'.root-observed'),($marker+'.child-observed'),($marker+'.trace'),$secondaryPidFile,$secondaryDisconnect){
        if(Test-Path -LiteralPath $signal){Remove-Item -LiteralPath $signal}
    }
    if($madeNamespace){[Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($namespace.Substring(6),$false)}
    if($madeClass){[Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($class.Substring(6),$false)}
    $result.RegistrationRemoved=!(Test-Path -LiteralPath $class) -and !(Test-Path -LiteralPath $namespace)
    $report=Join-Path $reportDir 'registered-result.json'
    $result | ConvertTo-Json | Set-Content -LiteralPath "$report.pending"
    [IO.File]::Move("$report.pending",$report)
}
