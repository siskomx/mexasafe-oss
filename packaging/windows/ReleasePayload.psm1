# Shared contract for the first-party Windows release payload.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Confirm-MexasafeMaintenance {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Install', 'Repair', 'Uninstall')]
        [string] $Operation,

        [switch] $InterruptedRepair
    )

    if (-not [Environment]::UserInteractive) {
        throw 'The maintenance confirmation requires an interactive Windows desktop.'
    }
    $review = New-MexasafeMaintenanceDialog $Operation -InterruptedRepair:$InterruptedRepair
    try {
        return $review.Form.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK
    } finally {
        $review.Form.Dispose()
        $review.HeadingFont.Dispose()
        $review.BodyFont.Dispose()
    }
}

function New-MexasafeMaintenanceDialog {
    param([string] $Operation, [switch] $InterruptedRepair)

    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $review = switch ($Operation) {
        'Install' {
            @{
                Heading = 'Install Mexasafe'
                Body = 'Sets up the vault service for protected files, folders, and databases. Daily use works from a standard Windows account.'
                Verified = 'Publisher verified'
                Authority = 'Administrator approval required'
                Action = 'Install'
            }
        }
        'Repair' {
            @{
                Heading = 'Repair Mexasafe'
                Body = if ($InterruptedRepair) {
                    'A previous repair was interrupted. Resume it using the verified release. Your encrypted vault files will be kept.'
                } else {
                    'Repair replaces the installed program files and ends open protected sessions. Your encrypted vault files will be kept.'
                }
                Verified = 'Repair package verified'
                Authority = ''
                Action = 'Repair installation'
            }
        }
        'Uninstall' {
            @{
                Heading = 'Uninstall Mexasafe?'
                Body = "Removes the app and vault service. Open protected sessions will end.`nYour encrypted vault files will be kept."
                Verified = ''
                Authority = ''
                Action = 'Uninstall app'
            }
        }
    }

    $dialog = [System.Windows.Forms.Form]::new()
    $bodyFont = $null
    $headingFont = $null
    try {
        $dialog.Text = 'Mexasafe'
        $dialog.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
        $dialog.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
        $dialog.MaximizeBox = $false
        $dialog.MinimizeBox = $false
        $dialog.ShowIcon = $false
        $dialog.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Dpi
        $dialog.AutoScaleDimensions = [System.Drawing.SizeF]::new(96, 96)
        $dialog.ClientSize = [System.Drawing.Size]::new(604, 344)
        $highContrast = [System.Windows.Forms.SystemInformation]::HighContrast
        $dialog.BackColor = if ($highContrast) { [System.Drawing.SystemColors]::Window } else { [System.Drawing.Color]::White }
        $dialog.ForeColor = [System.Drawing.SystemColors]::WindowText

        $bodyFont = [System.Drawing.Font]::new('Segoe UI', 11)
        $headingFont = [System.Drawing.Font]::new('Segoe UI', 20, [System.Drawing.FontStyle]::Bold)
        $heading = [System.Windows.Forms.Label]::new()
        $heading.Text = $review.Heading
        $heading.Font = $headingFont
        if (-not $highContrast) { $heading.ForeColor = [System.Drawing.Color]::FromArgb(12, 30, 61) }
        $heading.SetBounds(26, 22, 552, 46)
        $dialog.Controls.Add($heading)

        $body = [System.Windows.Forms.Label]::new()
        $body.Text = $review.Body
        $body.Font = $bodyFont
        $body.SetBounds(26, 72, 552, 60)
        $dialog.Controls.Add($body)

        if ($review.Verified) {
            $verification = [System.Windows.Forms.Panel]::new()
            $verification.BorderStyle = [System.Windows.Forms.BorderStyle]::FixedSingle
            $verification.SetBounds(26, 134, 552, $(if ($review.Authority) { 96 } else { 65 }))
            $dialog.Controls.Add($verification)
            $verified = [System.Windows.Forms.Label]::new()
            $verified.Text = ([char]0x2713).ToString() + '   ' + $review.Verified
            $verified.Font = $bodyFont
            if (-not $highContrast) { $verified.ForeColor = [System.Drawing.Color]::FromArgb(1, 97, 86) }
            $verified.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
            $verified.SetBounds(14, 3, 520, $(if ($review.Authority) { 41 } else { 57 }))
            $verification.Controls.Add($verified)
            if ($review.Authority) {
                $authority = [System.Windows.Forms.Label]::new()
                $authority.Text = $review.Authority
                $authority.Font = $bodyFont
                $authority.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft
                $authority.SetBounds(34, 47, 500, 41)
                $verification.Controls.Add($authority)
            }
        }

        $cancel = [System.Windows.Forms.Button]::new()
        $cancel.Text = 'Cancel'
        $cancel.Font = $bodyFont
        if (-not $highContrast) {
            $cancel.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
            $cancel.FlatAppearance.BorderColor = [System.Drawing.Color]::FromArgb(151, 165, 183)
        }
        $cancel.SetBounds(26, 278, 124, 39)
        $cancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
        $dialog.Controls.Add($cancel)
        $dialog.CancelButton = $cancel

        $action = [System.Windows.Forms.Button]::new()
        $action.Text = $review.Action
        $action.Font = $bodyFont
        if (-not $highContrast) {
            $action.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
            $action.FlatAppearance.BorderSize = 0
            $action.BackColor = [System.Drawing.Color]::FromArgb(1, 97, 86)
            $action.ForeColor = [System.Drawing.Color]::White
        }
        $action.SetBounds(380, 278, 198, 39)
        $action.DialogResult = [System.Windows.Forms.DialogResult]::OK
        $dialog.Controls.Add($action)
        $dialog.AcceptButton = $cancel

        return [pscustomobject] @{ Form = $dialog; HeadingFont = $headingFont; BodyFont = $bodyFont }
    } catch {
        $dialog.Dispose()
        if ($null -ne $headingFont) { $headingFont.Dispose() }
        if ($null -ne $bodyFont) { $bodyFont.Dispose() }
        throw
    }
}

function Read-InstallPolicy {
    param([string] $Path, [string] $ExpectedHash)

    $file = Get-Item -LiteralPath $Path -Force
    if ($file -isnot [System.IO.FileInfo] -or
        ($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw 'The broker policy must be a regular file.'
    }
    $stream = [System.IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
    try {
        $length = $stream.Length
        if ($length -eq 0 -or $length -gt 262144) {
            throw 'The broker policy must be at most 256 KiB.'
        }
        $reader = [System.IO.BinaryReader]::new($stream)
        $record = $reader.ReadBytes([int] $length)
        if ($record.Length -ne $length) {
            throw 'The broker policy changed while it was being read.'
        }
    } finally {
        $stream.Dispose()
    }
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = [System.BitConverter]::ToString($sha256.ComputeHash($record)).Replace('-', '')
    } finally {
        $sha256.Dispose()
    }
    if ($digest -ine $ExpectedHash) {
        throw 'The broker policy does not match its approved SHA-256.'
    }
    return ,$record
}

function Get-ReleasePayloadNames {
    param([ValidateSet(1, 2, 3, 4, 5, 6)] [int] $Format = 3)

    $names = @(
        'vault-service.exe'
        'vault-approval.exe'
        'vault-cli.exe'
        'Write-BrokerPolicy.ps1'
        'Write-DiscoveryMetadata.ps1'
        'Register-AuditEventSource.ps1'
    )
    if ($Format -lt 3) {
        $names += 'vault-editor.exe'
    }
    if ($Format -ge 2) {
        $names += @('vault-desktop.exe', 'vault-sqlite-connector.exe')
    }
    if ($Format -eq 4) {
        $names += @(Get-WorkspaceDriverFileNames)
        $names += @('New-WorkspaceVolume.ps1', 'ReleasePayload.psm1')
    }
    if ($Format -ge 5) {
        $names += 'MexasafeExplorer.dll'
    }
    if ($Format -ge 6) {
        $names += 'vault-profile-runtime.exe'
    }
    $names
}

function Get-WorkspaceDriverFileNames {
    @('MexasafeWorkspace.inf', 'MexasafeWorkspace.sys', 'MexasafeWorkspace.cat')
}

function Set-MexasafeExplorerRegistration {
    param([string] $Directory, [switch] $Remove)

    $directoryPath = [IO.Path]::GetFullPath($Directory)
    $image = Join-Path $directoryPath 'MexasafeExplorer.dll'
    if (-not $Remove) {
        Assert-PublishedReleaseDirectory $directoryPath
        Assert-ReleaseArchitecture (Get-ReleasePayloadFile $directoryPath 'MexasafeExplorer.dll') (Get-NativeReleaseArchitecture)
    }

    $clsid = '{B3388149-0DA0-4680-BA45-FD97E6E14977}'
    $classPath = "SOFTWARE\Classes\CLSID\$clsid"
    $namespacePath = "SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace\$clsid"
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $newKeys = @()
    try {
        foreach ($path in @($classPath, $namespacePath)) {
            $key = $machine.OpenSubKey($path)
            if ($null -eq $key) { continue }
            try {
                if ($key.GetValue('MexasafeModule', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) -ine $image) {
                    throw 'The Explorer class ID already belongs to a different registration.'
                }
            } finally {
                $key.Dispose()
            }
        }
        if ($Remove) {
            $machine.DeleteSubKeyTree($namespacePath, $false)
            $machine.DeleteSubKeyTree($classPath, $false)
            return
        }
        foreach ($path in @($classPath, $namespacePath)) {
            $existing = $machine.OpenSubKey($path)
            if ($null -eq $existing) { $newKeys += $path } else { $existing.Dispose() }
            $key = $machine.CreateSubKey($path)
            try {
                $key.SetValue('MexasafeModule', $image, [Microsoft.Win32.RegistryValueKind]::String)
                $key.SetValue('', 'Mexasafe', [Microsoft.Win32.RegistryValueKind]::String)
                if ($path -ceq $classPath) {
                    $server = $key.CreateSubKey('InProcServer32')
                    try {
                        $server.SetValue('', $image, [Microsoft.Win32.RegistryValueKind]::String)
                        $server.SetValue('ThreadingModel', 'Apartment', [Microsoft.Win32.RegistryValueKind]::String)
                    } finally { $server.Dispose() }
                    $folder = $key.CreateSubKey('ShellFolder')
                    try {
                        $folder.SetValue('Attributes', 0xa8000000, [Microsoft.Win32.RegistryValueKind]::DWord)
                    } finally { $folder.Dispose() }
                }
                $key.Flush()
            } finally { $key.Dispose() }
        }
    } catch {
        foreach ($path in @($namespacePath, $classPath)) {
            if ($path -cin $newKeys) { $machine.DeleteSubKeyTree($path, $false) }
        }
        throw
    } finally {
        $machine.Dispose()
    }
}

function Get-WorkspaceSignTool {
    param([string] $Path)

    if (-not $Path) { throw 'Supply the Windows SDK SignTool path for driver verification.' }
    $tool = Get-Item -LiteralPath $Path -Force
    if ($tool -isnot [System.IO.FileInfo] -or $tool.Name -ine 'signtool.exe' -or
        ($tool.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw 'Supply a regular Windows SDK signtool.exe file.'
    }
    $tool
}

function Assert-WorkspaceDriverKernelTrust {
    param(
        [string] $Directory,
        [string] $Architecture,
        [System.IO.FileInfo] $SignTool,
        [hashtable] $ExpectedFiles
    )

    $paths = @{}
    $pins = [System.Collections.Generic.List[System.IO.FileStream]]::new()
    try {
        foreach ($name in Get-WorkspaceDriverFileNames) {
            $file = Get-ReleasePayloadFile $Directory $name
            $pin = [System.IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
            $pins.Add($pin)
            if ($null -ne $ExpectedFiles -and
                (Get-FileHash -InputStream $pin -Algorithm SHA256).Hash -cne $ExpectedFiles[$name]) {
                throw "The driver package changed before kernel trust verification ($architecture, $name)."
            }
            $paths[$name] = $file.FullName
        }
        $catalog = $paths['MexasafeWorkspace.cat']
        foreach ($name in @('MexasafeWorkspace.inf', 'MexasafeWorkspace.sys')) {
            & $SignTool.FullName verify /kp /c $catalog $paths[$name] | Out-Host
            if ($LASTEXITCODE -ne 0) {
                throw "Workspace driver failed kernel signing policy verification ($architecture, $name)."
            }
        }
    } finally {
        foreach ($pin in $pins) { $pin.Dispose() }
    }
}

function Assert-WorkspaceDriverPackage {
    param([string] $Directory, [string] $Architecture, [string] $Version, [switch] $VerifyCatalog)

    $inf = Get-ReleasePayloadFile $Directory 'MexasafeWorkspace.inf'
    $driver = Get-ReleasePayloadFile $Directory 'MexasafeWorkspace.sys'
    $catalog = Get-ReleasePayloadFile $Directory 'MexasafeWorkspace.cat'
    Assert-ReleaseArchitecture $driver $Architecture
    if ($inf.Length -gt 65536) { throw 'The workspace driver INF is too large.' }

    $section = ''
    $versions = @()
    $catalogs = @()
    foreach ($line in [System.IO.File]::ReadLines($inf.FullName)) {
        $directive = ($line -split ';', 2)[0].Trim()
        if ($directive -match '\A\[([^\]]+)\]\z') {
            $section = $Matches[1]
        } elseif ($section -ieq 'Version') {
            if ($directive -match '\ADriverVer\s*=\s*(.*)\z') {
                $versions += $Matches[1]
            } elseif ($directive -match '\ACatalogFile(?:\.[^=]*?)?\s*=\s*(.*)\z') {
                $catalogs += $directive
            }
        }
    }
    if ($versions.Count -ne 1 -or
        $versions[0] -notmatch ('\A[0-9]{2}/[0-9]{2}/[0-9]{4},\s*' + [regex]::Escape($Version) + '\.0\z') -or
        $catalogs.Count -ne 1 -or $catalogs[0] -notmatch '\ACatalogFile\s*=\s*MexasafeWorkspace\.cat\z') {
        throw 'The workspace INF must declare the release version and its single bundled catalog.'
    }
    if ($VerifyCatalog) {
        $signature = Get-AuthenticodeSignature -LiteralPath $catalog.FullName
        if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate) {
            throw 'The bundled workspace driver catalog must have a trusted Windows signature.'
        }
    }
}

function Assert-InstalledWorkspaceDriver {
    param([Microsoft.Win32.RegistryKey] $Driver, [string] $VerifiedPayload, [switch] $IdentityOnly)

    $system = [Environment]::SystemDirectory
    $windows = [System.IO.Path]::GetDirectoryName($system)
    $store = Join-Path $system 'DriverStore\FileRepository'
    $image = $Driver.GetValue('ImagePath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($image -isnot [string]) { throw 'The workspace minifilter image path is missing.' }
    if ($image.StartsWith('\SystemRoot\', [StringComparison]::OrdinalIgnoreCase)) {
        $image = Join-Path $windows $image.Substring('\SystemRoot\'.Length)
    } elseif ($image.StartsWith('%SystemRoot%\', [StringComparison]::OrdinalIgnoreCase)) {
        $image = Join-Path $windows $image.Substring('%SystemRoot%\'.Length)
    }
    $prefix = [regex]::Escape($store + '\')
    if ($image -notmatch ('\A' + $prefix + '[a-z0-9_]+\.inf_[a-z0-9_]+\\MexasafeWorkspace\.sys\z')) {
        throw 'The workspace minifilter image must be in the Windows Driver Store.'
    }
    $directory = Get-ReleasePayloadDirectory ([System.IO.Path]::GetDirectoryName($image))
    Assert-ProtectedReleaseDirectory (Get-Item -LiteralPath $directory -Force)
    $manifest = Read-ReleasePayloadManifest $VerifiedPayload
    foreach ($name in Get-WorkspaceDriverFileNames) {
        $file = Get-Item -LiteralPath (Join-Path $directory $name) -Force
        if ($file -isnot [System.IO.FileInfo] -or
            ($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -or
            (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -cne $manifest.Files[$name]) {
            throw "The registered workspace driver does not match the verified release: $name"
        }
    }

    if ($IdentityOnly) { return }
    if ($Driver.GetValue('Type') -ne 2 -or $Driver.GetValue('Start') -ne 3 -or
        $Driver.GetValue('Group') -ine 'FSFilter Virtualization' -or
        $Driver.GetValue('DependOnService') -notcontains 'FltMgr') {
        throw 'Unexpected workspace minifilter service registration.'
    }
    $inf = Join-Path $directory 'MexasafeWorkspace.inf'
    $altitude = @(Select-String -LiteralPath $inf -CaseSensitive -Pattern (
        '\AHKR,"Parameters\\Instances\\MexasafeWorkspace Instance","Altitude",0x00000000,"(13[0-9]{4}(?:\.[0-9]+)?)"\z'
    ))
    if ($altitude.Count -ne 1) { throw 'The signed workspace INF does not specify the expected altitude setting.' }
    $expectedAltitude = $altitude[0].Matches[0].Groups[1].Value
    $instances = $Driver.OpenSubKey('Parameters\Instances')
    if ($null -eq $instances) { throw 'The workspace minifilter instance registration is missing.' }
    try {
        $instanceName = 'MexasafeWorkspace Instance'
        if ($instances.GetValue('DefaultInstance') -cne $instanceName -or
            $instances.SubKeyCount -ne 1) {
            throw 'Unexpected workspace minifilter instance registration.'
        }
        $instance = $instances.OpenSubKey($instanceName)
        if ($null -eq $instance) { throw 'The default workspace minifilter instance is missing.' }
        try {
            if ($instance.GetValue('Flags') -ne 1 -or $instance.GetValue('Altitude') -cne $expectedAltitude) {
                throw 'The workspace minifilter must use a manual-only instance at its assigned altitude.'
            }
        } finally {
            $instance.Dispose()
        }
    } finally {
        $instances.Dispose()
    }
}

function Get-WorkspaceDriverBootTime {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    if ($null -eq $os -or $os.LastBootUpTime -isnot [datetime]) {
        throw 'Could not establish the current Windows boot time.'
    }
    $os.LastBootUpTime.ToUniversalTime().Ticks
}

function Assert-WorkspaceDriverRebootComplete {
    param([Microsoft.Win32.RegistryKey] $Key)

    $pendingBoot = $Key.GetValue('WorkspaceDriverReboot')
    if ($null -eq $pendingBoot) { return }
    if ($pendingBoot -isnot [long] -or $pendingBoot -le 0) {
        throw 'The protected workspace driver restart state is invalid.'
    }
    if ((Get-WorkspaceDriverBootTime) -le $pendingBoot) {
        throw 'Restart Windows before resuming workspace driver maintenance.'
    }
    $Key.DeleteValue('WorkspaceDriverReboot', $false)
    $Key.Flush()
}

function Install-WorkspaceDriverReplacement {
    param([Microsoft.Win32.RegistryKey] $Machine, [string] $InfPath)

    if (-not ('Mexasafe.Release.PrimitiveDriver' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace Mexasafe.Release {
    public static class PrimitiveDriver {
        private const uint ForceInf = 2;

        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport("newdev.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DiInstallDriverW(
            IntPtr parent,
            string infPath,
            uint flags,
            [MarshalAs(UnmanagedType.Bool)] out bool rebootRequired);

        public static int Install(string infPath, out bool rebootRequired) {
            return DiInstallDriverW(IntPtr.Zero, infPath, ForceInf, out rebootRequired)
                ? 0 : Marshal.GetLastWin32Error();
        }
    }
}
'@
    }
    $key = $Machine.OpenSubKey('SOFTWARE\Mexasafe', $true)
    if ($null -eq $key) { throw 'The protected Mexasafe installation key is missing.' }
    try {
        Assert-ProtectedRegistryKey $key (Get-DiscoveryRegistryDacl)
        Assert-WorkspaceDriverRebootComplete $key
        $boot = Get-WorkspaceDriverBootTime
        $reboot = $false
        $errorCode = [Mexasafe.Release.PrimitiveDriver]::Install($InfPath, [ref] $reboot)
        if ($reboot) {
            $key.SetValue('WorkspaceDriverReboot', $boot, [Microsoft.Win32.RegistryValueKind]::QWord)
            $key.Flush()
        }
        if ($errorCode -ne 0) {
            throw "Windows rejected the workspace driver replacement (error $errorCode)."
        }
        if ($reboot) {
            throw 'Restart Windows before resuming workspace driver maintenance.'
        }
    } finally {
        $key.Dispose()
    }
}

function Confirm-WorkspaceDriverRegistration {
    param([Microsoft.Win32.RegistryKey] $Machine, [string] $VerifiedPayload)

    $driver = $Machine.OpenSubKey('SYSTEM\CurrentControlSet\Services\MexasafeWorkspace')
    if ($null -eq $driver) { throw 'The workspace minifilter service is missing.' }
    try {
        Assert-InstalledWorkspaceDriver $driver $VerifiedPayload
    } finally {
        $driver.Dispose()
    }
}

function Register-WorkspaceDriver {
    param(
        [Microsoft.Win32.RegistryKey] $Machine,
        [string] $VerifiedPayload,
        [string] $ReplaceVerifiedPayload,
        [switch] $Repair
    )

    $platform = $Machine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion')
    if ($null -eq $platform) { throw 'Could not identify the Windows installation.' }
    try {
        if ($platform.GetValue('InstallationType') -cne 'Client' -or [int] $platform.GetValue('CurrentBuildNumber') -lt 26100) {
            throw 'The workspace driver requires Windows 11 build 26100 or newer.'
        }
    } finally {
        $platform.Dispose()
    }

    $driverKey = 'SYSTEM\CurrentControlSet\Services\MexasafeWorkspace'
    $driver = $Machine.OpenSubKey($driverKey)
    $replace = $false
    if ($null -ne $driver) {
        try {
            Assert-InstalledWorkspaceDriver $driver $VerifiedPayload
        } catch {
            if ($Repair) {
                Assert-InstalledWorkspaceDriver $driver $VerifiedPayload -IdentityOnly
            } elseif ($ReplaceVerifiedPayload) {
                Assert-InstalledWorkspaceDriver $driver $ReplaceVerifiedPayload
            } else {
                throw
            }
            $replace = $true
        } finally {
            $driver.Dispose()
        }
    }
    $inf = Join-Path $VerifiedPayload 'MexasafeWorkspace.inf'
    if ($replace -or ($Repair -and $null -eq $driver)) {
        if ($replace) { Set-WorkspaceDriverLoaded $false }
        Install-WorkspaceDriverReplacement $Machine $inf
    } elseif ($null -eq $driver) {
        $pnputil = Join-Path ([Environment]::SystemDirectory) 'pnputil.exe'
        & $pnputil /add-driver $inf /install | Out-Host
        if ($LASTEXITCODE -ne 0) {
            throw "Windows could not complete workspace minifilter installation (exit $LASTEXITCODE)."
        }
    }
    Confirm-WorkspaceDriverRegistration $Machine $VerifiedPayload
    $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    $driverAcl = 'D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'
    & $sc sdset MexasafeWorkspace $driverAcl | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not protect the workspace minifilter service.' }
}

function Set-WorkspaceDriverLoaded {
    param([bool] $Loaded)

    $service = [System.ServiceProcess.ServiceController]::new('MexasafeWorkspace')
    try {
        $expected = if ($Loaded) { 'Running' } else { 'Stopped' }
        $pending = if ($Loaded) { 'StartPending' } else { 'StopPending' }
        if ($service.Status -eq $expected) { return }
        if ($service.Status -ne $pending) {
            $operation = if ($Loaded) { 'load' } else { 'unload' }
            $fltmc = Join-Path ([Environment]::SystemDirectory) 'fltmc.exe'
            & $fltmc $operation MexasafeWorkspace | Out-Host
            if ($LASTEXITCODE -ne 0) {
                throw "Windows Filter Manager could not $operation the workspace minifilter (exit $LASTEXITCODE)."
            }
        }
        $service.WaitForStatus($expected, [TimeSpan]::FromSeconds(30))
    } finally {
        $service.Dispose()
    }
}

function Set-AdministratorOnlyTaskDacl {
    param($Task, [string] $Label)

    $dacl = 'D:P(A;;FA;;;SY)(A;;FA;;;BA)'
    $Task.SetSecurityDescriptor($dacl, 0x10)
    $expected = [System.Security.AccessControl.RawSecurityDescriptor]::new($dacl)
    $actual = [System.Security.AccessControl.RawSecurityDescriptor]::new($Task.GetSecurityDescriptor(4))
    # Task Scheduler stores the DACL auto-inherited (D:PAI); compare protection and entries only.
    $protected = [System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected
    $entries = { param($descriptor) @($descriptor.DiscretionaryAcl | ForEach-Object {
        '{0}|{1}|{2}|{3}' -f $_.AceQualifier, $_.AceFlags, $_.AccessMask, $_.SecurityIdentifier }) -join ';' }
    if (-not ($actual.ControlFlags -band $protected) -or (& $entries $actual) -cne (& $entries $expected)) {
        throw "The $Label task has an unexpected DACL."
    }
}

function Register-WorkspaceRestoreTask {
    param([string] $Destination)

    $name = 'MexasafeWorkspaceRestore'
    $existing = @(Get-ScheduledTask | Where-Object { $_.TaskPath -ceq '\' -and $_.TaskName -eq $name })
    if ($existing.Count -ne 0) { throw 'A workspace restore task already exists.' }
    $powershell = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    $script = Join-Path $Destination 'New-WorkspaceVolume.ps1'
    $arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy AllSigned -File "{0}" -RestoreInstalledWorkspaces' -f $script
    $action = New-ScheduledTaskAction -Execute $powershell -Argument $arguments -WorkingDirectory $Destination
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval ([TimeSpan]::FromMinutes(1)) `
        -ExecutionTimeLimit ([TimeSpan]::FromMinutes(15))
    $registered = $false
    try {
        Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Trigger $trigger `
            -Principal $principal -Settings $settings | Out-Null
        $registered = $true
        $scheduler = New-Object -ComObject 'Schedule.Service'
        $scheduler.Connect()
        Set-AdministratorOnlyTaskDacl $scheduler.GetFolder('\').GetTask($name) 'workspace restore'
    } catch {
        if ($registered) { Unregister-ScheduledTask -TaskName $name -TaskPath '\' -Confirm:$false }
        throw
    }
}

function Unregister-WorkspaceRestoreTask {
    $task = @(Get-ScheduledTask | Where-Object { $_.TaskPath -ceq '\' -and $_.TaskName -eq 'MexasafeWorkspaceRestore' })
    if ($task.Count -ne 0) {
        $task | Unregister-ScheduledTask -Confirm:$false
    }
}

# ADR 0799: WinFsp loads its file-system driver on demand, which needs the right to start a
# driver service. The Mexasafe service account lacks it, so an elevated boot task loads it.
function Get-WinFspDriverService {
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $product = $machine.OpenSubKey('SOFTWARE\WOW6432Node\WinFsp')
        if ($null -eq $product) { throw 'WinFsp is not installed.' }
        try { $installDir = [string] $product.GetValue('InstallDir') } finally { $product.Dispose() }
        if (-not $installDir) { throw 'WinFsp is not installed.' }
        $installDir = [IO.Path]::GetFullPath($installDir).TrimEnd('\') + '\'
        $services = $machine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
        try {
            $found = @(foreach ($name in $services.GetSubKeyNames()) {
                if ($name -cnotmatch '\AWinFsp(\+[0-9A-Za-z]+)?\z') { continue }
                $key = $services.OpenSubKey($name)
                try {
                    if ($key.GetValue('Type') -ne 2) { continue }
                    $image = ([string] $key.GetValue('ImagePath')) -replace '\A\\\?\?\\', ''
                    $image = [IO.Path]::GetFullPath($image)
                    if (-not $image.StartsWith($installDir, [StringComparison]::OrdinalIgnoreCase)) { continue }
                    if ((Get-AuthenticodeSignature -LiteralPath $image).Status -ne 'Valid') {
                        throw "The WinFsp driver image is not validly signed: $image"
                    }
                    $name
                } finally { $key.Dispose() }
            })
        } finally { $services.Dispose() }
    } finally { $machine.Dispose() }
    if ($found.Count -ne 1) { throw "Expected one installed WinFsp driver service; found $($found.Count)." }
    $found[0]
}

function Start-WinFspDriver {
    param([string] $Name)

    Add-Type -AssemblyName System.ServiceProcess
    $service = [System.ServiceProcess.ServiceController]::new($Name)
    try {
        if ($service.Status -ne 'Running') {
            if ($service.Status -ne 'StartPending') { $service.Start() }
            $service.WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
        }
    } finally {
        $service.Dispose()
    }
}

function Register-WinFspDriverTask {
    param([string] $Name)

    if ($Name -cnotmatch '\AWinFsp(\+[0-9A-Za-z]+)?\z') { throw 'Invalid WinFsp driver service name.' }
    $task = 'MexasafeWinFspDriver'
    $existing = @(Get-ScheduledTask | Where-Object { $_.TaskPath -ceq '\' -and $_.TaskName -eq $task })
    if ($existing.Count -ne 0) { throw 'A WinFsp driver task already exists.' }
    $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    $action = New-ScheduledTaskAction -Execute $sc -Argument ('start "{0}"' -f $Name)
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::FromMinutes(5))
    $registered = $false
    try {
        Register-ScheduledTask -TaskName $task -TaskPath '\' -Action $action -Trigger $trigger `
            -Principal $principal -Settings $settings | Out-Null
        $registered = $true
        $scheduler = New-Object -ComObject 'Schedule.Service'
        $scheduler.Connect()
        Set-AdministratorOnlyTaskDacl $scheduler.GetFolder('\').GetTask($task) 'WinFsp driver'
    } catch {
        if ($registered) { Unregister-ScheduledTask -TaskName $task -TaskPath '\' -Confirm:$false }
        throw
    }
}

# Install, update and repair converge here. A WinFsp upgrade registers a new side-by-side
# driver name, so the task is re-registered whenever it names a different service.
function Sync-WinFspDriverTask {
    param([byte[]] $Policy)

    if (-not (Test-MexasafePolicyUsesWinFsp $Policy)) {
        Unregister-WinFspDriverTask
        return
    }
    $name = Get-WinFspDriverService
    Start-WinFspDriver $name
    $task = @(Get-ScheduledTask | Where-Object { $_.TaskPath -ceq '\' -and $_.TaskName -eq 'MexasafeWinFspDriver' })
    if ($task.Count -eq 1 -and $task[0].Actions.Count -eq 1 -and
        $task[0].Actions[0].Arguments -ceq ('start "{0}"' -f $name)) {
        return
    }
    Unregister-WinFspDriverTask
    Register-WinFspDriverTask $name
}

function Unregister-WinFspDriverTask {
    $task = @(Get-ScheduledTask | Where-Object { $_.TaskPath -ceq '\' -and $_.TaskName -eq 'MexasafeWinFspDriver' })
    if ($task.Count -ne 0) {
        $task | Unregister-ScheduledTask -Confirm:$false
    }
}

function Get-ReleasePayloadDirectory {
    param([string] $Path)

    $item = Get-Item -LiteralPath $Path -Force
    if ($item -isnot [System.IO.DirectoryInfo] -or
        ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw 'The release payload must be a regular filesystem directory.'
    }
    $item.FullName
}

function Get-ReleasePayloadFile {
    param([string] $Directory, [string] $Name, [switch] $AllowEmpty)

    $file = Get-Item -LiteralPath ([System.IO.Path]::Combine($Directory, $Name)) -Force
    if ($file -isnot [System.IO.FileInfo] -or $file.Name -cne $Name -or (-not $AllowEmpty -and $file.Length -eq 0) -or
        ($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        throw "Invalid release payload file: $Name"
    }
    $file
}

function Assert-ReleaseArchitecture {
    param([System.IO.FileInfo] $File, [string] $Architecture)

    $expected = if ($Architecture -ceq 'x64') { 0x8664 } else { 0xaa64 }
    $stream = [System.IO.File]::Open(
        $File.FullName, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read
    )
    try {
        $reader = [System.IO.BinaryReader]::new($stream)
        if ($stream.Length -lt 64 -or $reader.ReadUInt16() -ne 0x5a4d) {
            throw "Invalid Windows executable: $($File.Name)"
        }
        $stream.Position = 60
        $peOffset = $reader.ReadInt32()
        if ($peOffset -lt 64 -or $peOffset -gt ($stream.Length - 26)) {
            throw "Invalid executable header offset: $($File.Name)"
        }
        $stream.Position = $peOffset
        if ($reader.ReadUInt32() -ne 0x00004550 -or $reader.ReadUInt16() -ne $expected) {
            throw "Unexpected executable architecture: $($File.Name)"
        }
        if ($File.Extension -ceq '.dll') {
            $stream.Position = $peOffset + 22L
            if (-not ($reader.ReadUInt16() -band 0x2000)) {
                throw "Expected a Windows DLL: $($File.Name)"
            }
        }
        $stream.Position = $peOffset + 24L
        if ($reader.ReadUInt16() -ne 0x020b) {
            throw "Expected a PE32+ executable: $($File.Name)"
        }
    } finally {
        $stream.Dispose()
    }
}

function New-InstallDirectory {
    param([string] $Path, [string] $Dacl)

    $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
    $security = [System.Security.AccessControl.DirectorySecurity]::new()
    $security.SetSecurityDescriptorSddlForm($Dacl, $sections)
    $directory = [System.IO.Directory]::CreateDirectory($Path, $security)
    if (($directory.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -or
        $directory.GetAccessControl($sections).GetSecurityDescriptorSddlForm($sections) -cne
        $security.GetSecurityDescriptorSddlForm($sections)) {
        throw 'The installation directory does not have the required owner and DACL.'
    }
    $directory.FullName
}

function Get-PublishedReleaseDacl {
    'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;AU)(A;OICI;0x1200a9;;;AC)'
}

function Assert-PublishedReleaseDirectory {
    param([string] $Path)

    $directory = Get-Item -LiteralPath $Path -Force
    $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
    $security = [System.Security.AccessControl.DirectorySecurity]::new()
    $security.SetSecurityDescriptorSddlForm((Get-PublishedReleaseDacl), $sections)
    if ($directory -isnot [System.IO.DirectoryInfo] -or
        ($directory.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -or
        $directory.GetAccessControl($sections).GetSecurityDescriptorSddlForm($sections) -cne
        $security.GetSecurityDescriptorSddlForm($sections)) {
        throw 'The published release directory does not have the required owner and DACL.'
    }
}

function Copy-InstallPayload {
    param([string] $From, [string] $To, [string[]] $Names, [switch] $Published)

    if ($Published) {
        Assert-PublishedReleaseDirectory $To
        $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
        $security = [System.Security.AccessControl.FileSecurity]::new()
        # Assign the group owner at creation so ownership cannot grant a user implicit WRITE_DAC.
        $security.SetSecurityDescriptorSddlForm(
            'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;AU)(A;;0x1200a9;;;AC)', $sections)
        $expected = $security.GetSecurityDescriptorSddlForm($sections)
    }

    foreach ($name in $Names) {
        $file = Get-ReleasePayloadFile $From $name
        $inputStream = [System.IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
        try {
            if ($name -ceq 'ReleaseManifest.psd1' -and $inputStream.Length -gt 65536) {
                throw 'The release manifest is too large.'
            }
            $path = Join-Path $To $name
            $outputStream = if ($Published) {
                [System.IO.FileStream]::new($path, 'CreateNew', 'Write', 'None', 4096, 'None', $security)
            } else {
                [System.IO.File]::Open($path, 'CreateNew', 'Write', 'None')
            }
            try {
                $inputStream.CopyTo($outputStream)
                $outputStream.Flush($true)
            } finally {
                $outputStream.Dispose()
            }
            if ($Published -and
                [System.IO.File]::GetAccessControl($path, $sections).GetSecurityDescriptorSddlForm($sections) -cne $expected) {
                throw "The published release file does not have the required owner and DACL: $name"
            }
        } finally {
            $inputStream.Dispose()
        }
    }
}

function Read-ReleasePayloadManifest {
    param([string] $Directory)

    $manifest = Get-ReleasePayloadFile $Directory 'ReleaseManifest.psd1'
    if ($manifest.Length -gt 65536) { throw 'The release manifest is too large.' }
    $data = Import-PowerShellDataFile -LiteralPath $manifest.FullName
    if ($data.Format -isnot [int] -or $data.Format -notin @(1, 2, 3, 4, 5, 6)) {
        throw 'Unsupported Windows release manifest format.'
    }
    $data
}

function Get-ReleaseInstallFileNames {
    param([string] $Directory)

    $data = Read-ReleasePayloadManifest $Directory
    @(Get-ReleasePayloadNames $data.Format) + 'ReleaseManifest.psd1'
}

function Read-MexasafeInstalledBrokerPolicy {
    param([Microsoft.Win32.RegistryKey] $Key, [string] $ServiceSid)

    $policyKey = $Key.OpenSubKey('BrokerPolicy')
    if ($null -eq $policyKey) { throw 'The protected broker policy is missing.' }
    try {
        Assert-ProtectedRegistryKey $policyKey "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;$ServiceSid)"
        $policy = $policyKey.GetValue('Configuration')
        if ($policy -isnot [byte[]] -or $policy.Length -eq 0 -or $policy.Length -gt 262144) {
            throw 'The installed broker policy is missing or invalid.'
        }
        return ,$policy
    } finally { $policyKey.Dispose() }
}

function New-MexasafeComLaunchRestriction {
    param(
        [Parameter(Mandatory)] [byte[]] $Baseline,
        [Parameter(Mandatory)] [ValidateCount(1, 64)] [Security.Principal.SecurityIdentifier[]] $CompanionSid
    )

    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($Baseline, 0)
    $original = $descriptor.DiscretionaryAcl
    # Windows may store gaps between the sections of a self-relative descriptor.
    if ($descriptor.BinaryLength -gt $Baseline.Length -or $null -eq $original -or $original.Count -eq 0) {
        throw 'Expected a complete machine COM launch descriptor with a nonempty DACL.'
    }
    $sidList = @(foreach ($sid in $CompanionSid) {
        if ($sid.Value -notmatch '\AS-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}\z') {
            throw 'A companion COM launch rule requires a Windows account SID.'
        }
        $sid.Value
    }) | Sort-Object -Unique
    $operands = ($sidList | ForEach-Object { 'SID(' + $_ + ')' }) -join ','
    $condition = if (@($sidList).Count -eq 1) { "!(Member_of {$operands})" }
        else { "!(Member_of_Any {$operands})" }

    $launchRights = 0x06
    $restricted = [Security.AccessControl.RawAcl]::new($original.Revision, 2 * $original.Count)
    foreach ($ace in $original) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or
            $ace.AceFlags -ne [Security.AccessControl.AceFlags]::None -or
            $ace.AceQualifier -notin @('AccessAllowed', 'AccessDenied') -or
            ($ace.AccessMask -band 1) -eq 0 -or $ace.AccessMask -eq 1 -or
            ($ace.AccessMask -band (-bnot 0x1f)) -ne 0) {
            throw 'The machine COM launch DACL is outside the supported explicit extended format.'
        }
        if ($ace.AceQualifier -ne [Security.AccessControl.AceQualifier]::AccessAllowed -or
            ($ace.AccessMask -band $launchRights) -eq 0) {
            $restricted.InsertAce($restricted.Count, $ace)
            continue
        }
        $remaining = $ace.AccessMask -band (-bnot $launchRights)
        if ($remaining -ne 1) {
            $entry = [Security.AccessControl.CommonAce]::new($ace.AceFlags, $ace.AceQualifier,
                $remaining, $ace.SecurityIdentifier, $false, $null)
            $restricted.InsertAce($restricted.Count, $entry)
        }
        # Retain the original grant only for callers outside the paired companion SIDs.
        $conditional = 'D:(XA;;0x{0:X};;;{1};({2}))' -f $ace.AccessMask, $ace.SecurityIdentifier.Value, $condition
        $entry = [Security.AccessControl.RawSecurityDescriptor]::new($conditional).DiscretionaryAcl[0]
        $restricted.InsertAce($restricted.Count, $entry)
    }
    $descriptor.DiscretionaryAcl = $restricted
    $descriptor.GetSddlForm([Security.AccessControl.AccessControlSections]::All)
}

function Test-MexasafePolicyUsesCompanion {
    param([byte[]] $Policy)

    $text = [Text.UTF8Encoding]::new($false, $true).GetString($Policy)
    $text -cmatch '\AMexasafeBrokerPolicy\t1\r?\n' -and
        $text -cmatch '(?m)^document-profile-identity\t[0-9a-fA-F]{32}\tcompanion\r?$'
}

function Test-MexasafePolicyUsesWinFsp {
    param([byte[]] $Policy)

    $text = [Text.UTF8Encoding]::new($false, $true).GetString($Policy)
    $text -cmatch '\AMexasafeBrokerPolicy\t1\r?\n' -and
        $text -cmatch '(?m)^winfsp(?:-local)?-workspace-volume\t[^\t\r\n]+\r?$'
}

function Test-MexasafePolicyUsesSignedInWorkspaceDesktop {
    param([byte[]] $Policy)

    $text = [Text.UTF8Encoding]::new($false, $true).GetString($Policy)
    if ($text -cnotmatch '\AMexasafeBrokerPolicy\t1\r?\n') { return $false }

    $contained = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $id = '([0-9a-fA-F]{32})'
    foreach ($row in [regex]::Matches($text, "(?m)^document-profile-isolation\t$id\tcontained\r?$")) {
        $null = $contained.Add($row.Groups[1].Value)
    }
    foreach ($row in [regex]::Matches($text, "(?m)^document-profile-identity\t$id\tcompanion\r?$")) {
        $null = $contained.Remove($row.Groups[1].Value)
    }
    $workspace = "(?m)^document-profile\t$id\t" +
        '[^\t\r\n]+\t[^\t\r\n]+\t[0-9a-fA-F]{64}\t[0-9a-fA-F]{64}\tview(?:-edit)?\tbroker-named-workspace-v1\r?$'
    foreach ($row in [regex]::Matches($text, $workspace)) {
        if ($contained.Contains($row.Groups[1].Value)) { return $true }
    }
    $false
}

function Test-MexasafePolicyUsesReleaseBrowser {
    param([byte[]] $Policy, [string] $InstalledDirectory)

    $text = [Text.UTF8Encoding]::new($false, $true).GetString($Policy)
    $desktop = [regex]::Escape((Join-Path $InstalledDirectory 'vault-desktop.exe'))
    $metadata = '(?m)^document-profile\t[0-9a-fA-F]{32}\t[^\t\r\n]+\t(?i:' + $desktop +
        ')\t(?:release\trelease\tmetadata(?:\tbroker-ipc-v1)?|[0-9a-fA-F]{64}\thash-only\tmetadata\tbroker-ipc-v1)\r?$'
    $text -cmatch '\AMexasafeBrokerPolicy\t1\r?\n' -and $text -cmatch $metadata
}

function Assert-InstallPolicyImages {
    param([byte[]] $Record, [string] $InstalledDirectory, [ValidateSet(1, 2, 3, 4, 5, 6)] [int] $Format)

    if ($null -eq $Record -or $Record.Length -eq 0 -or $Record.Length -gt 262144) {
        throw 'The broker policy must be at most 256 KiB.'
    }
    $text = [System.Text.UTF8Encoding]::new($false, $true).GetString($Record)
    $lines = $text -split '\r?\n'
    if ($lines[0] -ceq "MexasafeAuditReceiver`t1") {
        if ($Format -notin 4, 5) {
            throw 'The audit receiver policy requires release payload format 4 or 5.'
        }
        return
    }
    if ($lines[0] -cne "MexasafeBrokerPolicy`t1") {
        throw 'The broker policy must be version 1 tab-delimited UTF-8.'
    }
    if ($Format -in 3, 5 -and ($lines -cmatch '\Aworkspace-volume\t')) {
        throw 'This release requires upstream workspace providers. Remove the legacy workspace-volume entry and configure a WinFsp or Dokany slot.'
    }
    $prompt = @($lines | Where-Object { $_.StartsWith("prompt`t", [System.StringComparison]::Ordinal) })
    $promptPath = Join-Path $InstalledDirectory 'vault-approval.exe'
    if ($prompt.Count -ne 1 -or
        $prompt[0] -cnotmatch ('\Aprompt\t[^\t]+\t' + [regex]::Escape($promptPath) + '\z')) {
        throw 'The broker policy must select the installed approval image.'
    }
    $editor = @($lines | Where-Object { $_.StartsWith("editor`t", [System.StringComparison]::Ordinal) })
    if ($Format -ge 3) {
        if ($editor.Count -ne 0 -or ($lines -cmatch '\Aapplication-(digests|publishers)\t')) {
            throw 'The broker policy for this release must omit the reference editor and paired image pins.'
        }
    } else {
        $editorPath = Join-Path $InstalledDirectory 'vault-editor.exe'
        if ($editor.Count -ne 1 -or
            $editor[0] -cnotmatch ('\Aeditor\t[^\t]+\t[^\t]+\t' + [regex]::Escape($editorPath) + '\z')) {
            throw 'The legacy broker policy must select the installed reference editor image.'
        }
    }
}

function Copy-ReleasePayloadToStage {
    param([string] $Source, [string] $Stage)

    Copy-InstallPayload $Source $Stage @('ReleaseManifest.psd1')
    $names = @(Get-ReleaseInstallFileNames $Stage)
    Copy-InstallPayload $Source $Stage @($names | Where-Object { $_ -cne 'ReleaseManifest.psd1' })
    $names
}

function Assert-ProtectedReleaseDirectory {
    param([System.IO.DirectoryInfo] $Directory)

    if ($Directory.FullName -notmatch '\A[A-Za-z]:\\' -or
        [System.IO.DriveInfo]::new($Directory.Root.FullName).DriveType -ne [System.IO.DriveType]::Fixed) {
        throw 'The protected release directory must be on a fixed local drive.'
    }
    $trusted = @('S-1-5-18', 'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $writeMask = 0x500d0156
    $sidType = [System.Security.Principal.SecurityIdentifier]
    for ($ancestor = $Directory; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
        if ($ancestor.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw 'The protected release path contains a reparse point.'
        }
        $acl = Get-Acl -LiteralPath $ancestor.FullName
        if ($acl.GetOwner($sidType).Value -notin $trusted) {
            throw 'The protected release path requires a trusted owner.'
        }
        foreach ($rule in $acl.GetAccessRules($true, $true, $sidType)) {
            if ($rule.AccessControlType -eq 'Allow' -and
                -not ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -and
                ($rule.FileSystemRights -band $writeMask) -and $rule.IdentityReference.Value -notin $trusted) {
                throw 'The protected release path grants write access to an untrusted identity.'
            }
        }
        # Ancestors can permit creating unrelated entries. Reject rights
        # that can change their ACLs or replace the protected child.
        $writeMask = 0x500d0140
    }
}

function Get-NativeReleaseArchitecture {
    switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
        'X64' { 'x64' }
        'Arm64' { 'ARM64' }
        default { throw 'Mexasafe requires Windows x64 or ARM64.' }
    }
    if ([System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture -ne
        [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture) {
        throw 'Run the installer using native Windows PowerShell.'
    }
}

function Get-ProtectedProgramFiles {
    $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
    $parent = Get-Item -LiteralPath $programFiles -Force
    Assert-ProtectedReleaseDirectory $parent
    $parent.FullName
}

function Assert-InstalledReleaseInventory {
    param([string] $Directory, [string] $ApprovedManifestHash)

    $manifest = Get-ReleasePayloadFile $Directory 'ReleaseManifest.psd1'
    if ($manifest.Length -gt 65536 -or
        (Get-FileHash -LiteralPath $manifest.FullName -Algorithm SHA256).Hash -cne $ApprovedManifestHash) {
        throw 'The installed release manifest does not match its approved SHA-256.'
    }
    $names = @(Get-ReleaseInstallFileNames $Directory)
    foreach ($entry in Get-ChildItem -LiteralPath $Directory -Force) {
        if ($entry -isnot [System.IO.FileInfo] -or $entry.Name -cnotin $Names -or
            ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
            throw 'The installed release directory contains an unexpected entry.'
        }
    }
}

function Get-MexasafeServiceStartupMode {
    param([Microsoft.Win32.RegistryKey] $Key)

    switch ($Key.GetValue('Start')) {
        2 {
            if ($Key.GetValue('DelayedAutostart', 0) -eq 1) { 'delayed-auto' } else { 'auto' }
        }
        3 { 'demand' }
        4 { 'disabled' }
        default { throw 'The Mexasafe service has an unsupported startup configuration.' }
    }
}

function Set-MexasafeServiceStartupMode {
    param([Microsoft.Win32.RegistryKey] $Key, [string] $Mode)

    if ((Get-MexasafeServiceStartupMode $Key) -cne $Mode) {
        $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
        & $sc config Mexasafe 'start=' $Mode | Out-Null
        if ($LASTEXITCODE -ne 0 -or (Get-MexasafeServiceStartupMode $Key) -cne $Mode) {
            throw 'Could not set the Mexasafe service startup mode.'
        }
    }
    $Key.Flush()
}

function Assert-WorkspaceBrokerDependency {
    param([Microsoft.Win32.RegistryKey] $Key)

    if ($Key.GetValue('DependOnService') -notcontains 'MexasafeWorkspace') {
        throw 'The installed broker does not depend on the workspace minifilter.'
    }
}

function Assert-NoPendingRestorePolicy {
    param([Microsoft.Win32.RegistryKey] $Key)

    $policy = $Key.OpenSubKey('BrokerPolicy')
    if ($null -eq $policy) { return }
    try {
        if ($null -ne $policy.GetValue('RestoreCandidate')) {
            throw 'Complete the pending restore policy promotion before performing maintenance.'
        }
    } finally {
        $policy.Dispose()
    }
}

function Assert-NoPendingWorkspaceRepair {
    param([Microsoft.Win32.RegistryKey] $Key)

    if ($null -ne $Key.GetValue('WorkspaceRepairState')) {
        throw 'Complete the pending workspace repair before performing maintenance.'
    }
}

function Get-StoppedMexasafeService {
    param([string] $ServiceImage)

    $registration = Get-CimInstance -ClassName Win32_Service -Filter "Name='Mexasafe'" -OperationTimeoutSec 5
    if ($null -eq $registration -or $registration.PathName -ine ('"' + $ServiceImage + '"') -or
        $registration.State -ne 'Stopped' -or $registration.ProcessId -ne 0) {
        throw 'This maintenance command requires the installed Mexasafe service to be stopped.'
    }
    $registration
}

function Invoke-MexasafeScopedMaintenance {
    param(
        [Microsoft.Win32.RegistryKey] $Machine,
        [string] $ServiceOwnerSid,
        [string] $ServiceImage,
        [ValidateSet('backup-vault', 'verify-vault-backup', 'restore-vault', 'verify-restored-policy',
                     'verify-application', 'verify-application-candidate', 'verify-application-review',
                     'decline-application-review', 'provision-workspace',
                     'provision-ledger', 'provision-collection', 'verify-installation', IgnoreCase = $false)]
        [string] $Command,
        [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
        [string] $ScopeId,
        [ValidateRange(1, 86400)]
        [int] $TimeoutSeconds,
        [string] $PolicySha256,
        [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
        [string] $CollectionId,
        [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
        [string] $CollectionKeyId,
        [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
        [string] $ReviewVaultId,
        [ValidatePattern('\A(?!0{32}\z)[0-9a-fA-F]{32}\z')]
        [string] $ReviewTicket,
        [ValidatePattern('\A(?!0{64}\z)[0-9a-fA-F]{64}\z')]
        [string] $ReviewedInstallerSha256
    )

    $registration = Get-StoppedMexasafeService $ServiceImage
    $account = [string] $registration.StartName
    if ($account.StartsWith('.\', [StringComparison]::Ordinal)) {
        $account = [Environment]::MachineName + $account.Substring(1)
    }
    $registeredOwner = [System.Security.Principal.NTAccount]::new($account).Translate(
        [System.Security.Principal.SecurityIdentifier]
    ).Value
    if ($registeredOwner -cne $ServiceOwnerSid) {
        throw 'The service registration does not use the protected Mexasafe account.'
    }
    $arguments = @('start', 'Mexasafe', $Command)
    if ($Command -cnotin @('provision-workspace', 'verify-installation')) {
        if (-not $ScopeId) { throw 'Supply the approved maintenance scope ID.' }
        $arguments += $ScopeId
    }
    if ($Command -ceq 'provision-collection') {
        if (-not $CollectionId -or -not $CollectionKeyId) {
            throw 'Supply the approved collection and key generation IDs.'
        }
        $arguments += @($CollectionId, $CollectionKeyId)
    }
    if ($Command -cin @('verify-restored-policy', 'verify-application-candidate', 'verify-application-review')) {
        if ($PolicySha256 -notmatch '\A(?!0{64}\z)[0-9a-fA-F]{64}\z') {
            throw 'Supply the approved candidate policy SHA-256.'
        }
        $arguments += $PolicySha256
    }
    if ($Command -ceq 'verify-application-review') {
        if (-not $ReviewVaultId -or -not $ReviewTicket) { throw 'Supply the vault and app review ticket.' }
        $arguments += @($ReviewVaultId, $ReviewTicket)
        if ($ReviewedInstallerSha256) { $arguments += $ReviewedInstallerSha256 }
    } elseif ($Command -ceq 'decline-application-review') {
        if (-not $ReviewTicket) { throw 'Supply the app review ticket.' }
        $arguments += $ReviewTicket
    }
    if ($null -eq ('System.ServiceProcess.ServiceController' -as [type])) {
        Add-Type -AssemblyName System.ServiceProcess
    }
    $pinnedImage = Open-VerifiedMaintenanceImage $Machine $ServiceOwnerSid $ServiceImage
    try {
        $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
        & $sc @arguments | Out-Host
        if ($LASTEXITCODE -ne 0) {
            throw "Windows could not start $Command (exit $LASTEXITCODE)."
        }

        $service = [System.ServiceProcess.ServiceController]::new('Mexasafe')
        try {
            $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds($TimeoutSeconds))
        } catch [System.ServiceProcess.TimeoutException] {
            throw "The result of $Command is unconfirmed because the wait expired. Windows may still be running maintenance."
        } finally {
            $service.Dispose()
        }
        $registration = Get-StoppedMexasafeService $ServiceImage
        if ($Command -cin @('verify-application', 'verify-application-candidate', 'verify-application-review',
                             'decline-application-review')) {
            return $registration
        }
        if ($registration.ExitCode -ne 0) {
            throw "Mexasafe could not complete $Command (Windows exit $($registration.ExitCode))."
        }
    } finally {
        $pinnedImage.Dispose()
    }
}

function Open-VerifiedMaintenanceImage {
    param(
        [Microsoft.Win32.RegistryKey] $Machine,
        [string] $ServiceOwnerSid,
        [string] $ServiceImage
    )

    $policy = $Machine.OpenSubKey('SOFTWARE\Mexasafe\BrokerPolicy')
    if ($null -eq $policy) { throw 'The installed broker policy key is missing.' }
    try {
        Assert-ProtectedRegistryKey $policy "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;${ServiceOwnerSid})"
        $digest = $policy.GetValue('ReleaseServiceDigest')
        if ($digest -isnot [byte[]] -or $digest.Length -ne 32) {
            throw 'The protected service image digest is missing or invalid. Verify and repair the signed release.'
        }
        $expected = [BitConverter]::ToString($digest).Replace('-', '')
        if ($expected -ceq ('0' * 64)) {
            throw 'The protected service image digest is invalid. Verify and repair the signed release.'
        }
    } finally {
        $policy.Dispose()
    }

    $directory = [System.IO.Path]::GetDirectoryName($ServiceImage)
    Assert-PublishedReleaseDirectory $directory
    $file = Get-ReleasePayloadFile $directory 'vault-service.exe'
    if ($file.FullName -cne $ServiceImage) {
        throw 'The maintenance executable path does not match the protected installation.'
    }
    $image = [System.IO.File]::Open($file.FullName, 'Open', 'Read', 'Read')
    try {
        if ((Get-FileHash -InputStream $image -Algorithm SHA256).Hash -cne $expected) {
            throw 'The service executable does not match its installed release digest.'
        }
        return $image
    } catch {
        $image.Dispose()
        throw
    }
}

function Stop-MexasafeService {
    param([System.ServiceProcess.ServiceController] $Service)

    $Service.Refresh()
    if ($Service.Status -ne 'Stopped') {
        if ($Service.Status -ne 'StopPending') {
            $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
            & $sc stop Mexasafe | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw 'Could not stop the Mexasafe service.'
            }
        }
        $Service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
}

function Get-MexasafeCompanionRuntime {
    param([Parameter(Mandatory)] [string] $ServiceImage)

    $runtime = Get-CimInstance -ClassName Win32_Service -Filter "Name='MexasafeCompanion'" -OperationTimeoutSec 5
    if ($null -ne $runtime -and (
        $runtime.PathName -ine ('"' + $ServiceImage + '" companion-runtime') -or
        $runtime.StartName -ine 'LocalSystem')) {
        throw 'The companion runtime registration does not identify the installed release and LocalSystem account.'
    }
    $runtime
}

function Register-MexasafeCompanionRuntime {
    param(
        [Parameter(Mandatory)] [string] $ServiceImage,
        [Parameter(Mandatory)] [System.Security.Principal.SecurityIdentifier] $BrokerSid,
        [switch] $IfMissing
    )

    if ($null -ne (Get-MexasafeCompanionRuntime $ServiceImage)) {
        if ($IfMissing) { return }
        throw 'The companion runtime is already registered.'
    }
    $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    $settings = @{
        Name = 'MexasafeCompanion'
        DisplayName = 'Mexasafe Companion Runtime'
        BinaryPathName = '"' + $ServiceImage + '" companion-runtime'
        StartupType = 'Manual'
    }
    $null = New-Service @settings
    try {
        $acl = 'D:P(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;LCRC;;;AU)' +
            "(A;;RP;;;$($BrokerSid.Value))"
        & $sc sdset MexasafeCompanion $acl | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Protecting the companion runtime service failed (sc exit $LASTEXITCODE)."
        }
    } catch {
        & $sc delete MexasafeCompanion | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Companion runtime registration rollback failed (sc exit $LASTEXITCODE)." -WarningAction Continue
        }
        throw
    }
}

function Stop-MexasafeCompanionRuntime {
    param([Parameter(Mandatory)] [string] $ServiceImage)

    $runtime = Get-MexasafeCompanionRuntime $ServiceImage
    if ($null -eq $runtime) { return }
    if ($runtime.State -eq 'Stopped') {
        if ($runtime.ExitCode -eq 1460) {
            throw 'The previous companion runtime stop timed out before confirming cleanup (Windows exit 1460).'
        }
        return
    }
    $service = Get-Service -Name MexasafeCompanion
    try {
        if ($service.Status -ne 'StopPending') {
            try {
                $service.Stop()
            } catch {
                $stopError = $_.Exception.GetBaseException()
                if ($stopError -isnot [ComponentModel.Win32Exception] -or $stopError.NativeErrorCode -ne 1062) { throw }
                # The runtime stopped before SCM received this stop request.
            }
        }
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    } finally { $service.Dispose() }
    $stopped = Get-MexasafeCompanionRuntime $ServiceImage
    if ($null -eq $stopped -or $stopped.State -ne 'Stopped') {
        throw 'The companion runtime stopped state could not be confirmed.'
    }
    if ($stopped.ExitCode -ne 0) {
        throw "The companion runtime stopped with a cleanup error (Windows exit $($stopped.ExitCode), service detail $($stopped.ServiceSpecificExitCode))."
    }
}

function Remove-MexasafeCompanionRuntime {
    param([Parameter(Mandatory)] [string] $ServiceImage)

    if ($null -eq (Get-MexasafeCompanionRuntime $ServiceImage)) { return }
    Stop-MexasafeCompanionRuntime $ServiceImage
    $sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    & $sc delete MexasafeCompanion | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Removing the companion runtime service failed (sc exit $LASTEXITCODE)."
    }
}

function Get-DiscoveryRegistryDacl {
    'O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)(A;;KR;;;AC)'
}

function Assert-ProtectedRegistryKey {
    param([Microsoft.Win32.RegistryKey] $Key, [string] $Dacl)

    $sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
    $security = [System.Security.AccessControl.RegistrySecurity]::new()
    $security.SetSecurityDescriptorSddlForm($Dacl, $sections)
    if ($Key.GetAccessControl($sections).GetSecurityDescriptorSddlForm($sections) -cne
        $security.GetSecurityDescriptorSddlForm($sections)) {
        throw 'The Mexasafe machine registration has unexpected permissions.'
    }
}

function Read-BrokerIdentityRecord {
    param([byte[]] $Identity, [string] $ExpectedImage)

    if ($null -eq $identity -or $identity.Length -lt 14 -or $identity.Length -gt 131264 -or
        [BitConverter]::ToString($identity, 0, 8) -cne '4D-58-49-4E-53-54-00-01') {
        throw 'The protected broker identity is invalid.'
    }
    $pathLength = [BitConverter]::ToUInt32($identity, 8)
    if ($pathLength -eq 0 -or $pathLength -ge ($identity.Length - 12)) {
        throw 'The protected broker identity is invalid.'
    }
    $encoding = [System.Text.UTF8Encoding]::new($false, $true)
    $path = $encoding.GetString($identity, 12, [int] $pathLength)
    $offset = 12 + [int] $pathLength
    $sid = $encoding.GetString($identity, $offset, ($identity.Length - $offset))
    if ($path -cne $ExpectedImage -or $sid -cnotmatch '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z') {
        throw 'The protected broker identity does not identify the installed release.'
    }
    $sid
}

function Read-UpdateState {
    param([string] $Value)

    if (-not $Value) { return }
    if ($Value.Length -gt 512) { throw 'The protected release update state is invalid.' }
    $version = '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
    $versionPattern = '\A' + $version + '\z'
    $fields = $Value -split "`t"
    if ($fields.Count -ne 7 -or $fields[0] -cne '1' -or
        $fields[1] -cnotin @('prepared', 'cancelling', 'cancelled', 'committed', 'installed') -or
        $fields[2] -cnotmatch $versionPattern -or $fields[3] -cnotmatch $versionPattern -or
        [version] $fields[3] -le [version] $fields[2] -or
        $fields[4] -cnotmatch '\A[0-9A-F]{64}\z' -or $fields[5] -cnotmatch '\A[0-9A-F]{64}\z' -or
        $fields[4] -ceq $fields[5] -or $fields[6] -cnotin @('auto', 'delayed-auto', 'demand', 'disabled')) {
        throw 'The protected release update state is invalid.'
    }
    [pscustomobject] @{
        Phase = $fields[1]
        OriginalVersion = $fields[2]
        Version = $fields[3]
        OriginalHash = $fields[4]
        Hash = $fields[5]
        Startup = $fields[6]
    }
}

function Assert-ReleaseStateAllowsMaintenance {
    param([Microsoft.Win32.RegistryKey] $Key, [string] $ApprovedHash)

    $state = Read-UpdateState ($Key.GetValue('ReleaseUpdateState'))
    if ($null -ne $state) {
        if ($state.Phase -cnotin @('installed', 'cancelled')) {
            throw 'Complete the pending Mexasafe update before performing maintenance.'
        }
        $installedHash = if ($state.Phase -ceq 'cancelled') { $state.OriginalHash } else { $state.Hash }
        if ($ApprovedHash -and $installedHash -cne $ApprovedHash) {
            throw 'The approved manifest does not match the protected installed release.'
        }
    }
}

function New-ReleaseApplicationDigestRecord {
    param([string] $VerifiedPayload)

    $data = Read-ReleasePayloadManifest $VerifiedPayload
    $record = [byte[]]::new(72)
    $magic = [byte[]] @(0x4d, 0x58, 0x41, 0x50, 0x50, 1, 0, 0)
    $names = @('vault-editor.exe', 'vault-approval.exe')
    $offset = $magic.Length
    if ($data.Format -ge 3) {
        $magic[5] = 2
        $names = @('vault-approval.exe')
        $offset += 32
    }
    $magic.CopyTo($record, 0)
    Set-ReleaseDigestSlots $data.Files $record $offset $names
    return ,$record
}

function New-ReleaseClientDigestRecord {
    param([string] $VerifiedPayload)

    $data = Read-ReleasePayloadManifest $VerifiedPayload
    if ($data.Format -lt 3) { return }
    $record = [byte[]]::new(72)
    $magic = [byte[]] @(0x4d, 0x58, 0x43, 0x4c, 1, 0, 0, 0)
    $magic.CopyTo($record, 0)
    Set-ReleaseDigestSlots $data.Files $record $magic.Length @('vault-desktop.exe', 'vault-sqlite-connector.exe')
    return ,$record
}

function Set-ReleaseDigestSlots {
    param([hashtable] $Files, [byte[]] $Record, [int] $Offset, [string[]] $Names)

    foreach ($name in $names) {
        $hash = $Files[$name]
        if ($hash -isnot [string] -or $hash -cnotmatch '\A[0-9A-F]{64}\z' -or $hash -ceq ('0' * 64)) {
            throw "The verified manifest has an invalid digest for $name."
        }
        for ($index = 0; $index -lt 64; $index += 2) {
            $record[$offset++] = [Convert]::ToByte($hash.Substring($index, 2), 16)
        }
    }
}

function Set-ReleaseApplicationDigests {
    param([Microsoft.Win32.RegistryKey] $Machine, [string] $ServiceSid, [string] $VerifiedPayload)

    $record = New-ReleaseApplicationDigestRecord $VerifiedPayload
    $clients = New-ReleaseClientDigestRecord $VerifiedPayload
    $service = [byte[]]::new(32)
    $manifest = Read-ReleasePayloadManifest $VerifiedPayload
    Set-ReleaseDigestSlots $manifest.Files $service 0 @('vault-service.exe')
    $profile = $null
    if ($manifest.Format -ge 6) {
        $profile = [byte[]]::new(32)
        Set-ReleaseDigestSlots $manifest.Files $profile 0 @('vault-profile-runtime.exe')
    }
    $key = $Machine.OpenSubKey('SOFTWARE\Mexasafe\BrokerPolicy', $true)
    if ($null -eq $key) { throw 'The installed broker policy key is missing.' }
    try {
        Assert-ProtectedRegistryKey $key "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;${ServiceSid})"
        $key.SetValue('ReleaseApplicationDigests', $record, [Microsoft.Win32.RegistryValueKind]::Binary)
        if ($null -eq $clients) {
            $key.DeleteValue('ReleaseClientDigests', $false)
        } else {
            $key.SetValue('ReleaseClientDigests', $clients, [Microsoft.Win32.RegistryValueKind]::Binary)
        }
        $key.SetValue('ReleaseServiceDigest', $service, [Microsoft.Win32.RegistryValueKind]::Binary)
        if ($null -eq $profile) {
            $key.DeleteValue('ReleaseProfileRuntimeDigest', $false)
        } else {
            $key.SetValue('ReleaseProfileRuntimeDigest', $profile, [Microsoft.Win32.RegistryValueKind]::Binary)
        }
        $key.Flush()
    } finally {
        $key.Dispose()
    }
    $discovery = $Machine.OpenSubKey('SOFTWARE\Mexasafe', $true)
    if ($null -eq $discovery) { throw 'The protected Mexasafe installation is missing.' }
    try {
        Assert-ProtectedRegistryKey $discovery (Get-DiscoveryRegistryDacl)
        $discovery.SetValue('ReleaseServiceDigest', $service, [Microsoft.Win32.RegistryValueKind]::Binary)
        $discovery.Flush()
    } finally {
        $discovery.Dispose()
    }
}

function Assert-ReleaseSignature {
    param([System.IO.FileInfo] $File, [string] $SignerSha256)

    $signature = Get-AuthenticodeSignature -LiteralPath $File.FullName
    if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
        $null -eq $signature.SignerCertificate -or $null -eq $signature.TimeStamperCertificate) {
        throw "A trusted, timestamped embedded signature is required: $($File.Name)"
    }
    if ((Get-ReleaseCertificateSha256 $signature.SignerCertificate) -ine $SignerSha256) {
        throw "Unexpected release signer: $($File.Name)"
    }
}

function Get-ReleaseCertificateSha256 {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)

    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        [System.BitConverter]::ToString($sha256.ComputeHash($Certificate.RawData)).Replace('-', '')
    } finally {
        $sha256.Dispose()
    }
}

function Write-NewReleaseDataFile {
    param([string] $Path, [string[]] $Lines)

    $stream = [System.IO.File]::Open(
        $path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None
    )
    try {
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($lines -join "`r`n")
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush($true)
    } finally {
        $stream.Dispose()
    }
    Get-Item -LiteralPath $path
}

function Get-ReleaseBundlePayloadFormat {
    param([ValidateSet(1, 2, 3, 4, 5, 6)] [int] $Format)

    if ($Format -eq 1) { 2 } elseif ($Format -ge 4) { $Format } else { 3 }
}

function Get-ReleaseBundleGroups {
    param([ValidateSet(1, 2, 3, 4, 5, 6)] [int] $Format = 3,
        [switch] $OmitStartupTool, [switch] $OmitApplicationProfileTool,
        [switch] $OmitCompanionAccountTool, [switch] $OmitBackupTools)

    $tools = @('Install-Mexasafe.ps1', 'Repair-Mexasafe.ps1', 'Update-Mexasafe.ps1',
               'Uninstall-Mexasafe.ps1', 'Test-ReleasePayload.ps1', 'ReleasePayload.psm1')
    if ($Format -eq 4) {
        $tools += @('New-WorkspaceVolume.ps1', 'Promote-RestoredVault.ps1', 'Invoke-VaultBackup.ps1',
                    'Test-ApplicationProfile.ps1')
        if (-not $OmitStartupTool) { $tools += 'Prepare-MexasafeStartup.ps1' }
    }
    if ($Format -ge 5 -and -not $OmitApplicationProfileTool) {
        $tools += 'Test-ApplicationProfile.ps1'
    }
    if ($Format -ge 5 -and -not $OmitCompanionAccountTool) {
        $tools += 'CompanionAccount.psm1'
    }
    if ($Format -ge 5 -and -not $OmitBackupTools) {
        $tools += @('Invoke-VaultBackup.ps1', 'Promote-RestoredVault.ps1')
    }
    @{ Name = 'Tools'; Path = 'tools'; Names = $tools }
    if ($Format -lt 3) {
        @{
            Name = 'PostgreSql'
            Path = 'postgresql'
            Names = @('Initialize-Roles.sql', 'Initialize-Gateway.sql', 'Install-Record-History.sql',
                      'Install-Record-Quota.sql', 'Initialize-AuditRoles.sql', 'Install-AuditArchive.sql')
        }
    }
}

function Get-ReleaseBundleInventory {
    param(
        [string] $Path,
        [ValidateSet(1, 2, 3, 4, 5, 6)] [int] $Format = 3,
        [switch] $IncludesManifest,
        [switch] $OmitStartupTool,
        [switch] $OmitApplicationProfileTool,
        [switch] $OmitCompanionAccountTool,
        [switch] $OmitBackupTools
    )

    $directory = Get-ReleasePayloadDirectory $Path
    $groups = @(Get-ReleaseBundleGroups $Format -OmitStartupTool:$OmitStartupTool `
        -OmitApplicationProfileTool:$OmitApplicationProfileTool -OmitCompanionAccountTool:$OmitCompanionAccountTool `
        -OmitBackupTools:$OmitBackupTools)
    $rootCount = 2 + $groups.Count + [int] $IncludesManifest.IsPresent
    if (@(Get-ChildItem -LiteralPath $directory -Force).Count -ne $rootCount) {
        throw 'Unexpected entries in the release bundle.'
    }
    $inventory = [ordered] @{ Architectures = [ordered] @{} }
    foreach ($architecture in @('x64', 'ARM64')) {
        $payload = Get-ReleasePayloadDirectory (Join-Path $directory $architecture)
        $inventory.Architectures[$architecture] = Get-ReleasePayloadFile $payload 'ReleaseManifest.psd1'
    }
    foreach ($group in $groups) {
        $inventory[$group.Name] = [ordered] @{}
        $folder = Get-ReleasePayloadDirectory (Join-Path $directory $group.Path)
        if (@(Get-ChildItem -LiteralPath $folder -Force).Count -ne $group.Names.Count) {
            throw "Unexpected entries in release bundle directory $($group.Path)."
        }
        foreach ($name in $group.Names) {
            $inventory[$group.Name][$name] = Get-ReleasePayloadFile $folder $name
        }
    }
    $inventory
}

Export-ModuleMember -Function Confirm-MexasafeMaintenance, Read-InstallPolicy, Get-ReleasePayloadNames, Get-ReleasePayloadDirectory, Get-ReleasePayloadFile, Read-ReleasePayloadManifest,
    Read-MexasafeInstalledBrokerPolicy, Test-MexasafePolicyUsesCompanion, Test-MexasafePolicyUsesReleaseBrowser,
    Test-MexasafePolicyUsesSignedInWorkspaceDesktop, New-MexasafeComLaunchRestriction,
    Assert-ReleaseArchitecture, New-InstallDirectory, Copy-InstallPayload, Get-NativeReleaseArchitecture,
    Get-ProtectedProgramFiles, Assert-ProtectedReleaseDirectory, Get-PublishedReleaseDacl, Assert-PublishedReleaseDirectory,
    Assert-InstalledReleaseInventory, Stop-MexasafeService, Get-StoppedMexasafeService, Invoke-MexasafeScopedMaintenance, Read-BrokerIdentityRecord, Assert-ProtectedRegistryKey, Get-DiscoveryRegistryDacl,
    Get-MexasafeCompanionRuntime, Register-MexasafeCompanionRuntime, Stop-MexasafeCompanionRuntime, Remove-MexasafeCompanionRuntime,
    Read-UpdateState, Assert-ReleaseStateAllowsMaintenance, Assert-ReleaseSignature, Get-ReleaseCertificateSha256, Write-NewReleaseDataFile,
    Get-ReleaseBundlePayloadFormat, Get-ReleaseBundleGroups, Get-ReleaseBundleInventory, Copy-ReleasePayloadToStage, New-ReleaseApplicationDigestRecord, New-ReleaseClientDigestRecord,
    Set-ReleaseApplicationDigests, Assert-InstallPolicyImages, Set-MexasafeExplorerRegistration, Get-WorkspaceDriverFileNames, Assert-WorkspaceDriverPackage,
    Get-WorkspaceSignTool, Assert-WorkspaceDriverKernelTrust,
    Get-MexasafeServiceStartupMode, Set-MexasafeServiceStartupMode, Assert-WorkspaceBrokerDependency, Assert-NoPendingWorkspaceRepair, Assert-NoPendingRestorePolicy,
    Assert-InstalledWorkspaceDriver, Confirm-WorkspaceDriverRegistration, Assert-WorkspaceDriverRebootComplete, Register-WorkspaceDriver, Set-WorkspaceDriverLoaded,
    Register-WorkspaceRestoreTask, Unregister-WorkspaceRestoreTask, Test-MexasafePolicyUsesWinFsp,
    Get-WinFspDriverService, Start-WinFspDriver, Register-WinFspDriverTask, Unregister-WinFspDriverTask, Sync-WinFspDriverTask
