param([switch]$LaunchChild, [switch]$ExpectDenied)
$ErrorActionPreference = 'Stop'
try {
    $root = [Console]::ReadLine()
    if ($ExpectDenied) {
        try { $null = [IO.File]::ReadAllBytes((Join-Path $root 'Primary')) }
        catch [UnauthorizedAccessException] { Write-Output 'PASS unadmitted process denied'; exit 0 }
        throw 'Unadmitted process obtained protected bytes.'
    }
    if ([IntPtr]::Size -ne 4) { throw 'Fixture must execute under WOW64.' }
    if ($LaunchChild) {
        foreach ($image in @([Diagnostics.Process]::GetCurrentProcess().MainModule.FileName, "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe")) {
            # Sysnative reaches the actual x64 image from this WOW64 launcher.
            if ($image -like '*\System32\*') { $image = $image.Replace('\System32\', '\Sysnative\') }
            $args = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $PSCommandPath + '"'
            if ($image -like '*\Sysnative\*') { $args += ' -ExpectDenied' }
            $info = [Diagnostics.ProcessStartInfo]::new($image, $args)
            $info.UseShellExecute = $false
            $info.CreateNoWindow = $true
            $info.RedirectStandardInput = $true
            $info.RedirectStandardOutput = $true
            $info.RedirectStandardError = $true
            $process = [Diagnostics.Process]::Start($info)
            try {
                $stdout = $process.StandardOutput.ReadToEndAsync()
                $stderr = $process.StandardError.ReadToEndAsync()
                $process.StandardInput.WriteLine($root)
                $process.StandardInput.Close()
                if (!$process.WaitForExit(30000)) { $process.Kill(); throw 'Child fixture timed out.' }
                [Console]::Write($stdout.GetAwaiter().GetResult())
                [Console]::Error.Write($stderr.GetAwaiter().GetResult())
                if ($process.ExitCode -ne 0) { throw "Child fixture failed: $($process.ExitCode)" }
            } finally { $process.Dispose() }
        }
        exit 0
    }
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class RelativeReader {
    [StructLayout(LayoutKind.Sequential)] struct UnicodeString {
        public ushort Length, MaximumLength;
        public IntPtr Buffer;
    }
    [StructLayout(LayoutKind.Sequential)] struct ObjectAttributes {
        public uint Length;
        public IntPtr RootDirectory, ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor, SecurityQualityOfService;
    }
    [StructLayout(LayoutKind.Sequential)] struct IoStatus {
        public IntPtr Status, Information;
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool ReadFile(SafeFileHandle file, byte[] bytes, uint length, out uint count, IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle file, int infoClass, IntPtr buffer, uint length);
    [DllImport("ntdll.dll")]
    static extern int NtCreateFile(out SafeFileHandle handle, uint access, ref ObjectAttributes attributes, out IoStatus status, IntPtr allocation, uint fileAttributes, uint share, uint disposition, uint options, IntPtr ea, uint eaLength);
    static void Check(SafeFileHandle file) {
        if (file.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
    }
    static void Read(SafeFileHandle file) {
        byte[] bytes = new byte[64]; uint count;
        if (!ReadFile(file, bytes, 64, out count, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error());
        if (System.Text.Encoding.ASCII.GetString(bytes, 0, (int)count) != "primary synthetic content") throw new Exception("Synthetic bytes mismatch");
    }
    public static void Run(string root) {
        using (SafeFileHandle absolute = CreateFileW(root + "\\Primary", 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
            Check(absolute); Read(absolute);
        }
        using (SafeFileHandle directory = CreateFileW(root, 0x80000000, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero)) {
            Check(directory);
            IntPtr basic = Marshal.AllocHGlobal(40);
            try {
                if (!GetFileInformationByHandleEx(directory, 0, basic, 40)) throw new Win32Exception(Marshal.GetLastWin32Error());
                if ((Marshal.ReadInt32(basic, 32) & 0x10) == 0) throw new Exception("Root is not a directory");
            } finally { Marshal.FreeHGlobal(basic); }
            IntPtr text = Marshal.StringToHGlobalUni("Primary");
            IntPtr name = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UnicodeString)));
            try {
                UnicodeString value = new UnicodeString { Length = 14, MaximumLength = 16, Buffer = text };
                Marshal.StructureToPtr(value, name, false);
                ObjectAttributes attributes = new ObjectAttributes { Length = (uint)Marshal.SizeOf(typeof(ObjectAttributes)), RootDirectory = directory.DangerousGetHandle(), ObjectName = name, Attributes = 0x40 };
                IoStatus io; SafeFileHandle relative;
                int status = NtCreateFile(out relative, 0x80100000, ref attributes, out io, IntPtr.Zero, 0, 7, 1, 0x60, IntPtr.Zero, 0);
                using (relative) {
                    if (status < 0) throw new Exception("NtCreateFile relative status=0x" + status.ToString("X8"));
                    Read(relative);
                }
            } finally { Marshal.FreeHGlobal(name); Marshal.FreeHGlobal(text); }
        }
    }
}
'@
    [RelativeReader]::Run($root)
    Write-Output 'PASS WOW64 absolute read, root open and NtCreateFile relative read'
    exit 0
} catch {
    [Console]::Error.WriteLine($_.Exception.ToString())
    exit 1
}
