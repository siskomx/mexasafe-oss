#requires -Version 7
# The test opens synthetic data on a local MEMFS mount only.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $ProbePath,
    [string] $PhysicalFidoInstance
)

$ErrorActionPreference = 'Stop'
$probe = Get-Item -LiteralPath $ProbePath
if ($probe -isnot [IO.FileInfo] -or $probe.Name -ine 'winfsp-session-probe.exe') {
    throw 'Supply the locally built WinFsp session probe.'
}

# ADR 0776: in the attended mode, OEM HID presence is the holder test trigger.
function Test-FidoInstancePresent {
    $present = @(Get-PnpDevice -PresentOnly -Class HIDClass -ErrorAction Stop |
        Where-Object { $_.InstanceId -ieq $PhysicalFidoInstance -and $_.FriendlyName -eq 'HID-compliant fido' })
    return $present.Count -eq 1
}

if ($PhysicalFidoInstance -and
    ($PhysicalFidoInstance -notmatch '^HID\\VID_1050&' -or !(Test-FidoInstancePresent))) {
    throw 'Physical holder mode requires the exact connected YubiKey FIDO interface.'
}

if (-not ('MexasafeLab.ProbeFile' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace MexasafeLab {
    public static class ProbeFile {
        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenProcess(uint access, bool inheritHandle, uint pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern IntPtr OpenThread(uint access, bool inheritHandle, uint tid);

        [DllImport("kernel32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool FlushFileBuffers(SafeFileHandle file);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ReadProcessMemory(
            IntPtr process, IntPtr address, [Out] byte[] buffer,
            UIntPtr size, out UIntPtr bytesRead);
    }
}
'@
}

function Read-ProbeMessage {
    param([Diagnostics.Process] $Process)
    $line = $Process.StandardOutput.ReadLineAsync()
    if (!$line.Wait(10000) -or $null -eq $line.Result) {
        throw 'WinFsp probe exited or stopped responding.'
    }
    return $line.Result
}

function Assert-ProbeMessage {
    param([Diagnostics.Process] $Process, [string] $Expected)
    if ((Read-ProbeMessage $Process) -ne $Expected) {
        throw "WinFsp session probe did not report $Expected."
    }
}

function Read-ProbeOrigins {
    param([Diagnostics.Process] $Process)
    $line = Read-ProbeMessage $Process
    if ($line -notmatch '^ORIGIN(?: [0-9]+){9}$') {
        throw 'WinFsp probe did not report request-origin observations.'
    }
    $values = $line.Split(' ')
    [pscustomobject] @{
        OpensWithPid = [int] $values[1]
        OpensWithoutPid = [int] $values[2]
        ReadsWithPid = [int] $values[3]
        ReadsWithoutPid = [int] $values[4]
        WritesWithPid = [int] $values[5]
        WritesWithoutPid = [int] $values[6]
        FlushesWithPid = [int] $values[7]
        FlushesWithoutPid = [int] $values[8]
        SamePidOpenTokensRejected = [int] $values[9]
    }
}

function Start-Probe {
    param([string[]] $Arguments)
    $start = [Diagnostics.ProcessStartInfo]::new($probe.FullName)
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $true
    $start.RedirectStandardOutput = $true
    $winFspBin = Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'WinFsp/bin'
    $start.Environment['PATH'] = $winFspBin + ';' + $start.Environment['PATH']
    foreach ($argument in $Arguments) { $start.ArgumentList.Add($argument) }
    return [Diagnostics.Process]::Start($start)
}

function Stop-Probe {
    param([Diagnostics.Process] $Process)
    if (!$Process) { return }
    try {
        if (!$Process.HasExited) {
            try {
                $Process.StandardInput.WriteLine('q')
                $Process.StandardInput.Close()
            } catch [IO.IOException] {}
            if (!$Process.WaitForExit(10000)) { $Process.Kill(); $null = $Process.WaitForExit(10000) }
        }
    } finally { $Process.Dispose() }
}

function Test-ProbeMode {
    param([ValidateSet('cached', 'uncached')][string] $Mode)

    $scratch = Join-Path ([IO.Path]::GetTempPath()) ('mexasafe-winfsp-session-' + [guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($scratch)
    $mount = Join-Path $scratch 'mount'
    $file = Join-Path $mount 'synthetic.bin'
    $process = $stream = $mapping = $view = $null
    try {
        $process = Start-Probe @($mount, [string] $PID, $Mode)
        Assert-ProbeMessage $process 'READY'

        $contents = [byte[]]::new(65537)
        $contents[0] = 83
        $contents[65536] = 97
        [IO.File]::WriteAllBytes($file, $contents)
        $childCommand = "try { [IO.File]::ReadAllBytes('" + $file.Replace("'", "''") +
            "') | Out-Null; [Console]::Write('OPENED') } catch [UnauthorizedAccessException] { [Console]::Write('DENIED') }"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childCommand))
        $childResult = & (Join-Path $PSHOME 'pwsh.exe') -NoProfile -NonInteractive -EncodedCommand $encoded
        if ($LASTEXITCODE -ne 0 -or $childResult -notin @('OPENED', 'DENIED')) {
            throw 'The unrelated-process check did not return a result.'
        }

        $stream = [IO.FileStream]::new($file, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite,
            [IO.FileShare]::ReadWrite, 1, [IO.FileOptions]::RandomAccess)
        if ($stream.ReadByte() -ne 83) { throw 'The authorized read control failed.' }
        $stream.Position = 1
        $stream.WriteByte(42)
        $stream.Flush($true)
        if (![MexasafeLab.ProbeFile]::FlushFileBuffers($stream.SafeFileHandle)) {
            throw 'The authorized native flush control failed.'
        }
        $stream.Position = 1
        if ($stream.ReadByte() -ne 42) { throw 'The authorized write control failed.' }

        $mappingError = $null
        try {
            $mapping = [IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile(
                $stream, [NullString]::Value, 0, [IO.MemoryMappedFiles.MemoryMappedFileAccess]::Read,
                [IO.HandleInheritability]::None, $true)
            $view = $mapping.CreateViewAccessor(0, 0, [IO.MemoryMappedFiles.MemoryMappedFileAccess]::Read)
        } catch [IO.IOException], [UnauthorizedAccessException] {
            $mappingError = $_.Exception.HResult.ToString('X8')
        }
        if ($view -and $view.ReadByte(0) -ne 83) { throw 'The mapped read control failed.' }

        $process.StandardInput.WriteLine('r')
        Assert-ProbeMessage $process 'REVOKED'
        $origins = Read-ProbeOrigins $process
        $canReopen = try { [IO.File]::OpenRead($file).Dispose(); $true } catch [UnauthorizedAccessException] { $false }
        $canRead = try {
            $stream.Position = 0
            $stream.ReadByte() -eq 83
        } catch [IO.IOException], [UnauthorizedAccessException] { $false }
        $canWrite = try {
            $stream.Position = 65536
            $stream.WriteByte(23)
            $true
        } catch [IO.IOException], [UnauthorizedAccessException] { $false }
        $canFlush = [MexasafeLab.ProbeFile]::FlushFileBuffers($stream.SafeFileHandle)
        $heldMapping = if ($view) {
            $buffer = [byte[]]::new(1)
            $read = [UIntPtr]::Zero
            $address = [IntPtr]::Add($view.SafeMemoryMappedViewHandle.DangerousGetHandle(), [int] $view.PointerOffset)
            $readable = [MexasafeLab.ProbeFile]::ReadProcessMemory(
                [IntPtr]::new(-1), $address, $buffer, [UIntPtr]::new([uint32] 1), [ref] $read)
            $readable -and $read.ToUInt64() -eq 1 -and $buffer[0] -eq 83
        } else { $null }

        [pscustomobject] @{
            CacheMode = $Mode
            UnrelatedOpenDenied = $childResult -eq 'DENIED'
            OpenAfterRevoke = $canReopen
            HeldReadAfterRevoke = $canRead
            HeldWriteAfterRevoke = $canWrite
            HeldFlushAfterRevoke = $canFlush
            MappingCreated = [bool] $view
            MappingError = $mappingError
            HeldMappedReadAfterRevoke = $heldMapping
            Origins = $origins
        }
    } finally {
        if ($view) { $view.Dispose() }
        if ($mapping) { $mapping.Dispose() }
        if ($stream) { $stream.Dispose() }
        Stop-Probe $process
        if ([IO.Directory]::Exists($scratch) -and ![IO.Directory]::Exists($mount)) {
            [IO.Directory]::Delete($scratch)
        }
    }
}

function Wait-ProbeMarker {
    param([string] $Path)
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (Test-Path -LiteralPath $Path -PathType Leaf) {
            try {
                $value = [IO.File]::ReadAllText($Path)
                if ($value) { return $value }
            } catch [IO.IOException] {}
        }
        Start-Sleep -Milliseconds 50
    } while ($elapsed.Elapsed.TotalSeconds -lt 10)
    throw "Test holder did not create $Path."
}

function Test-HolderJob {
    $scratch = Join-Path ([IO.Path]::GetTempPath()) ('mexasafe-winfsp-holder-' + [guid]::NewGuid().ToString('N'))
    $null = [IO.Directory]::CreateDirectory($scratch)
    $mount = Join-Path $scratch 'mount'
    $markers = 'holding', 'inspect', 'result'
    $provider = $supervisor = $null
    try {
        $supervisor = Start-Probe @('--supervise', $mount, $scratch)
        if ((Read-ProbeMessage $supervisor) -notmatch '^HOLDER ([1-9][0-9]*) ([1-9][0-9]*)$') {
            throw 'Expected the suspended test holder.'
        }
        $holderPid = [uint32] $Matches[1]
        $holderTid = [uint32] $Matches[2]
        $provider = Start-Probe @($mount, [string] $holderPid, 'uncached')
        Assert-ProbeMessage $provider 'READY'
        $supervisor.StandardInput.WriteLine('s')
        if ((Wait-ProbeMarker (Join-Path $scratch 'holding')) -ne 'ready') {
            throw 'The holder did not open and map the synthetic file.'
        }

        # Duplication, parent selection, memory access, remote threads, and DACL changes.
        foreach ($access in [uint32] 0x40, [uint32] 0x80, [uint32] 0x8, [uint32] 0x10,
            [uint32] 0x20, [uint32] 0x2, [uint32] 0x40000) {
            $handle = [MexasafeLab.ProbeFile]::OpenProcess($access, $false, $holderPid)
            $errorCode = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
            if ($handle -ne [IntPtr]::Zero) {
                $null = [MexasafeLab.ProbeFile]::CloseHandle($handle)
                throw "A same-user process received holder access $access."
            }
            if ($errorCode -ne 5) { throw "Expected access denied for holder access $access, got $errorCode." }
        }
        # THREAD_SET_CONTEXT, THREAD_SUSPEND_RESUME, THREAD_DIRECT_IMPERSONATION and WRITE_DAC.
        foreach ($access in [uint32] 0x10, [uint32] 0x2, [uint32] 0x200, [uint32] 0x40000) {
            $handle = [MexasafeLab.ProbeFile]::OpenThread($access, $false, $holderTid)
            $errorCode = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
            if ($handle -ne [IntPtr]::Zero) {
                $null = [MexasafeLab.ProbeFile]::CloseHandle($handle)
                throw "A same-user process received holder thread access $access."
            }
            if ($errorCode -ne 5) { throw "Expected access denied for holder thread access $access, got $errorCode." }
        }
        $physicalRemoval = $false
        if ($PhysicalFidoInstance) {
            if (!(Test-FidoInstancePresent)) { throw 'The YubiKey was removed before the holder checks finished.' }
            Write-Host 'The private holder has a live mapping. Unplug the YubiKey now.'
            $deadline = [DateTime]::UtcNow.AddSeconds(180)
            do {
                Start-Sleep -Milliseconds 300
                $physicalRemoval = !(Test-FidoInstancePresent)
            } while (!$physicalRemoval -and [DateTime]::UtcNow -lt $deadline)
            if (!$physicalRemoval) { throw 'The YubiKey remained connected while the mapped holder was live.' }
        }
        $provider.StandardInput.WriteLine('r')
        Assert-ProbeMessage $provider 'REVOKED'
        $origins = Read-ProbeOrigins $provider
        if ($origins.SamePidOpenTokensRejected -eq 0) {
            throw 'The WinFsp callback did not reject an open with an altered effective token.'
        }
        [IO.File]::WriteAllText((Join-Path $scratch 'inspect'), 'inspect')
        $holderResult = Wait-ProbeMarker (Join-Path $scratch 'result')
        if ($holderResult -notin @('save-denied;mapping-readable', 'save-denied;mapping-unreadable')) {
            throw "Expected denied native write and flush, got $holderResult."
        }
        $supervisor.StandardInput.WriteLine('k')
        Assert-ProbeMessage $supervisor 'HOLDER_EXITED'
        $heldFile = Join-Path $mount 'synthetic.bin'
        try {
            [IO.File]::OpenRead($heldFile).Dispose()
            throw 'An unrelated process reopened the file after the job emptied.'
        } catch [UnauthorizedAccessException] {}
        [pscustomobject] @{
            HolderJob = 'Terminated and empty'
            OtherProcessAccess = 'Denied for handle duplication, memory, parent selection, process and thread control, and DACL changes'
            OtherProcessReopenAfterJobExit = 'Denied'
            HeldHandleWriteAndFlushAfterRevoke = 'Denied'
            HeldMappingBeforeJobExit = $holderResult.EndsWith(';mapping-readable')
            HolderProcessAfterJobExit = 'Exited'
            PhysicalRemovalObserved = $physicalRemoval
            Origins = $origins
        }
    } finally {
        Stop-Probe $supervisor
        Stop-Probe $provider
        foreach ($marker in $markers) {
            [IO.File]::Delete((Join-Path $scratch $marker))
        }
        if ([IO.Directory]::Exists($scratch) -and ![IO.Directory]::Exists($mount)) {
            [IO.Directory]::Delete($scratch)
        }
    }
}

if ($PhysicalFidoInstance) {
    Test-HolderJob
    return
}

$cached = Test-ProbeMode cached
$uncached = Test-ProbeMode uncached
$cached
$uncached
foreach ($observed in $cached, $uncached) {
    if (!$observed.UnrelatedOpenDenied -or $observed.OpenAfterRevoke -or $observed.HeldFlushAfterRevoke) {
        throw "Open or flush enforcement failed in $($observed.CacheMode) mode."
    }
}
if ($uncached.HeldReadAfterRevoke -or $uncached.HeldWriteAfterRevoke) {
    throw 'The uncached probe did not deny I/O through an existing handle after revocation.'
}
$uncached.Origins
if ($uncached.Origins.OpensWithPid -eq 0 -or
    $uncached.Origins.ReadsWithoutPid -eq 0 -or
    $uncached.Origins.WritesWithoutPid -eq 0 -or
    $uncached.Origins.FlushesWithoutPid -eq 0) {
    throw 'The uncached provider did not observe every required callback kind.'
}
Test-HolderJob
