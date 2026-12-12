# Run the stock WinFsp sample on a disposable mount with synthetic data.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $MemfsPath,
    [switch] $PurgeOnCleanup
)

$ErrorActionPreference = 'Stop'
$memfs = Get-Item -LiteralPath $MemfsPath
if ($memfs -isnot [IO.FileInfo] -or $memfs.Name -ine 'memfs-x64.exe' -or
    ($memfs.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Supply the installed x64 WinFsp Developer MEMFS executable.'
}

if (-not ('MexasafeLab.MemoryRead' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace MexasafeLab {
    public static class MemoryRead {
        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool ReadProcessMemory(
            IntPtr process, IntPtr address, [Out] byte[] buffer,
            UIntPtr size, out UIntPtr bytesRead);
    }
}
'@
}

function Read-HeldByte {
    param([IO.FileStream] $Stream, [long] $Offset, [byte] $Expected)
    try {
        $Stream.Position = $Offset
        return $Stream.ReadByte() -eq $Expected
    } catch [IO.IOException] {
        return $false
    }
}

$scratch = Join-Path ([IO.Path]::GetTempPath()) ('mexasafe-winfsp-' + [guid]::NewGuid().ToString('N'))
$null = [IO.Directory]::CreateDirectory($scratch)
$mount = Join-Path $scratch 'mount'
$file = Join-Path $mount 'synthetic.bin'
$provider = $stream = $map = $view = $null
try {
    $arguments = @('-i', '-F', 'NTFS', '-n', '16', '-s', '131072', '-m', ('"' + $mount + '"'))
    if ($PurgeOnCleanup) { $arguments += '-f' }
    $provider = Start-Process -FilePath $memfs.FullName -PassThru -WindowStyle Hidden -ArgumentList $arguments
    $until = [Diagnostics.Stopwatch]::StartNew()
    do {
        $mounted = Get-Item -LiteralPath $mount -Force -ErrorAction SilentlyContinue
        if ($mounted -and ($mounted.Attributes -band [IO.FileAttributes]::ReparsePoint)) { break }
        if ($provider.HasExited -or $until.Elapsed.TotalSeconds -ge 10) {
            throw 'MEMFS did not create the scratch mount.'
        }
        Start-Sleep -Milliseconds 100
    } while ($true)

    $content = [byte[]]::new(131072)
    $content[0] = 83
    $content[65536] = 94
    [IO.File]::WriteAllBytes($file, $content)
    $command = "[Console]::Write([IO.File]::ReadAllBytes('" + $file.Replace("'", "''") + "')[0])"
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $reader = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
    $otherProcess = (& $reader -NoProfile -NonInteractive -EncodedCommand $encoded) -eq '83'
    if ($LASTEXITCODE -ne 0) { throw 'The independent MEMFS reader failed.' }

    $stream = [IO.FileStream]::new(
        $file, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read, 1,
        [IO.FileOptions]::RandomAccess)
    $map = [IO.MemoryMappedFiles.MemoryMappedFile]::CreateFromFile(
        $file, [IO.FileMode]::Open, [NullString]::Value, 0, [IO.MemoryMappedFiles.MemoryMappedFileAccess]::Read)
    $view = $map.CreateViewAccessor(0, 0, [IO.MemoryMappedFiles.MemoryMappedFileAccess]::Read)
    if (!(Read-HeldByte $stream 0 83) -or $view.ReadByte(0) -ne 83) {
        throw 'The before-shutdown control reads failed.'
    }

    $provider.Kill()
    if (!$provider.WaitForExit(10000)) { throw 'MEMFS did not terminate.' }
    $reopen = try { [IO.File]::OpenRead($file).Dispose(); $true } catch [IO.IOException] { $false }
    $mappedByte = [byte[]]::new(1)
    $bytesRead = [UIntPtr]::Zero
    # ReadProcessMemory reports an inaccessible page without faulting this process.
    $address = [IntPtr]::Add($view.SafeMemoryMappedViewHandle.DangerousGetHandle(), [int] $view.PointerOffset)
    $mapped = [MexasafeLab.MemoryRead]::ReadProcessMemory(
        [IntPtr]::new(-1), $address, $mappedByte, [UIntPtr]::new([uint32] 1), [ref] $bytesRead)
    [pscustomobject] @{
        PurgeOnCleanup = $PurgeOnCleanup.IsPresent
        IndependentSameUserRead = $otherProcess
        ReopenAfterProviderExit = $reopen
        PreviouslyReadOffsetAfterProviderExit = Read-HeldByte $stream 0 83
        OtherOffsetAfterProviderExit = Read-HeldByte $stream 65536 94
        MappedByteAfterProviderExit = $mapped -and $bytesRead.ToUInt64() -eq 1 -and $mappedByte[0] -eq 83
    }
} finally {
    if ($view) { $view.Dispose() }
    if ($map) { $map.Dispose() }
    if ($stream) { $stream.Dispose() }
    if ($provider) {
        if (!$provider.HasExited) { $provider.Kill(); $null = $provider.WaitForExit(10000) }
        $provider.Dispose()
    }
    if ([IO.Directory]::Exists($scratch) -and ![IO.Directory]::Exists($mount)) {
        [IO.Directory]::Delete($scratch)
    } elseif ([IO.Directory]::Exists($scratch)) {
        Write-Warning "The scratch mount still exists at $mount."
    }
}
