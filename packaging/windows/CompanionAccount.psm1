# Provision the local Windows identity used for a paired Mexasafe workspace.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'ReleasePayload.psm1') -Scope Local
Import-Module (Join-Path $PSHOME 'Modules\CimCmdlets\CimCmdlets.psd1') -Scope Local

function Initialize-CompanionAccountNative {
    if ('Mexasafe.CompanionAccountNative' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Mexasafe {
    public static class CompanionAccountNative {
        [StructLayout(LayoutKind.Sequential)]
        private struct ObjectAttributes {
            public uint Length;
            public IntPtr RootDirectory, ObjectName;
            public uint Attributes;
            public IntPtr SecurityDescriptor, SecurityQualityOfService;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct UnicodeString {
            public ushort Length, MaximumLength;
            public IntPtr Buffer;

            public UnicodeString(IntPtr buffer, int characters) {
                Length = checked((ushort)(characters * 2));
                MaximumLength = checked((ushort)(Length + 2));
                Buffer = buffer;
            }
        }

        [DllImport("advapi32.dll")]
        private static extern uint LsaOpenPolicy(IntPtr system, ref ObjectAttributes attributes,
            uint access, out IntPtr policy);
        [DllImport("advapi32.dll")]
        private static extern uint LsaClose(IntPtr handle);
        [DllImport("advapi32.dll")]
        private static extern uint LsaNtStatusToWinError(uint status);
        [DllImport("advapi32.dll")]
        private static extern uint LsaAddAccountRights(IntPtr policy, byte[] sid,
            [In] UnicodeString[] rights, uint count);
        [DllImport("advapi32.dll", EntryPoint = "LsaStorePrivateData")]
        private static extern uint StorePrivateData(IntPtr policy, ref UnicodeString name,
            ref UnicodeString value);
        [DllImport("advapi32.dll", EntryPoint = "LsaStorePrivateData")]
        private static extern uint DeletePrivateData(IntPtr policy, ref UnicodeString name,
            IntPtr value);
        [DllImport("advapi32.dll")]
        private static extern uint LsaRetrievePrivateData(IntPtr policy, ref UnicodeString name,
            out IntPtr value);
        [DllImport("advapi32.dll")]
        private static extern uint LsaFreeMemory(IntPtr buffer);

        [DllImport("userenv.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int CreateProfile(string sid, string name, StringBuilder path, uint characters);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr attributes,
            uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(SafeFileHandle handle, uint control, IntPtr input, uint inputLength,
            [Out] byte[] output, uint outputLength, out uint written, IntPtr overlapped);

        [StructLayout(LayoutKind.Sequential)]
        private struct DiskExtent {
            public uint DiskNumber;
            public long StartingOffset, ExtentLength;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct VolumeDiskExtents {
            public uint Count;
            public DiskExtent Extent;
        }

        [DllImport("kernel32.dll", EntryPoint = "DeviceIoControl", SetLastError = true)]
        private static extern bool ReadVolumeExtents(SafeFileHandle handle, uint control, IntPtr input, uint inputLength,
            out VolumeDiskExtents output, uint outputLength, out uint written, IntPtr overlapped);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool GetVolumePathNamesForVolumeNameW(string volume, [Out] char[] paths,
            uint length, out uint required);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool GetVolumeNameForVolumeMountPointW(string path, StringBuilder volume, uint length);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool SetVolumeMountPointW(string path, string volume);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool DeleteVolumeMountPointW(string path);

        public static void AssertPrivateProfileVolume(uint expectedDisk, string volume) {
            const uint GetVolumeDiskExtents = 0x00560000;
            uint expectedSize = (uint)Marshal.SizeOf(typeof(VolumeDiskExtents));
            using (var handle = CreateFileW(volume.TrimEnd('\\'), 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero)) {
                if (handle.IsInvalid)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Open companion profile volume");
                VolumeDiskExtents extents;
                uint written;
                if (!ReadVolumeExtents(handle, GetVolumeDiskExtents, IntPtr.Zero, 0, out extents,
                        expectedSize, out written, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Read companion profile volume disk extents");
                if (written != expectedSize || extents.Count != 1 || extents.Extent.DiskNumber != expectedDisk ||
                        extents.Extent.StartingOffset <= 0 || extents.Extent.ExtentLength <= 0)
                    throw new IOException("The companion profile volume is not on the expected attached disk.");
            }

            var paths = new char[2];
            uint required;
            if (!GetVolumePathNamesForVolumeNameW(volume, paths, (uint)paths.Length, out required)) {
                int error = Marshal.GetLastWin32Error();
                if (error != 234) // A drive letter or folder cannot fit in the empty-list buffer.
                    throw new Win32Exception(error, "Check companion profile volume mount paths");
                throw new IOException("The companion profile volume already has a drive letter or mounted folder.");
            }
            if (paths[0] != '\0')
                throw new IOException("The companion profile volume already has a drive letter or mounted folder.");
        }

        private static void AssertProfileMount(string path, string expectedVolume) {
            var actual = new StringBuilder(64);
            if (!GetVolumeNameForVolumeMountPointW(path, actual, (uint)actual.Capacity))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Read companion profile folder mount");
            if (!String.Equals(actual.ToString(), expectedVolume, StringComparison.OrdinalIgnoreCase))
                throw new IOException("The companion profile folder does not reference the expected volume.");
        }

        public static void MountProfileVolume(uint expectedDisk, string volume, string folder) {
            AssertPrivateProfileVolume(expectedDisk, volume);
            if ((File.GetAttributes(folder) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("The companion profile mount folder is a reparse point.");
            using (var entries = Directory.EnumerateFileSystemEntries(folder).GetEnumerator()) {
                if (entries.MoveNext())
                    throw new IOException("The companion profile mount folder is not empty.");
            }
            string path = folder.TrimEnd('\\') + "\\";
            if (!SetVolumeMountPointW(path, volume))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Mount companion profile volume");
            AssertProfileMount(path, volume);
        }

        public static void UnmountProfileVolume(string volume, string folder) {
            string path = folder.TrimEnd('\\') + "\\";
            AssertProfileMount(path, volume);
            if (!DeleteVolumeMountPointW(path))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Unmount companion profile volume");
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetFileInformationByHandle(SafeFileHandle handle, int kind, ref uint flags, uint size);

        public static void DeleteLegacyProfileEntry(string path) {
            const uint Delete = 0x00010000;
            const uint OpenLink = 0x00200000;
            const uint BackupSemantics = 0x02000000;
            const int FileDispositionInfoEx = 21;
            uint disposition = 0x01 | 0x02 | 0x10; // Delete, POSIX semantics, ignore read-only attribute.
            using (var handle = CreateFileW(path, Delete, 0, IntPtr.Zero, 3, OpenLink | BackupSemantics, IntPtr.Zero)) {
                if (handle.IsInvalid)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Open legacy profile entry for retirement");
                if (!SetFileInformationByHandle(handle, FileDispositionInfoEx, ref disposition, sizeof(uint)))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Retire legacy profile entry");
            }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct FindStreamData {
            public long Size;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)]
            public string Name;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern IntPtr FindFirstStreamW(string path, int level, out FindStreamData data, uint flags);

        [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true)]
        private static extern bool FindNextStreamW(IntPtr find, out FindStreamData data);

        [DllImport("kernel32.dll")]
        private static extern bool FindClose(IntPtr find);

        public sealed class RecoveryStream {
            public readonly string Stream;
            public readonly long Length;

            public RecoveryStream(string name, long length) {
                Stream = name;
                Length = length;
            }
        }

        public static RecoveryStream[] ReadRecoveryStreams(string path) {
            const int EndOfFile = 38;
            FindStreamData data;
            IntPtr find = FindFirstStreamW(path, 0, out data, 0);
            if (find == new IntPtr(-1)) {
                int error = Marshal.GetLastWin32Error();
                if (error == EndOfFile) return new RecoveryStream[0];
                throw new Win32Exception(error, "Enumerate companion recovery data streams");
            }
            try {
                var streams = new List<RecoveryStream>();
                do {
                    const string dataType = ":$DATA";
                    if (data.Size < 0 || data.Name.Length <= dataType.Length || data.Name[0] != ':' ||
                        !data.Name.EndsWith(dataType, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidOperationException("Invalid companion recovery data stream metadata.");
                    string name = data.Name == "::$DATA" ? ":$DATA" :
                        data.Name.Substring(1, data.Name.Length - dataType.Length - 1);
                    streams.Add(new RecoveryStream(name, data.Size));
                } while (FindNextStreamW(find, out data));
                int error = Marshal.GetLastWin32Error();
                if (error != EndOfFile) throw new Win32Exception(error, "Enumerate companion recovery data streams");
                return streams.ToArray();
            } finally {
                FindClose(find);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Luid { public uint Low; public int High; }

        [StructLayout(LayoutKind.Sequential)]
        private struct TokenPrivilege { public uint Count; public Luid Id; public uint Attributes; }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeFileHandle token);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        private static extern bool LookupPrivilegeValueW(string system, string name, out Luid id);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(SafeFileHandle token, bool disable, ref TokenPrivilege privilege,
            uint size, out TokenPrivilege previous, out uint written);

        public static void RestoreRecoverySecurity(string path, bool directory, string descriptor) {
            RestoreRecoveryDescriptor(path, directory, descriptor,
                AccessControlSections.Owner | AccessControlSections.Group | AccessControlSections.Access,
                "SeRestorePrivilege");
        }

        public static void RestoreRecoveryAudit(string path, bool directory, string descriptor) {
            RestoreRecoveryDescriptor(path, directory, descriptor, AccessControlSections.Audit, "SeSecurityPrivilege");
        }

        private static void RestoreRecoveryDescriptor(string path, bool directory, string descriptor,
                AccessControlSections sections, string privilege) {
            SafeFileHandle token;
            if (!OpenProcessToken(GetCurrentProcess(), 0x0028, out token))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Open profile recovery process token");
            using (token) {
                Luid id;
                if (!LookupPrivilegeValueW(null, privilege, out id))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Lookup profile restore privilege");
                var requested = new TokenPrivilege { Count = 1, Id = id, Attributes = 2 };
                uint size = (uint)Marshal.SizeOf(typeof(TokenPrivilege));
                TokenPrivilege previous;
                uint written;
                bool adjusted = AdjustTokenPrivileges(token, false, ref requested, size, out previous, out written);
                int code = Marshal.GetLastWin32Error();
                if (!adjusted || code == 1300)
                    throw new Win32Exception(code, "Enable profile restore privilege");
                try {
                    if (directory) {
                        var security = new DirectorySecurity();
                        security.SetSecurityDescriptorSddlForm(descriptor, sections);
                        new DirectoryInfo(path).SetAccessControl(security);
                    } else {
                        var security = new FileSecurity();
                        security.SetSecurityDescriptorSddlForm(descriptor, sections);
                        new FileInfo(path).SetAccessControl(security);
                    }
                } finally {
                    TokenPrivilege unused;
                    if (!AdjustTokenPrivileges(token, false, ref previous, size, out unused, out written))
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "Restore process privilege state");
                }
            }
        }

        public static string ReadRecoveryLink(string path) {
            const uint OpenReparsePoint = 0x00200000;
            const uint BackupSemantics = 0x02000000;
            const uint GetReparsePoint = 0x000900a8;
            const uint MountPoint = 0xa0000003;
            const uint SymbolicLink = 0xa000000c;
            using (var handle = CreateFileW(path, 0, 7, IntPtr.Zero, 3,
                    OpenReparsePoint | BackupSemantics, IntPtr.Zero)) {
                if (handle.IsInvalid)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Open companion recovery link");
                byte[] buffer = new byte[16 * 1024];
                uint written;
                if (!DeviceIoControl(handle, GetReparsePoint, IntPtr.Zero, 0,
                        buffer, (uint)buffer.Length, out written, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Read companion recovery link");
                if (written < 8 || written > buffer.Length || BitConverter.ToUInt16(buffer, 4) + 8 != written)
                    throw new InvalidOperationException("Invalid companion recovery link record.");
                uint tag = BitConverter.ToUInt32(buffer, 0);
                if (tag != MountPoint && tag != SymbolicLink)
                    throw new InvalidOperationException("Unknown companion recovery reparse point.");
                return Convert.ToBase64String(buffer, 0, checked((int)written));
            }
        }

        public static string HashRecoveryStream(string path) {
            const uint GenericRead = 0x80000000;
            const uint OpenReparsePoint = 0x00200000;
            const uint BackupSemantics = 0x02000000;
            using (var handle = CreateFileW(path, GenericRead, 1, IntPtr.Zero, 3,
                    OpenReparsePoint | BackupSemantics, IntPtr.Zero)) {
                if (handle.IsInvalid)
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "Open companion recovery data stream");
                using (var stream = new FileStream(handle, FileAccess.Read))
                using (var sha = SHA256.Create()) {
                    return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
                }
            }
        }

        public static string CreateInitialProfile(string sid, string name) {
            var path = new StringBuilder(260);
            int result = CreateProfile(sid, name, path, (uint)path.Capacity);
            if (result != 0)
                throw new COMException("CreateProfile failed", result);
            return path.ToString();
        }

        private static void Check(uint status, string operation) {
            if (status != 0)
                throw new Win32Exception((int)LsaNtStatusToWinError(status), operation);
        }

        private static IntPtr Open(uint access) {
            var attributes = new ObjectAttributes();
            attributes.Length = (uint)Marshal.SizeOf(typeof(ObjectAttributes));
            IntPtr policy;
            Check(LsaOpenPolicy(IntPtr.Zero, ref attributes, access, out policy), "LsaOpenPolicy");
            return policy;
        }

        public static void DenyRemoteLogons(byte[] sid) {
            const uint CreateAccountAndLookup = 0x00000810;
            string[] names = { "SeDenyNetworkLogonRight", "SeDenyRemoteInteractiveLogonRight" };
            var rights = new UnicodeString[names.Length];
            IntPtr policy = Open(CreateAccountAndLookup);
            try {
                for (int i = 0; i < names.Length; i++)
                    rights[i] = new UnicodeString(Marshal.StringToHGlobalUni(names[i]), names[i].Length);
                Check(LsaAddAccountRights(policy, sid, rights, (uint)rights.Length), "LsaAddAccountRights");
            } finally {
                foreach (var right in rights)
                    Marshal.FreeHGlobal(right.Buffer);
                LsaClose(policy);
            }
        }

        public static void SetSecret(string key, SecureString secret) {
            const uint CreateSecret = 0x00000020;
            IntPtr policy = Open(CreateSecret);
            IntPtr keyBuffer = IntPtr.Zero;
            IntPtr password = IntPtr.Zero;
            try {
                keyBuffer = Marshal.StringToHGlobalUni(key);
                var name = new UnicodeString(keyBuffer, key.Length);
                if (secret == null) {
                    uint status = DeletePrivateData(policy, ref name, IntPtr.Zero);
                    const uint ObjectNameNotFound = 0xc0000034;
                    if (status != ObjectNameNotFound)
                        Check(status, "LsaStorePrivateData (delete)");
                } else {
                    password = Marshal.SecureStringToGlobalAllocUnicode(secret);
                    var value = new UnicodeString(password, secret.Length);
                    Check(StorePrivateData(policy, ref name, ref value), "LsaStorePrivateData");
                }
            } finally {
                if (password != IntPtr.Zero)
                    Marshal.ZeroFreeGlobalAllocUnicode(password);
                Marshal.FreeHGlobal(keyBuffer);
                LsaClose(policy);
            }
        }

        public static bool HasSecret(string key) {
            using (var secret = ReadSecret(key)) {
                return secret != null && secret.Length != 0;
            }
        }

        public static SecureString ReadSecret(string key) {
            const uint GetPrivateInformation = 0x00000004;
            const uint ObjectNameNotFound = 0xc0000034;
            IntPtr policy = Open(GetPrivateInformation);
            IntPtr keyBuffer = IntPtr.Zero;
            IntPtr result = IntPtr.Zero;
            try {
                keyBuffer = Marshal.StringToHGlobalUni(key);
                var name = new UnicodeString(keyBuffer, key.Length);
                uint status = LsaRetrievePrivateData(policy, ref name, out result);
                if (status == ObjectNameNotFound)
                    return null;
                Check(status, "LsaRetrievePrivateData");
                if (result == IntPtr.Zero)
                    throw new InvalidOperationException("LSA did not return a companion secret.");
                var value = (UnicodeString)Marshal.PtrToStructure(result, typeof(UnicodeString));
                if (value.Length > value.MaximumLength || (value.Length & 1) != 0 ||
                    (value.Length != 0 && value.Buffer == IntPtr.Zero))
                    throw new InvalidOperationException("LSA returned a malformed companion secret.");
                var secret = new SecureString();
                try {
                    for (int i = 0; i < value.Length; i += 2)
                        secret.AppendChar((char)Marshal.ReadInt16(value.Buffer, i));
                    secret.MakeReadOnly();
                    return secret;
                } catch {
                    secret.Dispose();
                    throw;
                } finally {
                    for (int i = 0; i < value.Length; i++)
                        Marshal.WriteByte(value.Buffer, i, 0);
                }
            } finally {
                if (result != IntPtr.Zero)
                    LsaFreeMemory(result);
                Marshal.FreeHGlobal(keyBuffer);
                LsaClose(policy);
            }
        }
    }
}
'@
}

function Get-MexasafeCompanionName {
    param([Parameter(Mandatory)] [System.Security.Principal.SecurityIdentifier] $OperatorSid)

    if ($OperatorSid.Value -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$') {
        throw 'The operator SID must identify a Windows account in a local or domain account database.'
    }
    $hash = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $hash.ComputeHash([Text.Encoding]::ASCII.GetBytes($OperatorSid.Value))
        return 'mx' + ([BitConverter]::ToString($digest, 0, 9) -replace '-').ToLowerInvariant()
    } finally {
        $hash.Dispose()
    }
}

function New-MexasafeCompanionPassword {
    $secret = [Security.SecureString]::new()
    $random = [Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = [byte[]]::new(32)
    try {
        $random.GetBytes($bytes)
        foreach ($character in 'Mx1!'.ToCharArray()) { $secret.AppendChar($character) }
        $hex = '0123456789abcdef'
        foreach ($byte in $bytes) {
            $secret.AppendChar($hex[$byte -shr 4])
            $secret.AppendChar($hex[$byte -band 15])
        }
        $secret.MakeReadOnly()
        return $secret
    } catch {
        $secret.Dispose()
        throw
    } finally {
        [Array]::Clear($bytes, 0, $bytes.Length)
        $random.Dispose()
    }
}

function Get-MexasafeCompanionOperators {
    param([Parameter(Mandatory)] [byte[]] $Policy)

    $lines = [Text.UTF8Encoding]::new($false, $true).GetString($Policy) -split '\r?\n'
    if ($lines[0] -cne "MexasafeBrokerPolicy`t1") { return }
    $operators = @{}
    $eligible = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($line in $lines) {
        $fields = $line.Split("`t")
        switch -CaseSensitive ($fields[0]) {
            'user' {
                if ($fields.Count -ne 4 -or $operators.ContainsKey($fields[2])) {
                    throw 'The companion installer found an invalid operator row.'
                }
                $operators.Add($fields[2], $fields[1])
            }
            { $_ -ceq 'enrollment' -or $_ -ceq 'enrollment-grant' } {
                $expected = if ($_ -ceq 'enrollment') { 4 } else { 3 }
                if ($fields.Count -ne $expected) {
                    throw 'The companion installer found an invalid enrollment row.'
                }
                $null = $eligible.Add($fields[1])
            }
        }
    }
    foreach ($principal in $eligible) {
        if (-not $operators.ContainsKey($principal)) {
            throw 'The companion installer could not match an enrollment to an operator.'
        }
        [System.Security.Principal.SecurityIdentifier]$operators[$principal]
    }
}

function Open-MexasafeCompanionRegistry {
    param([Parameter(Mandatory)] [Microsoft.Win32.RegistryKey] $MexasafeKey, [switch] $Existing)

    $descriptor = 'O:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)'
    $acl = [Security.AccessControl.RegistrySecurity]::new()
    $acl.SetSecurityDescriptorSddlForm($descriptor)
    $pairs = if ($Existing) {
        $MexasafeKey.OpenSubKey('CompanionAccounts', $true)
    } else {
        $MexasafeKey.CreateSubKey('CompanionAccounts',
            [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
            [Microsoft.Win32.RegistryOptions]::None, $acl)
    }
    if ($null -eq $pairs) { return }
    try {
        Assert-ProtectedRegistryKey $pairs $descriptor
        return $pairs
    } catch {
        $pairs.Dispose()
        throw
    }
}

function Set-MexasafeCompanionComLaunchPolicy {
    param([Microsoft.Win32.RegistryKey] $MexasafeKey, [Microsoft.Win32.RegistryKey] $Pairs,
        [string] $ExcludeOperator)

    $companionSids = @(if ($Pairs) {
        foreach ($operator in $Pairs.GetValueNames()) {
            if ($operator -ceq $ExcludeOperator) { continue }
            $value = $Pairs.GetValue($operator)
            if ($Pairs.GetValueKind($operator) -ne [Microsoft.Win32.RegistryValueKind]::String -or
                $value -isnot [string] -or $value -eq $operator) {
                throw 'A companion pairing is invalid for COM policy publication.'
            }
            [Security.Principal.SecurityIdentifier]::new($value)
        }
    })
    $recordName = 'CompanionComLaunchPolicy'
    $valueName = 'MachineLaunchRestriction'
    $absent = '-'
    $record = $MexasafeKey.GetValue($recordName)
    if ($null -ne $record -and ($record -isnot [string[]] -or $record.Count -ne 3 -or
        $record[0] -cne '1' -or !$record[1] -or !$record[2])) {
        throw 'The Mexasafe COM policy ownership record is invalid.'
    }
    if ($companionSids.Count -eq 0 -and $null -eq $record) { return }

    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $keyPath = 'SOFTWARE\Policies\Microsoft\Windows NT\DCOM'
    $policyKey = $null
    try {
        $policyKey = $machine.OpenSubKey($keyPath, $true)
        $current = $absent
        if ($policyKey -and $policyKey.GetValueNames() -contains $valueName) {
            $current = $policyKey.GetValue($valueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($policyKey.GetValueKind($valueName) -ne [Microsoft.Win32.RegistryValueKind]::String -or
                $current -isnot [string] -or $current -ceq $absent) {
                throw 'The Windows COM launch policy has an unexpected registry value.'
            }
        }
        $known = if ($null -eq $record) { $current -ceq $absent }
            else { $current -ceq $record[1] -or $current -ceq $record[2] }
        if (!$known) {
            if ($companionSids.Count -ne 0) {
                throw 'An independently managed Windows COM launch policy is present.'
            }
            # The last companion is gone. Relinquish ownership of an externally replaced policy.
            $MexasafeKey.DeleteValue($recordName, $false)
            return
        }

        $desired = $absent
        if ($companionSids.Count -ne 0) {
            $ole = $machine.OpenSubKey('SOFTWARE\Microsoft\Ole')
            if (!$ole) { throw 'Windows did not expose its base COM launch restriction.' }
            try { $baseline = $ole.GetValue($valueName) }
            finally { $ole.Dispose() }
            if ($baseline -isnot [byte[]]) { throw 'Expected an explicit binary Windows COM launch baseline.' }
            $desired = New-MexasafeComLaunchRestriction -Baseline $baseline -CompanionSid $companionSids
        }

        if ($current -cne $desired) {
            # Both sides of an interrupted registry update are recognizable on the next repair.
            $MexasafeKey.SetValue($recordName, [string[]]@('1', $current, $desired), 'MultiString')
            $MexasafeKey.Flush()
            if (!$policyKey) { $policyKey = $machine.CreateSubKey($keyPath) }
            $readBack = $policyKey.GetValue($valueName, $absent,
                [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($readBack -cne $current) { throw 'The Windows COM launch policy changed during publication.' }
            if ($desired -ceq $absent) { $policyKey.DeleteValue($valueName, $false) }
            else { $policyKey.SetValue($valueName, $desired, 'String') }
            $policyKey.Flush()
            if ($policyKey.GetValue($valueName, $absent) -cne $desired) {
                throw 'Windows did not retain the companion COM launch policy.'
            }
        }
        if ($desired -cne $absent) {
            if ($null -eq $record -or $record[1] -cne $desired -or $record[2] -cne $desired) {
                $MexasafeKey.SetValue($recordName, [string[]]@('1', $desired, $desired), 'MultiString')
            }
        } else {
            $MexasafeKey.DeleteValue($recordName, $false)
        }
    } finally {
        if ($policyKey) { $policyKey.Dispose() }
        $machine.Dispose()
    }
}

function Get-MexasafeCompanionProfileFileSecurity {
    $security = [Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)', 'Owner, Access')
    $security
}

function Assert-MexasafeCompanionProfileFile {
    param($File)

    $sections = [Security.AccessControl.AccessControlSections]'Owner, Access'
    $expected = (Get-MexasafeCompanionProfileFileSecurity).GetSecurityDescriptorSddlForm($sections)
    if ($File -isnot [IO.FileInfo] -or ($File.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $File.GetAccessControl($sections).GetSecurityDescriptorSddlForm($sections).Replace('D:PAI', 'D:P') -cne $expected) {
        throw 'The recorded companion profile disk contains an unexpected object.'
    }
}

function Get-MexasafeCompanionProfileStore {
    Join-Path (Get-ProtectedProgramFiles) 'MexasafeCompanionProfiles'
}

function Get-MexasafeCompanionImageDiskNumber {
    param([string] $ImagePath)

    $images = @(Get-DiskImage -ImagePath $ImagePath -StorageType VHDX)
    if ($images.Count -ne 1 -or -not $images[0].Attached -or $images[0].ImagePath -ine $ImagePath -or
        $images[0].StorageType -ne 3 -or $null -eq $images[0].Number -or
        $images[0].DevicePath -ine ('\\.\PhysicalDrive' + $images[0].Number)) {
        throw 'Windows did not identify one attached companion VHDX at the expected path.'
    }
    [uint32]$images[0].Number
}

function Initialize-MexasafeFreshCompanionVolume {
    param([string] $ImagePath, [string] $ScriptPath)

    $images = @(Get-DiskImage -ImagePath $ImagePath -StorageType VHDX)
    if ($images.Count -ne 1 -or $images[0].Attached -or $images[0].ImagePath -ine $ImagePath -or
        $images[0].StorageType -ne 3 -or $images[0].Size -ne 4GB) {
        throw 'The companion profile VHDX is outside the fresh-image boundary.'
    }
    $label = 'MexasafeProfile-' + [Guid]::NewGuid().ToString('N').Substring(0, 12)
    # DiskPart's focus stays on this newly created image. Never select a disk by number to format it.
    $null = Write-NewReleaseDataFile $ScriptPath @(
        ('select vdisk file="' + $ImagePath + '"'),
        'attach vdisk usefilesd',
        'convert gpt',
        'create partition primary',
        'gpt attributes=0x8000000000000000',
        ('format fs=ntfs quick label="' + $label + '"'),
        'exit'
    )
    $diskpart = Join-Path ([Environment]::SystemDirectory) 'diskpart.exe'
    $output = & $diskpart /s $ScriptPath
    if ($LASTEXITCODE -ne 0) {
        throw "DiskPart did not prepare the companion profile volume. Exit $LASTEXITCODE. $output"
    }
    $diskNumber = Get-MexasafeCompanionImageDiskNumber $ImagePath
    $deadline = [DateTime]::UtcNow.AddSeconds(5)
    do {
        $volumes = @(CimCmdlets\Get-CimInstance -ClassName Win32_Volume -Filter "Label='$label'")
        if ($volumes.Count -ne 0) { break }
        if ([DateTime]::UtcNow -ge $deadline) { throw 'Windows did not report the new companion profile volume.' }
        Start-Sleep -Milliseconds 100
    } while ($true)
    if ($volumes.Count -ne 1 -or $volumes[0].BootVolume -or $volumes[0].SystemVolume -or
        $volumes[0].FileSystem -ine 'NTFS' -or
        $volumes[0].DeviceID -notmatch '\A\\\\\?\\Volume\{[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\}\\\z') {
        throw 'Windows did not report a unique companion NTFS volume with a stable GUID.'
    }
    $path = $volumes[0].DeviceID
    [Mexasafe.CompanionAccountNative]::AssertPrivateProfileVolume($diskNumber, $path)
    @{ DiskNumber = $diskNumber; Path = $path }
}

function Assert-MexasafeEncryptedProfileHive {
    param([string] $ProfilePath)

    $directory = Get-Item -LiteralPath $ProfilePath -Force
    if ($directory -isnot [IO.DirectoryInfo] -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The encrypted companion profile is not an ordinary directory.'
    }
    $hive = Get-Item -LiteralPath (Join-Path $ProfilePath 'NTUSER.DAT') -Force
    if ($hive -isnot [IO.FileInfo] -or ($hive.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $hive.Length -eq 0) {
        throw 'The encrypted companion profile does not contain an ordinary Windows profile hive.'
    }
}

function Copy-MexasafeInitialCompanionProfile {
    param([System.Security.Principal.SecurityIdentifier] $CompanionSid, [string] $AccountName,
          [string] $Stage, [uint32] $DiskNumber, [string] $Volume, [string] $DirectoryDacl)

    $account = Get-LocalUser -SID $CompanionSid
    if ($account.Enabled -or $account.Name -cne $AccountName -or $AccountName -cnotmatch '\Amx[0-9a-f]{18}\z') {
        throw 'The initial encrypted profile requires the newly disabled companion account.'
    }
    $profilesKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $profileKey = Join-Path $profilesKey $CompanionSid.Value
    $profiles = Get-ItemPropertyValue -LiteralPath $profilesKey -Name ProfilesDirectory
    $expected = Join-Path $profiles $AccountName
    if ((Test-Path -LiteralPath $profileKey) -or (Test-Path -LiteralPath $expected)) {
        throw 'The new companion already has profile data. Use the existing-profile migration path.'
    }
    $source = [Mexasafe.CompanionAccountNative]::CreateInitialProfile($CompanionSid.Value, $AccountName)
    if ($source -ine $expected -or (Get-ItemPropertyValue -LiteralPath $profileKey -Name ProfileImagePath) -ine $source) {
        throw 'Windows created the new companion profile outside its expected directory.'
    }
    $sourceEntry = Get-Item -LiteralPath $source -Force
    if ($sourceEntry -isnot [IO.DirectoryInfo] -or ($sourceEntry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The new companion profile directory is not an ordinary directory.'
    }
    $mount = New-InstallDirectory (Join-Path $Stage 'mounted') $DirectoryDacl
    try {
        [Mexasafe.CompanionAccountNative]::MountProfileVolume($DiskNumber, $Volume, $mount)
        try {
            $target = Join-Path $mount 'profile'
            $robocopy = Join-Path ([Environment]::SystemDirectory) 'robocopy.exe'
            $null = & $robocopy $source $target /E /COPY:DATS /DCOPY:DAT /XJ /SL /R:0 /W:0 /NFL /NDL /NJH /NJS /NP
            if ($LASTEXITCODE -ge 8) {
                throw "Copying the new companion profile onto its encrypted volume failed. Robocopy exit $LASTEXITCODE."
            }
            Assert-MexasafeEncryptedProfileHive $target
            $targetEntry = Get-Item -LiteralPath $target -Force
            $targetEntry.SetAccessControl($sourceEntry.GetAccessControl())
            $originHive = Join-Path $source 'NTUSER.DAT'
            $encryptedHive = Join-Path $target 'NTUSER.DAT'
            if ((Get-FileHash -LiteralPath $originHive).Hash -ne (Get-FileHash -LiteralPath $encryptedHive).Hash) {
                throw 'The copied encrypted companion profile hive differs from the initial hive.'
            }
        } finally {
            [Mexasafe.CompanionAccountNative]::UnmountProfileVolume($Volume, $mount)
        }
    } finally {
        [IO.Directory]::Delete($mount)
    }
    $profileKey
}

function Get-MexasafeCompanionBitLockerVolume {
    param([string] $VolumePath)

    $volumes = @(CimCmdlets\Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' `
        -ClassName Win32_EncryptableVolume | Where-Object DeviceID -eq $VolumePath)
    if ($volumes.Count -ne 1) { throw 'BitLocker did not resolve the exact companion profile volume.' }
    $volumes[0]
}

function Invoke-MexasafeCompanionBitLockerMethod {
    param($Volume, [string] $Method, [hashtable] $Arguments = @{})

    $result = CimCmdlets\Invoke-CimMethod -InputObject $Volume -MethodName $Method -Arguments $Arguments
    if ($null -eq $result -or $null -eq $result.ReturnValue) {
        throw "BitLocker $Method did not return a status."
    }
    if ($result.ReturnValue -ne 0) {
        throw ('BitLocker {0} failed with 0x{1:X8}.' -f $Method, [uint32]$result.ReturnValue)
    }
    $result
}

function Invoke-MexasafeCompanionBitLockerPassword {
    param($Volume, [ValidateSet('ProtectKeyWithPassphrase','UnlockWithPassphrase')] [string] $Method,
        [Security.SecureString] $Password)

    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
    try {
        $passphrase = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        $null = Invoke-MexasafeCompanionBitLockerMethod $Volume $Method @{Passphrase = $passphrase}
    } finally {
        $passphrase = $null
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Assert-MexasafeCompanionBitLockerPolicy {
    param($Volume, $Conversion)

    $xtsAes256 = 7
    $passwordProtector = 8
    $protectors = @((Invoke-MexasafeCompanionBitLockerMethod $Volume GetKeyProtectors @{
        KeyProtectorType = [uint32]0
    }).VolumeKeyProtectorID)
    if ((Invoke-MexasafeCompanionBitLockerMethod $Volume GetLockStatus).LockStatus -ne 0 -or
        $Conversion.ConversionStatus -ne 1 -or $Conversion.EncryptionPercentage -ne 100 -or
        (Invoke-MexasafeCompanionBitLockerMethod $Volume GetProtectionStatus).ProtectionStatus -ne 1 -or
        (Invoke-MexasafeCompanionBitLockerMethod $Volume IsAutoUnlockEnabled).IsAutoUnlockEnabled -ne $false -or
        (Invoke-MexasafeCompanionBitLockerMethod $Volume GetEncryptionMethod).EncryptionMethod -ne $xtsAes256 -or
        $protectors.Count -ne 1 -or !$protectors[0] -or
        (Invoke-MexasafeCompanionBitLockerMethod $Volume GetKeyProtectorType @{
            VolumeKeyProtectorID = $protectors[0]
        }).KeyProtectorType -ne $passwordProtector) {
        throw 'The companion profile volume did not meet its encryption policy.'
    }
}

function Lock-MexasafeCompanionBitLockerVolume {
    param($Volume)

    $null = Invoke-MexasafeCompanionBitLockerMethod $Volume Lock @{ForceDismount = $true}
    if ((Invoke-MexasafeCompanionBitLockerMethod $Volume GetLockStatus).LockStatus -ne 1) {
        throw 'The companion profile volume did not lock.'
    }
}

function Initialize-MexasafeCompanionBitLockerVolume {
    param($Volume, [Security.SecureString] $Password)

    $null = Invoke-MexasafeCompanionBitLockerMethod $Volume PrepareVolume @{
        DiscoveryVolumeType = '<none>'
        ForceEncryptionType = [uint32]1
    }
    Invoke-MexasafeCompanionBitLockerPassword $Volume ProtectKeyWithPassphrase $Password
    $null = Invoke-MexasafeCompanionBitLockerMethod $Volume Encrypt @{
        EncryptionMethod = [uint32]7
        EncryptionFlags = [uint32]1
    }
    $deadline = [DateTime]::UtcNow.AddMinutes(2)
    do {
        $conversion = Invoke-MexasafeCompanionBitLockerMethod $Volume GetConversionStatus @{
            PrecisionFactor = [uint32]0
        }
        if ($conversion.ConversionStatus -eq 1) { break }
        if ([DateTime]::UtcNow -ge $deadline) { throw 'Companion profile encryption did not complete.' }
        Start-Sleep -Milliseconds 500
    } while ($true)
    Assert-MexasafeCompanionBitLockerPolicy $Volume $conversion
}

function Initialize-MexasafeCompanionProfileDisk {
    param([System.Security.Principal.SecurityIdentifier] $CompanionSid, [string] $NewAccountName)

    if (Test-MexasafeCompanionHomeEdition) { return }
    $acl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    $root = New-InstallDirectory (Get-MexasafeCompanionProfileStore) $acl
    Assert-ProtectedReleaseDirectory (Get-Item -LiteralPath $root)
    $directory = Join-Path $root $CompanionSid.Value
    $secretName = 'L$Mexasafe.Profile.' + $CompanionSid.Value
    $guidPattern = '\A\\\\\?\\Volume\{[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\}\\\z'
    if (Test-Path -LiteralPath $directory) {
        Assert-ProtectedReleaseDirectory (Get-Item -LiteralPath $directory)
        $image = Get-Item -LiteralPath (Join-Path $directory 'profile.vhdx')
        $record = Get-Item -LiteralPath (Join-Path $directory 'volume.txt')
        Assert-MexasafeCompanionProfileFile $image
        Assert-MexasafeCompanionProfileFile $record
        if ($record.Length -ne 49 -or [IO.File]::ReadAllText($record.FullName) -notmatch $guidPattern -or
            -not [Mexasafe.CompanionAccountNative]::HasSecret($secretName) -or
            (Get-DiskImage -ImagePath $image.FullName).Attached) {
            throw 'The recorded companion profile disk is incomplete or attached.'
        }
        return
    }
    if ([Mexasafe.CompanionAccountNative]::HasSecret($secretName)) {
        throw 'An unpublished companion profile unlock secret requires maintenance.'
    }

    $stage = New-InstallDirectory (Join-Path $root ('.stage-' + [Guid]::NewGuid().ToString('N'))) $acl
    $image = Join-Path $stage 'profile.vhdx'
    $source = Join-Path $stage 'create.txt'
    $format = Join-Path $stage 'format.txt'
    $stored = $false
    $published = $false
    $secret = $null
    $profileKey = $null
    $provisioningFailure = $null
    try {
        if ($image -notmatch '\A[A-Z]:\\[\x20-\x21\x23-\x7e]+\z') {
            throw 'The companion profile image path cannot be represented safely in a DiskPart script.'
        }
        $null = Write-NewReleaseDataFile $source @('create vdisk file="' + $image + '" maximum=4096 type=expandable')
        $diskpart = Join-Path ([Environment]::SystemDirectory) 'diskpart.exe'
        $output = & $diskpart /s $source
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $image -PathType Leaf)) {
            throw "DiskPart did not create the companion profile disk. Exit $LASTEXITCODE. $output"
        }
        $imageFile = Get-Item -LiteralPath $image
        $imageFile.SetAccessControl((Get-MexasafeCompanionProfileFileSecurity))
        Assert-MexasafeCompanionProfileFile $imageFile
        $volume = Initialize-MexasafeFreshCompanionVolume $image $format
        $path = $volume.Path
        $bitLocker = Get-MexasafeCompanionBitLockerVolume $path
        $secret = New-MexasafeCompanionPassword
        Initialize-MexasafeCompanionBitLockerVolume $bitLocker $secret
        if ($NewAccountName) {
            $profileKey = Copy-MexasafeInitialCompanionProfile $CompanionSid $NewAccountName $stage $volume.DiskNumber $path $acl
        }
        Lock-MexasafeCompanionBitLockerVolume $bitLocker
        $null = Dismount-DiskImage -ImagePath $image
        if ((Get-DiskImage -ImagePath $image).Attached) { throw 'The companion profile disk did not detach.' }
        Remove-Item -LiteralPath $source, $format
        $record = Write-NewReleaseDataFile (Join-Path $stage 'volume.txt') @($path)
        $record.SetAccessControl((Get-MexasafeCompanionProfileFileSecurity))
        Assert-MexasafeCompanionProfileFile $record
        [Mexasafe.CompanionAccountNative]::SetSecret($secretName, $secret)
        $stored = $true
        $originalProfile = if ($null -ne $profileKey) {
            Get-ItemPropertyValue -LiteralPath $profileKey -Name ProfileImagePath
        }
        [IO.Directory]::Move($stage, $directory)
        $published = $true
        if ($null -ne $profileKey) {
            try {
                $encryptedProfile = Join-Path $directory 'mounted\profile'
                Set-ItemProperty -LiteralPath $profileKey -Name ProfileImagePath -Value $encryptedProfile -ErrorAction Stop
                if ((Get-ItemPropertyValue -LiteralPath $profileKey -Name ProfileImagePath) -ine $encryptedProfile) {
                    throw 'Windows did not retain the encrypted companion profile path.'
                }
            } catch {
                try {
                    Set-ItemProperty -LiteralPath $profileKey -Name ProfileImagePath -Value $originalProfile -ErrorAction Stop
                    if ((Get-ItemPropertyValue -LiteralPath $profileKey -Name ProfileImagePath) -ine $originalProfile) {
                        throw 'Windows did not restore the initial profile path.'
                    }
                    # Only withdraw a disk after Windows no longer references it.
                    [IO.Directory]::Move($directory, $stage)
                    $published = $false
                } catch {
                    Write-Warning "Could not roll back the companion profile disk publication. $($_.Exception.Message)" -WarningAction Continue
                }
                throw
            }
        }
    } catch {
        $provisioningFailure = $_
        throw
    } finally {
        if ($null -ne $secret) { $secret.Dispose() }
        if (-not $published) {
            try {
                if ((Test-Path -LiteralPath $image -PathType Leaf) -and (Get-DiskImage -ImagePath $image).Attached) {
                    $null = Dismount-DiskImage -ImagePath $image
                    if ((Get-DiskImage -ImagePath $image).Attached) {
                        throw 'The staged companion profile disk did not detach during rollback.'
                    }
                }
                foreach ($file in @($source, $format, $image, (Join-Path $stage 'volume.txt'))) {
                    if (Test-Path -LiteralPath $file -PathType Leaf) { Remove-Item -LiteralPath $file }
                }
                if ($stored) { [Mexasafe.CompanionAccountNative]::SetSecret($secretName, $null) }
                [IO.Directory]::Delete($stage)
            } catch {
                if ($null -eq $provisioningFailure) { throw }
                Write-Warning "Companion profile staging cleanup failed. $($_.Exception.Message)" -WarningAction Continue
            }
        }
    }
}

function Test-MexasafeCompanionHomeEdition {
    $edition = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name EditionID
    $edition -in @('Core', 'CoreN', 'CoreSingleLanguage', 'CoreCountrySpecific')
}

function Assert-MexasafeProfileCopy {
    param([string] $Source, [string] $Destination)

    foreach ($entry in Get-ChildItem -LiteralPath $Source -Force) {
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        $copy = Get-Item -LiteralPath (Join-Path $Destination $entry.Name) -Force
        if (($copy.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($copy.PSIsContainer -ne $entry.PSIsContainer)) {
            throw 'A copied companion profile entry is not the expected file or directory.'
        }
        if ($entry.PSIsContainer) {
            Assert-MexasafeProfileCopy $entry.FullName $copy.FullName
        } elseif ($entry.Length -ne $copy.Length -or
            (Get-FileHash -LiteralPath $entry.FullName).Hash -cne (Get-FileHash -LiteralPath $copy.FullName).Hash) {
            throw 'A copied companion profile file differs from its source.'
        }
    }
}

function Get-MexasafeRecoveryStreams {
    param([IO.FileSystemInfo] $Entry)

    foreach ($stream in [Mexasafe.CompanionAccountNative]::ReadRecoveryStreams($Entry.FullName) | Sort-Object Stream) {
        $suffix = if ($stream.Stream -ceq ':$DATA') { '' } else { ':' + $stream.Stream }
        [ordered]@{
            name = $stream.Stream
            length = $stream.Length
            sha256 = [Mexasafe.CompanionAccountNative]::HashRecoveryStream($Entry.FullName + $suffix)
        }
    }
}

function Assert-MexasafeRecoveryStreams {
    param([IO.FileSystemInfo] $Entry, [object[]] $Expected)

    $actual = @(Get-MexasafeRecoveryStreams $Entry)
    if ($actual.Count -ne $Expected.Count) {
        throw 'A companion recovery entry has an unexpected number of streams.'
    }
    foreach ($stream in $Expected) {
        $matches = @($actual | Where-Object name -CEQ $stream.name)
        if ($matches.Count -ne 1 -or $matches[0].length -ne $stream.length -or
            $matches[0].sha256 -cne $stream.sha256) {
            throw 'A companion recovery stream differs from its recorded name, size, or hash.'
        }
    }
}

function Write-MexasafeProfileRecoveryManifest {
    param([IO.FileSystemInfo] $Source, [IO.FileSystemInfo] $Copy, [string] $Relative,
          [IO.StreamWriter] $Manifest, [switch] $Legacy, [switch] $AllowMissingSourceEntries)

    $sourceLink = ($Source.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
    $copyLink = ($Copy.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
    if ($sourceLink -ne $copyLink -or $Source.PSIsContainer -ne $Copy.PSIsContainer) {
        throw 'A companion recovery entry has a different file type from its source.'
    }
    if ($sourceLink) {
        $link = [Mexasafe.CompanionAccountNative]::ReadRecoveryLink($Source.FullName)
        if ($link -cne [Mexasafe.CompanionAccountNative]::ReadRecoveryLink($Copy.FullName)) {
            throw 'A companion recovery link could not be verified.'
        }
        $Manifest.WriteLine(([ordered]@{ path = $Relative; reparse = $link } | ConvertTo-Json -Compress))
        return
    }

    $sections = [Security.AccessControl.AccessControlSections]'Owner, Group, Access'
    $security = $Source.GetAccessControl($sections).GetSecurityDescriptorSddlForm($sections)
    $record = [ordered]@{ path = $Relative; directory = $Source.PSIsContainer; sddl = $security }
    if (!$Legacy -or !$Source.PSIsContainer) {
        $record.streams = @(Get-MexasafeRecoveryStreams $Source)
        Assert-MexasafeRecoveryStreams $Copy $record.streams
    }
    if (!$Legacy) {
        $audit = [Security.AccessControl.AccessControlSections]::Audit
        $record.audit = $Source.GetAccessControl($audit).GetSecurityDescriptorSddlForm($audit)
    }
    $Manifest.WriteLine(($record | ConvertTo-Json -Depth 4 -Compress))
    if ($Source.PSIsContainer) {
        $original = @(Get-ChildItem -LiteralPath $Source.FullName -Force | Sort-Object Name)
        $duplicated = @(Get-ChildItem -LiteralPath $Copy.FullName -Force)
        if (!$AllowMissingSourceEntries -and $original.Count -ne $duplicated.Count) {
            throw 'A companion recovery directory contains different entries.'
        }
        foreach ($entry in $original) {
            $copyEntry = Get-Item -LiteralPath (Join-Path $Copy.FullName $entry.Name) -Force
            if ($copyEntry.Name -cne $entry.Name) { throw 'A companion recovery entry changed its name.' }
            $child = if ($Relative) { Join-Path $Relative $entry.Name } else { $entry.Name }
            Write-MexasafeProfileRecoveryManifest $entry $copyEntry $child $Manifest -Legacy:$Legacy -AllowMissingSourceEntries:$AllowMissingSourceEntries
        }
    }
}

function Save-MexasafeCompanionProfileRecovery {
    param([IO.DirectoryInfo] $Source, [string] $Mount)

    $acl = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    $destination = Join-Path $Mount 'legacy-recovery'
    if (Test-Path -LiteralPath $destination) {
        $entry = Get-Item -LiteralPath $destination -Force
        if ($entry -isnot [IO.DirectoryInfo] -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The companion profile recovery root is not an ordinary directory.'
        }
        $null = New-InstallDirectory $destination $acl
        $record = Get-Item -LiteralPath (Join-Path $destination 'entries.jsonl') -Force
        if ($record -isnot [IO.FileInfo] -or ($record.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The companion profile recovery manifest is not a regular file.'
        }
        $verification = Join-Path $destination ('.verify-' + [guid]::NewGuid().ToString('N'))
        try {
            $head = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $record.FullName -Encoding UTF8 -TotalCount 1)
            $legacy = $null -eq $head.PSObject.Properties['audit']
            $manifest = [IO.StreamWriter]::new($verification, $false, [Text.UTF8Encoding]::new($false))
            try {
                Write-MexasafeProfileRecoveryManifest $Source (Get-Item -LiteralPath (Join-Path $destination 'profile') -Force) '' $manifest -Legacy:$legacy
            } finally {
                $manifest.Dispose()
            }
            if ((Get-FileHash -LiteralPath $verification).Hash -cne (Get-FileHash -LiteralPath $record.FullName).Hash) {
                throw 'The retained companion recovery manifest no longer matches the source.'
            }
        } finally {
            if (Test-Path -LiteralPath $verification -PathType Leaf) { Remove-Item -LiteralPath $verification }
        }
        Write-MexasafeLegacyProfileSource $destination $Source.FullName
        return $destination
    }
    $stage = New-InstallDirectory (Join-Path $Mount ('.legacy-recovery-' + [guid]::NewGuid().ToString('N'))) $acl
    $copy = Join-Path $stage 'profile'
    $robocopy = Join-Path ([Environment]::SystemDirectory) 'robocopy.exe'
    $null = & $robocopy $Source.FullName $copy /E /COPY:DAT /DCOPY:DATE /B /SJ /SL /R:0 /W:0 /NFL /NDL /NJH /NJS /NP
    if ($LASTEXITCODE -ge 8) {
        throw "Companion profile recovery copy failed. Robocopy exit $LASTEXITCODE."
    }
    $manifest = [IO.StreamWriter]::new((Join-Path $stage 'entries.jsonl'), $false, [Text.UTF8Encoding]::new($false))
    try {
        Write-MexasafeProfileRecoveryManifest $Source (Get-Item -LiteralPath $copy -Force) '' $manifest
    } finally {
        $manifest.Dispose()
    }
    Write-MexasafeLegacyProfileSource $stage $Source.FullName
    [IO.Directory]::Move($stage, $destination)
    $destination
}

function Write-MexasafeLegacyProfileSource {
    param([string] $Recovery, [string] $Source)

    $record = Join-Path $Recovery 'legacy-source.txt'
    if (Test-Path -LiteralPath $record) {
        $entry = Get-Item -LiteralPath $record -Force
        if ($entry -isnot [IO.FileInfo] -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $entry.Length -gt 32768 -or [IO.File]::ReadAllText($record) -cne $Source) {
            throw 'The companion recovery source does not match the original legacy profile.'
        }
        return
    }
    $file = [IO.File]::Open($record, 'CreateNew', 'Write', 'None')
    try {
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Source)
        $file.Write($bytes, 0, $bytes.Length)
        $file.Flush($true)
    } finally {
        $file.Dispose()
    }
}

function Confirm-MexasafeRestoredProfileEntry {
    param([IO.FileSystemInfo] $Entry, [string] $Relative,
          [Collections.Generic.Dictionary[string,object]] $Records, [switch] $VerifyOnly)

    $record = $null
    if (!$Records.TryGetValue($Relative, [ref] $record)) {
        throw 'The restored companion profile contains an entry absent from the recovery manifest.'
    }
    $null = $Records.Remove($Relative)
    $isLink = ($Entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0
    if ($null -ne $record.PSObject.Properties['reparse']) {
        if (!$isLink -or [Mexasafe.CompanionAccountNative]::ReadRecoveryLink($Entry.FullName) -cne $record.reparse) {
            throw 'A restored companion profile link differs from the recovery manifest.'
        }
        return
    }
    if ($isLink -or $Entry.PSIsContainer -ne $record.directory) {
        throw 'A restored companion profile entry has an unexpected type.'
    }
    if ($null -ne $record.PSObject.Properties['streams']) {
        Assert-MexasafeRecoveryStreams $Entry @($record.streams)
    }
    if ($Entry.PSIsContainer) {
        foreach ($child in Get-ChildItem -LiteralPath $Entry.FullName -Force) {
            $path = if ($Relative) { Join-Path $Relative $child.Name } else { $child.Name }
            Confirm-MexasafeRestoredProfileEntry $child $path $Records -VerifyOnly:$VerifyOnly
        }
    }
    if ($VerifyOnly) { return }
    [Mexasafe.CompanionAccountNative]::RestoreRecoverySecurity($Entry.FullName, $Entry.PSIsContainer, $record.sddl)
    if ($null -ne $record.PSObject.Properties['audit'] -and $record.audit) {
        [Mexasafe.CompanionAccountNative]::RestoreRecoveryAudit($Entry.FullName, $Entry.PSIsContainer, $record.audit)
    }
}

function Read-MexasafeCompanionRecoveryManifest {
    param([string] $Recovery)

    $manifest = Get-Item -LiteralPath (Join-Path $Recovery 'entries.jsonl') -Force
    if ($manifest -isnot [IO.FileInfo] -or ($manifest.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The companion recovery manifest is not a regular file.'
    }
    $records = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($line in Get-Content -LiteralPath $manifest.FullName -Encoding UTF8) {
        $record = ConvertFrom-Json -InputObject $line
        $records.Add([string]$record.path, $record)
    }
    return ,$records
}

function Restore-MexasafeCompanionProfileRecovery {
    param([string] $Recovery, [string] $Target, [switch] $ForActiveProfile)

    if (Test-Path -LiteralPath $Target) { throw 'The companion profile restore target already exists.' }
    $records = Read-MexasafeCompanionRecoveryManifest $Recovery
    $archiveProfile = Get-Item -LiteralPath (Join-Path $Recovery 'profile') -Force
    if ($archiveProfile -isnot [IO.DirectoryInfo] -or ($archiveProfile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The companion recovery profile is not an ordinary directory.'
    }
    $robocopy = Join-Path ([Environment]::SystemDirectory) 'robocopy.exe'
    $junctions = if ($ForActiveProfile) { '/XJ' } else { '/SJ' }
    $null = & $robocopy $archiveProfile.FullName $Target /E /COPY:DAT /DCOPY:DATE /B $junctions /SL /R:0 /W:0 /NFL /NDL /NJH /NJS /NP
    if ($LASTEXITCODE -ge 8) {
        throw "Restoring the companion profile recovery tree failed. Robocopy exit $LASTEXITCODE."
    }
    Confirm-MexasafeRestoredProfileEntry (Get-Item -LiteralPath $Target -Force) '' $records
    foreach ($omitted in $records.Values) {
        if (!$ForActiveProfile -or $null -eq $omitted.PSObject.Properties['reparse'] -or
            [BitConverter]::ToUInt32([Convert]::FromBase64String($omitted.reparse), 0) -ne [uint32]2684354563) {
            throw 'The restored companion profile is missing one or more recovery entries.'
        }
    }
}

function Update-MexasafeExistingCompanionProfile {
    param($Account)

    if (Test-MexasafeCompanionHomeEdition) { return }
    $sid = $Account.SID.Value
    $directory = Join-Path (Get-MexasafeCompanionProfileStore) $sid
    Assert-ProtectedReleaseDirectory (Get-Item -LiteralPath $directory)
    $mount = Join-Path $directory 'mounted'
    $destination = Join-Path $mount 'profile'
    $profilesKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $profileKey = Join-Path $profilesKey $sid
    Disable-LocalUser -SID $Account.SID
    if ((Test-Path -LiteralPath "Registry::HKEY_USERS\$sid") -or
        (Test-Path -LiteralPath "Registry::HKEY_USERS\${sid}_Classes")) {
        throw 'The companion profile hive is loaded. Migration requires the offline profile.'
    }
    if ((Test-Path -LiteralPath $profileKey) -and
        (Get-ItemPropertyValue -LiteralPath $profileKey -Name ProfileImagePath) -ieq $destination) {
        Remove-MexasafeVerifiedLegacyProfile $Account $directory $mount $profileKey $destination
        return
    }
    if (!(Test-Path -LiteralPath $profileKey)) {
        $null = [Mexasafe.CompanionAccountNative]::CreateInitialProfile($sid, $Account.Name)
    }
    $source = Get-ItemPropertyValue -LiteralPath $profileKey -Name ProfileImagePath
    $sourceEntry = Get-MexasafeLegacyProfileDirectory $source $Account.Name
    $sourceHive = Get-Item -LiteralPath (Join-Path $source 'NTUSER.DAT') -Force
    if ($sourceHive -isnot [IO.FileInfo] -or ($sourceHive.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The existing companion hive is not a regular file.'
    }
    $hive = [IO.File]::Open($sourceHive.FullName, 'Open', 'Read', 'Read')
    try {
        Copy-MexasafeExistingProfileToDisk $sourceEntry $directory $mount $destination $sid
        Set-ItemProperty -LiteralPath $profileKey -Name ProfileImagePath -Value $destination
        if ((Get-ItemPropertyValue -LiteralPath $profileKey -Name ProfileImagePath) -ine $destination) {
            throw 'Windows did not retain the migrated companion profile path.'
        }
    } finally {
        $hive.Dispose()
    }
}

function Get-MexasafeLegacyProfileDirectory {
    param([string] $Source, [string] $AccountName, [switch] $MissingOk)

    $profilesKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    $profiles = Get-ItemPropertyValue -LiteralPath $profilesKey -Name ProfilesDirectory
    $leaf = Split-Path -Leaf $source
    if ((Split-Path -Parent $source) -ine $profiles -or [IO.Path]::GetFullPath($source) -ine $source -or
        $source -notmatch '\A[A-Za-z]:\\' -or
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($source)).DriveType -ne [IO.DriveType]::Fixed -or
        $AccountName -cnotmatch '\Amx[0-9a-f]{18}\z' -or
        $leaf -notmatch ('\A' + [regex]::Escape($AccountName) + '(?:\.[a-zA-Z0-9.-]+)?\z')) {
        throw 'The existing companion profile is outside its expected local directory.'
    }
    if ($MissingOk -and !(Test-Path -LiteralPath $source)) { return }
    $resolved = (Resolve-Path -LiteralPath $source).ProviderPath
    if ($resolved -ine $source -or (Split-Path -Parent $resolved) -ine $profiles) {
        throw 'The resolved legacy profile path does not match its expected directory.'
    }
    $sourceEntry = Get-Item -LiteralPath $source -Force
    for ($entry = $sourceEntry; $null -ne $entry; $entry = $entry.Parent) {
        if ($entry -isnot [IO.DirectoryInfo] -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The existing companion profile path contains an unexpected filesystem object.'
        }
    }
    $sourceEntry
}

function Remove-MexasafeVerifiedLegacyProfile {
    param($Account, [string] $Directory, [string] $Mount, [string] $ProfileKey, [string] $Destination)

    $sid = $Account.SID.Value
    $source = Invoke-MexasafeMountedCompanionProfileDisk $Directory $Mount $sid {
        param($Mounted)

        Assert-MexasafeEncryptedProfileHive (Join-Path $Mounted 'profile')
        $recovery = Join-Path $Mounted 'legacy-recovery'
        $readyPath = Join-Path $recovery 'profile-ready.txt'
        if (!(Test-Path -LiteralPath $readyPath)) { return }
        $null = New-InstallDirectory $recovery 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
        $receipt = Get-Item -LiteralPath $readyPath -Force
        $manifest = Get-Item -LiteralPath (Join-Path $recovery 'entries.jsonl') -Force
        $sourceRecord = Get-Item -LiteralPath (Join-Path $recovery 'legacy-source.txt') -Force
        foreach ($entry in @($receipt, $manifest, $sourceRecord)) {
            if ($entry -isnot [IO.FileInfo] -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'The legacy profile recovery proof contains an unexpected filesystem object.'
            }
        }
        if ($receipt.Length -ne 153 -or $sourceRecord.Length -gt 32768) {
            throw 'The legacy profile recovery proof has an unexpected size.'
        }
        $lines = [IO.File]::ReadAllLines($receipt.FullName)
        if ($lines.Count -ne 3 -or $lines[0] -cne "MexasafeProfileReady`t1" -or
            $lines[1] -ine (Get-FileHash -LiteralPath $manifest.FullName).Hash -or
            $lines[2] -ine (Get-FileHash -LiteralPath $sourceRecord.FullName).Hash) {
            throw 'The reopen proof does not match the encrypted recovery records.'
        }
        $legacy = [IO.File]::ReadAllText($sourceRecord.FullName)
        $original = Get-MexasafeLegacyProfileDirectory $legacy $Account.Name -MissingOk
        if ($null -eq $original) { return }
        Disable-LocalUser -SID $Account.SID
        Assert-MexasafeLegacyProfileOffline $sid $ProfileKey $Destination
        $archive = Get-Item -LiteralPath (Join-Path $recovery 'profile') -Force
        if ($archive -isnot [IO.DirectoryInfo] -or ($archive.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The archived recovery profile is not an ordinary directory.'
        }
        $records = Read-MexasafeCompanionRecoveryManifest $recovery
        foreach ($saved in $records.Values) {
            if ($null -eq $saved.PSObject.Properties['reparse'] -and
                ($null -eq $saved.PSObject.Properties['streams'] -or $null -eq $saved.PSObject.Properties['audit'])) {
                throw 'The archived profile does not have the full stream and audit recovery manifest.'
            }
        }
        Confirm-MexasafeRestoredProfileEntry $archive '' $records -VerifyOnly
        if ($records.Count -ne 0) { throw 'The archived profile is missing recovery entries.' }

        $retained = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($line in [IO.File]::ReadLines($manifest.FullName)) { $null = $retained.Add($line) }
        $verification = Join-Path $recovery ('.retirement-' + [Guid]::NewGuid().ToString('N'))
        try {
            $writer = [IO.StreamWriter]::new($verification, $false, [Text.UTF8Encoding]::new($false))
            try {
                Write-MexasafeProfileRecoveryManifest $original $archive '' $writer -AllowMissingSourceEntries
            } finally {
                $writer.Dispose()
            }
            foreach ($line in [IO.File]::ReadLines($verification)) {
                if (!$retained.Contains($line)) { throw 'The legacy profile changed after its encrypted recovery copy.' }
            }
        } finally {
            if (Test-Path -LiteralPath $verification -PathType Leaf) { Remove-Item -LiteralPath $verification }
        }
        $original.FullName
    }
    if ($source) {
        Assert-MexasafeLegacyProfileOffline $sid $ProfileKey $Destination
        $legacy = Get-MexasafeLegacyProfileDirectory $source $Account.Name
        Remove-MexasafeLegacyProfileTree $legacy $legacy.FullName
    }
}

function Assert-MexasafeLegacyProfileOffline {
    param([string] $Sid, [string] $ProfileKey, [string] $Destination)

    if ((Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]$Sid)).Enabled -or
        (Test-Path -LiteralPath "Registry::HKEY_USERS\$Sid") -or
        (Test-Path -LiteralPath "Registry::HKEY_USERS\${Sid}_Classes") -or
        (Get-ItemPropertyValue -LiteralPath $ProfileKey -Name ProfileImagePath) -ine $Destination) {
        throw 'Legacy profile retirement requires the disabled account and an offline encrypted profile.'
    }
}

function Remove-MexasafeLegacyProfileTree {
    param([IO.FileSystemInfo] $Entry, [string] $Root)

    $absolute = [IO.Path]::GetFullPath($Entry.FullName)
    if ($absolute -ine $Root -and !$absolute.StartsWith($Root + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'A legacy profile entry resolved outside the verified retirement directory.'
    }
    if ($Entry.PSIsContainer -and ($Entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
        foreach ($child in Get-ChildItem -LiteralPath $absolute -Force) {
            Remove-MexasafeLegacyProfileTree $child $Root
        }
    }
    [Mexasafe.CompanionAccountNative]::DeleteLegacyProfileEntry($absolute)
}

function Copy-MexasafeExistingProfileToDisk {
    param([IO.DirectoryInfo] $Source, [string] $Directory, [string] $Mount, [string] $Destination, [string] $Sid)

    Invoke-MexasafeMountedCompanionProfileDisk $Directory $Mount $Sid {
        param($Mounted)

        $recovery = Save-MexasafeCompanionProfileRecovery $Source $Mounted
        if (!(Test-Path -LiteralPath $Destination)) {
            $pending = Join-Path $Mounted ('.profile-migration-' + [guid]::NewGuid().ToString('N'))
            Restore-MexasafeCompanionProfileRecovery $recovery $pending -ForActiveProfile
            Assert-MexasafeEncryptedProfileHive $pending
            Assert-MexasafeProfileCopy $Source.FullName $pending
            [IO.Directory]::Move($pending, $Destination)
        } else {
            Assert-MexasafeEncryptedProfileHive $Destination
            Assert-MexasafeProfileCopy $Source.FullName $Destination
        }
    }
}

function Invoke-MexasafeMountedCompanionProfileDisk {
    param([string] $Directory, [string] $Mount, [string] $Sid, [scriptblock] $Action)

    $image = Get-Item -LiteralPath (Join-Path $Directory 'profile.vhdx')
    $record = Get-Item -LiteralPath (Join-Path $Directory 'volume.txt')
    Assert-MexasafeCompanionProfileFile $image
    Assert-MexasafeCompanionProfileFile $record
    if ($record.Length -ne 49) { throw 'The recorded migration volume path has an unexpected size.' }
    $volume = [IO.File]::ReadAllText($record.FullName)
    if ($volume -notmatch '\A\\\\\?\\Volume\{[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}\}\\\z' -or
        (Get-DiskImage -ImagePath $image.FullName).Attached) {
        throw 'The recorded migration target is invalid or attached.'
    }
    $secret = [Mexasafe.CompanionAccountNative]::ReadSecret(('L$Mexasafe.Profile.' + $Sid))
    if ($null -eq $secret) { throw 'The companion profile unlock credential is missing.' }
    try {
        try {
            if ($secret.Length -ne 68) { throw 'The companion profile unlock credential is invalid.' }
            $null = Mount-DiskImage -ImagePath $image.FullName -StorageType VHDX -Access ReadWrite -NoDriveLetter
            $diskNumber = Get-MexasafeCompanionImageDiskNumber $image.FullName
            [Mexasafe.CompanionAccountNative]::AssertPrivateProfileVolume($diskNumber, $volume)
            $bitLocker = Get-MexasafeCompanionBitLockerVolume $volume
            if ((Invoke-MexasafeCompanionBitLockerMethod $bitLocker GetLockStatus).LockStatus -ne 1) {
                throw 'The recorded locked profile volume did not match the attached image.'
            }
            Invoke-MexasafeCompanionBitLockerPassword $bitLocker UnlockWithPassphrase $secret
            try {
                $conversion = Invoke-MexasafeCompanionBitLockerMethod $bitLocker GetConversionStatus @{
                    PrecisionFactor = [uint32]0
                }
                Assert-MexasafeCompanionBitLockerPolicy $bitLocker $conversion
                $mount = New-InstallDirectory $Mount 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
                try {
                    [Mexasafe.CompanionAccountNative]::MountProfileVolume($diskNumber, $volume, $mount)
                    try {
                        & $Action $mount
                    } finally {
                        [Mexasafe.CompanionAccountNative]::UnmountProfileVolume($volume, $mount)
                    }
                } finally {
                    [IO.Directory]::Delete($mount)
                }
            } finally {
                Lock-MexasafeCompanionBitLockerVolume $bitLocker
            }
        } finally {
            if ((Get-DiskImage -ImagePath $image.FullName).Attached) {
                $null = Dismount-DiskImage -ImagePath $image.FullName
            }
        }
        if ((Get-DiskImage -ImagePath $image.FullName).Attached) { throw 'The migrated profile disk did not detach.' }
    } finally {
        $secret.Dispose()
    }
}

function Initialize-MexasafeCompanionAccount {
    param(
        [Parameter(Mandatory)] [Microsoft.Win32.RegistryKey] $MexasafeKey,
        [Parameter(Mandatory)] [System.Security.Principal.SecurityIdentifier] $OperatorSid,
        [switch] $RetainPairForProfileRetry
    )

    $name = Get-MexasafeCompanionName $OperatorSid
    $null = $OperatorSid.Translate([System.Security.Principal.NTAccount])
    Initialize-CompanionAccountNative
    $path = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $key = $null
    $secret = $null
    $account = $null
    $hidden = $false
    $stored = $false
    $recorded = $false
    $firewallAttempted = $false
    $profileProvisioningStarted = $false
    $comPolicyAttempted = $false
    $pairs = $null
    try {
        $pairs = Open-MexasafeCompanionRegistry $MexasafeKey
        $priorSid = $pairs.GetValue($OperatorSid.Value)
        if ($null -ne $priorSid) {
            $prior = Get-MexasafePairedAccount $OperatorSid $priorSid
            if (-not [Mexasafe.CompanionAccountNative]::HasSecret(
                ('L$Mexasafe.Companion.' + $prior.SID.Value))) {
                throw 'The companion account is missing its LSA secret.'
            }
            $key = $machine.CreateSubKey($path)
            Set-MexasafeCompanionRestrictions $prior $key
            Initialize-MexasafeCompanionFirewall $prior.SID
            Initialize-MexasafeCompanionProfileDisk $prior.SID
            Update-MexasafeExistingCompanionProfile $prior
            Set-MexasafeCompanionComLaunchPolicy $MexasafeKey $pairs
            Enable-LocalUser -SID $prior.SID
            return [pscustomobject]@{
                OperatorSid = $OperatorSid.Value
                AccountName = $name
                CompanionSid = $prior.SID.Value
                Created = $false
            }
        }
        $key = $machine.CreateSubKey($path)
        if ($key.GetValueNames() -contains $name) {
            throw 'A sign-in entry already uses the companion account name.'
        }
        $secret = New-MexasafeCompanionPassword
        # SAM creation is exclusive. An existing name is never reused or changed.
        $account = New-LocalUser -Name $name -Password $secret -Disabled -PasswordNeverExpires `
            -UserMayNotChangePassword -Description "Mexasafe companion $name"
        $hidden = $true
        Set-MexasafeCompanionRestrictions $account $key
        $secretName = 'L$Mexasafe.Companion.' + $account.SID.Value
        [Mexasafe.CompanionAccountNative]::SetSecret($secretName, $secret)
        $stored = $true
        $pairs.SetValue($OperatorSid.Value, $account.SID.Value, [Microsoft.Win32.RegistryValueKind]::String)
        $recorded = $true
        $firewallAttempted = $true
        Initialize-MexasafeCompanionFirewall $account.SID
        # Profile provisioning can persist artifacts keyed to this SID before
        # it returns. Keep the pairing and credentials for the repair path.
        $profileProvisioningStarted = $true
        Initialize-MexasafeCompanionProfileDisk $account.SID -NewAccountName $name
        $comPolicyAttempted = $true
        Set-MexasafeCompanionComLaunchPolicy $MexasafeKey $pairs
        Enable-LocalUser -SID $account.SID
        [pscustomobject]@{
            OperatorSid = $OperatorSid.Value
            AccountName = $name
            CompanionSid = $account.SID.Value
            Created = $true
        }
    } catch {
        if ($RetainPairForProfileRetry -and $profileProvisioningStarted) { throw }
        $cleanupIncomplete = $false
        if ($firewallAttempted) {
            try { Remove-MexasafeCompanionFirewall $account.SID }
            catch {
                $cleanupIncomplete = $true
                Write-Warning 'Could not roll back the companion firewall rule.' -WarningAction Continue
            }
        }
        if ($stored) {
            try { [Mexasafe.CompanionAccountNative]::SetSecret($secretName, $null) }
            catch {
                $cleanupIncomplete = $true
                Write-Warning "Could not roll back the companion LSA secret for $($account.SID)." -WarningAction Continue
            }
        }
        if ($null -ne $account) {
            try { Remove-LocalUser -SID $account.SID }
            catch {
                $cleanupIncomplete = $true
                Write-Warning "Could not roll back the Windows companion account $($account.SID)." -WarningAction Continue
            }
        }
        if ($hidden) {
            try { $key.DeleteValue($name, $false) }
            catch {
                $cleanupIncomplete = $true
                Write-Warning 'Could not roll back the companion sign-in entry.' -WarningAction Continue
            }
        }
        if ($recorded -and -not $cleanupIncomplete) {
            try {
                $pairs.DeleteValue($OperatorSid.Value, $false)
                if ($comPolicyAttempted -and $null -ne $MexasafeKey.GetValue('CompanionComLaunchPolicy')) {
                    Set-MexasafeCompanionComLaunchPolicy $MexasafeKey $pairs
                }
            }
            catch { Write-Warning 'Could not roll back the companion pairing or COM launch policy.' -WarningAction Continue }
        }
        throw
    } finally {
        if ($null -ne $pairs) { $pairs.Dispose() }
        if ($null -ne $secret) { $secret.Dispose() }
        if ($null -ne $key) { $key.Dispose() }
        $machine.Dispose()
    }
}

function Set-MexasafeCompanionRestrictions {
    param($Account, [Microsoft.Win32.RegistryKey] $SignInList)

    $administrators = [System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    if (@(Get-LocalGroupMember -SID $administrators | Where-Object SID -EQ $Account.SID).Count -ne 0) {
        throw 'The companion account is a member of the local Administrators group.'
    }
    $sidBytes = [byte[]]::new($Account.SID.BinaryLength)
    $Account.SID.GetBinaryForm($sidBytes, 0)
    [Mexasafe.CompanionAccountNative]::DenyRemoteLogons($sidBytes)
    $users = [System.Security.Principal.SecurityIdentifier]'S-1-5-32-545'
    if (@(Get-LocalGroupMember -SID $users | Where-Object SID -EQ $Account.SID).Count -eq 0) {
        Add-LocalGroupMember -SID $users -Member $Account
    }
    $SignInList.SetValue($Account.Name, 0, [Microsoft.Win32.RegistryValueKind]::DWord)
}

function Get-MexasafeCompanionFirewall {
    param(
        [System.Security.Principal.SecurityIdentifier] $CompanionSid,
        [ValidateSet('PersistentStore', 'ActiveStore')] [string] $PolicyStore = 'PersistentStore'
    )

    $name = 'Mexasafe.Companion.Outbound.' + $CompanionSid.Value
    $rules = @(Get-NetFirewallRule -PolicyStore $PolicyStore -Name $name -ErrorAction SilentlyContinue)
    if ($rules.Count -eq 0) { return }
    if ($rules.Count -ne 1 -or $rules[0].Group -cne 'Mexasafe Companion Accounts') {
        throw 'The companion firewall rule name is already in use.'
    }
    $filters = @($rules[0] | Get-NetFirewallSecurityFilter)
    $scope = "D:(A;;CC;;;$($CompanionSid.Value))"
    if ($filters.Count -ne 1 -or [string]$filters[0].LocalUser -cne $scope) {
        throw 'The companion firewall rule does not match the recorded companion account.'
    }
    $rules[0]
}

function Initialize-MexasafeCompanionFirewall {
    param([System.Security.Principal.SecurityIdentifier] $CompanionSid)

    $name = 'Mexasafe.Companion.Outbound.' + $CompanionSid.Value
    $rule = Get-MexasafeCompanionFirewall $CompanionSid
    $settings = @{
        Enabled = 'True'
        Direction = 'Outbound'
        Action = 'Block'
        Profile = 'Any'
        LocalUser = "D:(A;;CC;;;$($CompanionSid.Value))"
    }
    if ($null -eq $rule) {
        $settings.Name = $name
        $settings.DisplayName = $name
        $settings.Group = 'Mexasafe Companion Accounts'
        $settings.PolicyStore = 'PersistentStore'
        $null = New-NetFirewallRule @settings
    } else {
        $null = Set-NetFirewallRule -InputObject $rule @settings
    }
    try { $active = Get-MexasafeCompanionFirewall $CompanionSid -PolicyStore ActiveStore }
    catch { $active = $null }
    if ($null -eq $active -or $active.Enabled -ne 'True' -or
        $active.Direction -ne 'Outbound' -or $active.Action -ne 'Block') {
        Write-Warning 'Windows firewall policy does not publish the companion outbound block rule.' -WarningAction Continue
    }
    if (@(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object Enabled -NE 'True').Count -ne 0) {
        Write-Warning 'The companion outbound rule is inactive on disabled Windows firewall profiles.' -WarningAction Continue
    }
}

function Remove-MexasafeCompanionFirewall {
    param([System.Security.Principal.SecurityIdentifier] $CompanionSid)

    $rule = Get-MexasafeCompanionFirewall $CompanionSid
    if ($null -ne $rule) { Remove-NetFirewallRule -InputObject $rule }
}

function Get-MexasafePairedAccount {
    param(
        [System.Security.Principal.SecurityIdentifier] $OperatorSid,
        [System.Security.Principal.SecurityIdentifier] $CompanionSid
    )

    if ($OperatorSid -eq $CompanionSid) { throw 'The companion account must be distinct from its operator.' }
    $account = Get-LocalUser -SID $CompanionSid
    if ($account.Name -cne (Get-MexasafeCompanionName $OperatorSid) -or
        $account.Description -cnotin @("Mexasafe companion $name", "Mexasafe companion for $($OperatorSid.Value)") -or
        $account.PrincipalSource -ne 'Local') {
        throw 'The recorded companion account no longer matches the provisioned identity.'
    }
    $account
}

function Remove-MexasafeCompanionAccount {
    param(
        [Parameter(Mandatory)] [Microsoft.Win32.RegistryKey] $MexasafeKey,
        [Parameter(Mandatory)] [System.Security.Principal.SecurityIdentifier] $OperatorSid
    )

    $name = Get-MexasafeCompanionName $OperatorSid
    $pairs = Open-MexasafeCompanionRegistry $MexasafeKey -Existing
    if ($null -eq $pairs) { return }
    try {
        $record = $pairs.GetValue($OperatorSid.Value)
        if ($null -eq $record) { return }
        $sid = [System.Security.Principal.SecurityIdentifier]$record
        if ($sid -eq $OperatorSid) { throw 'The companion account must be distinct from its operator.' }
        $account = $null
        try {
            $account = Get-MexasafePairedAccount $OperatorSid $sid
        } catch {
            if ($_.FullyQualifiedErrorId -ne 'UserNotFound,Microsoft.PowerShell.Commands.GetLocalUserCommand') {
                throw
            }
        }
        Initialize-CompanionAccountNative
        if ($null -ne $account) { Disable-LocalUser -SID $sid }
        Remove-MexasafeCompanionFirewall $sid
        [Mexasafe.CompanionAccountNative]::SetSecret(('L$Mexasafe.Companion.' + $sid.Value), $null)
        if ($null -ne $account) { Remove-LocalUser -SID $sid }

        # A reassigned name has its own sign-in setting.
        if (@(Get-LocalUser | Where-Object Name -EQ $name).Count -eq 0) {
            $path = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
            $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
                [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
            try {
                $key = $machine.OpenSubKey($path, $true)
                if ($null -ne $key) {
                    try { $key.DeleteValue($name, $false) }
                    finally { $key.Dispose() }
                }
            } finally { $machine.Dispose() }
        }
        Set-MexasafeCompanionComLaunchPolicy $MexasafeKey $pairs $OperatorSid.Value
        $pairs.DeleteValue($OperatorSid.Value, $false)
    } finally {
        $pairs.Dispose()
    }
}

function Remove-MexasafeCompanionAccounts {
    param([Parameter(Mandatory)] [Microsoft.Win32.RegistryKey] $MexasafeKey)

    $pairs = Open-MexasafeCompanionRegistry $MexasafeKey -Existing
    if ($null -eq $pairs) {
        Set-MexasafeCompanionComLaunchPolicy $MexasafeKey $null
        return
    }
    try { $operators = $pairs.GetValueNames() }
    finally { $pairs.Dispose() }
    foreach ($operator in $operators) {
        Remove-MexasafeCompanionAccount $MexasafeKey $operator
    }
    Set-MexasafeCompanionComLaunchPolicy $MexasafeKey $null
}

function Initialize-MexasafeInstalledCompanionAccounts {
    param(
        [Microsoft.Win32.RegistryKey] $MexasafeKey,
        [System.Security.Principal.SecurityIdentifier] $BrokerSid
    )

    $policy = Read-MexasafeInstalledBrokerPolicy $MexasafeKey $BrokerSid.Value
    foreach ($operatorSid in Get-MexasafeCompanionOperators $policy) {
        $null = Initialize-MexasafeCompanionAccount $MexasafeKey $operatorSid -RetainPairForProfileRetry
    }
}

Export-ModuleMember -Function Get-MexasafeCompanionName, Get-MexasafeCompanionOperators,
    Initialize-MexasafeCompanionAccount, Initialize-MexasafeInstalledCompanionAccounts,
    Remove-MexasafeCompanionAccount, Remove-MexasafeCompanionAccounts
