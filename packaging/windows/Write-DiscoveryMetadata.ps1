# Run from the elevated installer after installing the service image.
# This writes the broker identity only. It does not install or start a service.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $ServiceImage,

    [Parameter(Mandatory)]
    [string] $ServiceOwnerSid
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Use the exact local DOS path that Windows reports for the running image.
if ($ServiceImage -cnotmatch '^[A-Za-z]:\\[^:]+$' -or
    $ServiceImage.Contains('/') -or
    $ServiceImage.IndexOf([char]0) -ge 0 -or
    ($ServiceImage -split '\\') -contains '.' -or
    ($ServiceImage -split '\\') -contains '..' -or
    $ServiceImage.Length -gt 32767 -or
    -not (Test-Path -LiteralPath $ServiceImage -PathType Leaf)) {
    throw 'ServiceImage must identify the installed executable by its exact local path.'
}

$owner = [System.Security.Principal.SecurityIdentifier]::new($ServiceOwnerSid)
if ($owner.Value -cne $ServiceOwnerSid -or $ServiceOwnerSid.Length -gt 184 -or
    $ServiceOwnerSid -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-32-544')) {
    throw 'ServiceOwnerSid must be the canonical SID of the dedicated service account.'
}

$encoding = [System.Text.UTF8Encoding]::new($false, $true)
$imageBytes = $encoding.GetBytes($ServiceImage)
$sidBytes = $encoding.GetBytes($owner.Value)
$magic = [byte[]] @(0x4d, 0x58, 0x49, 0x4e, 0x53, 0x54, 0, 1)
$length = [System.BitConverter]::GetBytes([uint32] $imageBytes.Length)
$record = [byte[]] ($magic + $length + $imageBytes + $sidBytes)
$driverSid = [byte[]]::new($owner.BinaryLength)
$owner.GetBinaryForm($driverSid, 0)

# This exact owner and protected DACL are part of the discovery contract.
$prePromptPolicy = 'O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)'
$policy = 'O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)(A;;KR;;;AC)'
$sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
$security = [System.Security.AccessControl.RegistrySecurity]::new()
$security.SetSecurityDescriptorSddlForm($policy, $sections)
$expected = $security.GetSecurityDescriptorSddlForm($sections)
$machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    [Microsoft.Win32.RegistryView]::Registry64
)

$key = $null
try {
    $key = $machine.CreateSubKey(
        'SOFTWARE\Mexasafe',
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [Microsoft.Win32.RegistryOptions]::None,
        $security
    )
    if ($null -eq $key) {
        throw 'Could not open the protected Mexasafe installation key.'
    }
    $actual = $key.GetAccessControl($sections).GetSecurityDescriptorSddlForm($sections)
    $legacySecurity = [System.Security.AccessControl.RegistrySecurity]::new()
    $legacySecurity.SetSecurityDescriptorSddlForm($prePromptPolicy, $sections)
    if ($actual -ceq $legacySecurity.GetSecurityDescriptorSddlForm($sections)) {
        $key.SetAccessControl($security)
        $actual = $key.GetAccessControl($sections).GetSecurityDescriptorSddlForm($sections)
    }
    if ($actual -cne $expected) {
        throw 'The Mexasafe installation key must already have the required owner and DACL.'
    }
    $key.SetValue('BrokerIdentity', $record, [Microsoft.Win32.RegistryValueKind]::Binary)
    $key.SetValue('WorkspaceBrokerSid', $driverSid, [Microsoft.Win32.RegistryValueKind]::Binary)
    $key.Flush()
} finally {
    if ($null -ne $key) { $key.Dispose() }
    $machine.Dispose()
}
