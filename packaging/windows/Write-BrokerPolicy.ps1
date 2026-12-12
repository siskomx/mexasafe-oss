# Provision the separately protected broker configuration from the installer.
#requires -Version 5.1
#requires -PSEdition Desktop
#requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string] $PolicyPath,

    [Parameter(Mandatory)]
    [string] $ServiceOwnerSid
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$owner = [System.Security.Principal.SecurityIdentifier]::new($ServiceOwnerSid)
if ($owner.Value -cne $ServiceOwnerSid -or
    $ServiceOwnerSid -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-32-544')) {
    throw 'ServiceOwnerSid must identify the dedicated service account.'
}

$file = Get-Item -LiteralPath $PolicyPath
if ($file -isnot [System.IO.FileInfo] -or $file.Length -gt 262144) {
    throw 'PolicyPath must identify a broker policy file of at most 256 KiB.'
}
$record = [System.IO.File]::ReadAllBytes($file.FullName)
$encoding = [System.Text.UTF8Encoding]::new($false, $true)
if ($record.Length -gt 262144 -or
    $encoding.GetString($record) -cnotmatch '\A(?:MexasafeBrokerPolicy|MexasafeAuditReceiver)\t1\r?\n') {
    throw 'Use a version 1 Mexasafe vault or audit receiver policy in tab-delimited UTF-8 without a byte order mark.'
}

$sections = [System.Security.AccessControl.AccessControlSections]'Owner, Access'
$security = [System.Security.AccessControl.RegistrySecurity]::new()
$security.SetSecurityDescriptorSddlForm(
    "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;${ServiceOwnerSid})",
    $sections
)
$expected = $security.GetSecurityDescriptorSddlForm($sections)
$mutex = [System.Threading.Mutex]::new($false, 'Global\MexasafeMaintenance')
$ownsMutex = $false
$machine = $null
$key = $null
try {
    try {
        $ownsMutex = $mutex.WaitOne(0)
    } catch [System.Threading.AbandonedMutexException] {
        $ownsMutex = $true
    }
    if (-not $ownsMutex) { throw 'Another Mexasafe maintenance operation is active.' }
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
    $key = $machine.CreateSubKey(
        'SOFTWARE\Mexasafe\BrokerPolicy',
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
        [Microsoft.Win32.RegistryOptions]::None,
        $security
    )
    if ($null -eq $key -or
        $key.GetAccessControl($sections).GetSecurityDescriptorSddlForm($sections) -cne $expected) {
        throw 'The Mexasafe broker policy key must have the required owner and DACL.'
    }
    $key.SetValue('Configuration', $record, [Microsoft.Win32.RegistryValueKind]::Binary)
    $key.Flush()
} finally {
    if ($null -ne $key) { $key.Dispose() }
    if ($null -ne $machine) { $machine.Dispose() }
    if ($ownsMutex) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
