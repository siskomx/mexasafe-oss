//! Execute the Windows BitLocker provider without putting credentials on the command line.

use std::{
    ffi::OsString,
    io::{self, Write},
    os::windows::{ffi::OsStringExt, process::CommandExt},
    path::PathBuf,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use windows_sys::Win32::System::{
    SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
};
use zeroize::Zeroizing;

use crate::windows_security::pin_application_image;

const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
try {
    Import-Module (Join-Path $PSHOME 'Modules\CimCmdlets\CimCmdlets.psd1')
    $operation = [Console]::ReadLine()
    $volume = [Console]::ReadLine()
    $volumes = @(Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' `
        -ClassName Win32_EncryptableVolume | Where-Object DeviceID -eq $volume)
    if ($volumes.Count -ne 1) { exit 10 }
    $target = $volumes[0]
    function Invoke-VolumeMethod([string]$Name, [hashtable]$Arguments = @{}) {
        $response = Invoke-CimMethod -InputObject $target -MethodName $Name -Arguments $Arguments
        if ($response.ReturnValue -ne 0) {
            exit [BitConverter]::ToInt32([BitConverter]::GetBytes([uint32]$response.ReturnValue), 0)
        }
        $response
    }

    $lock = (Invoke-VolumeMethod GetLockStatus).LockStatus
    if ($operation -eq 'lock') {
        if ($lock -ne 1) {
            $null = Invoke-VolumeMethod Lock @{ForceDismount = $true}
        }
        if ((Invoke-VolumeMethod GetLockStatus).LockStatus -ne 1) { exit 15 }
        exit 0
    }
    if ($operation -ne 'unlock' -or $lock -ne 1) { exit 11 }
    $xtsAes256 = 7
    if ((Invoke-VolumeMethod IsAutoUnlockEnabled).IsAutoUnlockEnabled -ne $false -or
        (Invoke-VolumeMethod GetEncryptionMethod).EncryptionMethod -ne $xtsAes256) { exit 12 }
    $secret = [Security.SecureString]::new()
    try {
        for ($index = 0; $index -lt 68; $index++) {
            $unit = [Console]::In.Read()
            if ($unit -lt 33 -or $unit -gt 126) { exit 13 }
            $secret.AppendChar([char]$unit)
        }
        if ([Console]::In.Read() -ne -1) { exit 13 }
        $secret.MakeReadOnly()
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
        try {
            $passphrase = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
            $null = Invoke-VolumeMethod UnlockWithPassphrase @{Passphrase = $passphrase}
        } finally {
            $passphrase = $null
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    } finally {
        $secret.Dispose()
    }
    $conversion = Invoke-VolumeMethod GetConversionStatus @{PrecisionFactor = [uint32]0}
    $protectors = @((Invoke-VolumeMethod GetKeyProtectors @{KeyProtectorType = [uint32]0}).VolumeKeyProtectorID)
    $passwordProtector = 8
    if ((Invoke-VolumeMethod GetLockStatus).LockStatus -ne 0 -or $conversion.ConversionStatus -ne 1 -or
        $conversion.EncryptionPercentage -ne 100 -or (Invoke-VolumeMethod GetProtectionStatus).ProtectionStatus -ne 1 -or
        (Invoke-VolumeMethod IsAutoUnlockEnabled).IsAutoUnlockEnabled -ne $false -or
        (Invoke-VolumeMethod GetEncryptionMethod).EncryptionMethod -ne $xtsAes256 -or
        $protectors.Count -ne 1 -or !$protectors[0] -or
        (Invoke-VolumeMethod GetKeyProtectorType @{VolumeKeyProtectorID = $protectors[0]}).KeyProtectorType -ne $passwordProtector) { exit 14 }
    exit 0
} catch {
    exit $_.Exception.HResult
}
"#;

pub(super) fn run(volume: &str, password: Option<&[u16]>) -> io::Result<()> {
    let operation = if password.is_some() { "unlock" } else { "lock" };
    let mut input = Zeroizing::new(format!("{operation}\n{volume}\n").into_bytes());
    if let Some(password) = password {
        input.reserve_exact(password.len());
        for &unit in password {
            let byte = u8::try_from(unit).map_err(|_| io::ErrorKind::InvalidData)?;
            if !byte.is_ascii_graphic() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            input.push(byte);
        }
    }

    let mut system = [0u16; 32768];
    // SAFETY: the sized Windows directory output remains writable.
    let units = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    if units == 0 {
        return Err(io::Error::last_os_error());
    }
    if units >= system.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let home = PathBuf::from(OsString::from_wide(&system[..units])).join("WindowsPowerShell/v1.0");
    let executable = home.join("powershell.exe");
    let _image = pin_application_image(&executable, None)?;
    let mut command = Command::new(&executable);
    command
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .env("PSModulePath", home.join("Modules"))
        .current_dir(&home)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = command.spawn()?;
    let result = child
        .stdin
        .take()
        .ok_or(io::ErrorKind::BrokenPipe)
        .and_then(|mut pipe| pipe.write_all(&input).map_err(|error| error.kind()));
    drop(input);
    if let Err(error) = result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error.into());
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => {
                return Err(io::Error::other(format!(
                    "BitLocker {operation} failed ({status})"
                )));
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(result
                    .err()
                    .unwrap_or_else(|| io::ErrorKind::TimedOut.into()));
            }
        }
    }
}
