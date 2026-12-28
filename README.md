# Mexasafe

Mexasafe keeps the folders you choose encrypted, so ransomware running as you cannot read or change your files. A folder opens at its usual place only after you touch your security key, and only programs you approved can use it. Earlier versions of your files stay encrypted for recovery.

**[Website](https://siskomx.github.io/mexasafe-oss/)** and **[complete guide](https://siskomx.github.io/mexasafe-oss/guide.html)**: install, everyday use, backup and recovery.

**This is a preview.** Install it only on a test PC. It has been tested with a software key and simple files, not yet with a physical key or Microsoft Office on a real PC.

What it does not stop:

- Ransomware that has administrator rights.
- Malware that takes over an approved program, File Explorer included, while a folder is unlocked. Lock the folder when you finish.
- Recovery of the original files from free disk space or an online recycle bin after you first protect a folder. Turn on BitLocker, and do not protect a folder inside OneDrive.

You keep using your own programs, such as Word and Excel. Mexasafe is not an editor or viewer.


## Build

Install [rustup](https://rustup.rs/), then run from the checkout root:

```sh
cargo build --workspace --locked
cargo test --workspace --locked
```

The pinned toolchain installs rustfmt and Clippy.

## Releases

Run **Release installer** from the Actions tab on `main` and pick `patch`,
`minor` or `major`. The workflow raises the Cargo version above the newest
`v*` tag, commits and tags it, builds `mexasafe-setup-<version>-x64.exe` and
publishes it as the latest GitHub release. A hand-pushed tag must match the Cargo version and be newer than every
earlier tag, so releases always go up.

Each release is one file, `mexasafe-setup-<version>-x64.exe`. It carries the
signed Mexasafe programs, the unmodified WinFsp 2.2 installer, which setup
runs when WinFsp is missing, and, until the SignPath application is accepted,
its public test certificate. A test-signed setup adds that certificate to the
PC's trusted roots only when `--signer-sha256` matches it, and uninstall
removes it again. Install test-signed releases only on a test machine. Every
release uses the same test signer when the `MEXASAFE_TEST_SIGNING_PFX` and
`MEXASAFE_TEST_SIGNING_PASSWORD` secrets are set.

From an elevated prompt, install with:

```powershell
.\mexasafe-setup-<version>-x64.exe setup --signer-sha256 <SignerSha256 from the release page>
```

To update an installed Mexasafe, download the newer installer and run:

```powershell
.\mexasafe-setup-<version>-x64.exe update --signer-sha256 <SignerSha256 from the release page>
```

The update only accepts a newer version. It stops the service, so open
protected folders lock, swaps the program files and keeps the vault, policy
and keys. If it stops part way, run the same command again to resume, or add
`--cancel` to return to the installed release. When the new release has a
different signer, also pass `--installed-signer-sha256 <old signer>`.

## Set up and restore

You need a [Security Key NFC by Yubico](https://www.yubico.com/product/security-key-nfc-by-yubico/)
(guided setup accepts only this model for now), a USB drive formatted as NTFS,
and a second place for the other half of your recovery, best another USB drive.

1. **Install.** Open the installer, choose **Protect a folder** and pick the
   folder and the two recovery locations. A test-signed installer also asks for
   the `SignerSha256` value from the release page. Mexasafe then opens by itself.
2. **Follow Home.** Home always shows the next step and one button for it, also
   after you close the app or restart the PC:

   | Step | What you do | What happens |
   |---|---|---|
   | 1 | **Set up my key** | Windows asks for your PIN, a touch, and administrator approval |
   | 2 | **Use my recovery files** | Mexasafe checks that they can open the vault |
   | 3 | **Protect this folder** | Each file is encrypted and checked, then the readable original is removed |
   | 4 | **Lock, then back up** | You pick a USB drive or sync folder for the copies |

   Until step 3 is done, Home shows the folder as **NOT protected yet**.
3. **Every day.** Choose **Unlock**, touch your key and work in the folder as
   usual. It locks when you choose **Lock now**, unplug the key or stop using
   the PC for 15 minutes. If you close the window while a folder is open,
   Mexasafe keeps running beside the clock so that it can still lock. Choose
   **Lock now** and wait for **Locked** before you unplug the key: files still
   being saved are lost if the key goes first.

Only approved programs can open protected files: File Explorer, plus Word and
Excel when setup finds them. Mexasafe blocks any other program and tells you its
name. Add it in **Folders → Manage programs** if you trust it. After an update, a
program can come with a new signature: add it there again.

| I want to | Go to |
|---|---|
| Add or remove a folder or program | **Folders** |
| Get back an earlier version of a file | Unlock, then **Recovery → Restore files or folder** |
| Replace a lost security key | **Recovery → Lost key or recovery**, with both recovery files |
| Change backup locations or check a copy | **Backups** |
| Change the lock timer, language or keys | **Settings** |
| Import single files or use request numbers | **Settings → Advanced options** |

To restore on a new PC, open the installer there and choose **Restore a
backup**. It brings back every protected folder in the backup. If setup or a
restore is interrupted, run it again and it starts over.

Lock every protected folder before making a backup. After a restore, approve
your programs again.

**Before upgrading from 0.1.1 or earlier**, make a backup and keep it. This
version upgrades a vault's database when it opens it, and earlier versions
cannot open an upgraded vault.

To uninstall, run this from an elevated prompt. It keeps the vault and its keys:

```powershell
.\mexasafe-setup-<version>-x64.exe uninstall
```

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io/),
certificate by [SignPath Foundation](https://signpath.org/). The application
to the SignPath Foundation program is pending. Until it is accepted, Mexasafe
publishes only test-signed releases.

Signed release files are built by GitHub Actions from a tagged commit in this
repository. A release starts only when a maintainer starts it, and it then signs
and publishes without another approval. Signing runs only from `main` and version
tags. When SignPath signs releases, each signing request will need manual
approval, as its program requires. Mexasafe signs only
its own programs, scripts, and release manifests. It redistributes the WinFsp
and Dokany installers unmodified with their upstream signatures.

| Role | Members |
|---|---|
| Committers and reviewers | [siskomx](https://github.com/siskomx) |
| Approvers | [siskomx](https://github.com/siskomx) |

Every team member uses multi-factor authentication for GitHub and SignPath.

## Privacy policy

This program will not transfer any information to other networked systems
unless specifically requested by the user or the person installing or
operating it. Backups go only to the places that you choose.

## License

Mexasafe is licensed under either of the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option. Unless you
explicitly state otherwise, any contribution you intentionally submit for
inclusion in Mexasafe, as defined in the Apache-2.0 license, is dual licensed
as above, without any additional terms or conditions.

Mexasafe uses WinFsp - Windows File System Proxy, Copyright (C) Bill
Zissimopoulos (<https://github.com/winfsp/winfsp>), under its free and
open-source software exception, and Dokany (<https://github.com/dokan-dev/dokany>)
under the LGPLv3. Mexasafe must not be linked or distributed with proprietary
components. See [third-party notices](THIRD_PARTY_NOTICES.md).
