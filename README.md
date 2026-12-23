# Mexasafe

Mexasafe is a Windows data protection app for selected files, folders, and databases. Its service encrypts protected data at rest and mediates access to it. The release contract requires explicit permission for the approved application, user, and resource for each protected create, read, update, and delete operation. Hardware-key sessions control when those permissions can be exercised.

Mexasafe is not a document editor or viewer and does not include one. Approved third-party applications, such as Word, Excel, and QuickBooks, perform all document viewing and editing through the Mexasafe broker. The `vault-editor` executable in this checkout is a synthetic test fixture for the document protocol and never ships. The project targets one complete release, with production acceptance gates still open.

The first release protects a whole Windows folder at its original path. While the key keeps it unlocked, programs approved by executable path and Authenticode signer can open and save its files. Earlier saves remain sealed for recovery.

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
   the PC for 15 minutes.

Only approved programs can open protected files: File Explorer, plus Word and
Excel when they are installed. Any other program gets "access denied" until you
add it in **Folders → Manage programs**.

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

## Code signing policy

Free code signing provided by [SignPath.io](https://about.signpath.io/),
certificate by [SignPath Foundation](https://signpath.org/). The application
to the SignPath Foundation program is pending. Until it is accepted, Mexasafe
publishes only test-signed releases.

Signed release files are built by GitHub Actions from a tagged commit in this
repository. Each signing request requires manual approval. Mexasafe signs only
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
operating it. Database gateways connect only to servers that an
administrator configures, and backups go only to destinations that an
administrator configures.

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
