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

Each `v<version>` tag runs `.github/workflows/release.yml`, which builds
`mexasafe-setup-<version>-x64.exe` and publishes it with `setup.json` and the
signer certificate as a GitHub release. Until the SignPath application is
accepted, releases are signed with a test certificate created for that run.
Windows trusts the installer only after you import that `.cer` file, so
install it only on a test machine.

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
