use vault_protocol::broker::inventory::Summary;

#[cfg(windows)]
pub(super) use vault_cli::inventory_requests::inspect;

#[cfg(not(windows))]
pub(super) fn inspect(
    _path: &str,
    _permissions: bool,
) -> Result<(Summary, Option<String>), &'static str> {
    Err("Folder inventory requires the installed Mexasafe Windows service.")
}

pub(super) fn display(summary: Summary) -> String {
    use std::fmt::Write as _;

    let mut text = String::from("Inventory fingerprint ");
    for byte in summary.fingerprint {
        write!(text, "{byte:02x}").expect("writing to a String cannot fail");
    }
    write!(
        text,
        "\n{} entries, {} bytes",
        summary.entries, summary.bytes
    )
    .expect("writing to a String cannot fail");
    text
}
