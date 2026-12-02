// SPDX-License-Identifier: MIT
//! Parsing of systemd-boot entries and the Limine BIOS menu.
use enzimos_platform::{Error, Result, json, require};
use serde_json::{Value, json as value};
use std::collections::{BTreeMap, BTreeSet};
/// Largest loader entry or menu text in bytes.
pub const MAX_TEXT: usize = 256 * 1024;
/// One BIOS menu entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Entry title.
    pub title: String,
    /// Entry text, including its title line.
    pub text: String,
}
/// A parsed BIOS (Limine) menu.
pub struct Menu {
    /// Text before the first entry.
    pub header: String,
    /// Entries in order.
    pub entries: Vec<Entry>,
    /// Index of the default entry.
    pub selected: usize,
}
/// Fields of a loader entry, as `key value` lines (UEFI) or `key: value` lines (BIOS).
///
/// # Errors
///
/// Fails when the text is too large, a line is malformed, or a field is empty or repeated.
pub fn fields(text: &str, bios: bool) -> Result<BTreeMap<String, String>> {
    require(
        text.len() <= MAX_TEXT && !text.contains('\0'),
        "boot entry byte bound",
    )?;
    let mut result = BTreeMap::new();
    for line in text.lines() {
        let mut line = line.trim();
        if !bios && let Some(source) = line.strip_prefix("# enzimos-source-") {
            line = source;
        }
        if line.is_empty() || line.starts_with(['#', '/']) {
            continue;
        }
        let pair = if bios {
            line.split_once(':')
        } else {
            line.find(char::is_whitespace).map(|i| line.split_at(i))
        };
        let (key, val) = pair.ok_or_else(|| Error("unrecognized boot entry line".into()))?;
        let (key, val) = (key.trim(), val.trim());
        require(
            !key.is_empty() && !val.is_empty() && !result.contains_key(key),
            "duplicate or empty boot field",
        )?;
        result.insert(key.into(), val.into());
    }
    Ok(result)
}
/// Parse a BIOS menu.
///
/// # Errors
///
/// Fails when the menu is malformed, has too many entries, or its default is ambiguous or out of
/// range.
pub fn menu(text: &str) -> Result<Menu> {
    require(
        text.len() <= MAX_TEXT && !text.contains('\0'),
        "invalid BIOS menu",
    )?;
    let mut header = String::new();
    let mut entries: Vec<Entry> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut defaults = Vec::new();
    let mut parents: Vec<(&str, bool)> = Vec::new();
    for line in text.split_inclusive('\n') {
        if line.starts_with('/') {
            let depth = line.bytes().take_while(|byte| *byte == b'/').count();
            let raw = line[depth..].trim();
            let (name, expanded) = raw
                .strip_prefix('+')
                .map_or((raw, false), |name| (name, true));
            require(
                !name.is_empty()
                    && depth <= parents.len() + 1
                    && (depth == 1 || parents[depth - 2].1),
                "invalid or collapsed BIOS group",
            )?;
            parents.truncate(depth - 1);
            parents.push((name, expanded));
            let title = parents
                .iter()
                .map(|(name, _)| *name)
                .collect::<Vec<_>>()
                .join("/");
            require(seen.insert(title.clone()), "duplicate BIOS entry")?;
            require(entries.len() < 256, "BIOS menu entry bound")?;
            entries.push(Entry {
                title,
                text: line.into(),
            });
        } else if let Some(entry) = entries.last_mut() {
            entry.text.push_str(line);
        } else {
            header.push_str(line);
        }
        if let Some(raw) = line.strip_prefix("default_entry:") {
            let raw = raw.trim();
            require(
                !raw.is_empty() && !raw.chars().any(char::is_control),
                "ambiguous BIOS default",
            )?;
            defaults.push(raw);
        }
    }
    require(defaults.len() == 1, "ambiguous BIOS default")?;
    let selector = defaults[0];
    let selected = if selector.bytes().all(|byte| byte.is_ascii_digit()) {
        selector
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0 && *n <= entries.len())
    } else {
        entries
            .iter()
            .position(|entry| entry.title == selector)
            .map(|index| index + 1)
    }
    .ok_or_else(|| Error("ambiguous BIOS default".into()))?;
    Ok(Menu {
        header,
        entries,
        selected,
    })
}
/// Index of the single BIOS entry titled `title`.
///
/// # Errors
///
/// Fails when the entry is missing or ambiguous.
pub fn number(text: &str, title: &str) -> Result<usize> {
    let m = menu(text)?;
    let found = m
        .entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.title == title)
        .map(|(i, _)| i + 1)
        .collect::<Vec<_>>();
    require(found.len() == 1, "owned BIOS entry missing or ambiguous")?;
    Ok(found[0])
}
pub(crate) fn efi_string(body: &[u8]) -> Result<String> {
    let text = efi_text(body)?;
    require(!text.contains(['/', '\\']), "EFI entry identifier")?;
    Ok(text)
}

pub(crate) fn efi_text(body: &[u8]) -> Result<String> {
    require(
        body.len() > 4 && body.len() <= 8192 && (body.len() - 4).is_multiple_of(2),
        "EFI loader string size",
    )?;
    let words = body[4..]
        .chunks_exact(2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .collect::<Vec<_>>();
    let mut text =
        String::from_utf16(&words).map_err(|_| Error("EFI loader string encoding".into()))?;
    require(text.ends_with('\0'), "EFI loader string terminator")?;
    text.pop();
    require(
        !text.is_empty() && !text.chars().any(char::is_control),
        "EFI loader string contents",
    )?;
    Ok(text)
}
#[cfg(test)]
mod efi_text_tests {
    use super::*;

    #[test]
    fn stub_image_path_and_loader_entry_have_distinct_validation() {
        let path = "\\enzimos\\secure-boot\\test.efi";
        let body = [7, 0, 0, 0]
            .into_iter()
            .chain(path.encode_utf16().chain([0]).flat_map(u16::to_le_bytes))
            .collect::<Vec<_>>();
        assert_eq!(efi_text(&body).unwrap(), path);
        assert!(efi_string(&body).is_err());
    }
}

/// Every entry is measured from actual boot files; certificate/UKI verification
/// belongs to the secure-boot observer and must precede publication/confirmation.
pub(crate) fn fingerprint_entries(
    record: &Value,
    uefi: &BTreeMap<String, String>,
    bios: &str,
) -> Result<Value> {
    let generation = record["generation"]
        .as_str()
        .ok_or_else(|| Error("generation identity".into()))?;
    crate::identity::safe_id(generation)?;
    crate::catalog::material(&record["material"], generation)?;
    let m = menu(bios)?;
    let mut result = value!({"uefi":{},"bios":{}});
    for flavor in ["linux", "linux-lts"] {
        let filename = format!("enzimos-{generation}-{flavor}.conf");
        let title = format!("enzimOS {generation} {flavor}");
        let entry = fields(
            uefi.get(&filename)
                .ok_or_else(|| Error("UEFI entry missing".into()))?,
            false,
        )?;
        let row = m
            .entries
            .iter()
            .find(|e| e.title == title)
            .ok_or_else(|| Error("BIOS entry missing".into()))?;
        let legacy = fields(&row.text, true)?;
        let prefix = format!("/enzimos/generations/{generation}");
        require(
            entry.get("linux") == Some(&format!("{prefix}/vmlinuz-{flavor}"))
                && entry.get("initrd") == Some(&format!("{prefix}/initramfs-{flavor}.img"))
                && entry.get("options")
                    == record["material"]["options"]
                        .as_str()
                        .map(std::borrow::ToOwned::to_owned)
                        .as_ref(),
            "UEFI publisher binding changed",
        )?;
        require(
            legacy.get("protocol").is_some_and(|s| s == "linux")
                && legacy.get("path") == Some(&format!("boot():{prefix}/vmlinuz-{flavor}"))
                && legacy.get("module_path")
                    == Some(&format!("boot():{prefix}/initramfs-{flavor}.img"))
                && legacy.get("cmdline") == entry.get("options"),
            "BIOS publisher binding changed",
        )?;
        result["uefi"][&filename] = value!(json::fingerprint(
            &serde_json::to_value(&entry).map_err(|_| Error("entry encoding".into()))?
        )?);
        result["bios"][&title] = value!(json::fingerprint(
            &serde_json::to_value(&legacy).map_err(|_| Error("entry encoding".into()))?
        )?);
    }
    Ok(result)
}
