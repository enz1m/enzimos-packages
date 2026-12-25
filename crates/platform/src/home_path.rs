// SPDX-License-Identifier: MIT
//! Home paths as text: file names are bytes, but requests and records are JSON.
use crate::{Error, Result, require};
use std::fmt::Write;

/// Where every backup keeps the home folders.
pub const SOURCE: &str = "/backup-source/home/";
/// Longest text form of a path.
const LIMIT: usize = 4096;

/// `bytes` as text. `%`, control characters and bytes that aren't UTF-8 become
/// `%XX`; everything else stays readable.
pub fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '%' || c.is_control() {
                for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                    let _ = write!(text, "%{byte:02X}");
                }
            } else {
                text.push(c);
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(text, "%{byte:02X}");
        }
    }
    text
}
/// The bytes [`encode`] wrote as `text`.
///
/// # Errors
///
/// Fails when a `%` isn't followed by two hexadecimal digits.
pub fn decode(text: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&first, tail)) = rest.split_first() {
        if first != b'%' {
            bytes.push(first);
            rest = tail;
            continue;
        }
        let byte = tail
            .get(..2)
            .filter(|digits| digits.iter().all(u8::is_ascii_hexdigit))
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok())
            .ok_or_else(|| Error("path text escape".into()))?;
        bytes.push(byte);
        rest = &tail[2..];
    }
    Ok(bytes)
}
/// Whether `name` can be one file name.
pub fn name(name: &[u8]) -> bool {
    !matches!(name, b"" | b"." | b"..")
        && name.len() <= 255
        && !name.iter().any(|b| matches!(b, 0 | b'/'))
}
/// The bytes of a backed-up item inside a home folder, from its text form.
///
/// # Errors
///
/// Fails unless `text` names an item below `/backup-source/home/<person>/`.
pub fn selected(text: &str) -> Result<Vec<u8>> {
    let path = decode(text)?;
    let parts = path
        .strip_prefix(SOURCE.as_bytes())
        .ok_or_else(|| Error("backed-up home path required".into()))?
        .split(|b| *b == b'/')
        .collect::<Vec<_>>();
    require(
        text.len() <= LIMIT
            && parts.len() >= 2
            && parts[0] != b".snapshots"
            && parts.iter().all(|part| name(part)),
        "backed-up home path required",
    )?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_valid_name_survives_and_only_items_inside_a_home_are_selected() {
        for name in [
            "Nyári képek/50% é.jpg".as_bytes(),
            b"old \xe9t\xe9/a\nb\\",
            "日本 😀".as_bytes(),
        ] {
            let text = encode(name);
            assert!(!text.chars().any(char::is_control));
            assert_eq!(decode(&text).unwrap(), name);
            assert!(selected(&format!("{SOURCE}ann/{text}")).is_ok());
        }
        for path in [
            "ann",
            "ann/",
            "ann//a",
            "ann/../bob/a",
            "ann/%2e%2e/bob",
            "ann/a%00",
            "ann/a%",
            "ann/a%2",
            ".snapshots/1/a",
        ] {
            assert!(selected(&format!("{SOURCE}{path}")).is_err(), "{path}");
        }
        assert!(selected("/etc/passwd").is_err());
    }
}
