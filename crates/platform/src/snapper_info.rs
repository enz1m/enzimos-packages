// SPDX-License-Identifier: MIT
//! Snapper `info.xml` facts that decide who removes a root snapshot.

/// Description prefix of the snapshots the required-update fallback creates.
/// Their record retires them, so space cleanup leaves them alone.
pub const FALLBACK_DESCRIPTION: &str = "enzimOS required update fallback ";

/// Whether a snapshot's `info.xml` names it as a fallback snapshot. An
/// unreadable or unusual file counts as owned, so it is never removed.
#[must_use]
pub fn fallback_owned(info: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(info) else {
        return true;
    };
    let description = text
        .split_once("<description>")
        .and_then(|(_, rest)| rest.split_once("</description>"))
        .map(|(description, _)| description);
    match description {
        Some(description) => description.starts_with(FALLBACK_DESCRIPTION),
        None => !text.contains("<snapshot>"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_fallback_or_unreadable_snapshots_are_owned() {
        assert!(fallback_owned(
            b"<snapshot><description>enzimOS required update fallback 4</description></snapshot>"
        ));
        assert!(!fallback_owned(
            b"<snapshot><type>pre</type><description>pacman -Syu</description></snapshot>"
        ));
        assert!(!fallback_owned(b"<snapshot><type>single</type></snapshot>"));
        assert!(fallback_owned(b""));
        assert!(fallback_owned(&[0xff, 0xfe]));
    }
}
