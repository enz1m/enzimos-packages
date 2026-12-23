// SPDX-License-Identifier: MIT
//! How the disk recovery key is written, typed and marked in the LUKS2 header.
use serde_json::{Value, json};
use zeroize::Zeroizing;

const GROUPS: usize = 6;
const LETTERS: usize = 4;
const LENGTH: usize = GROUPS * (LETTERS + 1) - 1;
/// Capital letters and digits that are hard to confuse on paper.
const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUWXYZ34679";
/// The value of the token's `enzimos-key` field for keys written this way.
const FORMAT: &str = "6x4";

/// systemd's own recovery key: 8 groups of 8 letters that are typed alike on every layout.
const SYSTEMD_GROUPS: usize = 8;
const SYSTEMD_LETTERS: usize = 8;
const SYSTEMD_ALPHABET: &[u8] = b"cbdefghijklnrtuv";

fn grouped(letters: &[u8], size: usize) -> Zeroizing<String> {
    let mut key = Zeroizing::new(String::with_capacity(letters.len() * 2));
    for (index, letter) in letters.iter().enumerate() {
        if index > 0 && index % size == 0 {
            key.push('-');
        }
        key.push(char::from(*letter));
    }
    key
}

/// Whether `key` is a new recovery key written exactly as it is shown: capitals with dashes.
#[must_use]
pub fn valid(key: &str) -> bool {
    key.len() == LENGTH && written(key).is_some_and(|written| written.as_str() == key)
}

/// The stored form of a recovery key typed in any case, with or without dashes and spaces.
#[must_use]
pub fn written(typed: &str) -> Option<Zeroizing<String>> {
    if typed.len() > 2 * SYSTEMD_GROUPS * (SYSTEMD_LETTERS + 1) {
        return None;
    }
    let mut letters = Zeroizing::new(Vec::with_capacity(typed.len()));
    letters.extend(typed.bytes().filter(|byte| !matches!(byte, b'-' | b' ')));
    let (alphabet, size) = match letters.len() {
        length if length == GROUPS * LETTERS => {
            letters.make_ascii_uppercase();
            (ALPHABET, LETTERS)
        }
        length if length == SYSTEMD_GROUPS * SYSTEMD_LETTERS => {
            letters.make_ascii_lowercase();
            (SYSTEMD_ALPHABET, SYSTEMD_LETTERS)
        }
        _ => return None,
    };
    letters
        .iter()
        .all(|letter| alphabet.contains(letter))
        .then(|| grouped(&letters, size))
}

/// What to try for a typed disk secret: the text as typed, then the recovery key it may spell.
///
/// A passphrase can look like a recovery key, so the typed text always stays a candidate.
#[must_use]
pub fn candidates(typed: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut all = vec![Zeroizing::new(typed.to_vec())];
    if let Some(key) = std::str::from_utf8(typed).ok().and_then(written)
        && key.as_bytes() != typed
    {
        all.push(Zeroizing::new(key.as_bytes().to_vec()));
    }
    all
}

/// The LUKS2 token that marks `slot` as a recovery key written this way.
///
/// systemd reads only the type, which keeps its prompt offering the recovery key.
#[must_use]
pub fn token(slot: &str) -> Value {
    json!({"type": "systemd-recovery", "keyslots": [slot], "enzimos-key": FORMAT})
}

/// How the recovery key of a disk with this LUKS2 header is written: `6x4`, or `8x8` for one that
/// systemd made. `None` when the disk has no recovery key.
#[must_use]
pub fn format(header: &Value) -> Option<&'static str> {
    let tokens = header["tokens"].as_object()?;
    let mut keys = tokens
        .values()
        .filter(|token| token["type"] == "systemd-recovery")
        .peekable();
    keys.peek()?;
    Some(if keys.any(|token| token["enzimos-key"] == FORMAT) {
        FORMAT
    } else {
        "8x8"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_recovery_keys_reach_their_stored_form_and_keep_the_typed_text() {
        let key = ["ABCD"; 6].join("-");
        assert!(valid(&key));
        for typed in [
            key.to_lowercase(),
            key.replace('-', ""),
            key.replace('-', " "),
        ] {
            assert!(!valid(&typed));
            let tried = candidates(typed.as_bytes());
            assert_eq!(tried[0].as_slice(), typed.as_bytes());
            assert_eq!(tried[1].as_slice(), key.as_bytes());
        }
        let systemd = ["cbdefghi"; 8].join("-");
        let tried = candidates(systemd.replace('-', "").to_uppercase().as_bytes());
        assert_eq!(tried[1].as_slice(), systemd.as_bytes());
        for other in [
            &key,
            &systemd,
            "correct horse",
            "ABCI-ABCD-ABCD-ABCD-ABCD-ABCD",
        ] {
            assert_eq!(candidates(other.as_bytes()).len(), 1, "{other}");
        }
    }
}
