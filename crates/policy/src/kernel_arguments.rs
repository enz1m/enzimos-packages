// SPDX-License-Identifier: MIT
//! Kernel command lines read and edited the way the kernel parses them.
//!
//! The kernel splits arguments at whitespace outside double quotes, where its
//! whitespace includes byte 0xA0, and stops reading parameters at the first
//! argument it reads as `--`, quoted or not: what follows goes to init. Edits
//! work on whole parameters only. Every byte outside the parameters being
//! dropped, replaced or added is kept, including the owner's spacing and the
//! contents of quoted values.
use std::ops::Range;

use enzimos_platform::{Error, Result};

/// Longest options a boot entry may carry. The kernel keeps 2,047 bytes of its
/// command line (`COMMAND_LINE_SIZE` with the terminating NUL) and silently
/// truncates the rest, and the loader adds an `initrd=` argument naming the
/// initrd path ahead of the entry's options.
pub(crate) const ENTRY_LIMIT: usize = 2047 - LOADER_RESERVE;
const LOADER_RESERVE: usize = 256;

/// `options` when a boot entry can carry them whole.
///
/// # Errors
///
/// Fails when the kernel would truncate them.
pub(crate) fn bounded(options: String) -> Result<String> {
    if options.len() > ENTRY_LIMIT {
        return Err(Error("kernel options exceed the command line limit".into()));
    }
    Ok(options)
}

/// Whitespace as the kernel's `isspace` sees it.
fn space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | 0xa0)
}

/// Whitespace that can be removed without splitting a character.
fn separator(byte: Option<&u8>) -> bool {
    byte.is_some_and(|&b| b != 0xa0 && space(b))
}

/// One argument and where it sits in the command line.
pub(crate) struct Argument<'a> {
    pub(crate) range: Range<usize>,
    bytes: &'a [u8],
    /// Whether the kernel reads it as a parameter rather than passing it to init.
    pub(crate) parameter: bool,
}

/// How a parameter's value is quoted, so a replacement keeps the same form.
pub(crate) struct Quoting {
    whole: bool,
    value: bool,
    closed: bool,
}

impl<'a> Argument<'a> {
    /// The argument's text. Byte 0xA0 can split a character between two
    /// arguments; such arguments have no text and are only ever kept.
    pub(crate) fn text(&self) -> Option<&'a str> {
        std::str::from_utf8(self.bytes).ok()
    }

    pub(crate) fn is(&self, text: &str) -> bool {
        self.bytes == text.as_bytes()
    }

    /// The parameter name, value and quoting as the kernel's `next_arg`
    /// reads them: a leading quote on the argument or the value and the
    /// matching final quote are not part of either.
    pub(crate) fn parts(&self) -> Option<(&'a str, Option<&'a str>, Quoting)> {
        let text = self.text()?;
        let (whole, text) = text
            .strip_prefix('"')
            .map_or((false, text), |rest| (true, rest));
        let Some((key, value)) = text.split_once('=') else {
            let (closed, key) = match text.strip_suffix('"') {
                Some(key) if whole => (true, key),
                _ => (false, text),
            };
            let quoting = Quoting {
                whole,
                value: false,
                closed,
            };
            return Some((key, None, quoting));
        };
        let (quoted, value) = value
            .strip_prefix('"')
            .map_or((false, value), |rest| (true, rest));
        let (closed, value) = match value.strip_suffix('"') {
            Some(value) if whole || quoted => (true, value),
            _ => (false, value),
        };
        let quoting = Quoting {
            whole,
            value: quoted,
            closed,
        };
        Some((key, Some(value), quoting))
    }

    /// The parameter name and its value without the kernel's quotes.
    pub(crate) fn key_value(&self) -> Option<(&'a str, &'a str)> {
        let (key, value, _) = self.parts()?;
        Some((key, value?))
    }

    /// The parameter name. It can be read even when a split character ends
    /// the value.
    pub(crate) fn key(&self) -> Option<&'a str> {
        if let Some((key, _, _)) = self.parts() {
            return Some(key);
        }
        let bytes = self.bytes.strip_prefix(b"\"").unwrap_or(self.bytes);
        let end = bytes.iter().position(|&b| b == b'=')?;
        std::str::from_utf8(&bytes[..end]).ok()
    }

    fn stop(&self) -> bool {
        matches!(self.parts(), Some(("--", None, _)))
    }
}

impl Quoting {
    /// `key=value` written with this quoting.
    pub(crate) fn write(&self, key: &str, value: &str) -> String {
        let open = if self.whole { "\"" } else { "" };
        let quote = if self.value { "\"" } else { "" };
        let close = if self.closed { "\"" } else { "" };
        format!("{open}{key}={quote}{value}{close}")
    }
}

/// The arguments in `options`, in order.
pub(crate) fn arguments(options: &str) -> Vec<Argument<'_>> {
    let bytes = options.as_bytes();
    let mut arguments = Vec::new();
    let mut parameter = true;
    let mut at = 0;
    while let Some(skip) = bytes
        .get(at..)
        .and_then(|rest| rest.iter().position(|&b| !space(b)))
    {
        let start = at + skip;
        let mut quoted = false;
        let length = bytes
            .get(start..)
            .unwrap_or_default()
            .iter()
            .position(|&b| {
                quoted ^= b == b'"';
                !quoted && space(b)
            })
            .unwrap_or(bytes.len() - start);
        at = start + length;
        let mut argument = Argument {
            range: start..at,
            bytes: bytes.get(start..at).unwrap_or_default(),
            parameter,
        };
        if parameter && argument.stop() {
            parameter = false;
            argument.parameter = false;
        }
        arguments.push(argument);
    }
    arguments
}

/// Where the arguments for init begin: the start of the kernel's stop marker.
fn init(options: &str) -> Option<usize> {
    arguments(options)
        .iter()
        .find(|argument| !argument.parameter)
        .map(|argument| argument.range.start)
}

/// The values of every kernel parameter named `key`, in order.
pub(crate) fn values<'a>(options: &'a str, key: &str) -> Vec<&'a str> {
    arguments(options)
        .iter()
        .filter(|argument| argument.parameter)
        .filter_map(Argument::key_value)
        .filter(|(name, _)| *name == key)
        .map(|(_, value)| value)
        .collect()
}

/// Whether `options` ends inside a double-quoted value, where anything
/// appended would become part of that value.
pub(crate) fn open_quote(options: &str) -> bool {
    options.bytes().filter(|&b| b == b'"').count() % 2 == 1
}

/// What to do with one kernel parameter.
pub(crate) enum Edit {
    Keep,
    /// Remove it together with one separating whitespace byte.
    Drop,
    Replace(String),
}

/// `options` with each kernel parameter kept, dropped or replaced by `decide`.
/// Arguments for init, and arguments without text of their own, are never
/// offered.
///
/// A dropped parameter takes one space with it, preferring the one before
/// it, so dropping what [`append`] added restores the original bytes. Without
/// an adjacent space it takes another adjacent ASCII whitespace byte.
pub(crate) fn edit(options: &str, mut decide: impl FnMut(&Argument<'_>) -> Edit) -> String {
    let bytes = options.as_bytes();
    let mut result = String::with_capacity(options.len());
    let mut copied = 0;
    for argument in arguments(options) {
        if !argument.parameter || argument.text().is_none() {
            continue;
        }
        let Range { start, end } = argument.range;
        let before = (start > copied).then(|| bytes.get(start - 1)).flatten();
        let after = bytes.get(end);
        let (start, end, replacement) = match decide(&argument) {
            Edit::Keep => continue,
            Edit::Replace(text) => (start, end, Some(text)),
            Edit::Drop if before == Some(&b' ') => (start - 1, end, None),
            Edit::Drop if after == Some(&b' ') => (start, end + 1, None),
            Edit::Drop if separator(before) => (start - 1, end, None),
            Edit::Drop if separator(after) => (start, end + 1, None),
            Edit::Drop => (start, end, None),
        };
        result.push_str(options.get(copied..start).unwrap_or_default());
        if let Some(text) = replacement {
            result.push_str(&text);
        }
        copied = end;
    }
    result.push_str(options.get(copied..).unwrap_or_default());
    result
}

/// `options` with `argument` added as the last kernel parameter, placed
/// before any arguments for init and separated by one space.
///
/// # Errors
///
/// Fails when the parameters end inside a quoted value, or as [`bounded`] does
/// for the result.
pub(crate) fn append(options: &str, argument: &str) -> Result<String> {
    if let Some(at) = init(options) {
        return bounded(format!(
            "{}{argument} {}",
            options.get(..at).unwrap_or_default(),
            options.get(at..).unwrap_or_default()
        ));
    }
    if open_quote(options) {
        return Err(Error("kernel options end inside a quoted value".into()));
    }
    bounded(if options.is_empty() {
        argument.to_owned()
    } else {
        format!("{options} {argument}")
    })
}

/// The command line in `/proc/cmdline`, without the newline the kernel adds.
pub(crate) fn running(bytes: &[u8]) -> Result<&str> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| Error("running kernel options encoding".into()))?;
    Ok(text.strip_suffix('\n').unwrap_or(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(options: &str) -> Vec<(&str, bool)> {
        arguments(options)
            .iter()
            .map(|a| (a.text().unwrap_or("?"), a.parameter))
            .collect()
    }

    fn drop_text(options: &str, text: &str) -> String {
        edit(
            options,
            |a| if a.is(text) { Edit::Drop } else { Edit::Keep },
        )
    }

    #[test]
    fn arguments_split_like_the_kernel() {
        assert_eq!(
            texts(" a  b=\"c d\"\te=\"f\tg\" h "),
            [
                ("a", true),
                ("b=\"c d\"", true),
                ("e=\"f\tg\"", true),
                ("h", true)
            ]
        );
        assert_eq!(texts("a=\"open b"), [("a=\"open b", true)]);
        assert_eq!(
            texts("a=\"x\\\" b"),
            [("a=\"x\\\"", true), ("b", true)],
            "a backslash does not escape a quote"
        );
        assert_eq!(
            texts("a -- b -- c"),
            [
                ("a", true),
                ("--", false),
                ("b", false),
                ("--", false),
                ("c", false)
            ]
        );
        let quoted = arguments("\"fbcon=map:1\"");
        assert_eq!(quoted[0].key_value(), Some(("fbcon", "map:1")));
        let value = arguments("fbcon=\"map:1\"");
        assert_eq!(value[0].key_value(), Some(("fbcon", "map:1")));
    }

    #[test]
    fn a_quoted_stop_marker_ends_the_parameters() {
        assert_eq!(
            texts("a \"--\" b"),
            [("a", true), ("\"--\"", false), ("b", false)]
        );
        assert_eq!(
            texts("a --=x \"--=\" --\" b"),
            [
                ("a", true),
                ("--=x", true),
                ("\"--=\"", true),
                ("--\" b", true)
            ],
            "only a bare -- without a value stops parameters"
        );
        assert_eq!(texts("a \"--"), [("a", true), ("\"--", false)]);
    }

    #[test]
    fn byte_a0_separates_arguments() {
        let options = "audit=x\u{a0}fbcon=map:1 \u{420}u";
        let arguments = arguments(options);
        assert_eq!(arguments.len(), 4);
        assert_eq!(arguments[0].text(), None);
        assert_eq!(arguments[0].key(), Some("audit"));
        assert_eq!(arguments[1].key_value(), Some(("fbcon", "map:1")));
        assert_eq!(arguments[2].text(), None);
        assert_eq!(arguments[3].text(), Some("u"));
        // Split characters are never edited, and neither is the 0xA0 byte.
        assert_eq!(edit(options, |_| Edit::Drop), "audit=x\u{a0}\u{420}");
        assert_eq!(
            drop_text("x\u{a0}y", "y"),
            "x\u{a0}",
            "the character before stays whole"
        );
    }

    #[test]
    fn edits_keep_every_other_byte() {
        let options = "a\t\tb=\"x  y\"  c\r\n";
        assert_eq!(edit(options, |_| Edit::Keep), options);
        assert_eq!(drop_text(options, "c"), "a\t\tb=\"x  y\" \r\n");
        assert_eq!(drop_text(options, "a"), "\tb=\"x  y\"  c\r\n");
        assert_eq!(
            edit(options, |a| if a.key() == Some("b") {
                Edit::Replace("b=z".into())
            } else {
                Edit::Keep
            }),
            "a\t\tb=z  c\r\n"
        );
        assert_eq!(drop_text("a -- a", "a"), "-- a");
        assert_eq!(drop_text("a \"--\" a", "a"), "\"--\" a");
        assert_eq!(drop_text("a\tb c", "b"), "a\tc", "a space is preferred");
    }

    #[test]
    fn appends_go_before_init_arguments_and_never_into_a_quote() {
        assert_eq!(append("", "x").unwrap(), "x");
        assert_eq!(append("a  ", "x").unwrap(), "a   x");
        assert_eq!(append("a -- init", "x").unwrap(), "a x -- init");
        assert_eq!(append("a\t-- init", "x").unwrap(), "a\tx -- init");
        assert_eq!(append("a \"--\" b", "x").unwrap(), "a x \"--\" b");
        assert_eq!(append("-- a=\"open", "x").unwrap(), "x -- a=\"open");
        assert!(append("a b=\"open ", "x").is_err());
    }

    #[test]
    fn appends_past_the_command_line_limit_are_refused() {
        let full = "a".repeat(ENTRY_LIMIT - 2);
        assert_eq!(append(&full, "x").unwrap().len(), ENTRY_LIMIT);
        assert!(append(&full, "xy").is_err());
        let with_init = format!("{} -- init", "a".repeat(ENTRY_LIMIT - 10));
        assert_eq!(append(&with_init, "x").unwrap().len(), ENTRY_LIMIT);
        assert!(append(&with_init, "xy").is_err());
        assert!(bounded("a".repeat(ENTRY_LIMIT + 1)).is_err());
    }

    #[test]
    fn dropping_an_appended_parameter_restores_the_original() {
        for options in [
            "",
            " ",
            "a",
            "a ",
            "a  ",
            "a\t",
            "a\r\n",
            "a\u{a0}",
            "a\t-- init",
            "a\r\n-- init",
            "\t-- init",
            "-- init",
            "a \"--\"\tx",
            "a\u{a0}-- b",
            "\u{420}\u{a0}",
        ] {
            let added = append(options, "x").unwrap();
            assert_eq!(drop_text(&added, "x"), options, "{options:?}");
        }
    }

    #[test]
    fn replacements_keep_the_kernel_quoting() {
        for (input, expected) in [
            ("k=v", "k=new"),
            ("k=\"v w\"", "k=\"new\""),
            ("\"k=v w\"", "\"k=new\""),
            ("k=\"open", "k=\"new"),
        ] {
            let arguments = arguments(input);
            let (key, _, quoting) = arguments[0].parts().unwrap();
            assert_eq!(quoting.write(key, "new"), expected);
        }
    }

    #[test]
    fn the_running_command_line_drops_only_the_kernel_newline() {
        assert_eq!(running(b"a b\n").unwrap(), "a b");
        assert_eq!(running(b"a b \r\n\n").unwrap(), "a b \r\n");
        assert!(running(b"\xff").is_err());
    }
}
