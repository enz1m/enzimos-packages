// SPDX-License-Identifier: MIT
//! Kernel option for the graphical session handoff on published boot entries.
//!
//! Keeping the framebuffer console off the first virtual terminal lets the
//! public frame survive logind's switch to text mode between compositors. The
//! render-node holder admits only one card and one render node on the same
//! Intel or VirtIO GPU, so the option follows that rule whenever entries are
//! published: it is added where the holder would run and removed elsewhere.
use std::fs;
use std::path::Path;

use crate::kernel_arguments::{Edit, append, arguments, edit};

/// The option the installer and publishers manage.
pub const OPTION: &str = "fbcon=vc:2-63,nodefer";
/// Where the running kernel lists DRM devices.
pub const DRM: &str = "/sys/class/drm";

fn driver(device: &Path) -> Option<String> {
    let link = fs::read_link(device.join("driver")).ok()?;
    Some(link.file_name()?.to_str()?.to_owned())
}

fn admitted_driver(device: &Path) -> bool {
    match driver(device).as_deref() {
        Some("i915" | "xe" | "virtio_gpu") => true,
        // A VirtIO GPU can expose the PCI transport as the device's driver.
        Some("virtio-pci") => {
            let children: Vec<_> = fs::read_dir(device)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().starts_with("virtio"))
                .collect();
            children.len() == 1 && driver(&children[0].path()).as_deref() == Some("virtio_gpu")
        }
        _ => false,
    }
}

/// Whether `drm` shows exactly one card and one render node on the same
/// admitted device.
#[must_use]
pub fn supported(drm: &Path) -> bool {
    let Ok(entries) = fs::read_dir(drm) else {
        return false;
    };
    let mut cards = Vec::new();
    let mut nodes = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let numbered = |prefix: &str| {
            name.strip_prefix(prefix)
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        };
        if numbered("card") {
            cards.push(entry.path());
        } else if numbered("renderD") {
            nodes.push(entry.path());
        }
    }
    let ([card], [node]) = (cards.as_slice(), nodes.as_slice()) else {
        return false;
    };
    let (Ok(card), Ok(node)) = (
        card.join("device").canonicalize(),
        node.join("device").canonicalize(),
    ) else {
        return false;
    };
    card == node && admitted_driver(&card)
}

/// Whether `options` passes the handoff option to the kernel as a parameter
/// of its own.
#[must_use]
pub fn present(options: &str) -> bool {
    arguments(options)
        .iter()
        .any(|argument| argument.parameter && argument.is(OPTION))
}

/// `options` with the handoff option present exactly when `supported`.
///
/// Only a standalone kernel parameter equal to the option is added or removed,
/// with one separating space. Every other byte is kept: the owner's spacing,
/// quoted values, arguments for init and any `fbcon=` the owner chose, which
/// also stops the option being added. Nothing is added to a command line that
/// ends inside a quoted value or has no room left within the kernel's limit.
#[must_use]
pub fn options(options: &str, supported: bool) -> String {
    if !supported {
        return edit(options, |argument| {
            if argument.is(OPTION) {
                Edit::Drop
            } else {
                Edit::Keep
            }
        });
    }
    let owned = arguments(options)
        .iter()
        .any(|argument| argument.parameter && argument.key() == Some("fbcon"));
    if owned {
        return options.to_owned();
    }
    append(options, OPTION).unwrap_or_else(|_| options.to_owned())
}

/// `options` adjusted for the running system's graphics.
#[must_use]
pub fn for_running_system(options: &str) -> String {
    self::options(options, supported(Path::new(DRM)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "policy-display-handoff-{}-{name}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("class/drm")).unwrap();
            fs::create_dir_all(root.join("drivers")).unwrap();
            Fixture(root)
        }
        fn drm(&self) -> PathBuf {
            self.0.join("class/drm")
        }
        fn device(&self, name: &str, driver: &str) -> PathBuf {
            let device = self.0.join("devices").join(name);
            fs::create_dir_all(&device).unwrap();
            fs::create_dir_all(self.0.join("drivers").join(driver)).unwrap();
            symlink(self.0.join("drivers").join(driver), device.join("driver")).unwrap();
            device
        }
        fn node(&self, name: &str, device: &Path) {
            let node = self.0.join("nodes").join(name);
            fs::create_dir_all(&node).unwrap();
            symlink(device, node.join("device")).unwrap();
            symlink(&node, self.drm().join(name)).unwrap();
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn single_intel_or_xe_gpu_is_supported() {
        for driver in ["i915", "xe"] {
            let f = Fixture::new(driver);
            let gpu = f.device("0000:00:02.0", driver);
            f.node("card0", &gpu);
            f.node("renderD128", &gpu);
            f.node("card0-eDP-1", &gpu);
            assert!(supported(&f.drm()), "{driver}");
        }
    }

    #[test]
    fn virtio_behind_its_pci_transport_is_supported() {
        let f = Fixture::new("virtio");
        let gpu = f.device("0000:00:01.0", "virtio-pci");
        let child = gpu.join("virtio0");
        fs::create_dir_all(&child).unwrap();
        fs::create_dir_all(f.0.join("drivers/virtio_gpu")).unwrap();
        symlink(f.0.join("drivers/virtio_gpu"), child.join("driver")).unwrap();
        f.node("card0", &gpu);
        f.node("renderD128", &gpu);
        assert!(supported(&f.drm()));
    }

    #[test]
    fn nvidia_hybrid_and_split_topologies_are_not_supported() {
        let f = Fixture::new("nvidia");
        let gpu = f.device("0000:01:00.0", "nvidia");
        f.node("card0", &gpu);
        f.node("renderD128", &gpu);
        assert!(!supported(&f.drm()));

        let f = Fixture::new("hybrid");
        let intel = f.device("0000:00:02.0", "i915");
        let other = f.device("0000:01:00.0", "nvidia");
        f.node("card0", &intel);
        f.node("renderD128", &intel);
        f.node("card1", &other);
        f.node("renderD129", &other);
        assert!(!supported(&f.drm()));

        let f = Fixture::new("two-intel");
        let first = f.device("0000:00:02.0", "i915");
        let second = f.device("0000:03:00.0", "xe");
        f.node("card0", &first);
        f.node("renderD128", &first);
        f.node("card1", &second);
        f.node("renderD129", &second);
        assert!(!supported(&f.drm()));

        let f = Fixture::new("split");
        let display = f.device("0000:00:02.0", "i915");
        let render = f.device("0000:00:03.0", "i915");
        f.node("card0", &display);
        f.node("renderD128", &render);
        assert!(!supported(&f.drm()));

        let f = Fixture::new("display-only");
        let gpu = f.device("0000:00:02.0", "i915");
        f.node("card0", &gpu);
        assert!(!supported(&f.drm()));

        assert!(!supported(Path::new("/nonexistent/drm")));
    }

    #[test]
    fn the_option_is_added_once_and_removed_when_unsupported() {
        let base = "root=UUID=x rootflags=subvol=enzimos-root rw quiet splash";
        let added = options(base, true);
        assert_eq!(added, format!("{base} {OPTION}"));
        assert_eq!(options(&added, true), added);
        assert_eq!(options(&added, false), base);
        assert_eq!(options(base, false), base);
        assert_eq!(
            options(&format!("root=x {OPTION} quiet"), false),
            "root=x quiet"
        );
    }

    /// Each case: input, supported, expected output.
    fn check(cases: &[(&str, bool, &str)]) {
        for (input, supported, expected) in cases {
            assert_eq!(
                options(input, *supported),
                *expected,
                "{input:?} supported={supported}"
            );
        }
    }

    #[test]
    fn owner_console_options_are_kept_and_stop_the_addition() {
        check(&[
            ("root=x fbcon=map:1 quiet", true, "root=x fbcon=map:1 quiet"),
            (
                "root=x fbcon=map:1 quiet",
                false,
                "root=x fbcon=map:1 quiet",
            ),
            (
                "root=x fbcon=\"map:1\" quiet",
                true,
                "root=x fbcon=\"map:1\" quiet",
            ),
            (
                "root=x \"fbcon=map:1\" quiet",
                true,
                "root=x \"fbcon=map:1\" quiet",
            ),
            ("root=x fbcon= quiet", true, "root=x fbcon= quiet"),
            (
                "root=x fbcon=vc:2-62,nodefer",
                false,
                "root=x fbcon=vc:2-62,nodefer",
            ),
        ]);
    }

    #[test]
    fn quoted_values_are_never_edited() {
        let quoted = format!("root=x audit=\"keep {OPTION} text\" quiet");
        let both = format!("{quoted} {OPTION}");
        check(&[
            (&quoted, false, &quoted),
            (&quoted, true, &both),
            (&both, false, &quoted),
            (
                "root=x audit=\"keep\r\ntext\"",
                true,
                &format!("root=x audit=\"keep\r\ntext\" {OPTION}"),
            ),
            ("root=x audit=\"keep  ", true, "root=x audit=\"keep  "),
            ("root=x audit=\"keep  ", false, "root=x audit=\"keep  "),
        ]);
        assert!(!present(&quoted));
        assert!(present(&both));
        // A backslash does not escape a quote, so the option stands alone here.
        let backslash = format!("root=x audit=\"prefix\\\" {OPTION} quiet");
        check(&[(&backslash, false, "root=x audit=\"prefix\\\" quiet")]);
        let inside = format!("root=x other={OPTION}");
        check(&[(&inside, true, &format!("{inside} {OPTION}"))]);
    }

    #[test]
    fn separators_and_duplicates_keep_their_bytes() {
        let duplicates = format!("root=x\t{OPTION}\nquiet  {OPTION} ");
        let separators = "root=x\t\nquiet  audit=\"a\tb\nc\"";
        check(&[
            (&duplicates, false, "root=x\nquiet  "),
            (&duplicates, true, &duplicates),
            (separators, true, &format!("{separators} {OPTION}")),
            ("root=x quiet  ", true, &format!("root=x quiet   {OPTION}")),
            (
                &format!("  {OPTION}\troot=x  quiet "),
                false,
                " \troot=x  quiet ",
            ),
            (&format!("{OPTION} {OPTION} root=x"), false, "root=x"),
            ("", true, OPTION),
            ("", false, ""),
            (OPTION, false, ""),
        ]);
        for input in [
            "root=x quiet ",
            "root=x quiet",
            " root=x\tquiet\t",
            "root=x  ",
        ] {
            assert_eq!(options(&options(input, true), false), input, "{input:?}");
        }
    }

    #[test]
    fn init_arguments_are_left_alone() {
        let inert = format!("root=x -- {OPTION}");
        check(&[
            (&inert, false, &inert),
            ("root=x -- init", true, &format!("root=x {OPTION} -- init")),
            (
                "root=x -- fbcon=map:1",
                true,
                &format!("root=x {OPTION} -- fbcon=map:1"),
            ),
        ]);
    }
}
