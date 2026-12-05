//! Renamed publications on FAT must be on the device as soon as the helper returns.
//!
//! FAT keeps a file's size and first cluster in its directory entry, which a rename rewrites only
//! when the moved inode is written back. The test reads the image file underneath a loop mount
//! without syncing, which is what a power cut at that moment would leave.
use enzimos_platform::{files, publication, stream_copy};
use std::path::Path;
use std::process::Command;

fn run(program: &str, args: &[&str]) {
    let status = Command::new(program).args(args).status().unwrap();
    assert!(status.success(), "{program} {args:?} failed");
}

fn on_image(image: &Path, name: &str) -> Vec<u8> {
    let output = Command::new("mtype")
        .args(["-i", image.to_str().unwrap(), &format!("::{name}")])
        .env("MTOOLS_SKIP_CHECK", "1")
        .output()
        .unwrap();
    output.stdout
}

struct Mount<'a>(&'a Path);
impl Drop for Mount<'_> {
    fn drop(&mut self) {
        let _ = Command::new("umount").arg(self.0).status();
    }
}

#[test]
#[ignore = "needs root, a loop device, mkfs.fat and mtools"]
fn renamed_publications_reach_the_fat_device_before_return() {
    let temp = tempfile::tempdir().unwrap();
    let image = temp.path().join("esp.img");
    let mount = temp.path().join("esp");
    std::fs::create_dir(&mount).unwrap();
    run(
        "mkfs.fat",
        &["-F", "32", "-C", image.to_str().unwrap(), "65536"],
    );
    run(
        "mount",
        &[
            "-o",
            "loop,fmask=0177,dmask=0077",
            image.to_str().unwrap(),
            mount.to_str().unwrap(),
        ],
    );
    let _mounted = Mount(&mount);

    let entry = mount.join("entry.conf");
    std::fs::write(&entry, vec![b'a'; 400]).unwrap();
    files::sync_filesystem(&std::fs::File::open(&mount).unwrap()).unwrap();
    assert_eq!(on_image(&image, "entry.conf"), vec![b'a'; 400]);

    let replacement = vec![b'b'; 600];
    publication::Prepared::write(&entry, &replacement, 0)
        .unwrap()
        .commit(true)
        .unwrap();
    let parent = files::directory(&mount, Some(0)).unwrap();
    let menu = b"menu".repeat(100);
    files::atomic_relative(
        &parent,
        Path::new("menu.conf"),
        &menu,
        0o600,
        Some(0),
        false,
        4096,
    )
    .unwrap();
    let kernel_source = temp.path().join("kernel");
    let kernel = vec![7u8; 300_000];
    std::fs::write(&kernel_source, &kernel).unwrap();
    let mut source = std::fs::File::open(&kernel_source).unwrap();
    let (bytes, digest) = stream_copy::hash(&mut source, 1 << 20, None).unwrap();
    stream_copy::verified_with_checkpoint(
        &mut source,
        &parent,
        "vmlinuz",
        bytes,
        &digest,
        0,
        &mut || Ok(()),
    )
    .unwrap();

    let member = b"archive member".repeat(1000);
    let member_digest = {
        let path = temp.path().join("member");
        std::fs::write(&path, &member).unwrap();
        stream_copy::hash(&mut std::fs::File::open(&path).unwrap(), 1 << 20, None)
            .unwrap()
            .1
    };
    stream_copy::verified_reader(
        &mut member.as_slice(),
        &parent,
        "member.bin",
        member.len() as u64,
        &member_digest,
        0o600,
        0,
        false,
    )
    .unwrap();

    assert_eq!(on_image(&image, "entry.conf"), replacement);
    assert_eq!(on_image(&image, "menu.conf"), menu);
    assert_eq!(on_image(&image, "vmlinuz"), kernel);
    assert_eq!(on_image(&image, "member.bin"), member);
}
