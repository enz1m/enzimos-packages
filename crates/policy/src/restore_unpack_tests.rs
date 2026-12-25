use super::*;
use std::{
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
};

const PATH: &[u8] = b"backup-source/home/ann/Trip";
const TIME: u64 = 1_700_000_000;

/// One archive entry below the item, or with an absolute name as given.
fn entry(name: &[u8], kind: u8, mode: u32, link: &[u8], content: &[u8]) -> Vec<u8> {
    let path = if name.starts_with(b"/") {
        name.into()
    } else {
        [PATH, b"/", name].concat()
    };
    let mut header = [0u8; BLOCK];
    header[..path.len()].copy_from_slice(&path);
    header[100..107].copy_from_slice(format!("{mode:07o}").as_bytes());
    header[124..135].copy_from_slice(format!("{:011o}", content.len()).as_bytes());
    header[136..147].copy_from_slice(format!("{TIME:011o}").as_bytes());
    header[156] = kind;
    header[157..157 + link.len()].copy_from_slice(link);
    header[257..263].copy_from_slice(b"ustar\0");
    header[148..156].fill(b' ');
    let sum: u32 = header.iter().map(|b| u32::from(*b)).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut entry = [&header[..], content].concat();
    entry.resize(entry.len().next_multiple_of(BLOCK), 0);
    entry
}
fn archive(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut archive = entries.concat();
    archive.resize(archive.len() + 2 * BLOCK, 0);
    archive
}
fn item(entries: u64, bytes: u64) -> Item {
    Item {
        folder: true,
        path: PATH.into(),
        bytes,
        entries,
        mode: 0o750,
        time: Time {
            seconds: TIME as i64,
            nanoseconds: 5,
        },
        ..Item::default()
    }
}
struct Home(std::path::PathBuf);
impl Home {
    fn new() -> Self {
        let home = std::env::temp_dir().join(format!(
            "restore-{}",
            enzimos_platform::files::random_hex(8).unwrap()
        ));
        fs::create_dir(&home).unwrap();
        fs::create_dir(home.join("Pictures")).unwrap();
        Self(home)
    }
    fn restore(&self, item: &Item, data: &mut dyn Read) -> Result<Vec<u8>> {
        let place = Place::find(&self.0, b"Pictures")?;
        let stage = Stage::create(&place, ".stage")?;
        stage
            .unpack(item, data, &mut |_, _| Ok(()))
            .and_then(|()| stage.publish(item, b"Trip"))
            .inspect_err(|_| stage.discard().unwrap())
    }
    fn names(&self) -> Vec<String> {
        let mut names = fs::read_dir(self.0.join("Pictures"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        names
    }
}
impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn nothing_is_written_outside_the_new_folder() {
    let home = Home::new();
    let outside = home.0.join("outside");
    fs::create_dir(&outside).unwrap();
    let link = entry(b"way", b'2', 0o777, outside.as_os_str().as_bytes(), b"");
    for entries in [
        vec![entry(b"../escaped", b'0', 0o644, b"", b"x")],
        vec![entry(b"a/../../escaped", b'0', 0o644, b"", b"x")],
        vec![entry(b"/tmp/escaped", b'0', 0o644, b"", b"x")],
        vec![entry(b"missing/escaped", b'0', 0o644, b"", b"x")],
        vec![link.clone(), entry(b"way/escaped", b'0', 0o644, b"", b"x")],
        vec![link.clone(), entry(b"way/", b'5', 0o755, b"", b"")],
        vec![link, entry(b"way", b'0', 0o644, b"", b"x")],
        vec![entry(b"hard", b'1', 0o644, b"/etc/passwd", b"")],
        vec![entry(b"device", b'3', 0o666, b"", b"")],
        vec![entry(b"device", b'4', 0o666, b"", b"")],
        vec![entry(b"pipe", b'6', 0o666, b"", b"")],
    ] {
        let error = home
            .restore(&item(9, 9), &mut archive(&entries).as_slice())
            .unwrap_err();
        assert!(error.0.starts_with(DAMAGED), "{}", error.0);
        assert!(home.names().is_empty());
    }
    assert_eq!(fs::read_dir(outside).unwrap().count(), 0);
}

#[test]
fn a_folder_comes_back_with_its_links_and_dates_next_to_what_is_there() {
    let home = Home::new();
    fs::write(home.0.join("Pictures/Trip"), "mine").unwrap();
    symlink("elsewhere", home.0.join("Pictures/Trip (restored)")).unwrap();
    let data = archive(&[
        entry(b"locked/", b'5', 0o4555, b"", b""),
        entry(b"locked/tool", b'0', 0o6755, b"", b"run"),
        entry(
            "Összefoglaló \u{1f600}".as_bytes(),
            b'2',
            0o777,
            b"../gone",
            b"",
        ),
    ]);
    let name = home.restore(&item(4, 3), &mut data.as_slice()).unwrap();
    assert_eq!(name, b"Trip (restored 2)");
    assert_eq!(
        home.names(),
        ["Trip", "Trip (restored 2)", "Trip (restored)"]
    );
    assert_eq!(fs::read(home.0.join("Pictures/Trip")).unwrap(), b"mine");
    let trip = home.0.join("Pictures/Trip (restored 2)");
    for (name, mode) in [("", 0o750), ("locked", 0o555), ("locked/tool", 0o755)] {
        let m = fs::metadata(trip.join(name)).unwrap();
        assert_eq!(m.permissions().mode() & 0o7777, mode, "{name}");
        assert_eq!(m.mtime(), TIME as i64);
    }
    let link = trip.join("Összefoglaló \u{1f600}");
    assert_eq!(fs::read_link(&link).unwrap(), Path::new("../gone"));
    assert_eq!(fs::symlink_metadata(link).unwrap().mtime(), TIME as i64);
    fs::set_permissions(trip.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn damaged_and_endless_data_stops_and_leaves_nothing() {
    let home = Home::new();
    let good = archive(&[
        entry(b"locked/", b'5', 0o500, b"", b""),
        entry(b"locked/a", b'0', 0o400, b"", &[7; 5000]),
        entry(b"b", b'0', 0o644, b"", b""),
    ]);
    let mut flipped = good.clone();
    flipped[3 * BLOCK / 2] ^= 1;
    let mut extended = entry(b"x", b'x', 0, b"", b"99999999999 path=a\n");
    extended.extend_from_slice(&good);
    let endless = |byte| std::io::repeat(byte);
    let body = &good[..good.len() - 2 * BLOCK];
    let broken: [(Box<dyn Read + '_>, &str); 6] = [
        (Box::new(&good[..good.len() / 2]), CUT_SHORT),
        (Box::new(flipped.as_slice()), DAMAGED),
        (Box::new(extended.as_slice()), DAMAGED),
        (Box::new(good.as_slice().chain(endless(0))), DAMAGED),
        (Box::new(body.chain(endless(b'a'))), DAMAGED),
        (Box::new(endless(b'a')), DAMAGED),
    ];
    for (mut data, reason) in broken {
        let error = home.restore(&item(4, 5000), &mut data).unwrap_err();
        assert!(error.0.starts_with(reason), "{}", error.0);
        assert!(home.names().is_empty());
    }
    for listed in [item(3, 5000), item(4, 4999), item(5, 5000), item(4, 5001)] {
        assert!(home.restore(&listed, &mut good.as_slice()).is_err());
        assert!(home.names().is_empty());
    }
    let mut file = item(1, 10);
    file.folder = false;
    assert!(home.restore(&file, &mut endless(b'a')).is_err());
    assert!(home.names().is_empty());
}
