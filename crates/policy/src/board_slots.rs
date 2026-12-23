// SPDX-License-Identifier: MIT
//! What the two boot slots of a depthcharge board would start, read from the disk itself.

use enzimos_platform::{Error, Result, require};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    os::{
        linux::fs::MetadataExt,
        unix::fs::{FileExt, FileTypeExt},
    },
    path::Path,
};

const SECTOR: u64 = 512;
const MAPPER: &str = "/dev/mapper/enzimos-crypt";

pub(crate) struct Slot {
    /// The slot started a working desktop once, so the firmware keeps it.
    pub confirmed: bool,
    /// The root its images name.
    pub root: String,
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    bytes
        .get(at..at + 4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| Error("short boot slot record".into()))
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from(u32_at(bytes, at)?) | (u64::from(u32_at(bytes, at + 4)?) << 32))
}

/// The one root an Android v4 image header's command line names.
fn named_root(header: &[u8], magic: &[u8], line: std::ops::Range<usize>) -> Result<String> {
    require(
        header.starts_with(magic),
        "boot slot holds no Android image",
    )?;
    let line = header
        .get(line)
        .and_then(|line| line.split(|b| *b == 0).next())
        .and_then(|line| std::str::from_utf8(line).ok())
        .ok_or_else(|| Error("boot slot command line".into()))?;
    let roots = line
        .split_whitespace()
        .filter_map(|word| word.strip_prefix("rootflags="))
        .flat_map(|flags| flags.split(','))
        .filter_map(|flag| flag.strip_prefix("subvol="))
        .map(|name| name.trim_start_matches('/'))
        .collect::<BTreeSet<_>>();
    let [root] = Vec::from_iter(roots)[..] else {
        return Err(Error("boot slot names no single root".into()));
    };
    Ok(root.to_owned())
}

/// Read both slots. Every image must be readable and agree on its root.
pub(crate) fn read(disk: &dyn Fn(u64, usize) -> Result<Vec<u8>>) -> Result<[Slot; 2]> {
    let header = disk(SECTOR, 512)?;
    require(header.starts_with(b"EFI PART"), "missing partition table")?;
    let (count, size) = (u32_at(&header, 80)?, u32_at(&header, 84)?);
    require(count <= 1024 && size == 128, "unexpected partition table")?;
    let entries = disk(u64_at(&header, 72)? * SECTOR, count as usize * 128)?;
    let find = |name: String| -> Result<&[u8]> {
        let mut found = entries.chunks_exact(128).filter(|entry| {
            let label = entry[56..128]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|c| *c != 0)
                .collect::<Vec<_>>();
            String::from_utf16(&label).is_ok_and(|label| label == name)
        });
        match (found.next(), found.next()) {
            (Some(entry), None) => Ok(entry),
            _ => Err(Error(format!("expected one {name} partition"))),
        }
    };
    let slot = |slot: char| -> Result<Slot> {
        let image = |role: &str| disk(u64_at(find(format!("{role}_{slot}"))?, 32)? * SECTOR, 4096);
        let root = named_root(&image("boot")?, b"ANDROID!", 44..1580)?;
        require(
            root == named_root(&image("vendor_boot")?, b"VNDRBOOT", 28..2076)?,
            "boot slot images name different roots",
        )?;
        let flags = u64_at(find(format!("vbmeta_{slot}"))?, 48)?;
        Ok(Slot {
            confirmed: (flags >> 56) & 1 == 1 && (flags >> 48) & 15 > 0,
            root,
        })
    };
    Ok([slot('a')?, slot('b')?])
}

/// Read the slots on the disk that holds the encrypted system.
pub(crate) fn observe() -> Result<[Slot; 2]> {
    let node = fs::metadata(MAPPER)?.st_rdev();
    let slaves = format!(
        "/sys/dev/block/{}:{}/slaves",
        libc::major(node),
        libc::minor(node)
    );
    let backing = fs::read_dir(slaves)?.collect::<std::io::Result<Vec<_>>>()?;
    let [partition] = &backing[..] else {
        return Err(Error("expected one encrypted partition".into()));
    };
    let partition = partition.path().canonicalize()?;
    let disk = partition
        .parent()
        .filter(|_| partition.join("partition").is_file())
        .ok_or_else(|| Error("encrypted system is not on a partition".into()))?;
    require(
        fs::read_to_string(disk.join("queue/logical_block_size"))?.trim() == "512",
        "unexpected disk sector size",
    )?;
    let name = disk
        .file_name()
        .ok_or_else(|| Error("system disk name".into()))?;
    let disk = File::open(Path::new("/dev").join(name))?;
    require(
        disk.metadata()?.file_type().is_block_device(),
        "system disk is not a block device",
    )?;
    read(&|offset, length| {
        let mut bytes = vec![0; length];
        disk.read_exact_at(&mut bytes, offset)?;
        Ok(bytes)
    })
}
