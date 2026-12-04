// SPDX-License-Identifier: MIT
//! Transaction data emitted by the patched libalpm instance owning db.lck.
use super::LIMIT;
use enzimos_platform::{Error, Result, require};
use std::{collections::BTreeSet, io::Read, path::PathBuf};

pub(super) struct Add {
    pub name: String,
    pub version: String,
    pub repo: String,
    pub filename: String,
    pub pin: PathBuf,
    pub affected: u8,
    pub installed_bytes: u64,
}

pub(super) struct Remove {
    pub name: String,
    pub version: String,
    pub affected: u8,
}

pub(super) struct Transaction {
    pub digest: String,
    pub pid: u32,
    pub device: u64,
    pub inode: u64,
    pub review: Option<String>,
    pub component: Option<String>,
    pub repositories: Vec<String>,
    pub add: Vec<Add>,
    pub remove: Vec<Remove>,
}

fn number<T: std::str::FromStr>(field: &str) -> Result<T> {
    field
        .parse()
        .map_err(|_| Error("invalid libalpm wire integer".into()))
}

fn word(word: &str) -> Result<String> {
    require(
        !word.is_empty()
            && word.len() <= 255
            && !matches!(word, "." | "..")
            && word
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.+@:=~".contains(&b)),
        "invalid libalpm wire word",
    )?;
    Ok(word.into())
}

pub(super) fn read(input: impl Read) -> Result<Transaction> {
    let mut bytes = Vec::new();
    input.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
    require(
        !bytes.is_empty() && bytes.len() <= LIMIT,
        "libalpm wire bound",
    )?;
    let digest = enzimos_platform::json::sha256(&bytes);
    let mut lines = std::str::from_utf8(&bytes)
        .map_err(|_| Error("libalpm wire encoding".into()))?
        .lines();
    let header = lines
        .next()
        .unwrap_or_default()
        .split('\t')
        .collect::<Vec<_>>();
    let ["v1", pid, device, inode, "/var/log/pacman.log", review] = header.as_slice() else {
        return Err(Error("libalpm wire version or logfile differs".into()));
    };
    let mut t = Transaction {
        digest,
        pid: number(pid)?,
        device: number(device)?,
        inode: number(inode)?,
        review: if *review == "-" {
            None
        } else {
            Some(crate::identity::sha(review)?.into())
        },
        component: None,
        repositories: Vec::new(),
        add: Vec::new(),
        remove: Vec::new(),
    };
    for line in lines {
        let fields = line.split('\t').collect::<Vec<_>>();
        match fields.as_slice() {
            ["component", name] if t.component.is_none() => t.component = Some(word(name)?),
            ["repo", repo] => t.repositories.push(word(repo)?),
            ["add", repo, name, version, filename, pin, affected, bytes] => {
                let tag = pin
                    .strip_prefix("/var/cache/pacman/.enzimos-live.")
                    .and_then(|tail| tail.strip_suffix("/archive"))
                    .unwrap_or_default();
                require(
                    tag.len() == 6 && tag.bytes().all(|b| b.is_ascii_alphanumeric()),
                    "unrecognized libalpm private archive",
                )?;
                t.add.push(Add {
                    name: word(name)?,
                    version: word(version)?,
                    repo: word(repo)?,
                    filename: word(filename)?,
                    pin: PathBuf::from(pin),
                    affected: number(affected)?,
                    installed_bytes: number(bytes)?,
                });
            }
            ["remove", name, version, affected] => t.remove.push(Remove {
                name: word(name)?,
                version: word(version)?,
                affected: number(affected)?,
            }),
            _ => return Err(Error("invalid libalpm wire row".into())),
        }
    }
    let repositories = t.repositories.iter().collect::<BTreeSet<_>>();
    require(
        t.pid > 1
            && t.inode > 0
            && t.repositories.len() <= 32
            && repositories.len() == t.repositories.len()
            && (!t.add.is_empty() || !t.remove.is_empty()),
        "empty or oversize libalpm transaction",
    )?;
    let additions = t.add.iter().map(|row| &row.name).collect::<BTreeSet<_>>();
    let removals = t
        .remove
        .iter()
        .map(|row| &row.name)
        .collect::<BTreeSet<_>>();
    require(
        t.add.len() + t.remove.len() <= 16384
            && additions.len() == t.add.len()
            && removals.len() == t.remove.len()
            && t.add
                .iter()
                .all(|a| a.affected <= 7 && (a.repo == "-" || repositories.contains(&a.repo)))
            && t.remove.iter().all(|r| r.affected <= 7),
        "libalpm transaction fields outside allowed scope",
    )?;
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "v1\t123\t5\t42\t/var/log/pacman.log\t-\nrepo\tenzimos\n";
    const ADD: &str = "add\tenzimos\tpackage\t2-1\tpackage-2-1-any.pkg.tar.zst\t/var/cache/pacman/.enzimos-live.XyZ123/archive\t0\t42\n";

    #[test]
    fn restricts_the_resolved_archive_and_transaction_identity() {
        let wire = format!("{HEADER}{ADD}remove\told\t1-1\t0\n");
        let transaction = read(wire.as_bytes()).unwrap();
        assert_eq!(transaction.add[0].name, "package");
        assert_eq!(transaction.remove[0].name, "old");
        let component = "component\tenzimos-openvino\n";
        let requested = format!("{HEADER}{component}{ADD}");
        assert_eq!(
            read(requested.as_bytes()).unwrap().component.as_deref(),
            Some("enzimos-openvino")
        );
        assert!(read(format!("{HEADER}{component}{component}{ADD}").as_bytes()).is_err());

        for bad in [
            format!("{HEADER}{ADD}{ADD}"),
            wire.replace("/var/cache/pacman/", "/tmp/"),
            wire.replace("add\tenzimos", "add\tunknown"),
            wire.replace("/var/log/pacman.log", "/tmp/pacman.log"),
        ] {
            assert!(read(bad.as_bytes()).is_err());
        }
    }
}
