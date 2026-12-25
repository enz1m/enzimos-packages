// SPDX-License-Identifier: MIT
//! Container, machine and other data people keep on the system copy itself.
//!
//! While an update waits for its restart, this data keeps changing in the old
//! root. The first start of the new copy brings each data folder up to date, or
//! leaves it alone, names it and keeps the old copy. Everything is prepared in
//! a private folder first and then moved into place. People can choose names
//! below these folders, so every step opens folders without following links.
use crate::{operation, subvolume, update_interruption::DATA_SERVICES};
use enzimos_platform::{Error, Result, files, fsview, json, require};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{OsStr, OsString},
    fs::{self, File, Metadata},
    io::ErrorKind,
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, fchown},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Which old copies' data reached a later copy, for the clean-up of old copies.
const CARRIED: &str = "/var/lib/enzimos-control/lapis/carried-data.json";
/// How long taking over may hold up the start.
const PATIENCE: Duration = Duration::from_secs(45);
const STAGE: &str = ".enzimos-carry-data";
/// Btrfs shows a nested subvolume as an empty folder with this inode in snapshots.
const PLACEHOLDER: u64 = 2;

struct Roots<'a> {
    base: File,
    old: File,
    new: File,
    /// The old root's nested subvolumes, parents first.
    nested: &'a [String],
    deadline: Instant,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
enum Kind {
    Copy,
    Remove,
    Permissions,
}

type Changes = BTreeMap<(PathBuf, Kind), Vec<OsString>>;

fn open(folder: &File, path: &Path) -> Result<File> {
    if path.as_os_str().is_empty() {
        return Ok(folder.try_clone()?);
    }
    fsview::open_beneath(folder, path, libc::O_RDONLY | libc::O_DIRECTORY)
}

/// `name` in the open `folder`, also for the commands this process starts.
fn inside(folder: &File, name: impl AsRef<Path>) -> PathBuf {
    PathBuf::from(format!(
        "/proc/{}/fd/{}",
        std::process::id(),
        folder.as_raw_fd()
    ))
    .join(name)
}

fn find(folder: Option<&File>, name: &OsStr) -> Result<Option<Metadata>> {
    let Some(folder) = folder else {
        return Ok(None);
    };
    match fs::symlink_metadata(inside(folder, name)) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        other => Ok(Some(other?)),
    }
}

fn split(path: &Path) -> Result<(&Path, &OsStr)> {
    path.parent()
        .zip(path.file_name())
        .ok_or_else(|| Error("data path".into()))
}

/// Open `path` when only root can change it and the folders above it. Folders
/// missing in `root` are created like those of `model`.
fn trusted(root: &File, path: &Path, model: &File) -> Result<File> {
    let mut folder = root.try_clone()?;
    let mut walked = PathBuf::new();
    for part in path.components() {
        walked.push(part);
        if find(Some(&folder), part.as_ref())?.is_none() {
            let mode = open(model, &walked)?.metadata()?.mode() & 0o7777;
            fs::DirBuilder::new()
                .mode(mode)
                .create(inside(&folder, part))?;
        }
        folder = open(&folder, part.as_ref())?;
        let metadata = folder.metadata()?;
        require(
            metadata.uid() == 0 && metadata.mode() & 0o022 == 0,
            "people can change a folder above it",
        )?;
    }
    Ok(folder)
}

/// When this start began, in seconds.
fn booted() -> Result<i64> {
    let uptime = fs::read_to_string("/proc/uptime")?;
    let seconds = uptime.split('.').next().and_then(|text| text.parse().ok());
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|now| i64::try_from(now.as_secs()).ok())
        .zip(seconds)
        .map(|(now, uptime): (i64, i64)| now - uptime)
        .ok_or_else(|| Error("start time unavailable".into()))
}

/// Whether the update wrote something that taking over would replace.
fn conflict(changes: &Changes, nested: &[&Path], updated: &Changes) -> bool {
    let paths = |changes: &Changes| {
        changes
            .iter()
            .filter(|((_, kind), _)| *kind != Kind::Permissions)
            .flat_map(|((folder, kind), names)| {
                names.iter().map(move |name| (folder.join(name), *kind))
            })
            .collect::<Vec<_>>()
    };
    let mut ours = paths(changes);
    ours.extend(nested.iter().map(|path| (path.to_path_buf(), Kind::Copy)));
    paths(updated).iter().any(|theirs| {
        ours.iter().any(|ours| {
            (ours.0.starts_with(&theirs.0) || theirs.0.starts_with(&ours.0))
                && !(ours == theirs && ours.1 == Kind::Remove)
        })
    })
}

impl Roots<'_> {
    fn left(&self) -> Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        require(!left.is_zero(), "no time left")?;
        Ok(left)
    }

    /// What changed at `name` between two copies of one folder, leaving out what
    /// was written since the time `until`. `nested` subvolumes count as removed.
    fn compare(
        &self,
        [from, to]: [Option<&File>; 2],
        folder: &Path,
        name: OsString,
        (nested, until): (&BTreeSet<&Path>, i64),
        found: &mut Changes,
    ) -> Result<()> {
        let path = folder.join(&name);
        let was = find(from, &name)?;
        let is = if nested.contains(path.as_path()) {
            None
        } else {
            find(to, &name)?
        };
        let permissions = |m: &Metadata| (m.mode(), m.uid(), m.gid());
        let stamp = |m: &Metadata| (m.ino(), m.len(), m.ctime(), m.ctime_nsec());
        let kind = match (&was, &is) {
            (None, None) => return Ok(()),
            (Some(_), None) => Kind::Remove,
            (Some(was), Some(is)) if was.is_dir() && is.is_dir() && was.ino() == is.ino() => {
                self.left()?;
                let open = |parent: Option<&File>| {
                    parent
                        .ok_or_else(|| Error("folder is gone".into()))
                        .and_then(|parent| open(parent, Path::new(&name)))
                };
                let (from, to) = (open(from)?, open(to)?);
                let mut names = BTreeSet::new();
                for folder in [&from, &to] {
                    let entries = fsview::entries(folder, usize::MAX)?;
                    names.extend(entries.into_iter().map(|entry| entry.name));
                }
                for name in names {
                    self.compare(
                        [Some(&from), Some(&to)],
                        &path,
                        name,
                        (nested, until),
                        found,
                    )?;
                }
                if permissions(was) == permissions(is) {
                    return Ok(());
                }
                Kind::Permissions
            }
            (Some(was), Some(is)) if !was.is_dir() && stamp(was) == stamp(is) => return Ok(()),
            (_, Some(is)) if is.ctime() >= until => return Ok(()),
            _ => Kind::Copy,
        };
        let names = found.entry((folder.to_owned(), kind)).or_default();
        names.push(name);
        Ok(())
    }

    /// Bring the data folder `unit` of the new root to the old root's state.
    fn bring(&self, unit: &Path) -> Result<()> {
        let (folder, name) = split(unit)?;
        let old = trusted(&self.old, folder, &self.old)?;
        let base = open(&self.base, folder).ok();
        let present = find(Some(&old), name)?;
        if present.as_ref().is_some_and(Metadata::is_symlink) {
            let device = |path: &Path| fs::metadata(path).map(|metadata| metadata.dev());
            return require(
                device(&Path::new("/").join(unit))? != device(Path::new("/"))?,
                "it is kept in another folder of the system copy",
            );
        }
        if present.is_none() && find(base.as_ref(), name)?.is_none() {
            return Ok(());
        }
        let nested = self
            .nested
            .iter()
            .map(Path::new)
            .filter(|path| path.starts_with(unit))
            .collect::<Vec<_>>();
        let known = nested.iter().copied().collect();
        let mut changes = Changes::new();
        let copies = [base.as_ref(), Some(&old)];
        self.compare(
            copies,
            folder,
            name.into(),
            (&known, i64::MAX),
            &mut changes,
        )?;
        if changes.is_empty() && nested.is_empty() {
            return Ok(());
        }
        let new = trusted(&self.new, folder, &self.old)?;
        let mut updated = Changes::new();
        let copies = [base.as_ref(), Some(&new)];
        // Early housekeeping of this start is not the update's.
        let none = BTreeSet::new();
        self.compare(
            copies,
            folder,
            name.into(),
            (&none, booted()?),
            &mut updated,
        )?;
        require(
            !conflict(&changes, &nested, &updated),
            "the update changed it as well",
        )?;
        let mut stage = Stage::new(self)?;
        let result = stage
            .copy(&changes)
            .and_then(|()| stage.snapshot(&nested))
            .and_then(|()| stage.publish(&changes));
        stage.discard();
        result
    }
}

/// One rename between the new root and the stage.
struct Move {
    folder: PathBuf,
    name: OsString,
    staged: PathBuf,
}

struct Stage<'a> {
    roots: &'a Roots<'a>,
    folder: File,
    count: usize,
    incoming: Vec<Move>,
    readonly: Vec<PathBuf>,
}

/// The stage in the new root, without what an interrupted run left there.
fn empty_stage(new: &File) -> Result<PathBuf> {
    let parent = trusted(new, Path::new("var/lib"), new)?;
    let path = inside(&parent, STAGE);
    if find(Some(&parent), OsStr::new(STAGE))?.is_some() {
        let text = path.to_str().unwrap_or_default();
        let limit = Duration::from_secs(10);
        operation::query("/usr/bin/rm", &["-rf", "--", text], limit, 65536, &[0])?;
    }
    fs::DirBuilder::new().mode(0o700).create(&path)?;
    Ok(Path::new("var/lib").join(STAGE))
}

impl<'a> Stage<'a> {
    fn new(roots: &'a Roots<'a>) -> Result<Self> {
        Ok(Self {
            roots,
            folder: open(&roots.new, &empty_stage(&roots.new)?)?,
            count: 0,
            incoming: Vec::new(),
            readonly: Vec::new(),
        })
    }

    fn place(&mut self) -> String {
        self.count += 1;
        self.count.to_string()
    }

    /// Copy what changed, sharing the data with the old root.
    fn copy(&mut self, changes: &Changes) -> Result<()> {
        for ((folder, _), names) in changes.iter().filter(|((_, kind), _)| *kind == Kind::Copy) {
            let source = open(&self.roots.old, folder)?;
            // Data can only be shared between files that both copy on write or both do not.
            let mut groups = BTreeMap::<bool, Vec<&OsString>>::new();
            for name in names {
                let metadata = find(Some(&source), name)?;
                let plain = metadata.is_some_and(|m| m.is_file() || m.is_dir());
                let in_place = plain && {
                    let flags = libc::O_RDONLY | libc::O_NONBLOCK;
                    let file = fsview::open_beneath(&source, Path::new(name), flags)?;
                    subvolume::writes_in_place(file.as_fd())?
                };
                groups.entry(in_place).or_default().push(name);
            }
            for (in_place, names) in groups {
                for names in names.chunks(200) {
                    let place = self.place();
                    let target = inside(&self.folder, &place);
                    fs::create_dir(&target)?;
                    if in_place {
                        subvolume::write_in_place(File::open(&target)?.as_fd())?;
                    }
                    self.copy_names(&source, names, &target)?;
                    for name in names {
                        self.incoming.push(Move {
                            folder: folder.clone(),
                            name: (*name).clone(),
                            staged: Path::new(&place).join(name),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn copy_names(&self, source: &File, names: &[&OsString], target: &Path) -> Result<()> {
        let text = |path: PathBuf| {
            path.into_os_string()
                .into_string()
                .map_err(|_| Error("data path encoding".into()))
        };
        let mut arguments = ["-a", "--one-file-system", "--reflink=always", "-t"]
            .map(str::to_owned)
            .to_vec();
        arguments.extend([text(target.to_owned())?, "--".into()]);
        for name in names {
            arguments.push(text(inside(source, name))?);
        }
        let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();
        operation::query("/usr/bin/cp", &arguments, self.roots.left()?, 65536, &[0]).map(|_| ())
    }

    /// Snapshot nested subvolumes, those inside others into their snapshots.
    fn snapshot(&mut self, nested: &[&Path]) -> Result<()> {
        let mut outer: Vec<(&Path, String)> = Vec::new();
        for path in nested {
            self.roots.left()?;
            let source = open(&self.roots.old, path)?;
            if fsview::subvolume_readonly(&source)? {
                self.readonly.push(path.to_path_buf());
            }
            let holder = outer
                .iter()
                .find_map(|(outer, place)| Some((path.strip_prefix(outer).ok()?, place)));
            if let Some((inner, place)) = holder {
                let (folder, name) = split(inner)?;
                let folder = open(&open(&self.folder, Path::new(place))?, folder)?;
                fs::remove_dir(inside(&folder, name))?;
                subvolume::snapshot_nested(folder.as_fd(), source.as_fd(), name)?;
            } else {
                let place = self.place();
                subvolume::snapshot_nested(self.folder.as_fd(), source.as_fd(), place.as_ref())?;
                let (folder, name) = split(path)?;
                self.incoming.push(Move {
                    folder: folder.into(),
                    name: name.into(),
                    staged: place.clone().into(),
                });
                outer.push((path, place));
            }
        }
        Ok(())
    }

    /// Move everything into place, or back when a step fails.
    fn publish(&mut self, changes: &Changes) -> Result<()> {
        let roots = self.roots;
        let new = &roots.new;
        let mut done = Vec::<(Move, bool)>::new();
        let result = (|| {
            let removed = changes
                .iter()
                .filter(|((_, kind), _)| *kind == Kind::Remove)
                .flat_map(|((folder, _), names)| names.iter().map(move |name| (folder, name)));
            for (folder, name) in removed {
                done.extend(self.set_aside(folder, name)?);
            }
            for next in std::mem::take(&mut self.incoming) {
                done.extend(self.set_aside(&next.folder, &next.name)?);
                let folder = open(new, &next.folder)?;
                fs::rename(
                    inside(&self.folder, &next.staged),
                    inside(&folder, &next.name),
                )?;
                done.push((next, true));
            }
            for ((folder, _), names) in changes
                .iter()
                .filter(|((_, kind), _)| *kind == Kind::Permissions)
            {
                for name in names {
                    let path = folder.join(name);
                    let metadata = open(&self.roots.old, &path)?.metadata()?;
                    let target = open(new, &path)?;
                    fchown(&target, Some(metadata.uid()), Some(metadata.gid()))?;
                    target.set_permissions(fs::Permissions::from_mode(metadata.mode() & 0o7777))?;
                }
            }
            // A read-only subvolume accepts its own nested ones only before this.
            for path in self.readonly.iter().rev() {
                fsview::set_subvolume_readonly(&open(new, path)?, true)?;
            }
            Ok(())
        })();
        if result.is_err() {
            for (step, came) in done.into_iter().rev() {
                let folder = open(new, &step.folder)?;
                let (staged, target) = (
                    inside(&self.folder, &step.staged),
                    inside(&folder, &step.name),
                );
                if came {
                    fs::rename(target, staged)?;
                } else {
                    fs::rename(staged, target)?;
                }
            }
        }
        result
    }

    /// Move what the new root has at `name` into the stage.
    fn set_aside(&mut self, folder: &Path, name: &OsStr) -> Result<Option<(Move, bool)>> {
        let parent = open(&self.roots.new, folder)?;
        let Some(metadata) = find(Some(&parent), name)? else {
            return Ok(None);
        };
        let path = inside(&parent, name);
        if metadata.is_dir() && metadata.ino() == PLACEHOLDER {
            fs::remove_dir(path)?;
            return Ok(None);
        }
        let staged = PathBuf::from(self.place());
        fs::rename(path, inside(&self.folder, &staged))?;
        let step = Move {
            folder: folder.into(),
            name: name.into(),
            staged,
        };
        Ok(Some((step, false)))
    }

    fn discard(self) {
        let done = empty_stage(&self.roots.new).and_then(|path| {
            let (folder, name) = split(&path)?;
            Ok(fs::remove_dir(inside(
                &open(&self.roots.new, folder)?,
                name,
            ))?)
        });
        if let Err(error) = done {
            eprintln!("board update: {STAGE}: {}", error.0);
        }
    }
}

/// Take over the data of the root `old`, which the snapshot `base` and the
/// root `new` began from. Returns the folders that did not come over.
pub(super) fn take_over([base, old, new]: [&Path; 3], nested: &[String]) -> Result<Vec<String>> {
    let roots = Roots {
        base: files::directory(base, None)?,
        old: files::directory(old, None)?,
        new: files::directory(new, None)?,
        nested,
        deadline: Instant::now() + PATIENCE,
    };
    let mut units = DATA_SERVICES
        .iter()
        .map(|name| Path::new("var/lib").join(name))
        .collect::<Vec<_>>();
    for path in nested {
        if crate::update_interruption::data_folder(path).is_some()
            && !units.iter().any(|unit| Path::new(path).starts_with(unit))
        {
            units.push(path.into());
        }
    }
    let mut missed = Vec::new();
    for unit in units {
        if let Err(error) = roots.bring(&unit) {
            eprintln!("board update: {}: {}", unit.display(), error.0);
            missed.push(format!("/{}", unit.display()));
        }
    }
    Ok(missed)
}

/// Everything below `root` in its own subvolume, parents first, as paths in
/// `root`. Left out are the root's saved system copies.
pub(super) fn nested(top: &Path, root: &str) -> Result<Vec<String>> {
    let text = top
        .to_str()
        .ok_or_else(|| Error("system copy path encoding".into()))?;
    let listing = operation::update_query(
        "/usr/bin/btrfs",
        &["subvolume", "list", text],
        16 * 1024 * 1024,
    )?;
    let prefix = format!("{root}/");
    let mut found = super::cleanup::listed_paths(&String::from_utf8_lossy(&listing))
        .iter()
        .filter_map(|path| path.strip_prefix(&prefix))
        .filter(|path| !Path::new(path).starts_with(".snapshots"))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    found.sort_by_key(|path| (path.matches('/').count(), path.clone()));
    Ok(found)
}

/// Make the nested subvolumes of the unused root `copy` writable, because a
/// read-only one keeps those inside it from being deleted.
pub(crate) fn unlock_nested(top: &Path, copy: &str) -> Result<()> {
    let root = files::directory(&top.join(copy), None)?;
    for path in nested(top, copy)? {
        fsview::set_subvolume_readonly(&open(&root, Path::new(&path))?, false)?;
    }
    Ok(())
}

fn carried() -> Result<Vec<Value>> {
    if !Path::new(CARRIED).exists() {
        return Ok(Vec::new());
    }
    let bytes = files::read(Path::new(CARRIED), 65536, Some(0), true)?;
    Ok(json::array(&json::decode(&bytes, 65536)?)?.clone())
}

fn digest(nested: &[String]) -> String {
    json::sha256(nested.join("\n").as_bytes())
}

/// Remember whether `to` holds all data of `from`, whose nested subvolumes are
/// `nested`. Without them, data is missing.
pub(super) fn remember(top: &Path, from: &str, to: &str, nested: Option<&[String]>) -> Result<()> {
    let mut rows = carried()?;
    rows.retain(|row| row["from"] != from || row["to"] != to);
    rows.push(value!({"from":from,"to":to,"nested":nested.map(digest)}));
    let recent = rows.len().saturating_sub(8);
    let rows = rows
        .iter()
        .enumerate()
        .filter(|(at, row)| {
            // Copies people may still need stay known.
            *at >= recent
                || row["nested"].is_null()
                    && row["from"]
                        .as_str()
                        .is_some_and(|copy| top.join(copy).exists())
        })
        .map(|(_, row)| row)
        .collect::<Vec<_>>();
    files::atomic(
        Path::new(CARRIED),
        &json::canonical(&value!(rows))?,
        0o600,
        Some(0),
        true,
    )
}

/// Whether the unused root `copy` may hold data that newer roots lack.
/// `foreign` tells whether it has nested subvolumes of its own.
pub(crate) fn holds_data(top: &Path, copy: &str, running: &str, foreign: bool) -> Result<bool> {
    let rows = carried()?;
    let left = rows
        .iter()
        .any(|row| row["from"] == copy && row["nested"].is_null());
    Ok((foreign || left) && !came_over(&rows, &digest(&nested(top, copy)?), copy, running))
}

/// Whether all data of `copy` reached an update that a later one, now
/// `running`, has replaced.
fn came_over(rows: &[Value], nested: &str, copy: &str, running: &str) -> bool {
    rows.iter().any(|row| {
        row["from"] == copy
            && row["nested"] == nested
            && row["to"] != running
            && rows.iter().any(|next| next["from"] == row["to"])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_old_copy_is_free_only_after_a_second_update_took_its_data_over() {
        let row = |from: &str, to: &str| value!({"from":from,"to":to,"nested":"all"});
        let left = value!({"from":"two","to":"lost","nested":null});
        let rows = [
            row("one", "failed"),
            row("one", "two"),
            left,
            row("two", "three"),
        ];
        assert!(came_over(&rows, "all", "one", "three"));
        assert!(!came_over(&rows, "all", "one", "two"));
        assert!(!came_over(&rows, "all", "two", "three"));
        assert!(!came_over(&rows, "more", "one", "three"));
        assert!(!came_over(&rows[..3], "all", "two", "lost"));
    }
}
