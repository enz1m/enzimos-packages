// SPDX-License-Identifier: MIT
//! Complete, bounded nested-source inventory precedes snapshot capture admission.
use crate::{
    backup_configuration::SourceScope,
    backup_source::Source,
    backup_source_layout::Dataset,
    birth_runtime::parse_inventory,
    settings_command::Command,
    storage_runtime::{self, Guard},
};
use enzimos_platform::{Result, mountinfo, require};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    sync::Mutex,
    time::{Duration, Instant},
};
const EXCLUDED: &[&str] = &[
    ".snapshots",
    "swap",
    "backup-source",
    "backup-repository",
    "restore-target",
    "payload",
    "var/lib/enzimos-control",
    "etc/pacman.d/gnupg",
];
fn beneath(path: &str, parent: &str) -> bool {
    path == parent || path.starts_with(&format!("{parent}/"))
}
fn persistent_mounts(rows: Vec<mountinfo::Row>, left_out: &[String]) -> Vec<mountinfo::Row> {
    // These runtime trees are excluded from the archive. New service sandboxes,
    // device mounts and desktop sockets below them cannot change captured data.
    // Keep their top-level mounts and every persistent mount identity unchanged.
    rows.into_iter()
        .filter(|row| {
            !crate::backup_source_layout::runtime_mount(&row.target)
                && !left_out
                    .iter()
                    .any(|p| row.target != *p && beneath(&row.target, p))
        })
        .collect()
}
/// The absolute path of a nested subvolume that no dataset or known exclusion
/// covers. A snapshot never contains it, so the backup leaves it out.
fn unknown_nested(
    path: &str,
    physical: &str,
    source: &Dataset,
    all: &[Dataset],
) -> Result<Option<String>> {
    if path == physical {
        return Ok(None);
    }
    let relative = path
        .strip_prefix(&format!("{physical}/"))
        .ok_or_else(|| enzimos_platform::Error("nested source inventory escaped dataset".into()))?;
    let absolute = format!("{}/{}", source.path.trim_end_matches('/'), relative);
    let known = all
        .iter()
        .any(|s| s.path != "/" && s.path != source.path && beneath(&absolute, &s.path))
        || EXCLUDED.iter().any(|p| beneath(relative, p));
    if known {
        return Ok(None);
    }
    require(
        !crate::storage::system_folder(&absolute),
        "nested subvolume in a system folder refused",
    )?;
    Ok(Some(absolute))
}
/// The outermost folders, without those below a known data folder.
fn outermost(mut paths: Vec<String>) -> Vec<String> {
    paths.sort();
    let mut result: Vec<String> = Vec::new();
    for path in paths {
        if !crate::storage::DATA_MOUNTS
            .iter()
            .any(|p| beneath(&path, p))
            && !result.iter().any(|p| beneath(&path, p))
        {
            result.push(path);
        }
    }
    result
}
fn qualify_nested(body: &str, physical: &str, source: &Dataset, all: &[Dataset]) -> Result<Value> {
    let mut rows = parse_inventory(body)?;
    require(
        !physical.is_empty() && physical.split('/').all(|p| !matches!(p, "" | "." | "..")),
        "explicit source filesystem path required",
    )?;
    // `-o` filters by one immediate parent root ID and omits snapshots beneath
    // the nested .snapshots subvolume. Parse the complete filesystem inventory
    // first, then select this original dataset by component boundary. This keeps
    // recursive descendants while never treating a sibling/prefix alias as data.
    rows.retain(|path, _| beneath(path, physical));
    for path in rows.keys() {
        unknown_nested(path, physical, source, all)?;
    }
    Ok(json!(rows))
}
// Live updates keep system deployments in control storage. Admit only
// the exact bind from that mount, never arbitrary storage at the same name.
fn shared_flatpak(rows: &[mountinfo::Row]) -> Result<bool> {
    let mut mounts = rows.iter().filter(|row| row.target == "/var/lib/flatpak");
    let Some(bind) = mounts.next() else {
        return Ok(false);
    };
    let mut controls = rows
        .iter()
        .filter(|row| row.target == crate::operation::CONTROL);
    let control = controls
        .next()
        .ok_or_else(|| enzimos_platform::Error("missing control mount".into()))?;
    require(
        mounts.next().is_none()
            && controls.next().is_none()
            && control.filesystem == "btrfs"
            && bind.filesystem == "btrfs"
            && (control.major, control.minor) == (bind.major, bind.minor)
            && bind.root == format!("{}/flatpak-system", control.root),
        "unexpected system Flatpak mount",
    )?;
    Ok(true)
}

/// Refuse mounts that would change the captured system, and return the mounted
/// folders the backup leaves out.
fn qualify_mounts(
    rows: &[mountinfo::Row],
    datasets: &[Dataset],
    filesystem: &str,
) -> Result<Vec<String>> {
    let mut left_out = Vec::new();
    let shared = shared_flatpak(rows)?;
    for row in rows {
        if shared && row.target == "/var/lib/flatpak" {
            continue;
        }
        if row.target == "/swap" {
            require(
                row.filesystem == "btrfs" && row.root == "/enzimos-swap",
                "system swap mount identity changed",
            )?;
            let file = enzimos_platform::files::directory(std::path::Path::new("/swap"), Some(0))?;
            require(
                crate::filesystem::observe(std::os::fd::AsFd::as_fd(&file))?["filesystem_uuid"]
                    == filesystem,
                "system swap filesystem changed",
            )?;
            continue;
        }
        let known = datasets.iter().any(|s| s.path == row.target)
            || [
                "/dev",
                "/proc",
                "/sys",
                "/run",
                "/tmp",
                "/var/tmp",
                "/boot",
                "/backup-repository",
                "/backup-source",
                "/restore-target",
                "/payload",
                "/patches",
                "/etc/pacman.d/gnupg",
                "/var/lib/enzimos-control",
            ]
            .iter()
            .chain(crate::storage::DATA_MOUNTS)
            .any(|p| beneath(&row.target, p));
        if !known {
            require(
                !crate::storage::system_folder(&row.target),
                "mount in a system folder refused",
            )?;
            left_out.push(row.target.clone());
        }
    }
    Ok(left_out)
}
/// Whether `path` is a Snapper snapshot of the source at `parent`
/// (`<parent>/.snapshots/<number>/snapshot`). Snapper timeline and cleanup and
/// home history add and remove these at any time; `.snapshots` is never
/// archived, so they are qualified but not part of the stable inventory.
fn snapper_snapshot(path: &str, parent: &str) -> bool {
    path.strip_prefix(&format!("{parent}/"))
        .and_then(|relative| relative.strip_prefix(".snapshots/"))
        .and_then(|relative| relative.strip_suffix("/snapshot"))
        .is_some_and(|number| {
            !number.is_empty()
                && number.bytes().all(|b| b.is_ascii_digit())
                && !number.starts_with('0')
        })
}
/// The nested inventory without Snapper snapshot rows.
fn stable(rows: &[Value], physical: &[String]) -> Result<Vec<Value>> {
    require(
        rows.len() == physical.len(),
        "nested inventory source count differs",
    )?;
    rows.iter()
        .zip(physical)
        .map(|(rows, parent)| {
            let rows = rows.as_object().ok_or_else(|| {
                enzimos_platform::Error("original nested inventory object required".into())
            })?;
            Ok(Value::Object(
                rows.iter()
                    .filter(|(path, _)| !snapper_snapshot(path, parent))
                    .map(|(path, row)| (path.clone(), row.clone()))
                    .collect(),
            ))
        })
        .collect()
}
/// The subvolume UUIDs of a full nested inventory.
fn subvolume_uuids(rows: &[Value]) -> BTreeSet<String> {
    rows.iter()
        .filter_map(Value::as_object)
        .flat_map(|rows| rows.values())
        .filter_map(|row| row["uuid"].as_str().map(str::to_owned))
        .collect()
}
/// The backup's own new snapshot: a Snapper snapshot of exactly one source,
/// listed with exactly its row now, and a subvolume absent when the sources
/// were reviewed. Snapper reuses the number of a removed newest snapshot, so
/// the path alone does not tell a new snapshot from a reviewed one.
fn created_row(
    current: &[Value],
    physical: &[String],
    reviewed: &BTreeSet<String>,
    path: &str,
    row: &Value,
) -> Result<()> {
    enzimos_platform::json::fields(row, "path id uuid parent_uuid")?;
    require(
        current.len() == physical.len() && row["path"] == path,
        "created inventory row shape differs",
    )?;
    require(
        row["uuid"]
            .as_str()
            .is_some_and(|uuid| !reviewed.contains(uuid)),
        "created snapshot already recorded; no replay",
    )?;
    let owners = current
        .iter()
        .zip(physical)
        .filter(|(_, parent)| snapper_snapshot(path, parent))
        .collect::<Vec<_>>();
    require(
        owners.len() == 1 && owners[0].0[path] == *row,
        "created snapshot escaped original source inventory",
    )
}
/// Every configured backup source and nested subvolume.
pub struct Inventory<'a, 'g> {
    configuration: &'a dyn SourceScope,
    guard: &'g Guard,
    sources: Vec<Source<'g>>,
    vendor: Command,
    mounts: Vec<mountinfo::Row>,
    nested: Mutex<Vec<Value>>,
    reviewed: BTreeSet<String>,
    left_out: Vec<String>,
}
impl<'a, 'g> Inventory<'a, 'g> {
    /// Observe the source inventory.
    ///
    /// # Errors
    ///
    /// Fails when a source aliases another or the subvolume inventory cannot be read.
    pub fn observe(configuration: &'a dyn SourceScope, guard: &'g Guard) -> Result<Self> {
        configuration.recheck()?;
        guard.recheck()?;
        let datasets = configuration.datasets()?;
        let sources = datasets
            .iter()
            .cloned()
            .map(|d| Source::open(d, guard))
            .collect::<Result<Vec<_>>>()?;
        let mut objects = std::collections::BTreeSet::new();
        for source in &sources {
            let evidence = source.evidence()?;
            require(
                objects.insert(
                    enzimos_platform::json::string(&evidence["object"]["uuid"])?.to_owned(),
                ),
                "backup dataset aliases another configured source",
            )?;
        }
        let mounts = storage_runtime::rows()?;
        let mut left_out = qualify_mounts(
            &mounts,
            &datasets,
            enzimos_platform::json::string(&guard.configuration["filesystem_uuid"])?,
        )?;
        let vendor = Command::open("/usr/bin/btrfs")?;
        let full = Self::sample(&sources, &datasets, &vendor)?;
        let physical = sources
            .iter()
            .map(Source::filesystem_path)
            .collect::<Vec<_>>();
        for ((rows, parent), dataset) in full.iter().zip(&physical).zip(&datasets) {
            for path in rows.as_object().into_iter().flat_map(|rows| rows.keys()) {
                left_out.extend(unknown_nested(path, parent, dataset, &datasets)?);
            }
        }
        let left_out = outermost(left_out);
        let this = Self {
            configuration,
            guard,
            sources,
            vendor,
            mounts: persistent_mounts(mounts, &left_out),
            nested: Mutex::new(stable(&full, &physical)?),
            reviewed: subvolume_uuids(&full),
            left_out,
        };
        this.recheck()?;
        Ok(this)
    }
    fn sample(
        sources: &[Source<'g>],
        datasets: &[Dataset],
        vendor: &Command,
    ) -> Result<Vec<Value>> {
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut result = Vec::new();
        for source in sources {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let body = vendor.run_fds(
                &["subvolume", "list", "-a", "-u", "-q", "@fd-dir:0"],
                &[0],
                1024 * 1024,
                remaining,
                &[source.descriptor()?],
            )?;
            source.recheck()?;
            let body = std::str::from_utf8(&body).map_err(|_| {
                enzimos_platform::Error("backup subvolume inventory encoding".into())
            })?;
            result.push(qualify_nested(
                body,
                &source.filesystem_path(),
                source.dataset(),
                datasets,
            )?);
        }
        Ok(result)
    }
    /// Verify the inventory is unchanged.
    ///
    /// # Errors
    ///
    /// Fails when it changed.
    pub fn recheck(&self) -> Result<()> {
        enzimos_platform::recheck_scope::once(self, "source-inventory", || self.recheck_fresh())
    }
    fn recheck_fresh(&self) -> Result<()> {
        self.configuration.recheck()?;
        self.guard.recheck()?;
        self.vendor.recheck()?;
        let datasets = self.configuration.datasets()?;
        require(
            persistent_mounts(storage_runtime::rows()?, &self.left_out) == self.mounts
                && stable(
                    &Self::sample(&self.sources, &datasets, &self.vendor)?,
                    &self.physical(),
                )? == self.nested_value()?,
            "original backup source inventory changed; new review required",
        )?;
        self.configuration.recheck()?;
        self.guard.recheck()?;
        require(
            persistent_mounts(storage_runtime::rows()?, &self.left_out) == self.mounts,
            "backup mounts changed during source inventory",
        )
    }
    fn physical(&self) -> Vec<String> {
        self.sources.iter().map(Source::filesystem_path).collect()
    }
    fn nested_value(&self) -> Result<Vec<Value>> {
        self.nested
            .lock()
            .map(|value| value.clone())
            .map_err(|_| enzimos_platform::Error("backup source inventory lock poisoned".into()))
    }
    /// Admit only the known creation proven by an original retained actor.
    /// A decoded row or an independently opened old snapshot cannot invoke this.
    pub(crate) fn advance_created(
        &self,
        created: &crate::backup_snapshot_creation::Created<'_, '_, 'g>,
    ) -> Result<()> {
        self.configuration.recheck()?;
        self.guard.recheck()?;
        self.vendor.recheck()?;
        let (source, path, row) = created.inventory_addition()?;
        require(
            self.sources
                .iter()
                .any(|actual| std::ptr::eq(actual, source)),
            "created snapshot is not from an original inventory source actor",
        )?;
        require(
            persistent_mounts(storage_runtime::rows()?, &self.left_out) == self.mounts,
            "backup mounts changed during snapshot creation",
        )?;
        let datasets = self.configuration.datasets()?;
        let physical = self.physical();
        let original = self
            .nested
            .lock()
            .map_err(|_| enzimos_platform::Error("backup source inventory lock poisoned".into()))?;
        let current = Self::sample(&self.sources, &datasets, &self.vendor)?;
        created_row(&current, &physical, &self.reviewed, &path, &row)?;
        require(
            stable(&current, &physical)? == *original,
            "backup source inventory has unowned changes; no adoption",
        )?;
        created.recheck()?;
        self.configuration.recheck()?;
        self.guard.recheck()?;
        self.vendor.recheck()?;
        require(
            persistent_mounts(storage_runtime::rows()?, &self.left_out) == self.mounts,
            "backup mount closure changed",
        )?;
        drop(original);
        self.recheck()
    }
    pub(crate) fn require_pair(
        &self,
        configuration: &dyn SourceScope,
        guard: &Guard,
    ) -> Result<()> {
        require(
            std::ptr::addr_eq(self.configuration, configuration) && std::ptr::eq(self.guard, guard),
            "review requires original source configuration and storage actors",
        )?;
        self.recheck()
    }
    /// Mounted folders and nested subvolumes that this backup does not contain
    /// and no list of data folders names.
    pub fn left_out(&self) -> &[String] {
        &self.left_out
    }
    pub(crate) fn shared_flatpak(&self) -> Result<bool> {
        shared_flatpak(&self.mounts)
    }
    pub(crate) fn guard(&self) -> &'g Guard {
        self.guard
    }
    pub(crate) fn sources(&self) -> &[Source<'g>] {
        &self.sources
    }
    pub(crate) fn evidence(&self) -> Result<Value> {
        self.recheck()?;
        Ok(
            json!({"configuration":self.configuration.evidence()?,"sources":self.sources.iter().map(Source::evidence).collect::<Result<Vec<_>>>()?,"nested":self.nested_value()?,"provider":self.vendor.evidence()?}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_shared_system_installation_is_a_known_bind() {
        let mounts = mountinfo::parse(concat!(
            "8 1 0:37 /enzimos-control /var/lib/enzimos-control rw - btrfs root rw\n",
            "9 1 0:37 /enzimos-control/flatpak-system /var/lib/flatpak rw - btrfs root rw\n",
        ))
        .unwrap();
        qualify_mounts(&mounts, &[], "").unwrap();
        assert!(qualify_mounts(&mounts[1..], &[], "").is_err());
        for case in 0..5 {
            let mut rows = mounts.clone();
            match case {
                0 => rows[1].minor += 1,
                1 => rows[1].root.push_str("-other"),
                2 => rows[1].target.push_str("/other"),
                3 => rows[1].filesystem = "ext4".into(),
                _ => rows.push(rows[1].clone()),
            }
            assert!(qualify_mounts(&rows, &[], "").is_err());
        }
    }

    #[test]
    fn an_unknown_data_folder_is_left_out_and_named() {
        let mounts = |target: &str| {
            mountinfo::parse(&format!(
                "8 1 0:37 /enzimos-later {target} rw - btrfs root rw\n9 8 0:42 / {target}/run/a rw - overlay overlay rw\n"
            ))
            .unwrap()
        };
        let rows = mounts("/var/lib/later");
        let left_out = outermost(qualify_mounts(&rows, &[], "").unwrap());
        assert_eq!(left_out, ["/var/lib/later"]);
        assert_eq!(persistent_mounts(rows.clone(), &left_out), rows[..1]);
        assert!(qualify_mounts(&mounts("/usr/lib"), &[], "").is_err());

        let all = crate::backup_source_layout::base();
        let nested = |path| unknown_nested(path, "enzimos-root", &all[0], &all);
        assert_eq!(
            nested("enzimos-root/var/lib/later").unwrap().as_deref(),
            Some("/var/lib/later")
        );
        assert_eq!(nested("enzimos-root/.snapshots").unwrap(), None);
        assert!(nested("enzimos-root/etc/later").is_err());
    }

    fn row(path: &str, id: u64) -> Value {
        json!({"path":path,"id":id,"uuid":format!("00000000-0000-4000-8000-{id:012}"),"parent_uuid":null})
    }
    fn rows(paths: &[(&str, u64)]) -> Value {
        Value::Object(
            paths
                .iter()
                .map(|(path, id)| ((*path).to_owned(), row(path, *id)))
                .collect(),
        )
    }
    fn physical() -> Vec<String> {
        vec!["enzimos-root".into(), "enzimos-home".into()]
    }

    #[test]
    fn a_container_started_meanwhile_leaves_the_mounts_unchanged() {
        let kept = |targets: &[&str]| {
            let rows = targets
                .iter()
                .zip(1..)
                .map(|(t, id)| format!("{id} 9 0:42 / {t} rw,relatime - overlay overlay rw\n"));
            persistent_mounts(mountinfo::parse(&rows.collect::<String>()).unwrap(), &[])
        };
        let before = kept(&["/", "/var/lib/docker"]);
        let container = "/var/lib/docker/rootfs/overlayfs/a1";
        assert_eq!(kept(&["/", "/var/lib/docker", container]), before);
        assert_ne!(kept(&["/", "/var/lib/docker", "/var/lib/other"]), before);
    }
    #[test]
    fn only_exact_snapper_snapshots_leave_the_stable_inventory() {
        for path in [
            "enzimos-root/.snapshots/1/snapshot",
            "enzimos-root/.snapshots/4711/snapshot",
        ] {
            assert!(snapper_snapshot(path, "enzimos-root"), "{path}");
        }
        for path in [
            "enzimos-root/.snapshots",
            "enzimos-root/.snapshots/01/snapshot",
            "enzimos-root/.snapshots/x/snapshot",
            "enzimos-root/.snapshots/1/snapshot/nested",
            "enzimos-root/.snapshots/1/other",
            "enzimos-root/var/lib/machines",
            "enzimos-home/.snapshots/1/snapshot",
            "enzimos-rooted/.snapshots/1/snapshot",
        ] {
            assert!(!snapper_snapshot(path, "enzimos-root"), "{path}");
        }
    }
    #[test]
    fn snapper_churn_keeps_the_inventory_but_a_new_data_subvolume_does_not() {
        let before = vec![
            rows(&[
                ("enzimos-root/.snapshots", 300),
                ("enzimos-root/.snapshots/7/snapshot", 301),
            ]),
            rows(&[("enzimos-home/.snapshots", 400)]),
        ];
        let churned = vec![
            rows(&[
                ("enzimos-root/.snapshots", 300),
                ("enzimos-root/.snapshots/8/snapshot", 302),
            ]),
            rows(&[
                ("enzimos-home/.snapshots", 400),
                ("enzimos-home/.snapshots/12/snapshot", 401),
            ]),
        ];
        assert_eq!(
            stable(&before, &physical()).unwrap(),
            stable(&churned, &physical()).unwrap()
        );
        let mut data = churned.clone();
        data[0]["enzimos-root/var/lib/machines"] = row("enzimos-root/var/lib/machines", 500);
        assert_ne!(
            stable(&before, &physical()).unwrap(),
            stable(&data, &physical()).unwrap()
        );
        let mut nested = churned;
        nested[0]["enzimos-root/.snapshots/8/snapshot/inner"] =
            row("enzimos-root/.snapshots/8/snapshot/inner", 501);
        assert_ne!(
            stable(&before, &physical()).unwrap(),
            stable(&nested, &physical()).unwrap()
        );
    }
    #[test]
    fn the_backup_snapshot_must_be_a_new_subvolume_listed_with_exactly_its_row() {
        let path = "enzimos-home/.snapshots/13/snapshot";
        let created = row(path, 402);
        let current = vec![
            rows(&[("enzimos-root/.snapshots", 300)]),
            rows(&[("enzimos-home/.snapshots", 400), (path, 402)]),
        ];
        let reused_number = vec![
            rows(&[("enzimos-root/.snapshots", 300)]),
            rows(&[("enzimos-home/.snapshots", 400), (path, 401)]),
        ];
        let reviewed = subvolume_uuids(&reused_number);
        created_row(&current, &physical(), &reviewed, path, &created).unwrap();
        let replay = subvolume_uuids(&current);
        assert!(created_row(&current, &physical(), &replay, path, &created).is_err());
        let mut other = created.clone();
        other["id"] = json!(403);
        assert!(created_row(&current, &physical(), &reviewed, path, &other).is_err());
        let missing = vec![
            current[0].clone(),
            rows(&[("enzimos-home/.snapshots", 400)]),
        ];
        assert!(created_row(&missing, &physical(), &reviewed, path, &created).is_err());
        let data = "enzimos-home/var/data";
        assert!(created_row(&current, &physical(), &reviewed, data, &row(data, 402)).is_err());
    }
}
