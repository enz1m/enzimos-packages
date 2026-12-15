// SPDX-License-Identifier: MIT
use crate::{operation, rolling_update::DESKTOP};
use enzimos_platform::{Error, Result, files, json, require, stream_copy};
use serde_json::{Value, json as value};
use std::{collections::BTreeMap, fs, os::unix::fs::MetadataExt, path::Path, time::Duration};

pub(crate) const SETTINGS: &str = "usr/lib/enzimos-desktop/bin/enzimos-settings";
const BRIDGE_SETTINGS: &str = "/usr/lib/enzimos-migration/enzimos-settings";
const ASSETS: &str = "/usr/share/enzimos/migration.json";
const MIRRORS: &str = "/usr/share/enzimos/migration-mirrorlist";
const MIRRORLIST: &str = "/etc/pacman.d/mirrorlist";
const CONFIG: &str = "/etc/pacman.conf";
const REPOS: &str = "/usr/share/enzimos/pacman-repositories.conf";
const LIMIT: usize = 2 * 1024 * 1024;
const LEGACY_SOURCE: &str = "/etc/enzimos/updates.json";
const KNOWN_REPOS: [&str; 5] = ["enzimos-os", "enzimos", "core", "extra", "multilib"];

pub(crate) fn enabled() -> Result<bool> {
    match fs::symlink_metadata(ASSETS) {
        Ok(_) => {
            files::read(Path::new(ASSETS), LIMIT, Some(0), true)?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    }
    Ok(observe(Path::new("/"), SETTINGS)? == value!({"link":BRIDGE_SETTINGS}))
}

fn assets() -> Result<Value> {
    let body = files::read(Path::new(ASSETS), LIMIT, Some(0), true)?;
    let assets = json::decode(&body, LIMIT)?;
    json::fields(&assets, "schema originals incoming settings")?;
    require(assets["schema"] == 1, "unsupported migration manifest")?;
    Ok(assets)
}

fn literal(path: &str) -> Result<&Path> {
    let path_value = Path::new(path);
    require(
        (path.starts_with("etc/") || path.starts_with("usr/"))
            && path.split('/').all(|p| !matches!(p, "" | "." | ".."))
            && path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_./+@ -".contains(&b)),
        "desktop migration path must be a literal Pacman overwrite",
    )?;
    Ok(path_value)
}

fn observe(root: &Path, path: &str) -> Result<Value> {
    let target = root.join(literal(path)?);
    let metadata = match fs::symlink_metadata(&target) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Value::Null),
        Err(error) => return Err(error.into()),
    };
    let parent = target
        .parent()
        .ok_or_else(|| Error("desktop file has no parent".into()))?;
    files::directory(parent, Some(0))?;
    require(
        metadata.uid() == 0 && metadata.gid() == 0 && metadata.nlink() == 1,
        &format!("Unexpected owner or link count for /{path}"),
    )?;
    if metadata.is_symlink() {
        return Ok(value!({"link":fs::read_link(&target)?.to_str()
            .ok_or_else(|| Error("desktop symlink target encoding".into()))?}));
    }
    let file = files::open_relative(
        &files::directory(parent, Some(0))?,
        Path::new(
            target
                .file_name()
                .ok_or_else(|| Error("desktop file has no name".into()))?,
        ),
    )?;
    let (bytes, sha256) = stream_copy::hash_borrowed(&file, 512 * 1024 * 1024, Some(0))?;
    require(
        files::identity(&file.metadata()?) == files::identity(&metadata),
        &format!("Desktop file changed during review: /{path}"),
    )?;
    Ok(value!({"mode":metadata.mode() & 0o7777,"bytes":bytes,"sha256":sha256}))
}

fn owners(pacman: &[u8]) -> Result<BTreeMap<&str, Vec<&str>>> {
    let mut result = BTreeMap::<_, Vec<_>>::new();
    for line in std::str::from_utf8(pacman)
        .map_err(|_| Error("Pacman owners encoding".into()))?
        .lines()
    {
        if let Some((name, path)) = line.split_once(" /")
            && !path.ends_with('/')
        {
            result.entry(path).or_default().push(name);
        }
    }
    Ok(result)
}

fn local_owners() -> Result<Vec<u8>> {
    operation::query(
        "/usr/bin/pacman",
        &["-Ql"],
        Duration::from_secs(30),
        32 * 1024 * 1024,
        &[0],
    )
}

fn original<'a>(assets: &'a Value, root: &Path) -> Result<&'a Value> {
    let originals = json::array(&assets["originals"])?;
    let mut matches = Vec::new();
    for original in originals {
        let (path, fingerprint) = json::object(&original["anchors"])?
            .iter()
            .next()
            .ok_or_else(|| Error("no original desktop identity".into()))?;
        require(
            json::object(&original["anchors"])?.len() == 1,
            "ambiguous desktop identity",
        )?;
        if observe(root, path)? == *fingerprint {
            matches.push(original);
        }
    }
    require(
        matches.len() == 1,
        "installed desktop does not match exactly one supported ISO",
    )?;
    Ok(matches[0])
}

pub(crate) fn activate() -> Result<Value> {
    let _lock = operation::lock()?;
    if crate::rolling_update::source()? != crate::rolling_update::Source::Tuf {
        return Ok(value!({"status":"already-active-or-rolling"}));
    }
    let assets = assets()?;
    let root = Path::new("/");
    let original = original(&assets, root)?;
    let observed = observe(root, SETTINGS)?;
    require(
        observed.is_object()
            && original["files"][SETTINGS] == observed
            && !owners(&local_owners()?)?.contains_key(SETTINGS)
            && observe(root, BRIDGE_SETTINGS.trim_start_matches('/'))? == assets["settings"],
        "Settings executable differs from the original or the reviewed bridge",
    )?;
    let settings = root.join(SETTINGS);
    let parent = settings
        .parent()
        .ok_or_else(|| Error("missing Settings directory".into()))?;
    let stage = tempfile::Builder::new()
        .prefix(".enzimos-migration-")
        .tempdir_in(parent)?;
    let link = stage.path().join("settings");
    std::os::unix::fs::symlink(BRIDGE_SETTINGS, &link)?;
    require(
        observe(root, SETTINGS)? == observed,
        "Settings executable changed during activation",
    )?;
    fs::rename(link, &settings)?;
    files::directory(parent, Some(0))?.sync_all()?;
    Ok(value!({"status":"active","iso":original["iso"]}))
}

pub(crate) fn plan(root: &Path, listing: &[u8], package: &Value) -> Result<Value> {
    let assets = assets()?;
    let desktop = &assets["incoming"];
    require(
        package["name"] == DESKTOP && package["sha256"] == desktop["sha256"],
        "signed rolling repository has a different desktop archive; refresh the migration bridge",
    )?;
    let owners = owners(listing)?;
    let original = original(&assets, root)?;
    let old = json::object(&original["files"])?;
    let new = json::object(&desktop["files"])?;
    let mut overwrite = Vec::new();
    let mut retire = BTreeMap::new();
    let mut preserve = BTreeMap::new();
    let paths = old
        .keys()
        .chain(new.keys())
        .collect::<std::collections::BTreeSet<_>>();
    for path in paths {
        let next = new.get(path);
        if let Some(owner) = owners.get(path.as_str()) {
            require(
                next.is_none(),
                &format!(
                    "Desktop migration conflicts with {} at /{path}",
                    owner.join(", ")
                ),
            )?;
            continue;
        }
        let actual = observe(root, path)?;
        if actual.is_null() {
            continue;
        }
        let original_match = old.get(path) == Some(&actual)
            || (path == SETTINGS && actual == value!({"link": BRIDGE_SETTINGS}));
        match (next, original_match) {
            (Some(_), true) => overwrite.push(path),
            (None, true) => {
                retire.insert(path, actual);
            }
            (Some(next), false) if next["backup"] == true && actual["mode"].is_u64() => {
                preserve.insert(path, actual);
            }
            (None, false) => {
                preserve.insert(path, actual);
            }
            _ => return Err(Error(format!("Unrecognized desktop file at /{path}"))),
        }
    }
    Ok(
        value!({"iso":original["iso"],"legacy_archive_sha256":original["sha256"],
        "manifest_sha256":json::fingerprint(&assets)?,"archive_sha256":desktop["sha256"],
        "overwrite":overwrite,"retire":retire,"preserve":preserve}),
    )
}

pub(crate) fn live_plan(package: &Value) -> Result<Value> {
    plan(Path::new("/"), &local_owners()?, package)
}

pub(crate) fn preserved_paths(review: &Value) -> Result<Vec<&str>> {
    let assets = assets()?;
    Ok(json::object(&review["preserve"])?
        .keys()
        .map(String::as_str)
        .filter(|path| assets["incoming"]["files"][path]["backup"] == true)
        .collect())
}

pub(crate) fn finish(root: &Path, listing: &[u8], review: &Value) -> Result<()> {
    let assets = assets()?;
    require(
        review["manifest_sha256"] == json::fingerprint(&assets)?,
        "desktop manifest changed",
    )?;
    let owners = owners(listing)?;
    for (path, packaged) in json::object(&assets["incoming"]["files"])? {
        require(
            owners
                .get(path.as_str())
                .is_some_and(|owners| owners.as_slice() == [DESKTOP]),
            &format!("Desktop ownership differs at /{path}"),
        )?;
        let mut expected = packaged.clone();
        json::object_mut(&mut expected)?.remove("backup");
        if let Some(preserved) = review["preserve"].get(path) {
            expected = preserved.clone();
        }
        require(
            observe(root, path)? == expected,
            &format!("Desktop contents differ at /{path}"),
        )?;
    }
    for (path, fingerprint) in json::object(&review["preserve"])? {
        require(
            observe(root, path)? == *fingerprint,
            &format!("Changed configuration was not preserved: /{path}"),
        )?;
    }
    for (path, fingerprint) in json::object(&review["retire"])? {
        require(
            !owners.contains_key(path.as_str()) && observe(root, path)? == *fingerprint,
            &format!("Obsolete desktop file changed after review: /{path}"),
        )?;
        fs::remove_file(root.join(literal(path)?))?;
    }
    Ok(())
}

pub(crate) struct Config {
    original: Vec<u8>,
    old_mirrors: Vec<u8>,
    repositories: Vec<u8>,
    mirrors: Vec<u8>,
    enrollment: Option<Vec<u8>>,
}

impl Config {
    pub(crate) fn observe(root: &Path) -> Result<Self> {
        let read = |name: &str| {
            files::read(
                &root.join(name.trim_start_matches('/')),
                LIMIT,
                Some(0),
                true,
            )
        };
        // The bridge is read from the running, package-owned policy, including when staging a new root.
        let mirrors = files::read(Path::new(MIRRORS), LIMIT, Some(0), true)?;
        for line in utf8(&mirrors)?.lines() {
            require(
                line.starts_with("Server = https://") && line.ends_with("/$repo/os/$arch"),
                "migration mirrorlist must contain HTTPS Arch mirrors",
            )?;
        }
        require(!mirrors.is_empty(), "empty migration mirrorlist")?;
        Ok(Self {
            original: read(CONFIG)?,
            old_mirrors: read(MIRRORLIST)?,
            repositories: read(REPOS)?,
            mirrors,
            enrollment: files::read_optional(
                &root.join(LEGACY_SOURCE.trim_start_matches('/')),
                LIMIT,
                Some(0),
                true,
            )?,
        })
    }

    pub(crate) fn binding(&self) -> Value {
        value!({"pacman":json::sha256(&self.original),"previous_mirrors":json::sha256(&self.old_mirrors),
            "mirrors":json::sha256(&self.mirrors),"repositories":json::sha256(&self.repositories),
            "tuf_enrollment":self.enrollment.as_deref().map(json::sha256)})
    }

    pub(crate) fn resolve(&self, dir: &Path) -> Result<Vec<u8>> {
        let mirror = dir.join("migration-mirrors");
        let config = dir.join("migration-pacman.conf");
        fs::write(&mirror, &self.mirrors)?;
        let input = self.effective()?.replace(
            MIRRORLIST,
            mirror
                .to_str()
                .ok_or_else(|| Error("migration config path encoding".into()))?,
        );
        fs::write(&config, input)?;
        let resolved = operation::query(
            "/usr/bin/pacman-conf",
            &[
                "--config",
                config
                    .to_str()
                    .ok_or_else(|| Error("migration config path encoding".into()))?,
            ],
            Duration::from_secs(15),
            LIMIT,
            &[0],
        )?;
        Ok(resolved)
    }

    fn effective(&self) -> Result<String> {
        let mut result = String::new();
        let mut add_repos = true;
        for line in utf8(&self.original)?.lines() {
            if line.trim() == format!("Include = {REPOS}") {
                continue;
            }
            if add_repos && line.trim() == "[core]" {
                result.push_str(&format!("Include = {REPOS}\n\n"));
                add_repos = false;
            }
            result.push_str(line);
            result.push('\n');
        }
        require(
            !add_repos,
            "installed Pacman configuration has no core section",
        )?;
        Ok(result)
    }

    pub(crate) fn validate_repositories(&self, repositories: &[String]) -> Result<()> {
        require(
            repositories == KNOWN_REPOS,
            "unexpected repository order during migration",
        )
    }

    pub(crate) fn install(&self, root: &Path) -> Result<()> {
        let saved_configs = [
            (CONFIG, Some(self.original.as_slice())),
            (MIRRORLIST, Some(self.old_mirrors.as_slice())),
            (LEGACY_SOURCE, self.enrollment.as_deref()),
        ];
        for (name, bytes) in saved_configs
            .into_iter()
            .filter_map(|(name, bytes)| bytes.map(|bytes| (name, bytes)))
        {
            let mut saved = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(root.join(format!("{}.pre-rolling", name.trim_start_matches('/'))))?;
            std::io::Write::write_all(&mut saved, bytes)?;
            saved.sync_all()?;
        }
        fs::write(root.join("etc/pacman.conf"), self.effective()?)?;
        fs::write(root.join("etc/pacman.d/mirrorlist"), &self.mirrors)?;
        fs::write(
            root.join("etc/enzimos/updates.json"),
            b"{\"schema\":1,\"source\":\"rolling\"}\n",
        )?;
        Ok(())
    }
}

pub(crate) fn utf8(bytes: &[u8]) -> Result<&str> {
    std::str::from_utf8(bytes).map_err(|_| Error("migration configuration encoding".into()))
}
