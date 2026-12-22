// SPDX-License-Identifier: MIT
//! Each local account's choice to show its login appearance, and the public copies it permits.
//!
//! `private/accounts.json` is the only authority. An account without an entry is new and shares;
//! when the record itself is missing or unreadable, every present account becomes private.
use enzimos_platform::{Error, Result, files, json, require};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, HashMap},
    fs,
    io::{ErrorKind, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const DIRECTORY: &str = "/var/lib/enzimos-login-appearance";
const LOCK_WAIT: Duration = Duration::from_secs(5);
const RECORD_LIMIT: usize = 1024 * 1024;

static ARRIVALS: AtomicU64 = AtomicU64::new(0);
static LATEST: Latest = Mutex::new(BTreeMap::new());

// The newest arrival handled for each UID.
type Latest = Mutex<BTreeMap<u32, u64>>;

/// Position of a publication among all requests, taken when it arrives.
#[derive(Clone, Copy)]
pub struct Arrival(u64);
impl Arrival {
    /// The next position.
    #[must_use]
    pub fn now() -> Self {
        Self(ARRIVALS.fetch_add(1, Ordering::Relaxed) + 1)
    }
}

#[derive(Clone)]
struct Local {
    name: String,
    home: String,
}

struct Choice {
    account: Local,
    shared: bool,
}

type Choices = BTreeMap<u32, Choice>;

pub(crate) struct Store {
    root: PathBuf,
    passwd: PathBuf,
    owner: u32,
    latest: &'static Latest,
}

impl Store {
    pub(crate) fn system() -> Self {
        Self {
            root: DIRECTORY.into(),
            passwd: "/etc/passwd".into(),
            owner: 0,
            latest: &LATEST,
        }
    }

    fn private(&self) -> PathBuf {
        self.root.join("private")
    }

    fn record(&self) -> PathBuf {
        self.private().join("accounts.json")
    }

    fn picture(&self, uid: u32) -> PathBuf {
        self.root.join(format!("{uid}.json"))
    }

    fn locals(&self) -> Result<HashMap<u32, Local>> {
        let text = String::from_utf8(files::read(
            &self.passwd,
            4 * 1024 * 1024,
            Some(self.owner),
            false,
        )?)
        .map_err(|_| Error("account-field-encoding".into()))?;
        let mut locals = HashMap::new();
        for line in text.lines() {
            let fields: Vec<_> = line.split(':').collect();
            if let [name, _, uid, _, _, home, _] = fields[..]
                && let Ok(uid) = uid.parse()
            {
                locals.entry(uid).or_insert_with(|| Local {
                    name: name.into(),
                    home: home.into(),
                });
            }
        }
        // A list without Root is not a reliable statement that an account is gone.
        require(locals.contains_key(&0), "account-unavailable")?;
        Ok(locals)
    }

    fn load(&self) -> Result<Choices> {
        let body = json::decode(
            &files::read(&self.record(), RECORD_LIMIT, Some(self.owner), true)?,
            RECORD_LIMIT,
        )?;
        json::fields(&body, "schema accounts")?;
        require(body["schema"] == 1, "login-sharing-record-invalid")?;
        let mut choices = Choices::new();
        for (uid, entry) in body["accounts"]
            .as_object()
            .ok_or_else(|| Error("login-sharing-record-invalid".into()))?
        {
            json::fields(entry, "name home shared")?;
            let (Ok(uid), Some(name), Some(home), Some(shared)) = (
                uid.parse(),
                entry["name"].as_str(),
                entry["home"].as_str(),
                entry["shared"].as_bool(),
            ) else {
                return Err(Error("login-sharing-record-invalid".into()));
            };
            let account = Local {
                name: name.into(),
                home: home.into(),
            };
            choices.insert(uid, Choice { account, shared });
        }
        Ok(choices)
    }

    fn save(&self, choices: &Choices) -> Result<()> {
        let accounts: serde_json::Map<String, Value> = choices
            .iter()
            .map(|(uid, choice)| {
                (
                    uid.to_string(),
                    value!({"name":choice.account.name,"home":choice.account.home,
                        "shared":choice.shared}),
                )
            })
            .collect();
        files::atomic_bounded(
            &self.record(),
            &json::canonical(&value!({"schema":1,"accounts":accounts}))?,
            0o600,
            Some(self.owner),
            true,
            RECORD_LIMIT,
        )
    }

    fn lock(&self) -> Result<files::Lock> {
        files::ensure_directory(&self.root, 0o755, self.owner)?;
        files::ensure_directory(&self.private(), 0o700, self.owner)?;
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            if let Some(lock) = files::Lock::try_acquire(&self.private().join("lock"), self.owner)?
            {
                return Ok(lock);
            }
            require(Instant::now() < deadline, "service-busy")?;
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    // Read the choices, then drop those of removed accounts and every picture without a
    // current permission. The caller holds the lock.
    fn reconcile(&self) -> Result<(Choices, HashMap<u32, Local>)> {
        let locals = self.locals()?;
        let (mut choices, mut changed) = match self.load() {
            Ok(choices) => (choices, false),
            Err(error) => {
                eprintln!("login sharing record unavailable, sharing is off: {error}");
                let choices = locals
                    .iter()
                    .filter(|(uid, _)| **uid >= 1000)
                    .map(|(uid, account)| {
                        let account = account.clone();
                        (
                            *uid,
                            Choice {
                                account,
                                shared: false,
                            },
                        )
                    })
                    .collect();
                (choices, true)
            }
        };
        let mut renamed = Vec::new();
        choices.retain(|uid, choice| {
            let Some(local) = locals.get(uid) else {
                changed = true;
                return false;
            };
            let same_name = local.name == choice.account.name;
            let same_home = local.home == choice.account.home;
            changed |= !same_name || !same_home;
            if !same_name {
                renamed.push(*uid);
            }
            choice.account = local.clone();
            // A renamed account keeps its home; a new one with a reused UID does not.
            same_name || same_home
        });
        let saved = if changed { self.save(&choices) } else { Ok(()) };
        let permitted: Vec<_> = choices
            .iter()
            .filter(|(uid, choice)| choice.shared && !renamed.contains(uid))
            .map(|(uid, _)| self.picture(*uid))
            .collect();
        let mut removed = false;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            if !entry.file_type()?.is_dir() && !permitted.contains(&path) {
                remove(&path)?;
                removed = true;
            }
        }
        if removed {
            self.sync()?;
        }
        saved?;
        Ok((choices, locals))
    }

    fn sync(&self) -> Result<()> {
        Ok(fs::File::open(&self.root)?.sync_all()?)
    }

    fn discard_staged(&self, uid: Option<u32>) -> Result<()> {
        let prefix = uid.map_or_else(|| "staged-".into(), |uid| format!("staged-{uid}-"));
        for entry in fs::read_dir(self.private())? {
            let entry = entry?;
            if entry.file_name().to_string_lossy().starts_with(&prefix) {
                remove(&entry.path())?;
            }
        }
        Ok(())
    }

    pub(crate) fn clean(&self) -> Result<()> {
        let _lock = self.lock()?;
        let reconciled = self.reconcile().map(|_| ());
        self.discard_staged(None)?;
        reconciled
    }

    /// Whether the account shares now, and its name.
    pub(crate) fn status(&self, uid: u32) -> Result<(bool, String)> {
        let _lock = self.lock()?;
        let (choices, locals) = self.reconcile()?;
        let local = locals.get(&uid).ok_or_else(unavailable)?;
        Ok((
            choices.get(&uid).is_none_or(|choice| choice.shared),
            local.name.clone(),
        ))
    }

    pub(crate) fn set(&self, uid: u32, shared: bool) -> Result<()> {
        let _lock = self.lock()?;
        let saved = self.reconcile().and_then(|(mut choices, locals)| {
            let account = locals.get(&uid).ok_or_else(unavailable)?.clone();
            choices.insert(uid, Choice { account, shared });
            self.save(&choices)
        });
        if shared {
            return saved;
        }
        // Publications that arrived before this stay refused after a later opt-in.
        self.latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(uid, Arrival::now().0);
        remove(&self.picture(uid))?;
        self.discard_staged(Some(uid))?;
        self.sync()?;
        saved
    }

    // Write `body` out of public reach, so that only its rename needs the lock.
    pub(crate) fn stage(&self, uid: u32, arrival: Arrival, body: &[u8]) -> Result<Staged> {
        let staged = Staged(
            self.private()
                .join(format!("staged-{uid}-{}", files::random_hex(8)?)),
            uid,
            arrival,
        );
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staged.0)?;
        file.write_all(body)?;
        file.sync_all()?;
        Ok(staged)
    }

    pub(crate) fn publish(&self, staged: &Staged) -> Result<()> {
        let Staged(path, uid, arrival) = staged;
        let _lock = self.lock()?;
        let (mut choices, locals) = self.reconcile()?;
        let account = locals.get(uid).ok_or_else(unavailable)?.clone();
        if !choices.contains_key(uid) {
            let shared = true;
            choices.insert(*uid, Choice { account, shared });
            self.save(&choices)?;
        }
        require(choices[uid].shared, "login-appearance-private")?;
        let mut latest = self.latest.lock().unwrap_or_else(PoisonError::into_inner);
        require(
            latest.get(uid).is_none_or(|latest| *latest < arrival.0),
            "login-appearance-superseded",
        )?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
        fs::rename(path, self.picture(*uid))?;
        latest.insert(*uid, arrival.0);
        self.sync()
    }
}

pub(crate) struct Staged(PathBuf, u32, Arrival);
impl Drop for Staged {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn unavailable() -> Error {
    Error("account-unavailable".into())
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != ErrorKind::NotFound => Err(error.into()),
        _ => Ok(()),
    }
}

/// Validate a sharing request.
///
/// # Errors
/// Refuses anything but `status`, `on` or `off`.
pub fn request(body: &Value) -> Result<()> {
    json::fields(body, "schema action")?;
    require(
        body["schema"] == 1 && matches!(body["action"].as_str(), Some("status" | "on" | "off")),
        "login-appearance-invalid",
    )
}

/// Answer a validated sharing request for the authenticated caller.
///
/// # Errors
/// Fails when the account is not local or the record cannot be stored.
pub fn respond(uid: u32, body: &Value) -> Result<Value> {
    crate::operation::root_only()?;
    require((1000..i32::MAX as u32).contains(&uid), "not-authorized")?;
    let store = Store::system();
    let shared = match body["action"].as_str() {
        Some("on") => store.set(uid, true).map(|()| true)?,
        Some("off") => store.set(uid, false).map(|()| false)?,
        _ => store.status(uid)?.0,
    };
    Ok(value!({"schema":1,"shared":shared}))
}

/// Delete what removed accounts and interrupted requests left behind.
///
/// # Errors
/// Fails when the local accounts or the store cannot be read or updated.
pub fn clean() -> Result<()> {
    crate::operation::root_only()?;
    Store::system().clean()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(
                std::env::var_os("ENZIMOS_TEST_TMPDIR")
                    .map_or_else(std::env::temp_dir, PathBuf::from),
            )
            .unwrap();
        let store = Store {
            root: temp.path().join("store"),
            passwd: temp.path().join("passwd"),
            owner: enzimos_platform::process_identity::effective_uid(),
            latest: Box::leak(Box::default()),
        };
        fs::create_dir_all(store.private()).unwrap();
        fs::set_permissions(&store.root, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(store.private(), fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(store.record(), br#"{"accounts":{},"schema":1}"#).unwrap();
        accounts(
            &store,
            "ada:x:1000:1000::/home/ada:/bin/sh\nbea:x:1001:1001::/home/bea:/bin/sh",
        );
        (temp, store)
    }

    fn accounts(store: &Store, lines: &str) {
        fs::write(
            &store.passwd,
            format!("root:x:0:0::/root:/bin/sh\n{lines}\n"),
        )
        .unwrap();
    }

    fn publish(store: &Store, uid: u32, arrival: Arrival) -> Result<()> {
        store.publish(&store.stage(uid, arrival, b"{}")?)
    }

    #[test]
    fn off_deletes_the_picture_and_wins_over_publications_that_arrived_earlier() {
        let (_temp, store) = store();
        publish(&store, 1000, Arrival::now()).unwrap();
        let late = store.stage(1000, Arrival::now(), b"{}").unwrap();
        let slow = Arrival::now();
        store.set(1000, false).unwrap();
        store.set(1000, false).unwrap();
        assert!(!store.picture(1000).exists() && !late.0.exists());
        let refused = publish(&store, 1000, Arrival::now()).unwrap_err();
        assert_eq!(refused.0, "login-appearance-private");

        store.set(1000, true).unwrap();
        let refused = publish(&store, 1000, slow).unwrap_err();
        assert_eq!(refused.0, "login-appearance-superseded");
        assert!(!store.picture(1000).exists());
        publish(&store, 1000, Arrival::now()).unwrap();
        assert!(store.picture(1000).exists());
    }

    #[test]
    fn a_lost_or_damaged_record_makes_every_present_account_private() {
        for damage in [None, Some(&b""[..]), Some(br#"{"schema":1}"#)] {
            let (_temp, store) = store();
            publish(&store, 1000, Arrival::now()).unwrap();
            match damage {
                Some(bytes) => fs::write(store.record(), bytes).unwrap(),
                None => fs::remove_file(store.record()).unwrap(),
            }
            store.clean().unwrap();
            assert!(!store.picture(1000).exists());
            assert!(!store.status(1000).unwrap().0 && !store.status(1001).unwrap().0);
            accounts(
                &store,
                "ada:x:1000:1000::/home/ada:/bin/sh\ncid:x:1002:1002::/home/cid:/bin/sh",
            );
            assert!(store.status(1002).unwrap().0);
        }
    }

    #[test]
    fn removal_clears_the_account_and_a_reused_uid_starts_clean() {
        let (_temp, store) = store();
        publish(&store, 1000, Arrival::now()).unwrap();
        store.set(1001, false).unwrap();
        accounts(&store, "");
        store.clean().unwrap();
        assert!(!store.picture(1000).exists());
        assert!(store.load().unwrap().is_empty());

        accounts(&store, "bea:x:1001:1001::/home/bea:/bin/sh");
        store.set(1001, false).unwrap();
        accounts(&store, "bee:x:1001:1001::/home/bea:/bin/sh");
        assert!(!store.status(1001).unwrap().0);
        accounts(&store, "dan:x:1001:1001::/home/dan:/bin/sh");
        assert!(store.status(1001).unwrap().0);
    }
}
