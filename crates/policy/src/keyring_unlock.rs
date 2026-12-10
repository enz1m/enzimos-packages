// SPDX-License-Identifier: MIT
//! Login keyring unlock for passwordless sign-in, protected by this machine's TPM.
//!
//! The record holds an oo7 login collection key. Firmware and account changes
//! can invalidate the TPM credential independently of the keyring password.
use crate::keyring_unlock_nv::{self as nv, Tpm};
use enzimos_platform::{Error, Result, accounts, files, require};
use openssl::symm::{Cipher, decrypt_aead, encrypt_aead};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

const STATE: &str = "/var/lib/enzimos-keyring-unlock";
const CONFIG: &str = "/etc/enzimos/keyring-unlock.conf";
const SHADOW: &str = "/etc/shadow";
const CREDS: &str = "/usr/bin/systemd-creds";
const TPM_CLASS: &str = "/sys/class/tpm/tpm0";
/// Size of the oo7 login credential: the collection key and its check against the collection salt.
pub const KEY_SIZE: usize = 48;
const RECORD_LIMIT: usize = 16 * 1024;
const SCHEMA: u64 = 3;
const AAD_LABEL: &[u8] = b"enzimos-keyring-unlock\0";

/// How the TPM protects the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Backend {
    /// Automatic unlock is unavailable on this machine.
    Off,
    /// A systemd credential bound to the host key, the TPM and PCR 7.
    Pcr7,
    /// A random key in an authorized TPM NV index, for TPMs without Unseal or PolicyPCR.
    NvIndex(PathBuf),
}

impl Backend {
    fn name(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Pcr7 => "tpm2-pcr7",
            Self::NvIndex(_) => "tpm2-nv",
        }
    }
}

/// Where the records live and how the machine is inspected.
#[derive(Clone, Debug)]
pub struct Environment {
    /// State directory holding credential, consent, and cleanup records.
    pub state: PathBuf,
    /// Shadow database with the accounts' password hashes.
    pub shadow: PathBuf,
    /// Owner required of the state tree and configuration.
    pub owner: u32,
    /// Protection used for new records.
    pub backend: Backend,
}

/// An account's identity as bound into its record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// UID of the account.
    pub uid: u32,
    /// Login name of the account.
    pub name: String,
    /// SHA-256 of the account's shadow password hash, in hexadecimal.
    pub verifier: String,
    /// Identity of the enrolled home directory.
    pub home: String,
}

/// Result of a seal request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sealed {
    /// A new record was written.
    Created,
    /// The existing record already holds this password.
    Current,
    /// The account turned automatic unlock off, or the machine cannot protect a record.
    Skipped,
}

impl Environment {
    /// The installed configuration.
    ///
    /// # Errors
    ///
    /// Fails when the configuration file is unsafe or malformed.
    pub fn system() -> Result<Self> {
        let mut environment = Self::cleanup();
        environment.backend =
            configured_backend(Path::new(CONFIG), Path::new(crate::secure_boot::EFI))?;
        Ok(environment)
    }

    /// Locate account state even if the configured backend cannot be loaded.
    pub fn cleanup() -> Self {
        Self {
            state: STATE.into(),
            shadow: SHADOW.into(),
            owner: 0,
            backend: Backend::Off,
        }
    }

    /// Serialize changes to TPM storage and its corresponding files.
    ///
    /// # Errors
    ///
    /// Fails if the state directory is unsafe or the lock cannot be acquired.
    pub fn transaction(&self) -> Result<files::Lock> {
        let directory = self.directory("sealed", 0o700)?;
        files::Lock::acquire(&directory.join(".lock"), self.owner)
    }

    /// Wait for a grant already in flight before applying opt-out.
    ///
    /// # Errors
    ///
    /// Fails if another operation exceeds the timeout or state storage is unsafe.
    pub fn wait_for_transaction(&self, timeout: std::time::Duration) -> Result<files::Lock> {
        let path = self.directory("sealed", 0o700)?.join(".lock");
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if let Some(lock) = files::Lock::try_acquire(&path, self.owner)? {
                return Ok(lock);
            }
            require(
                std::time::Instant::now() < deadline,
                "keyring operation in progress",
            )?;
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }

    fn sealed(&self, uid: u32) -> PathBuf {
        self.state.join("sealed").join(uid.to_string())
    }

    fn consent(&self, uid: u32) -> PathBuf {
        self.state.join("consent").join(uid.to_string())
    }

    fn preference(&self, uid: u32) -> PathBuf {
        self.state.join("status").join(uid.to_string())
    }

    /// Account `uid` with its current shadow verifier.
    ///
    /// # Errors
    ///
    /// Fails when the account is missing, is Root, or has no usable password.
    pub fn account(&self, uid: u32) -> Result<Account> {
        require(uid != 0, "account-unavailable")?;
        let user = accounts::lookup_uid(uid)?;
        let home = std::fs::symlink_metadata(&user.home)?;
        require(home.is_dir() && home.uid() == uid, "home-directory-unsafe")?;
        let generation = home
            .created()
            .ok()
            .and_then(|created| created.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |time| time.as_nanos());
        let name = user.name;
        let verifier = shadow_verifier(&self.shadow, &name, self.owner)?;
        Ok(Account {
            uid,
            name,
            verifier,
            home: format!("{}:{}:{generation}", user.home, home.ino()),
        })
    }

    fn has_consent(&self, account: &Account) -> bool {
        self.read_json(&self.consent(account.uid))
            .is_ok_and(|record| record.is_some_and(|record| bound_to(&record, account)))
    }

    /// Whether a record exists for `uid`.
    pub fn is_sealed(&self, uid: u32) -> bool {
        std::fs::symlink_metadata(self.sealed(uid)).is_ok()
    }

    /// Seal the authenticated oo7 collection key for `account`.
    ///
    /// # Errors
    ///
    /// Fails when the secret is out of bounds, or the TPM or state directory refuses the record.
    pub fn seal(
        &self,
        account: &Account,
        secret: &[u8],
        validate_account: impl FnOnce() -> Result<()>,
    ) -> Result<Sealed> {
        require(secret.len() == KEY_SIZE, "secret-bounds")?;
        if !self.has_consent(account) || self.backend == Backend::Off {
            self.forget(account.uid)?;
            return Ok(Sealed::Skipped);
        }
        if let Some(record) = self.record(account.uid)? {
            if bound_to(&record, account)
                && record["backend"] == self.backend.name()
                && let Ok(current) = self.open(&record, account)
                && current.as_slice() == secret
            {
                return Ok(Sealed::Current);
            }
            self.forget(account.uid)?;
        }
        let mut pending = None;
        let mut record = match &self.backend {
            Backend::Off => return Ok(Sealed::Skipped),
            Backend::Pcr7 => {
                let credential = creds_encrypt(account.uid, secret)?;
                json!({"credential": hex(&credential)})
            }
            Backend::NvIndex(device) => {
                let key = Zeroizing::new(random::<32>()?);
                let (nonce, ciphertext, tag) = seal_aead(&key, account, secret)?;
                let mut tpm = Tpm::open(device)?;
                let index = nv::reserve(&mut tpm)?;
                let record = json!({
                    "uid": account.uid,
                    "backend": "tpm2-nv",
                    "index": index.handle,
                    "device": device,
                    "auth": hex(index.auth.as_slice()),
                    "index_name": hex(&index.name),
                    "nonce": hex(&nonce),
                    "ciphertext": hex(&ciphertext),
                    "tag": hex(&tag),
                });
                pending = Some(self.queue_cleanup(account.uid, &record)?);
                nv::provision(&mut tpm, &index, &key)?;
                record
            }
        };
        record
            .as_object_mut()
            .expect("record object")
            .extend(identity(account));
        record["backend"] = json!(self.backend.name());
        if let Err(error) =
            validate_account().and_then(|()| self.write_record(account.uid, &record))
        {
            self.retry_cleanup()?;
            return Err(error);
        }
        if let Some(path) = pending {
            remove_file(&path)?;
        }
        self.update_status(account.uid, "sealed")?;
        Ok(Sealed::Created)
    }

    /// The sealed collection key for `account`, removing a record that no longer applies.
    ///
    /// # Errors
    ///
    /// Fails when there is no valid record or the TPM refuses to release its key.
    pub fn unseal(&self, account: &Account) -> Result<Zeroizing<Vec<u8>>> {
        if !self.has_consent(account) {
            self.revoke(account.uid)?;
            return Err(Error("consent-required".into()));
        }
        let record = self
            .record(account.uid)?
            .ok_or_else(|| Error("not-sealed".into()))?;
        if !bound_to(&record, account) {
            self.forget(account.uid)?;
            return Err(Error("record-invalidated".into()));
        }
        match self.open(&record, account) {
            Ok(secret) if secret.len() == KEY_SIZE => Ok(secret),
            Ok(_) => {
                self.forget(account.uid)?;
                Err(Error("credential-size".into()))
            }
            Err(error) => {
                self.forget(account.uid)?;
                Err(error)
            }
        }
    }

    /// Revoke release before attempting to reclaim the TPM index.
    ///
    /// # Errors
    ///
    /// Fails if state changes cannot be persisted.
    pub fn forget(&self, uid: u32) -> Result<()> {
        if let Ok(Some(record)) = self.record(uid) {
            if record["backend"] == "tpm2-nv" {
                self.queue_cleanup(uid, &record)?;
            }
        }
        remove_file(&self.sealed(uid))?;
        let consent = self
            .account(uid)
            .is_ok_and(|account| self.has_consent(&account));
        self.update_status(uid, if consent { "waiting" } else { "off" })?;
        self.retry_cleanup()
    }

    /// Serialize a collection password change with credential delivery.
    ///
    /// # Errors
    ///
    /// Fails if another transaction exceeds the timeout or retirement cannot
    /// be persisted.
    pub fn retire_for_rekey(&self, uid: u32, timeout: std::time::Duration) -> Result<()> {
        let _transaction = self.wait_for_transaction(timeout)?;
        self.forget(uid)
    }

    /// Set explicit consent for the current account generation.
    ///
    /// # Errors
    ///
    /// Fails if the account, backend or state directory cannot support the request.
    pub fn set_enabled(&self, account: &Account, enabled: bool) -> Result<()> {
        if enabled {
            if self
                .record(account.uid)?
                .is_some_and(|record| !bound_to(&record, account))
            {
                self.forget(account.uid)?;
            }
            self.write_consent(account)?;
        } else {
            self.revoke(account.uid)?;
        }
        Ok(())
    }

    fn write_consent(&self, account: &Account) -> Result<()> {
        let directory = self.directory("consent", 0o700)?;
        let bytes = serde_json::to_vec(&identity(account))?;
        self.write(&directory, account.uid, &bytes, 0o600)?;
        self.update_status(
            account.uid,
            if self.is_sealed(account.uid) {
                "sealed"
            } else {
                "waiting"
            },
        )
    }

    /// Revoke the preference and credential even when the account no longer exists.
    ///
    /// # Errors
    ///
    /// Fails if state changes cannot be persisted.
    pub fn revoke(&self, uid: u32) -> Result<()> {
        remove_file(&self.consent(uid))?;
        self.forget(uid)
    }

    /// Reconcile old records and outstanding TPM cleanup.
    ///
    /// # Errors
    ///
    /// Fails if the state directories cannot be accessed.
    pub fn prune(&self) -> Result<()> {
        for name in ["consent", "sealed"] {
            let directory = self.directory(name, 0o700)?;
            for entry in std::fs::read_dir(directory)?.take(65536) {
                let entry = entry?;
                let Some(uid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok())
                else {
                    continue;
                };
                let account = self.account(uid).ok();
                if !account
                    .as_ref()
                    .is_some_and(|account| self.has_consent(account))
                {
                    self.revoke(uid)?;
                } else if name == "sealed"
                    && !self.record(uid).is_ok_and(|record| {
                        record.is_none_or(|record| {
                            account
                                .as_ref()
                                .is_some_and(|account| bound_to(&record, account))
                        })
                    })
                {
                    self.forget(uid)?;
                }
            }
        }
        self.retry_cleanup()
    }

    fn update_status(&self, uid: u32, state: &str) -> Result<()> {
        if state == "off" {
            return remove_file(&self.preference(uid));
        }
        let directory = self.directory("status", 0o755)?;
        self.write(&directory, uid, state.as_bytes(), 0o644)
    }

    /// Public readiness and backend capability for Settings.
    #[must_use]
    pub fn status(&self, uid: u32) -> Value {
        let preference =
            files::read(&self.preference(uid), 16, Some(self.owner), true).unwrap_or_default();
        let supported = match &self.backend {
            Backend::Off => false,
            Backend::Pcr7 => pcr7_available().unwrap_or(false),
            Backend::NvIndex(device) => {
                device.exists() && Path::new(TPM_CLASS).join("tpm_version_major").is_file()
            }
        };
        json!({
            "backend": self.backend.name(),
            "supported": supported && Path::new("/usr/lib/enzimos-keyring/tpm-login-credential-v5").is_file(),
            "enabled": matches!(preference.as_slice(), b"waiting" | b"sealed"),
            "sealed": preference == b"sealed",
        })
    }

    fn open(&self, record: &Value, account: &Account) -> Result<Zeroizing<Vec<u8>>> {
        match record["backend"].as_str() {
            Some("tpm2-pcr7") => {
                require(self.backend == Backend::Pcr7, "backend-changed")?;
                creds_decrypt(account.uid, &unhex(field(record, "credential")?)?)
            }
            Some("tpm2-nv") => {
                let Backend::NvIndex(device) = &self.backend else {
                    return Err(Error("backend-changed".into()));
                };
                let index = stored_index(record)?;
                let mut tpm = Tpm::open(device)?;
                let key = nv::read(&mut tpm, &index)?;
                open_aead(
                    &key,
                    account,
                    &unhex(field(record, "nonce")?)?,
                    &unhex(field(record, "ciphertext")?)?,
                    &unhex(field(record, "tag")?)?,
                )
            }
            _ => Err(Error("record-backend".into())),
        }
    }

    fn queue_cleanup(&self, uid: u32, record: &Value) -> Result<PathBuf> {
        let directory = self.directory("cleanup", 0o700)?;
        let name = format!("{uid}-{}", files::random_hex(8)?);
        self.write(&directory, &name, &serde_json::to_vec(record)?, 0o600)?;
        Ok(directory.join(name))
    }

    fn retry_cleanup(&self) -> Result<()> {
        let directory = self.directory("cleanup", 0o700)?;
        for entry in std::fs::read_dir(directory)?.take(65536) {
            let path = entry?.path();
            let Some(record) = self.read_json(&path)? else {
                continue;
            };
            let uid = record["uid"]
                .as_u64()
                .and_then(|uid| u32::try_from(uid).ok());
            if uid.is_some_and(|uid| {
                self.record(uid).is_ok_and(|active| {
                    active.is_some_and(|active| {
                        active["backend"] == "tpm2-nv"
                            && active["index"] == record["index"]
                            && active["auth"] == record["auth"]
                    })
                })
            }) {
                remove_file(&path)?;
                continue;
            }
            let index = stored_index(&record)?;
            let device = record["device"]
                .as_str()
                .filter(|device| matches!(*device, "/dev/tpm0" | "/dev/tpmrm0"));
            let device = match &self.backend {
                Backend::NvIndex(device) => device.as_path(),
                _ => Path::new(device.unwrap_or("/dev/tpmrm0")),
            };
            if Tpm::open(device)
                .and_then(|mut tpm| nv::remove(&mut tpm, &index))
                .is_ok()
            {
                remove_file(&path)?;
            }
        }
        Ok(())
    }

    fn record(&self, uid: u32) -> Result<Option<Value>> {
        let record = self.read_json(&self.sealed(uid))?;
        require(
            record.as_ref().is_none_or(|record| record["uid"] == uid),
            "record-identity",
        )?;
        Ok(record)
    }

    fn read_json(&self, path: &Path) -> Result<Option<Value>> {
        let metadata = match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        require(
            metadata.permissions().mode() & 0o077 == 0,
            "record-permissions",
        )?;
        let body = Zeroizing::new(files::read(path, RECORD_LIMIT, Some(self.owner), true)?);
        Ok(Some(serde_json::from_slice(&body)?))
    }

    fn directory(&self, name: &str, mode: u32) -> Result<PathBuf> {
        for (path, mode) in [(self.state.clone(), 0o755), (self.state.join(name), mode)] {
            match std::fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    match std::fs::DirBuilder::new().mode(mode).create(&path) {
                        Ok(()) => {
                            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))?
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                Err(e) => return Err(e.into()),
                Ok(_) => {}
            }
            let meta = std::fs::symlink_metadata(&path)?;
            require(
                meta.is_dir() && meta.uid() == self.owner && meta.mode() & 0o022 == 0,
                "state-directory-unsafe",
            )?;
            if mode == 0o700 && path != self.state {
                require(meta.mode() & 0o077 == 0, "state-directory-unsafe")?;
            }
        }
        Ok(self.state.join(name))
    }

    fn write_record(&self, uid: u32, record: &Value) -> Result<()> {
        let directory = self.directory("sealed", 0o700)?;
        self.write(&directory, uid, &serde_json::to_vec(record)?, 0o600)
    }

    fn write(
        &self,
        directory: &Path,
        name: impl std::fmt::Display,
        bytes: &[u8],
        mode: u32,
    ) -> Result<()> {
        let temporary = directory.join(format!(".{name}.{}", files::random_hex(8)?));
        let result = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            std::fs::rename(&temporary, directory.join(name.to_string()))?;
            File::open(directory)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = remove_file(&temporary);
        }
        result
    }
}

fn remove_file(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                File::open(parent)?.sync_all()?;
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn identity(account: &Account) -> serde_json::Map<String, Value> {
    [
        ("schema".into(), json!(SCHEMA)),
        ("uid".into(), json!(account.uid)),
        ("name".into(), json!(account.name)),
        ("verifier".into(), json!(account.verifier)),
        ("home".into(), json!(account.home)),
    ]
    .into_iter()
    .collect()
}

/// The backend for this machine: an explicit configuration, else PCR 7 on UEFI machines.
///
/// # Errors
///
/// Fails when the configuration file is unsafe or names an unknown backend.
pub fn configured_backend(config: &Path, efivars: &Path) -> Result<Backend> {
    let body = match std::fs::symlink_metadata(config) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
        Ok(_) => Some(files::read(config, 4096, Some(0), true)?),
    };
    let mut backend = None;
    let mut device = PathBuf::from("/dev/tpmrm0");
    if let Some(body) = body {
        let text = String::from_utf8(body).map_err(|_| Error("config-encoding".into()))?;
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match line.split_once('=') {
                Some(("backend", value)) => backend = Some(value.trim().to_owned()),
                Some(("device", value)) if matches!(value.trim(), "/dev/tpmrm0" | "/dev/tpm0") => {
                    device = value.trim().into();
                }
                _ => return Err(Error("config-invalid".into())),
            }
        }
    }
    match backend.as_deref() {
        Some("off") => Ok(Backend::Off),
        Some("tpm2-pcr7") => Ok(Backend::Pcr7),
        Some("tpm2-nv") => Ok(Backend::NvIndex(device)),
        Some(_) => Err(Error("config-invalid".into())),
        None if efivars.is_dir() => Ok(Backend::Pcr7),
        None => Ok(Backend::Off),
    }
}

/// Whether this boot can seal a PCR 7 record: a TPM 2.0 and Secure Boot in user mode.
///
/// # Errors
///
/// Fails when the firmware variables cannot be read safely.
pub fn pcr7_available() -> Result<bool> {
    let firmware = crate::secure_boot::firmware()?;
    let version = std::fs::read_to_string(Path::new(TPM_CLASS).join("tpm_version_major"));
    Ok(firmware["enabled"] == true
        && firmware["setup_mode"] == false
        && version.is_ok_and(|v| v.trim() == "2")
        && Path::new(CREDS).is_file())
}

/// SHA-256 of `name`'s shadow hash, matching the fingerprint sign-in preference.
fn shadow_verifier(shadow: &Path, name: &str, owner: u32) -> Result<String> {
    let body = Zeroizing::new(files::read(shadow, 4 * 1024 * 1024, Some(owner), false)?);
    let text = std::str::from_utf8(&body).map_err(|_| Error("shadow-encoding".into()))?;
    let hash = text
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(user, _)| *user == name)
        .map(|(_, rest)| rest.split(':').next().unwrap_or(""))
        .ok_or_else(|| Error("account-unavailable".into()))?;
    require(
        !hash.is_empty() && !hash.starts_with(['!', '*']),
        "account-has-no-password",
    )?;
    Ok(hex(&Sha256::digest(hash.as_bytes())))
}

fn bound_to(record: &Value, account: &Account) -> bool {
    record["schema"] == SCHEMA
        && record["home"] == account.home.as_str()
        && record["uid"] == account.uid
        && record["name"] == account.name.as_str()
        && record["verifier"] == account.verifier.as_str()
}

fn credential_name(uid: u32) -> String {
    format!("enzimos-keyring-file-key-v2-{uid}")
}

fn creds(arguments: &[&str], input: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut child = Command::new(CREDS)
        .args(arguments)
        .env_clear()
        .env("PATH", "/usr/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| Error("credential-tool".into()))?;
    let written = stdin.write_all(input);
    drop(stdin);
    let mut output = Zeroizing::new(Vec::new());
    if let Some(mut stdout) = child.stdout.take() {
        stdout.by_ref().take(64 * 1024).read_to_end(&mut output)?;
    }
    let status = child.wait()?;
    require(
        written.is_ok() && status.success() && !output.is_empty(),
        "tpm-refused",
    )?;
    Ok(output)
}

fn creds_encrypt(uid: u32, secret: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    require(pcr7_available()?, "secure-boot-required")?;
    let name = format!("--name={}", credential_name(uid));
    creds(
        &[
            "encrypt",
            "--with-key=host+tpm2",
            "--tpm2-device=auto",
            "--tpm2-pcrs=7",
            &name,
            "-",
            "-",
        ],
        secret,
    )
}

fn creds_decrypt(uid: u32, credential: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let name = format!("--name={}", credential_name(uid));
    creds(
        &["decrypt", "--tpm2-device=auto", &name, "-", "-"],
        credential,
    )
}

fn associated(account: &Account) -> Vec<u8> {
    let mut data = AAD_LABEL.to_vec();
    data.extend_from_slice(&account.uid.to_le_bytes());
    data.extend_from_slice(account.name.as_bytes());
    data.push(0);
    data.extend_from_slice(account.verifier.as_bytes());
    data.push(0);
    data.extend_from_slice(account.home.as_bytes());
    data
}

type Aead = ([u8; 12], Vec<u8>, [u8; 16]);

fn seal_aead(key: &[u8; 32], account: &Account, secret: &[u8]) -> Result<Aead> {
    let nonce = random::<12>()?;
    let mut tag = [0u8; 16];
    let ciphertext = encrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(&nonce),
        &associated(account),
        secret,
        &mut tag,
    )
    .map_err(|_| Error("encryption-failed".into()))?;
    Ok((nonce, ciphertext, tag))
}

fn open_aead(
    key: &[u8],
    account: &Account,
    nonce: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    require(
        key.len() == 32 && nonce.len() == 12 && tag.len() == 16,
        "record-shape",
    )?;
    decrypt_aead(
        Cipher::aes_256_gcm(),
        key,
        Some(nonce),
        &associated(account),
        ciphertext,
        tag,
    )
    .map(Zeroizing::new)
    .map_err(|_| Error("record-authentication".into()))
}

fn stored_index(record: &Value) -> Result<nv::Index> {
    let handle = record["index"]
        .as_u64()
        .and_then(|h| u32::try_from(h).ok())
        .ok_or_else(|| Error("record-shape".into()))?;
    Ok(nv::Index {
        handle,
        auth: Zeroizing::new(unhex(field(record, "auth")?)?),
        name: unhex(field(record, "index_name")?)?,
    })
}

fn field<'a>(record: &'a Value, name: &str) -> Result<&'a str> {
    record[name]
        .as_str()
        .ok_or_else(|| Error("record-shape".into()))
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    openssl::rand::rand_bytes(&mut bytes).map_err(|_| Error("random-unavailable".into()))?;
    Ok(bytes)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    require(
        text.len().is_multiple_of(2) && text.len() <= 2 * RECORD_LIMIT,
        "record-shape",
    )?;
    (0..text.len())
        .step_by(2)
        .map(|i| {
            text.get(i..i + 2)
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .ok_or_else(|| Error("record-shape".into()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn environment(backend: Backend) -> (tempfile::TempDir, Environment, Account) {
        let base = std::env::var_os("ENZIMOS_TEST_TMPDIR")
            .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into());
        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(base)
            .expect("temporary directory");
        let owner = std::fs::metadata(root.path()).expect("metadata").uid();
        let shadow = root.path().join("shadow");
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&shadow)
            .and_then(|mut file| file.write_all(b"someone:$y$j9T$salt$hash:20000::::::\n"))
            .expect("shadow");
        let environment = Environment {
            state: root.path().join("state"),
            shadow,
            owner,
            backend,
        };
        let account = Account {
            uid: 4242,
            name: "someone".into(),
            verifier: shadow_verifier(&environment.shadow, "someone", owner).expect("verifier"),
            home: "fixture-home".into(),
        };
        (root, environment, account)
    }

    #[test]
    fn verifier_tracks_the_shadow_hash() {
        let (root, environment, account) = environment(Backend::Off);
        std::fs::write(
            root.path().join("shadow"),
            "someone:$y$j9T$salt$other:20001::::::\n",
        )
        .expect("shadow");
        let changed =
            shadow_verifier(&environment.shadow, "someone", environment.owner).expect("verifier");
        assert_ne!(changed, account.verifier);
        std::fs::write(root.path().join("shadow"), "someone:!$y$locked:1::::::\n").expect("shadow");
        assert!(shadow_verifier(&environment.shadow, "someone", environment.owner).is_err());
    }

    #[test]
    fn existing_fingerprint_opt_in_does_not_consent_to_keyring_unlock() {
        let (_root, environment, account) = environment(Backend::Pcr7);
        assert_eq!(
            environment
                .seal(&account, &[1; KEY_SIZE], || Ok(()))
                .expect("seal"),
            Sealed::Skipped
        );
        assert!(!environment.is_sealed(account.uid));
        assert_eq!(environment.status(account.uid)["enabled"], false);
        environment.set_enabled(&account, true).expect("enable");
        assert_eq!(environment.status(account.uid)["enabled"], true);
    }

    #[test]
    fn records_bind_to_the_account() {
        let (_root, environment, account) = environment(Backend::Off);
        let record = json!({
            "schema": SCHEMA, "uid": account.uid, "name": account.name,
            "verifier": account.verifier, "home": account.home, "backend": "tpm2-pcr7", "credential": "00",
        });
        environment
            .write_record(account.uid, &record)
            .expect("write");
        let mode = std::fs::metadata(environment.sealed(account.uid))
            .expect("record")
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let stored = environment
            .record(account.uid)
            .expect("read")
            .expect("record");
        assert!(bound_to(&stored, &account));
        let changed = Account {
            verifier: "0".repeat(64),
            ..account.clone()
        };
        assert!(!bound_to(&stored, &changed));
        // A changed password removes the record instead of trying it.
        assert!(environment.unseal(&changed).is_err());
        assert!(!environment.is_sealed(account.uid));
    }

    #[test]
    fn opt_out_waits_for_the_receiver_and_prevents_the_next_grant() {
        use std::{sync::mpsc, time::Duration};

        let (_root, environment, account) = environment(Backend::Off);
        environment.set_enabled(&account, true).expect("consent");
        let mut record = Value::Object(identity(&account));
        record["backend"] = json!("tpm2-pcr7");
        environment
            .write_record(account.uid, &record)
            .expect("seal");

        let sender = environment.transaction().expect("grant lock");
        let receiver = sender.as_file().try_clone().expect("transferred lease");
        drop(sender);

        let copy = environment.clone();
        let uid = account.uid;
        let (started, waiting) = mpsc::channel();
        let (finished, result) = mpsc::channel();
        let disable = std::thread::spawn(move || {
            started.send(()).expect("started");
            let _guard = copy
                .wait_for_transaction(Duration::from_secs(3))
                .expect("opt-out lock");
            finished.send(copy.revoke(uid)).expect("revoked");
        });

        waiting.recv().expect("opt-out started");
        assert!(result.recv_timeout(Duration::from_millis(100)).is_err());
        assert!(environment.is_sealed(uid));
        drop(receiver);
        result
            .recv_timeout(Duration::from_secs(3))
            .expect("opt-out finished")
            .expect("opt-out succeeded");
        disable.join().expect("worker");

        let _grant = environment.transaction().expect("next grant lock");
        assert!(!environment.has_consent(&account));
        assert!(!environment.is_sealed(uid));
        assert_eq!(
            environment.unseal(&account).unwrap_err().0,
            "consent-required"
        );
    }

    #[test]
    fn rekey_waits_for_a_different_accounts_transaction() {
        use std::{sync::mpsc, time::Duration};

        let (_root, environment, account) = environment(Backend::Off);
        let mut record = Value::Object(identity(&account));
        record["backend"] = json!("tpm2-pcr7");
        environment
            .write_record(account.uid, &record)
            .expect("other account seal");
        let rekey = Account {
            uid: account.uid + 1,
            ..account.clone()
        };
        environment
            .write_record(rekey.uid, &record)
            .expect("rekey seal");

        let held = environment
            .transaction()
            .expect("other account transaction");
        let copy = environment.clone();
        let (finished, result) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            finished
                .send(copy.retire_for_rekey(rekey.uid, Duration::from_secs(3)))
                .unwrap();
        });
        assert!(result.recv_timeout(Duration::from_millis(100)).is_err());
        assert!(environment.is_sealed(rekey.uid));
        drop(held);
        result
            .recv_timeout(Duration::from_secs(3))
            .unwrap()
            .unwrap();
        worker.join().unwrap();
        assert!(!environment.is_sealed(rekey.uid));
        assert!(environment.is_sealed(account.uid));
    }

    #[test]
    fn legacy_password_record_is_never_delivered() {
        let (_root, environment, account) = environment(Backend::Pcr7);
        environment.set_enabled(&account, true).expect("consent");
        let mut record = Value::Object(identity(&account));
        record["schema"] = json!(1);
        record["backend"] = json!("tpm2-pcr7");
        record["credential"] = json!("old-password-credential");
        environment
            .write_record(account.uid, &record)
            .expect("record");
        assert!(environment.unseal(&account).is_err());
        assert!(!environment.is_sealed(account.uid));
    }

    #[test]
    fn aead_rejects_another_account() {
        let (_root, _environment, account) = environment(Backend::Off);
        let key = [7u8; 32];
        let (nonce, ciphertext, tag) = seal_aead(&key, &account, b"secret").expect("seal");
        let opened = open_aead(&key, &account, &nonce, &ciphertext, &tag).expect("open");
        assert_eq!(opened.as_slice(), b"secret");
        let other = Account {
            uid: 4243,
            ..account.clone()
        };
        assert!(open_aead(&key, &other, &nonce, &ciphertext, &tag).is_err());
        assert!(open_aead(&[8u8; 32], &account, &nonce, &ciphertext, &tag).is_err());
    }

    #[test]
    fn configuration_selects_the_backend() {
        let root = tempfile::tempdir().expect("temporary directory");
        let missing = root.path().join("missing.conf");
        let efivars = root.path().join("efivars");
        assert_eq!(
            configured_backend(&missing, &efivars).expect("backend"),
            Backend::Off
        );
        std::fs::create_dir(&efivars).expect("efivars");
        assert_eq!(
            configured_backend(&missing, &efivars).expect("backend"),
            Backend::Pcr7
        );
    }

    #[test]
    fn rejects_out_of_bounds_secrets() {
        let (_root, environment, account) = environment(Backend::Pcr7);
        assert!(environment.seal(&account, b"", || Ok(())).is_err());
        assert!(
            environment
                .seal(&account, &[b'x'; KEY_SIZE + 1], || Ok(()))
                .is_err()
        );
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(
            unhex(&hex(&[0, 1, 0xab, 0xff])).expect("hex"),
            [0, 1, 0xab, 0xff]
        );
        assert!(unhex("0").is_err());
        assert!(unhex("zz").is_err());
    }

    /// Exercises the NV backend against swtpm when `ENZIMOS_TEST_SWTPM` names its socket.
    #[test]
    fn nv_backend_round_trip_with_simulator() {
        let Some(socket) = std::env::var_os("ENZIMOS_TEST_SWTPM") else {
            return;
        };
        let socket = Path::new(&socket);
        let (root, mut environment, account) = environment(Backend::Off);
        environment.backend = Backend::NvIndex(socket.to_path_buf());
        environment.set_enabled(&account, true).expect("consent");
        assert_eq!(
            environment
                .seal(&account, &[1; KEY_SIZE], || Ok(()))
                .expect("seal"),
            Sealed::Created
        );
        assert_eq!(
            environment
                .seal(&account, &[1; KEY_SIZE], || Ok(()))
                .expect("seal"),
            Sealed::Current
        );
        let opened = environment.unseal(&account).expect("unseal");
        assert_eq!(opened.as_slice(), &[1; KEY_SIZE]);
        let old = environment
            .record(account.uid)
            .expect("read")
            .expect("record");
        assert_eq!(
            environment
                .seal(&account, &[2; KEY_SIZE], || Ok(()))
                .expect("seal"),
            Sealed::Created
        );
        let old = stored_index(&old).expect("index");
        let mut tpm = Tpm::open(socket).expect("tpm");
        assert!(nv::read(&mut tpm, &old).is_err());
        assert!(nv::remove(&mut tpm, &old).is_err());
        let record = environment
            .record(account.uid)
            .expect("read")
            .expect("record");
        let other = Account {
            verifier: "1".repeat(64),
            ..account.clone()
        };
        let index = stored_index(&record).expect("index");
        let key = nv::read(&mut tpm, &index).expect("key");
        assert!(
            open_aead(
                &key,
                &other,
                &unhex(field(&record, "nonce").expect("nonce")).expect("nonce"),
                &unhex(field(&record, "ciphertext").expect("ct")).expect("ct"),
                &unhex(field(&record, "tag").expect("tag")).expect("tag"),
            )
            .is_err()
        );
        let wrong = nv::Index {
            auth: Zeroizing::new(vec![0u8; 32]),
            ..index
        };
        assert!(nv::read(&mut tpm, &wrong).is_err());
        // The simulator serves one connection at a time.
        drop(tpm);
        environment.backend = Backend::NvIndex(root.path().join("unavailable-tpm"));
        environment.set_enabled(&account, false).expect("disable");
        assert!(!environment.is_sealed(account.uid));
        assert_eq!(
            std::fs::read_dir(environment.state.join("cleanup"))
                .unwrap()
                .count(),
            1
        );
        environment.backend = Backend::NvIndex(socket.to_path_buf());
        environment.retry_cleanup().expect("reclaim index");
        assert_eq!(
            std::fs::read_dir(environment.state.join("cleanup"))
                .unwrap()
                .count(),
            0
        );
        let index = stored_index(&record).expect("index");
        let mut tpm = Tpm::open(socket).expect("tpm");
        assert!(nv::read(&mut tpm, &index).is_err());
        drop(root);
    }
}
