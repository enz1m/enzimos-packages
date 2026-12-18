// SPDX-License-Identifier: MIT
//! Original read-only backend protection for native retirement previews.
//! The calling job is identified independently of the records under review.
use crate::{control_record::Retained, identity, storage_runtime::Guard};
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use serde_json::{Value, json as value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
};
const FOLDER: &str = "backend-operations";
static OWN_UPDATE: std::sync::Mutex<Option<(&'static str, String)>> = std::sync::Mutex::new(None);
/// While alive, the started row of update job `request_id` does not refuse
/// boot or fallback Root retirement: that update is the caller running this
/// retention.
pub struct OwnUpdate(());
impl OwnUpdate {
    /// Exempt the started row of update job `request_id` until dropped.
    ///
    /// # Errors
    ///
    /// Fails for an invalid identifier or when another exemption is active.
    pub fn enter(request_id: &str) -> Result<Self> {
        Self::enter_operation("update-apply", request_id)
    }

    pub(crate) fn enter_adoption(request_id: &str) -> Result<Self> {
        Self::enter_operation("live-adopt", request_id)
    }

    pub(crate) fn enter_check(request_id: &str) -> Result<Self> {
        Self::enter_operation("live-update-check", request_id)
    }

    fn enter_operation(operation: &'static str, request_id: &str) -> Result<Self> {
        require(hex(request_id, 32), "update request identifier")?;
        let mut own = OWN_UPDATE
            .lock()
            .map_err(|_| Error("own update exemption state".into()))?;
        require(own.is_none(), "own update exemption already active")?;
        *own = Some((operation, request_id.to_owned()));
        Ok(Self(()))
    }
}
impl Drop for OwnUpdate {
    fn drop(&mut self) {
        if let Ok(mut own) = OWN_UPDATE.lock() {
            *own = None;
        }
    }
}
pub(crate) fn own_update(row: &Value) -> bool {
    matches!(row["state"].as_str(), Some("queued" | "running"))
        && OWN_UPDATE.lock().is_ok_and(|own| {
            own.as_ref().is_some_and(|(operation, id)| {
                row["operation"] == *operation && row["request_id"] == id.as_str()
            })
        })
}
const MAX: usize = 8192;
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
/// Check one backend ledger row the way retirement reads it: exact envelope,
/// known operation, sealed plan and a consistent phase and result.
///
/// # Errors
///
/// Fails for any row retirement would refuse to read.
pub fn validate(row: &Value, id: &str) -> Result<()> {
    json::fields(
        row,
        "schema request_id owner_uid operation state progress plan plan_sha256 result",
    )?;
    require(
        hex(id, 32)
            && row["request_id"] == id
            && row["schema"] == 3
            && row["owner_uid"]
                .as_u64()
                .is_some_and(|n| n < u64::from(u32::MAX))
            && row["operation"]
                .as_str()
                .is_some_and(|s| enzimos_platform::system_contract::OPERATIONS.contains(&s))
            && row["plan"].is_object(),
        "original backend reference envelope",
    )?;
    let mut canonical = json::canonical(&row["plan"])?;
    canonical.push(b'\n');
    require(
        row["plan_sha256"] == json::sha256(&canonical),
        "original backend reference plan seal",
    )?;
    let state = row["state"]
        .as_str()
        .ok_or_else(|| Error("backend reference state".into()))?;
    require(
        matches!(
            state,
            "planned" | "queued" | "running" | "completed" | "cancelled" | "uncertain"
        ),
        "unknown backend reference state",
    )?;
    require(
        row["progress"].as_str().is_some_and(|p| match state {
            "planned" | "queued" => p == state,
            "running" => matches!(p, "validating" | "capturing" | "transferring" | "finishing"),
            "completed" => p == "completed",
            _ => matches!(
                p,
                "planned" | "queued" | "validating" | "capturing" | "transferring" | "finishing"
            ),
        }) && if state == "completed" {
            row["result"].is_object()
        } else {
            row["result"].is_null()
        },
        "original backend reference phase/result",
    )
}
fn directory(parent: &File, mount: u64) -> Result<files::FileIdentity> {
    let m = parent.metadata()?;
    require(
        m.is_dir()
            && m.uid() == 0
            && m.gid() == 0
            && m.mode() & 0o7777 == 0o700
            && mount_identity::id(parent.as_fd(), true)? == mount,
        "original private backend reference directory",
    )?;
    Ok(files::identity(&m))
}
fn members(parent: &File) -> Result<BTreeSet<String>> {
    files::directory_names(parent, 129)?
        .into_iter()
        .map(|n| {
            n.into_string()
                .map_err(|_| Error("backend reference filename encoding".into()))
        })
        .collect()
}
/// Backend records that reference boot generations.
pub struct Observation<'g> {
    guard: &'g Guard,
    parent: Option<File>,
    epoch: Option<files::FileIdentity>,
    names: BTreeSet<String>,
    lock: Option<File>,
    lock_epoch: Option<files::FileIdentity>,
    records: BTreeMap<String, Retained>,
}
impl<'g> Observation<'g> {
    pub(crate) fn observe(guard: &'g Guard) -> Result<Self> {
        crate::operation::root_only()?;
        crate::namespaces::initial()?;
        guard.recheck()?;
        let parent =
            files::optional_directory_relative(guard.control(), Path::new(FOLDER), Some(0))?;
        let mut this = Self {
            guard,
            parent,
            epoch: None,
            names: BTreeSet::new(),
            lock: None,
            lock_epoch: None,
            records: BTreeMap::new(),
        };
        if let Some(parent) = &this.parent {
            this.epoch = Some(directory(parent, guard.control_mount_id())?);
            this.names = members(parent)?;
            require(
                this.names.contains("lock"),
                "original backend ledger lock missing",
            )?;
            let lock = files::open_relative(parent, Path::new("lock"))?;
            let m = lock.metadata()?;
            require(
                m.is_file()
                    && m.nlink() == 1
                    && m.uid() == 0
                    && m.gid() == 0
                    && m.mode() & 0o7777 == 0o600
                    && mount_identity::id(lock.as_fd(), true)? == guard.control_mount_id(),
                "original backend ledger lock protection",
            )?;
            this.lock_epoch = Some(files::identity(&m));
            this.lock = Some(lock);
            for name in this.names.iter().filter(|n| n.as_str() != "lock") {
                let id = name
                    .strip_suffix(".json")
                    .filter(|s| hex(s, 32))
                    .ok_or_else(|| {
                        Error("unknown/interrupted original backend reference member".into())
                    })?;
                let record =
                    Retained::open(parent, Path::new(name), MAX, guard.control_mount_id())?;
                validate(record.value()?, id)?;
                this.records.insert(id.into(), record);
            }
        }
        this.recheck()?;
        Ok(this)
    }
    pub(crate) fn recheck(&self) -> Result<()> {
        self.guard.recheck()?;
        let named =
            files::optional_directory_relative(self.guard.control(), Path::new(FOLDER), Some(0))?;
        match (&self.parent, named, self.epoch) {
            (None, None, None) => (),
            (Some(parent), Some(named), Some(epoch)) => {
                require(
                    directory(parent, self.guard.control_mount_id())? == epoch
                        && directory(&named, self.guard.control_mount_id())? == epoch
                        && members(parent)? == self.names
                        && members(&named)? == self.names,
                    "original backend reference directory/membership changed",
                )?;
                let lock = self
                    .lock
                    .as_ref()
                    .ok_or_else(|| Error("original ledger lock missing".into()))?;
                let named_lock = files::open_relative(&named, Path::new("lock"))?;
                require(
                    Some(files::identity(&lock.metadata()?)) == self.lock_epoch
                        && Some(files::identity(&named_lock.metadata()?)) == self.lock_epoch
                        && mount_identity::id(lock.as_fd(), true)? == self.guard.control_mount_id()
                        && mount_identity::id(named_lock.as_fd(), true)?
                            == self.guard.control_mount_id(),
                    "original backend ledger lock changed/covered",
                )?;
                for (id, record) in &self.records {
                    record.recheck()?;
                    validate(record.value()?, id)?;
                }
            }
            _ => {
                return Err(Error(
                    "original backend reference directory appeared/disappeared".into(),
                ));
            }
        }
        self.guard.recheck()
    }
    /// Require that no backend record mentions `generation`.
    ///
    /// # Errors
    ///
    /// Fails when a record mentions it or the records changed.
    pub fn require_unmentioned(&self, generation: &str) -> Result<()> {
        let conclusions = crate::recovery_conclusions::Observation::observe(self.guard)?;
        self.require_unmentioned_with_conclusions(generation, &conclusions)
    }
    pub(crate) fn require_unmentioned_with_conclusions(
        &self,
        generation: &str,
        conclusions: &crate::recovery_conclusions::Observation<'_>,
    ) -> Result<()> {
        conclusions.recheck()?;
        identity::safe_id(generation)?;
        self.recheck()?;
        for record in self.records.values() {
            let row = record.value()?;
            require(
                matches!(
                    row["state"].as_str(),
                    Some("planned" | "completed" | "cancelled")
                ) || own_update(row),
                "unfinished backend operation prevents boot retirement",
            )?;
            if row["state"] != "cancelled" {
                require(
                    !crate::boot_retirement_plan::backend_mentions(row, generation)?
                        || conclusions.historical_backend_record(row)?,
                    "original backend record protects generation",
                )?;
            }
        }
        conclusions.recheck()?;
        self.recheck()
    }
    pub(crate) fn evidence(&self) -> Result<Value> {
        self.recheck()?;
        let records = self
            .records
            .iter()
            .map(|(id, r)| Ok((id.clone(), r.value()?.clone())))
            .collect::<Result<BTreeMap<_, _>>>()?;
        Ok(
            value!({"directory":self.epoch,"lock":self.lock_epoch,"records":records,"retirement_authorized":false}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_entered_update_row_is_exempt_while_it_runs() {
        let id = "0123456789abcdef0123456789abcdef";
        let row = |operation: &str, state: &str, request: &str| value!({"operation":operation,"state":state,"request_id":request});
        assert!(!own_update(&row("update-apply", "running", id)));
        {
            let _own = OwnUpdate::enter(id).unwrap();
            assert!(OwnUpdate::enter(id).is_err());
            assert!(own_update(&row("update-apply", "running", id)));
            assert!(own_update(&row("update-apply", "queued", id)));
            assert!(!own_update(&row("update-apply", "uncertain", id)));
            assert!(!own_update(&row("backup-create", "running", id)));
            assert!(!own_update(&row(
                "update-apply",
                "running",
                "fedcba9876543210fedcba9876543210"
            )));
        }
        assert!(!own_update(&row("update-apply", "running", id)));
        {
            let _own = OwnUpdate::enter_adoption(id).unwrap();
            assert!(own_update(&row("live-adopt", "running", id)));
            assert!(!own_update(&row("live-adopt", "uncertain", id)));
            assert!(!own_update(&row("update-apply", "running", id)));
        }
        assert!(!own_update(&row("live-adopt", "running", id)));
        assert!(OwnUpdate::enter("not-a-request").is_err());
    }
}
