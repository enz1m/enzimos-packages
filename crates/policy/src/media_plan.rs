// SPDX-License-Identifier: MIT
//! Native media creates a fresh sealed plan before a one-attempt restore workflow.
use crate::{
    birth, birth_runtime,
    boot_volume::Volume,
    catalog, control_record, filesystem, identity, media_origin, native_policy_files, operation,
    recovery_context::{self, Context},
    recovery_journal::{Journal, Kind},
    recovery_records as records, storage,
    storage_runtime::IndependentGuard,
};
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use serde_json::{Value, json as value};
use std::{
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
};
#[expect(
    clippy::too_many_arguments,
    reason = "Each argument is one independently reviewed plan input."
)]
pub(crate) fn document(
    id: &str,
    config: &Value,
    origin: &Value,
    boot: &str,
    source: &Value,
    generation: &str,
    record: &Value,
    lineage: &Value,
    inventory: &std::collections::BTreeMap<String, Value>,
) -> Result<Value> {
    records::job_id(id)?;
    identity::safe_id(generation)?;
    storage::validate(config)?;
    records::media_origin(origin)?;
    records::fat_uuid(boot)?;
    let filesystem = records::text(config, "filesystem_uuid")?;
    birth::validate(source, records::text(source, "transaction")?, filesystem)?;
    require(
        crate::recovery_lineage::matches(source, record) && record["generation"] == generation,
        "completed source birth and generation required",
    )?;
    for role in ["root", "history"] {
        let object = &source[role];
        let name = records::text(object, "path")?;
        require(
            inventory.get(name) == Some(object),
            "media source ownership changed",
        )?;
    }
    let snapshot = &source["snapshot"]["object"];
    require(
        inventory.get(records::text(snapshot, "path")?) == Some(snapshot),
        "media snapshot ownership changed",
    )?;
    let mut protected = serde_json::Map::new();
    for role in ["home", "authority", "control"] {
        let name = records::text(config, &format!("{role}_subvol"))?;
        protected.insert(
            role.into(),
            inventory
                .get(name)
                .ok_or_else(|| Error("protected media root missing".into()))?
                .clone(),
        );
    }
    let target = format!("enzimos-recovered-{id}");
    require(
        !inventory.contains_key(&target),
        "existing media destination cannot be adopted",
    )?;
    let mut plan = value!({"schema":2,"id":id,"created_boot":origin["boot_id"],"media_origin":origin,"filesystem_uuid":filesystem,
        "boot_uuid":boot,"storage":config,"protected":protected,"source_birth":source,"generation":generation,"target_name":target,"material":record["material"]});
    if !lineage.is_null() {
        plan["rolling_lineage"] = lineage.clone();
    }
    plan["plan_sha256"] = value!(json::fingerprint(&plan)?);
    records::plan(&plan)?;
    Ok(plan)
}
pub(crate) fn prepare_locked(
    config: &Value,
    birth_id: &str,
    generation: &str,
    expected_review: &str,
    lock: &files::Lock,
) -> Result<Value> {
    identity::safe_id(birth_id)?;
    identity::safe_id(generation)?;
    storage::validate(config)?;
    let origin = media_origin::current()?;
    if origin["schema"] == 1 {
        crate::recovery_bootstrap::quiet()?;
    }
    let top = files::directory(Path::new(IndependentGuard::TOP), Some(0))?;
    let control = files::directory(Path::new(operation::CONTROL), Some(0))?;
    require(
        filesystem::observe(top.as_fd())?["filesystem_uuid"] == config["filesystem_uuid"]
            && filesystem::observe(control.as_fd())?["filesystem_uuid"]
                == config["filesystem_uuid"]
            && control.metadata()?.uid() == 0
            && control.metadata()?.mode() & 0o7777 == 0o700,
        "media control and top storage binding refused",
    )?;
    let review = review(config, &control, top.as_fd())?;
    require(
        review.review_digest()? == expected_review,
        "recovery choices changed after reopening storage",
    )?;
    let (source, record, lineage) = review.selection(birth_id, generation)?;
    let volume = Volume::observe()?;
    let id = format!("media-{}", files::random_hex(12)?);
    let plan = document(
        &id,
        config,
        &origin,
        &volume.uuid,
        source,
        generation,
        record,
        &lineage,
        &review.inventory,
    )?;
    let context = Context::observe(&plan)?;
    require(
        native_policy_files::observe(Path::new("/usr/lib/enzimos-native"))?
            == native_policy_files::observe(&context.source_path.join("usr/lib/enzimos-native"))?,
        "snapshot native policy differs from installer media; use matching media",
    )?;
    require(
        recovery_context::private_records(
            &context.guard,
            "root-births",
            birth_runtime::MAX_RECORDS,
            |v, id| birth::validate(v, id, records::text(config, "filesystem_uuid")?),
        )?
        .get(birth_id)
            == Some(source),
        "media birth changed during planning",
    )?;
    crate::update_apply_pending::independent_entry(&plan)?;
    crate::signed_entry::enable::pending_entry()?;
    let mut jobs = Journal::open_independent(Kind::Jobs, true, &plan)?;
    require(
        jobs.records.len() < records::MAX_JOBS
            && jobs.records.values().all(|v| v["phase"] == "staged"),
        "unfinished recovery plan prevents a new media attempt",
    )?;
    for (kind, key, phase) in [
        (Kind::Runs, "phase", "complete"),
        (Kind::Workflows, "state", "complete"),
        (Kind::Activations, "phase", "adopted"),
        (Kind::Media, "phase", "complete"),
    ] {
        let journal = Journal::open_independent(kind, false, &plan)?;
        require(
            journal.records.values().all(|v| v[key] == phase),
            "unfinished recovery prevents a new media attempt",
        )?;
        journal.unchanged()?;
    }
    require(
        self::review(config, &control, top.as_fd())? == review,
        "media catalog or inventory changed during planning",
    )?;
    context.recheck()?;
    jobs.unchanged()?;
    volume.recheck()?;
    let job = value!({"plan":plan,"phase":"planned","stage_boot":null,"root":null,"history":null});
    jobs.save(&id, job, None, lock)?;
    Ok(plan)
}
pub(crate) fn execute_locked<F: FnMut(&str, &Value) -> Result<()>>(
    plan: &Value,
    lock: &files::Lock,
    observer: F,
) -> Result<Value> {
    records::plan(plan)?;
    require(
        plan["schema"] == 2 && media_origin::current()? == plan["media_origin"],
        "current direct native media plan required",
    )?;
    let id = records::text(plan, "id")?;
    let jobs = Journal::open_independent(Kind::Jobs, false, plan)?;
    require(
        jobs.records
            .get(id)
            .is_some_and(|j| j["phase"] == "planned" && j["plan"] == *plan),
        "exact unstarted media job required",
    )?;
    let mut media = Journal::open_independent(Kind::Media, true, plan)?;
    require(
        !media.records.contains_key(id) && media.records.values().all(|v| v["phase"] == "complete"),
        "media attempt already exists or is uncertain; no replay",
    )?;
    let context = Context::observe(plan)?;
    context.recheck()?;
    jobs.unchanged()?;
    media.unchanged()?;
    let running = value!({"schema":1,"id":id,"phase":"running","plan_sha256":plan["plan_sha256"],"media_origin":plan["media_origin"]});
    media.save(id, running.clone(), None, lock)?;
    let result = crate::recovery_workflow::execute_locked(
        id,
        records::text(plan, "plan_sha256")?,
        "linux",
        lock,
        observer,
    );
    let mut terminal = running.clone();
    terminal["phase"] = value!(if result.is_ok() { "executed" } else { "failed" });
    media.unchanged()?;
    media.save(id, terminal, Some(&running), lock)?;
    result
}
#[derive(PartialEq)]
pub(crate) struct Review {
    catalog: Value,
    births: crate::recovery_journal::Records,
    publications: crate::recovery_journal::Records,
    inventory: crate::recovery_journal::Records,
    current: Value,
}

impl Review {
    pub(crate) fn selection(
        &self,
        birth: &str,
        generation: &str,
    ) -> Result<(&Value, &Value, Value)> {
        let source = self
            .births
            .get(birth)
            .ok_or_else(|| Error("recovery birth missing".into()))?;
        let record = &self.catalog["generations"][generation];
        require(
            crate::recovery_lineage::matches(source, record),
            "recovery birth and generation differ",
        )?;
        let lineage = crate::recovery_lineage::prove(
            source,
            &self.current,
            &self.births,
            &self.catalog,
            &self.publications,
        )?;
        Ok((source, record, lineage))
    }

    pub(crate) fn review_digest(&self) -> Result<String> {
        json::fingerprint(&value!({"catalog":self.catalog,"births":self.births,
            "publications":self.publications,"inventory":self.inventory,"current":self.current}))
    }

    pub(crate) fn choices(&self) -> Result<Vec<Value>> {
        let mut result = Vec::new();
        for (birth, source) in &self.births {
            for (generation, record) in json::object(&self.catalog["generations"])? {
                if self.selection(birth, generation).is_ok() {
                    result.push(value!({"birth":birth,"generation":generation,
                        "kernels":record["material"]["kernels"],
                        "snapshot":source["snapshot"]["object"]["path"],
                        "ordinal":record["ordinal"]}));
                    require(result.len() <= 64, "snapshot list bound")?;
                }
            }
        }
        result.sort_by_key(|row| std::cmp::Reverse(row["ordinal"].as_u64()));
        Ok(result)
    }
}

pub(crate) fn review(
    config: &Value,
    control: &std::fs::File,
    top: std::os::fd::BorrowedFd<'_>,
) -> Result<Review> {
    storage::validate(config)?;
    let filesystem = records::text(config, "filesystem_uuid")?;
    require(
        filesystem::observe(top)?["filesystem_uuid"] == filesystem
            && filesystem::observe(control.as_fd())?["filesystem_uuid"] == filesystem
            && subvolume_control(config, control)?,
        "media control and top storage binding refused",
    )?;
    let mount = mount_identity::id(control.as_fd(), true)?;
    let catalog = match files::optional_directory_relative(
        control,
        Path::new("generation-registry"),
        Some(0),
    )? {
        Some(folder) => {
            require(
                folder.metadata()?.mode() & 0o7777 == 0o700
                    && mount_identity::id(folder.as_fd(), true)? == mount,
                "unsafe media generation registry",
            )?;
            match control_record::Retained::optional_open(
                &folder,
                Path::new("catalog.json"),
                catalog::MAX_CATALOG,
                mount,
            )? {
                Some(catalog) => catalog.value()?.clone(),
                None => {
                    require(
                        files::directory_names(&folder, 2)?
                            .iter()
                            .all(|name| name == "lock"),
                        "unknown or interrupted media generation registry write",
                    )?;
                    catalog::empty(filesystem)?
                }
            }
        }
        None => catalog::empty(filesystem)?,
    };
    crate::catalog::validate(&catalog, filesystem)?;
    let births = registry(
        control,
        "root-births",
        birth_runtime::MAX_RECORDS,
        |v, id| birth::validate(v, id, filesystem),
    )?;
    let publications = registry(control, "boot-publications", 128, |v, id| {
        crate::generation_publication::validate(v, id)?;
        require(
            v["filesystem_uuid"] == filesystem && v["phase"] == "complete",
            "incomplete or foreign media boot publication",
        )
    })?;
    let top_mount = mount_identity::id(top, false)?;
    let rows = crate::storage_runtime::rows()?;
    require(
        rows.iter()
            .filter(|row| row.target == IndependentGuard::TOP)
            .count()
            == 1
            && rows.iter().any(|row| {
                row.target == IndependentGuard::TOP
                    && row.filesystem == "btrfs"
                    && row.root == "/"
                    && row.id == top_mount
            }),
        "media top level is missing or shadowed",
    )?;
    let inventory = recovery_context::subvolumes(Path::new(IndependentGuard::TOP))?;
    let name = records::text(config, "root_subvol")?;
    let current = inventory
        .get(name)
        .ok_or_else(|| Error("media current root is missing".into()))?
        .clone();
    let observed = birth_runtime::observe(
        &Path::new(IndependentGuard::TOP).join(name),
        name,
        filesystem,
    )?;
    require(
        observed.1 == current && !observed.2,
        "media current root changed",
    )?;
    Ok(Review {
        catalog,
        births,
        publications,
        inventory,
        current,
    })
}

fn subvolume_control(config: &Value, control: &std::fs::File) -> Result<bool> {
    let name = records::text(config, "control_subvol")?;
    let row = crate::storage_runtime::rows()?
        .into_iter()
        .find(|row| row.target == operation::CONTROL);
    Ok(control.metadata()?.uid() == 0
        && control.metadata()?.mode() & 0o7777 == 0o700
        && row.is_some_and(|row| {
            row.root == format!("/{name}")
                && row.filesystem == "btrfs"
                && mount_identity::id(control.as_fd(), false).is_ok_and(|id| id == row.id)
        }))
}

fn registry(
    control: &std::fs::File,
    folder: &str,
    max: usize,
    mut validate: impl FnMut(&Value, &str) -> Result<()>,
) -> Result<crate::recovery_journal::Records> {
    let mut result = crate::recovery_journal::Records::new();
    let Some(directory) = files::optional_directory_relative(control, Path::new(folder), Some(0))?
    else {
        return Ok(result);
    };
    let mount = mount_identity::id(control.as_fd(), true)?;
    require(
        directory.metadata()?.mode() & 0o7777 == 0o700
            && mount_identity::id(directory.as_fd(), true)? == mount,
        "unsafe media registry",
    )?;
    for name in files::directory_names(&directory, max)? {
        let name = name
            .to_str()
            .ok_or_else(|| Error("media registry filename encoding".into()))?;
        let id = name
            .strip_suffix(".json")
            .ok_or_else(|| Error("unknown or interrupted media registry write".into()))?;
        identity::safe_id(id)?;
        let value = control_record::read(&directory, Path::new(name), catalog::MAX_CATALOG, mount)?;
        validate(&value, id)?;
        result.insert(id.to_owned(), value);
    }
    Ok(result)
}
