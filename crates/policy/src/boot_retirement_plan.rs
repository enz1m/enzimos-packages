// SPDX-License-Identifier: MIT
//! Closed boot retirement calculations. Data alone confers no filesystem authority.
use crate::{boot_entries, boot_options, catalog, identity};
use enzimos_platform::{Error, Result, json, require};
use serde_json::{Value, json as value};
use std::collections::BTreeSet;
use std::fmt::Write as _;
pub(crate) const MEMBERS: [&str; 6] = [
    "vmlinuz-linux",
    "vmlinuz-linux-lts",
    "initramfs-linux.img",
    "initramfs-linux-lts.img",
    "READY.json",
    "PUBLISHED.json",
];
pub(crate) fn entry_names(generation: &str) -> Result<([String; 2], [String; 2])> {
    identity::safe_id(generation)?;
    Ok((
        [
            format!("enzimos-{generation}-linux.conf"),
            format!("enzimos-{generation}-linux-lts.conf"),
        ],
        [
            format!("enzimOS {generation} linux"),
            format!("enzimOS {generation} linux-lts"),
        ],
    ))
}
pub(crate) fn without_bios(text: &str, generation: &str) -> Result<String> {
    let menu = boot_entries::menu(text)?;
    let (_, titles) = entry_names(generation)?;
    let chosen = &menu.entries[menu.selected - 1].title;
    require(
        !titles.contains(chosen),
        "BIOS default selects retirement candidate",
    )?;
    require(
        titles
            .iter()
            .all(|t| menu.entries.iter().filter(|e| &e.title == t).count() == 1),
        "both original BIOS entries required",
    )?;
    let kept = menu
        .entries
        .iter()
        .filter(|e| !titles.contains(&e.title))
        .collect::<Vec<_>>();
    let selected = kept
        .iter()
        .position(|e| &e.title == chosen)
        .ok_or_else(|| Error("retained BIOS default missing".into()))?
        + 1;
    let mut rewritten = String::new();
    let mut defaults = 0;
    for line in menu.header.split_inclusive('\n') {
        if line.starts_with("default_entry:") {
            defaults += 1;
            let _ = writeln!(rewritten, "default_entry: {selected}");
        } else {
            rewritten.push_str(line);
        }
    }
    require(defaults == 1, "one original BIOS default required")?;
    for e in kept {
        rewritten.push_str(&e.text);
    }
    let after = boot_entries::menu(&rewritten)?;
    require(
        &after.entries[after.selected - 1].title == chosen,
        "retirement changed selected BIOS title",
    )?;
    Ok(rewritten)
}
pub(crate) type RestorePoints = std::collections::BTreeMap<String, (String, String)>;
/// Ready restore points by the generation that boots them: their root UUID and
/// the UUID of the root they were snapshotted from.
///
/// # Errors
///
/// Fails when the birth registry cannot be read.
pub(crate) fn restore_points(guard: &crate::storage_runtime::Guard) -> Result<RestorePoints> {
    let filesystem = json::string(&guard.configuration["filesystem_uuid"])?.to_owned();
    let births = crate::control_registry::read(guard, "root-births", 80, |v, id| {
        crate::birth::validate(v, id, &filesystem)
    })?;
    let mut sources = std::collections::BTreeMap::new();
    for (id, birth) in births {
        if birth["phase"] == "ready"
            && birth["transaction"] == id.as_str()
            && id.starts_with("old-")
            && let (Some(root), Some(source)) = (
                birth["root"]["uuid"].as_str(),
                birth["source"]["uuid"].as_str(),
            )
            && birth["snapshot"]["object"]["parent_uuid"] == source
            && birth["root"]["parent_uuid"] == birth["snapshot"]["object"]["uuid"]
            && root != source
        {
            sources.insert(id, (root.to_owned(), source.to_owned()));
        }
    }
    Ok(sources)
}
pub(crate) struct RunningVersion<'a> {
    name: Option<&'a str>,
    root: &'a str,
}

impl<'a> RunningVersion<'a> {
    pub(crate) fn observe(options: &'a str, root: &'a str) -> Result<Self> {
        require(
            boot_options::subvolume_from_options(options)? == root,
            "actual boot options differ from the mounted root",
        )?;
        require(
            !options.split_whitespace().any(|word| {
                matches!(
                    word.split_once('=').map(|(key, _)| key),
                    Some(
                        "init"
                            | "rdinit"
                            | "enzimos.staged"
                            | "enzimos.run"
                            | "enzimos.recovery"
                            | "enzimos.handoff"
                    )
                )
            }),
            "a regular managed boot is required for retirement",
        )?;
        let mut names = options
            .split_whitespace()
            .filter_map(|word| word.strip_prefix("enzimos.generation="));
        let name = names.next();
        require(
            names.next().is_none(),
            "ambiguous actual running generation",
        )?;
        if let Some(name) = name {
            identity::safe_id(name)?;
        }
        Ok(Self { name, root })
    }

    pub(crate) fn matches(&self, name: &str, row: &Value) -> bool {
        self.name == Some(name) || row["material"]["root_identity"]["path"] == self.root
    }

    pub(crate) fn ordinal(&self, rows: &serde_json::Map<String, Value>) -> Option<u64> {
        rows.iter()
            .filter(|(name, row)| self.matches(name, row))
            .filter_map(|(_, row)| row["ordinal"].as_u64())
            .max()
            .or_else(|| self.name.is_none().then_some(0))
    }
}

pub(crate) fn newest_confirmed(rows: &serde_json::Map<String, Value>) -> Option<(&str, u64)> {
    rows.iter()
        .filter(|(_, row)| row["state"] == "ready" && !row["first_confirmation"].is_null())
        .filter_map(|(name, row)| Some((name.as_str(), row["ordinal"].as_u64()?)))
        .max_by_key(|(_, ordinal)| *ordinal)
}

pub(crate) fn protected_pair(generation: &str, confirmed: Option<(&str, u64)>) -> bool {
    confirmed.is_some_and(|(name, _)| {
        generation == name || generation.strip_prefix("old-") == Some(name)
    })
}

pub(crate) fn replaceable_rolling_generation(
    generation: &str,
    row: &Value,
    running_ordinal: Option<u64>,
    confirmed: Option<(&str, u64)>,
) -> bool {
    let update = generation.strip_prefix("old-").unwrap_or(generation);
    update.strip_prefix("api-").is_some_and(|request| {
        request.len() == 32 && request.bytes().all(|byte| byte.is_ascii_hexdigit())
    }) && row["state"] == "ready"
        && row["first_confirmation"].is_null()
        && !protected_pair(generation, confirmed)
        && row["ordinal"]
            .as_u64()
            .is_some_and(|ordinal| running_ordinal.is_some_and(|running| ordinal > running))
}

pub(crate) fn retention(
    data: &Value,
    generation: &str,
    boot: &str,
    running: &RunningVersion<'_>,
    selected: &BTreeSet<String>,
    pins: &Value,
    restore_points: &RestorePoints,
    live_retention: bool,
) -> Result<()> {
    identity::safe_id(generation)?;
    identity::uuid(boot)?;
    catalog::validate(data, data["filesystem_uuid"].as_str().unwrap_or(""))?;
    let rows = enzimos_platform::json::object(&data["generations"])?;
    let candidate = rows
        .get(generation)
        .ok_or_else(|| Error("publisher generation required".into()))?;
    require(
        candidate["state"] == "ready"
            && candidate["created_boot"] != boot
            && !running.matches(generation, candidate),
        "unfinished/current/this-boot generation protected",
    )?;
    let (entries, titles) = entry_names(generation)?;
    require(
        entries
            .iter()
            .chain(titles.iter())
            .all(|n| !selected.contains(n)),
        "loader default protects retirement candidate",
    )?;
    let pins = pins
        .as_object()
        .ok_or_else(|| Error("complete generation pin map required".into()))?;
    require(
        pins.len() <= crate::generation_pins::MAXIMUM,
        "generation pin bound",
    )?;
    for (id, pin) in pins {
        crate::generation_pins::validate(
            pin,
            id,
            enzimos_platform::json::string(&data["filesystem_uuid"])?,
        )?;
        require(
            pin["generation"] != generation,
            "generation pin protects retirement candidate",
        )?;
    }
    if live_retention {
        return Ok(());
    }
    let confirmed = newest_confirmed(rows);
    require(
        !protected_pair(generation, confirmed),
        "newest confirmed generation and its restore point are protected",
    )?;
    let ordinal = json::unsigned(&candidate["ordinal"])?;
    let running_ordinal = running.ordinal(rows);
    require(
        (rows.len() > crate::generation_retention::target()
            && replaceable_rolling_generation(generation, candidate, running_ordinal, confirmed))
            || rows
                .values()
                .filter(|r| {
                    r["state"] == "ready" && r["ordinal"].as_u64().is_some_and(|o| o > ordinal)
                })
                .count()
                >= 2,
        "two newer ready generations must remain",
    )?;
    confirmed_root_retained(rows, generation, restore_points)
}
// The last entry of a confirmed root may go only while two other confirmed
// roots remain, or while that root or a restore point of it stays bootable.
fn confirmed_root_retained(
    rows: &serde_json::Map<String, Value>,
    generation: &str,
    restore_points: &RestorePoints,
) -> Result<()> {
    let candidate = &rows[generation];
    let retained = rows
        .iter()
        .filter(|(id, r)| id.as_str() != generation && r["state"] == "ready")
        .map(|(_, r)| r)
        .collect::<Vec<_>>();
    let root = &candidate["material"]["root_identity"]["uuid"];
    let restored = rows.iter().any(|(id, r)| {
        id.as_str() != generation
            && r["state"] == "ready"
            && restore_points.get(id).is_some_and(|(point, source)| {
                r["material"]["root_identity"]["uuid"] == point.as_str() && *root == source.as_str()
            })
    });
    if !candidate["first_confirmation"].is_null()
        && !restored
        && !retained
            .iter()
            .any(|r| &r["material"]["root_identity"]["uuid"] == root)
    {
        let confirmed = retained
            .iter()
            .filter(|r| !r["first_confirmation"].is_null())
            .map(|r| enzimos_platform::json::string(&r["material"]["root_identity"]["uuid"]))
            .collect::<enzimos_platform::Result<BTreeSet<_>>>()?;
        require(
            confirmed.len() >= 2,
            "last bootable entry of confirmed root protected",
        )?;
    }
    Ok(())
}
pub(crate) fn tombstone(data: &Value, generation: &str, boot: &str) -> Result<Value> {
    identity::uuid(boot)?;
    catalog::validate(data, data["filesystem_uuid"].as_str().unwrap_or(""))?;
    let row = data["generations"]
        .get(generation)
        .ok_or_else(|| Error("original catalog generation absent".into()))?;
    require(
        row["state"] == "ready",
        "ready original catalog member required",
    )?;
    let mut after = data.clone();
    if after.get("retired").is_none() {
        after["retired"] = value!({});
    }
    require(
        after["retired"].get(generation).is_none(),
        "retirement name already consumed",
    )?;
    after["retired"][generation] = value!({"ordinal":row["ordinal"],"material_sha256":json::fingerprint(&row["material"])?,"retired_boot":boot});
    enzimos_platform::json::object_mut(&mut after["generations"])?.remove(generation);
    catalog::validate(
        &after,
        enzimos_platform::json::string(&data["filesystem_uuid"])?,
    )?;
    Ok(after)
}
/// Whether backend job `row` protects `generation` from boot retirement.
///
/// The generation a completed update job published, named in its result, is
/// history; the generation's own state (running, default, newest, pinned)
/// protects it instead. Any other mention protects it.
///
/// # Errors
///
/// Fails when `row` cannot be encoded.
pub fn backend_mentions(row: &Value, generation: &str) -> Result<bool> {
    if row["operation"] == "update-apply"
        && row["state"] == "completed"
        && row["result"]["generation"] == generation
    {
        let mut rest = row.clone();
        rest["result"]["generation"] = Value::Null;
        return mentions(&rest, generation);
    }
    mentions(row, generation)
}
/// Conservative token matching retains unknown or historical references for
/// explicit review. It cannot turn an unrecognized record into deletion permission.
///
/// # Errors
///
/// Fails when `v` cannot be encoded.
pub fn mentions(v: &Value, generation: &str) -> Result<bool> {
    identity::safe_id(generation)?;
    let text =
        String::from_utf8(json::canonical(v)?).map_err(|_| Error("reference encoding".into()))?;
    let identifier = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    Ok(text.match_indices(generation).any(|(i, _)| {
        (i == 0 || !identifier(text.as_bytes()[i - 1]))
            && (i + generation.len() == text.len()
                || !identifier(text.as_bytes()[i + generation.len()]))
    }))
}

/// Complete retained-loader cross references. The candidate's own exact two
/// entries are the only exemption; this calculation grants no deletion authority.
pub(crate) fn loader_references(
    texts: &std::collections::BTreeMap<String, String>,
    generation: &str,
    candidate_ukis: &BTreeSet<String>,
) -> Result<()> {
    let (uefi, bios) = entry_names(generation)?;
    let own = uefi.map(|name| format!("loader/entries/{name}"));
    require(
        own.iter().all(|name| texts.contains_key(name)),
        "both original candidate UEFI entries required",
    )?;
    for (name, text) in texts
        .iter()
        .filter(|(name, _)| name.starts_with("loader/entries/"))
    {
        if own.contains(name) {
            continue;
        }
        let fields = boot_entries::fields(text, false)?;
        require(
            !mentions(&value!(fields), generation)?
                && !fields
                    .get("uki")
                    .is_some_and(|u| candidate_ukis.contains(u)),
            "retained UEFI entry protects retirement candidate",
        )?;
    }
    let menu = boot_entries::menu(
        texts
            .get("limine/limine.conf")
            .ok_or_else(|| Error("original BIOS menu required".into()))?,
    )?;
    require(
        bios.iter()
            .all(|title| menu.entries.iter().filter(|e| &e.title == title).count() == 1),
        "both original candidate BIOS entries required",
    )?;
    for entry in &menu.entries {
        if bios.contains(&entry.title) {
            continue;
        }
        require(
            !mentions(
                &value!(boot_entries::fields(&entry.text, true)?),
                generation,
            )?,
            "retained BIOS entry protects retirement candidate",
        )?;
    }
    Ok(())
}
pub(crate) fn file_state(sha: &str) -> Result<String> {
    identity::sha(sha)?;
    json::fingerprint(&value!({"absent":false,"sha256":sha}))
}
/// Legacy immutable intent calculation from observed bytes, never a mutation actor.
/// Actual callers must retain their original files and complete reference actors.
#[expect(
    clippy::too_many_arguments,
    reason = "Each argument is one independently reviewed plan input."
)]
pub(crate) fn intent(
    data: &Value,
    generation: &str,
    boot: &str,
    boot_uuid: &str,
    text: &str,
    file_hashes: &std::collections::BTreeMap<String, String>,
    ukis: &std::collections::BTreeMap<String, String>,
    observation: &Value,
    protection: &Value,
) -> Result<(Value, Value)> {
    identity::safe_id(generation)?;
    identity::uuid(boot)?;
    crate::recovery_records::fat_uuid(boot_uuid)?;
    require(
        file_hashes.keys().cloned().collect::<BTreeSet<_>>()
            == MEMBERS
                .iter()
                .map(|v| (*v).into())
                .chain(["uefi-linux".into(), "uefi-linux-lts".into()])
                .collect(),
        "exact original retirement member hash set required",
    )?;
    require(ukis.len() <= 2, "candidate owner UKI bound")?;
    let absent = json::fingerprint(&value!({"absent":true}))?;
    let mut steps = Vec::new();
    for flavor in ["linux", "linux-lts"] {
        let id = format!("uefi-{flavor}");
        steps.push(value!({"id":id,"kind":"uefi-entry","before":file_state(&file_hashes[&id])?,"after":absent}));
    }
    let rewritten = without_bios(text, generation)?;
    steps.push(value!({"id":"bios","kind":"bios-menu","before":file_state(&json::sha256(text.as_bytes()))?,"after":file_state(&json::sha256(rewritten.as_bytes()))?}));
    for (path, sha) in ukis {
        let digest = path
            .strip_prefix("/enzimos/secure-boot/")
            .and_then(|s| s.strip_suffix(".efi"))
            .ok_or_else(|| Error("owned UKI retirement path required".into()))?;
        identity::sha(digest)?;
        steps.push(value!({"id":format!("uki-{digest}"),"kind":"boot-file","before":file_state(sha)?,"after":absent}));
    }
    for name in MEMBERS {
        steps.push(value!({"id":format!("file-{name}"),"kind":"boot-file","before":file_state(&file_hashes[name])?,"after":absent}));
    }
    steps.push(value!({"id":"directory","kind":"boot-directory","before":json::fingerprint(&value!({"absent":false,"members":[]}))?,"after":absent}));
    let after = tombstone(data, generation, boot)?;
    steps.push(value!({"id":"catalog","kind":"catalog","before":json::fingerprint(data)?,"after":json::fingerprint(&after)?}));
    let mut intent = value!({"schema":1,"id":format!("boot-{generation}"),"filesystem_uuid":data["filesystem_uuid"],"boot_uuid":boot_uuid,"created_boot":boot,"observation_sha256":json::fingerprint(observation)?,"protected_sha256":json::fingerprint(protection)?,"steps":steps});
    intent["intent_sha256"] = value!(json::fingerprint(&intent)?);
    crate::retirement_journal::intent(&intent)?;
    Ok((intent, after))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restore_point_keeps_the_previous_confirmed_root_bootable() {
        let row = |root: &str, confirmed: bool| {
            value!({"state":"ready","material":{"root_identity":{"uuid":root}},
                "first_confirmation": if confirmed { value!({"boot":"b"}) } else { Value::Null }})
        };
        // After an update: the previous confirmed version, the restore point
        // snapshotted from its root, and the new confirmed version.
        let rows = value!({
            "api-previous": row("root-previous", true),
            "old-api-new": row("root-restore", false),
            "api-new": row("root-new", true),
        });
        let rows = rows.as_object().unwrap();
        let none = RestorePoints::new();
        assert!(confirmed_root_retained(rows, "api-previous", &none).is_err());
        let linked = RestorePoints::from([(
            "old-api-new".to_owned(),
            ("root-restore".to_owned(), "root-previous".to_owned()),
        )]);
        assert!(confirmed_root_retained(rows, "api-previous", &linked).is_ok());
        // A link that names another root, or a restore point that is not
        // ready, protects nothing.
        let elsewhere = RestorePoints::from([(
            "old-api-new".to_owned(),
            ("root-restore".to_owned(), "root-other".to_owned()),
        )]);
        assert!(confirmed_root_retained(rows, "api-previous", &elsewhere).is_err());
        let mut preparing = rows.clone();
        preparing["old-api-new"]["state"] = value!("preparing");
        assert!(confirmed_root_retained(&preparing, "api-previous", &linked).is_err());
        // The new confirmed version stays protected while it is the only one.
        assert!(confirmed_root_retained(rows, "api-new", &linked).is_err());
    }

    #[test]
    fn a_completed_update_protects_its_generation_only_through_other_mentions() {
        let generation = "api-0123456789abcdef0123456789abcdef";
        let row = value!({"operation":"update-apply","state":"completed",
            "request_id":"0123456789abcdef0123456789abcdef",
            "plan":{"observation":{"source":"rolling"}},
            "result":{"generation":generation,"status":"prepared-not-rebooted"}});
        assert!(mentions(&row, generation).unwrap());
        assert!(!backend_mentions(&row, generation).unwrap());
        // The fallback published beside it is a different name.
        assert!(!backend_mentions(&row, &format!("old-{generation}")).unwrap());

        let mut elsewhere = row.clone();
        elsewhere["plan"]["observation"]["generation"] = value!(generation);
        assert!(backend_mentions(&elsewhere, generation).unwrap());
        for (key, other) in [("state", "uncertain"), ("operation", "recovery-prepare")] {
            let mut changed = row.clone();
            changed[key] = value!(other);
            assert!(backend_mentions(&changed, generation).unwrap(), "{key}");
        }
        let mut retire = row;
        retire["operation"] = value!("boot-retire");
        retire["plan"]["selection"] = value!({"generation":generation});
        assert!(backend_mentions(&retire, generation).unwrap());
    }
}
