// SPDX-License-Identifier: MIT
//! Match immutable restore points and identify confirmed rolling successors.
use crate::{identity, recovery_journal::Records, recovery_records::text};
use enzimos_platform::{Result, json, require};
use serde_json::{Value, json as value};
use std::collections::BTreeSet;

pub(crate) fn same_root(a: &Value, b: &Value) -> bool {
    ["path", "id", "uuid"].iter().all(|key| a[*key] == b[*key])
}

/// Whether the generation belongs to this birth and preserves its package inventory.
pub fn matches(source: &Value, generation: &Value) -> bool {
    source["phase"] == "ready"
        && generation["state"] == "ready"
        && same_root(&source["root"], &generation["material"]["root_identity"])
        && source["inventory_sha256"] == generation["material"]["inventory_sha256"]
}

/// Read and validate the installed boot publication registry.
///
/// # Errors
/// Fails when a record or its storage guard cannot be verified.
pub fn publications(guard: &crate::storage_runtime::Guard) -> Result<Records> {
    crate::control_registry::read(guard, "boot-publications", 128, |record, id| {
        crate::generation_publication::validate(record, id)?;
        require(
            record["filesystem_uuid"] == guard.configuration["filesystem_uuid"],
            "foreign recovery boot publication",
        )
    })
}

/// Bind a restore point to the current root through confirmed rolling publications.
///
/// # Errors
/// Fails when the current root is neither the original source nor a confirmed descendant.
pub fn prove(
    source: &Value,
    current: &Value,
    births: &Records,
    catalog: &Value,
    publications: &Records,
) -> Result<Value> {
    if same_root(current, &source["source"]) {
        return Ok(Value::Null);
    }
    let generations = json::object(&catalog["generations"])?;
    let mut chain = Vec::new();
    let mut at = current;
    let mut visited = BTreeSet::new();
    while !same_root(at, &source["source"]) {
        require(
            visited.insert(text(at, "uuid")?) && chain.len() < 64,
            "recovery rolling lineage is cyclic or excessive",
        )?;
        let step = generations.iter().find_map(|(id, generation)| {
            let publication = publications.get(id)?;
            let birth = births.get(id)?;
            (generation["state"] == "ready"
                && generation["first_confirmation"].is_object()
                && generation["created_boot"] == birth["created_boot"]
                && generation["created_boot"] == publication["created_boot"]
                && publication["phase"] == "complete"
                && publication["rolling_trial"] == true
                && publication["material"] == generation["material"]
                && birth["phase"] == "ready"
                && same_root(at, &birth["root"])
                && same_root(at, &generation["material"]["root_identity"]))
            .then_some((id, birth))
        });
        let (id, birth) = step.ok_or_else(|| {
            enzimos_platform::Error(
                "current root has no confirmed lineage to the restore point".into(),
            )
        })?;
        chain.push(id);
        at = &birth["source"];
    }
    Ok(value!({"current_root":current,"trials":chain}))
}

pub(crate) fn validate(plan: &Value) -> Result<()> {
    let source = &plan["source_birth"]["source"];
    if let Some(lineage) = plan.get("rolling_lineage") {
        json::fields(lineage, "current_root trials")?;
        let root = &lineage["current_root"];
        let configured = text(&plan["storage"], "root_subvol")?;
        crate::birth::object(root, configured, root["parent_uuid"].as_str())?;
        let trials = json::array(&lineage["trials"])?;
        let mut seen = BTreeSet::new();
        require(
            configured != text(source, "path")?
                && !trials.is_empty()
                && trials.len() <= 64
                && trials.iter().all(|id| {
                    id.as_str()
                        .is_some_and(|id| identity::safe_id(id).is_ok() && seen.insert(id))
                }),
            "invalid recovery rolling lineage",
        )?;
    } else {
        require(
            source["path"] == plan["storage"]["root_subvol"],
            "recovery requires completed birth from configured source",
        )?;
    }
    Ok(())
}

pub(crate) fn current_root(plan: &Value) -> &Value {
    plan.get("rolling_lineage").map_or(
        &plan["source_birth"]["source"],
        |proof| &proof["current_root"],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_matches_the_retained_inventory_and_excludes_the_mutated_trial() {
        let base = value!({"path":"root","id":256,"uuid":"base","ownership":"not-established"});
        let old = value!({"path":"fallback","id":270,"uuid":"old"});
        let trial = value!({"path":"successor","id":271,"uuid":"new","parent_uuid":"snapshot"});
        let fallback =
            value!({"phase":"ready","root":old,"source":base,"inventory_sha256":"before"});
        let staged = value!({"phase":"ready","root":trial,"source":base,"inventory_sha256":"before","created_boot":"previous"});
        let retained =
            value!({"state":"ready","material":{"root_identity":old,"inventory_sha256":"before"}});
        let successor = value!({"state":"ready","created_boot":"previous","first_confirmation":{"boot_id":"current"},
            "material":{"root_identity":trial,"inventory_sha256":"after"}});
        let catalog = value!({"generations":{"old-job":retained,"job":successor}});
        let births = Records::from([("job".into(), staged.clone())]);
        let mut publications = Records::from([(
            "job".into(),
            value!({"phase":"complete",
            "rolling_trial":true,"created_boot":"previous","material":successor["material"]}),
        )]);

        assert!(matches(&fallback, &retained));
        assert!(!matches(&staged, &successor));
        assert_eq!(
            prove(&fallback, &trial, &births, &catalog, &publications).unwrap(),
            value!({"current_root":trial,"trials":["job"]})
        );
        publications.get_mut("job").unwrap()["phase"] = value!("registry");
        assert!(prove(&fallback, &trial, &births, &catalog, &publications).is_err());
    }
}
