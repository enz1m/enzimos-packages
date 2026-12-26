// SPDX-License-Identifier: MIT
//! Reviewed original remote copy inputs through actual kernel closure and receipt.
use enzimos_platform::{Error, Result, files, json, require};
use enzimos_policy::{
    backup_configuration::Configuration,
    backup_destination::Destination,
    backup_remote_completion::Replication,
    backup_remote_copy_context::{Context, Direction},
    storage_runtime::Guard,
};
use serde_json::{Value, json as value};
fn selection<'a>(role: &str, selected: &'a Value) -> Result<(Direction, &'a str, Option<&'a str>)> {
    let direction = match role {
        "remote-replicate" => Direction::Replicate,
        "remote-retrieve" => Direction::Retrieve,
        _ => return Err(Error("closed remote copy role required".into())),
    };
    json::fields(
        selected,
        if direction == Direction::Replicate {
            "snapshot"
        } else {
            "id snapshot"
        },
    )?;
    let snapshot = selected["snapshot"].as_str().unwrap_or("");
    enzimos_policy::identity::sha(snapshot)?;
    let receipt = if direction == Direction::Retrieve {
        let id = selected["id"].as_str().unwrap_or("");
        enzimos_policy::identity::safe_id(id)?;
        Some(id)
    } else {
        None
    };
    Ok((direction, snapshot, receipt))
}
fn measurement(original: &Value, role: &str, selected: &Value) -> Result<Value> {
    let mut stable = original.clone();
    // This field is a fresh internal worker nonce. Public selection, receipt ID,
    // original descriptor epochs, pins and vendor images remain bound.
    stable
        .as_object_mut()
        .ok_or_else(|| Error("original remote context required".into()))?
        .remove("id");
    // The review and the job may each attach the backup drive with their own
    // temporary mount: bind the drive's filesystem, repository and header, not
    // one mount epoch. The job's worker handoff compares the full context.
    enzimos_policy::backup_destination::stable_remote_copy_context(&mut stable)?;
    Ok(value!({"schema":1,"operation":role,"selection":selected,
        "boot_id":original["remote"]["boot_id"],"context_sha256":json::fingerprint(&stable)?,
        "remote_authenticated":false,"copy_complete":false,"worker_closed":false,"receipt_complete":false}))
}
fn measure(
    context: &Context<'_, '_>,
    role: &str,
    selected: &Value,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    let idle = enzimos_policy::transition_idle::Snapshot::online()?;
    require(
        idle.guard.backup_root_binding()? == context.evidence(authorize)?["source"],
        "remote review transition source changed",
    )?;
    let result = measurement(context.evidence(authorize)?, role, selected)?;
    context.recheck(authorize)?;
    Ok(result)
}
pub(crate) fn observe(guard: &Guard, role: &str, selected: &Value) -> Result<Value> {
    enzimos_policy::operation::root_only()?;
    enzimos_policy::namespaces::initial()?;
    let (direction, snapshot, receipt) = selection(role, selected)?;
    let lock = enzimos_policy::operation::lock()?;
    // Borrowed when mounted, otherwise one reviewed temporary owned mount.
    let attached = || -> Result<()> {
        guard.recheck()?;
        lock.recheck()
    };
    enzimos_policy::backup_destination_attach::with_destination(guard, &lock, &attached, || {
        let configuration = Configuration::open()?;
        let destination = Destination::open(&configuration, guard)?;
        let context = Context::observe(
            guard,
            &lock,
            &destination,
            direction,
            snapshot,
            &"0".repeat(32),
            receipt,
            &mut || Ok(()),
        )?;
        measure(&context, role, selected, &mut || Ok(()))
    })
}
pub(crate) fn run(
    guard: &Guard,
    role: &str,
    selected: &Value,
    expected: &Value,
    authorize: &dyn Fn() -> Result<()>,
    progress: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<Value> {
    enzimos_policy::operation::root_only()?;
    enzimos_policy::namespaces::initial()?;
    selection(role, selected)?;
    authorize()?;
    let lock = enzimos_policy::operation::lock()?;
    // A standalone copy or retrieval attaches the backup drive itself, as the
    // copy after a backup does: borrowed when mounted, otherwise one owned
    // temporary mount closed when the copy ends.
    let attached = || -> Result<()> {
        authorize()?;
        guard.recheck()?;
        lock.recheck()
    };
    let result = enzimos_policy::backup_destination_attach::with_destination(
        guard,
        &lock,
        &attached,
        || {
            copy_locked(
                guard,
                &lock,
                role,
                selected,
                Some(expected),
                authorize,
                progress,
            )
        },
    )?;
    if role == "remote-replicate"
        && let Some(snapshot) = selected["snapshot"].as_str()
    {
        let _ = enzimos_policy::backup_run_status::record_manual_copy(snapshot);
    }
    Ok(result)
}
/// Copy the snapshot a local backup just created to the NAS share, with the
/// configured destination attached, and record the outcome as backup status.
/// A failed copy is reported, never returned: the local backup stands.
pub(crate) fn copy_after_backup(
    guard: &Guard,
    lock: &files::Lock,
    snapshot: &str,
    authorize: &dyn Fn() -> Result<()>,
) -> Value {
    let selected = value!({"snapshot":snapshot});
    let outcome =
        enzimos_policy::backup_destination_attach::with_destination(guard, lock, authorize, || {
            copy_locked(
                guard,
                lock,
                "remote-replicate",
                &selected,
                None,
                authorize,
                &mut |_| Ok(()),
            )
        });
    let code = outcome.as_ref().err().map(|error| error.0.as_str());
    let state = if code.is_none() { "ok" } else { "failed" };
    let _ = enzimos_policy::backup_run_status::record_remote_copy(state, code, snapshot);
    eprintln!(
        "enzimos-backup: copy to the NAS share {state} {}",
        code.unwrap_or("")
    );
    enzimos_policy::backup_run_status::remote_copy()
}
/// One remote copy under the already held operation lock. `expected` is the
/// reviewed plan of a System1 job; an automatic copy after a backup has none.
fn copy_locked(
    guard: &Guard,
    lock: &files::Lock,
    role: &str,
    selected: &Value,
    expected: Option<&Value>,
    authorize: &dyn Fn() -> Result<()>,
    progress: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<Value> {
    enzimos_policy::operation::root_only()?;
    enzimos_policy::namespaces::initial()?;
    let (direction, snapshot, receipt) = selection(role, selected)?;
    authorize()?;
    lock.recheck()?;
    let configuration = Configuration::open()?;
    let destination = Destination::open(&configuration, guard)?;
    let mut permission = || {
        authorize()?;
        guard.recheck()?;
        lock.recheck()?;
        configuration.recheck()
    };
    progress("validating")?;
    let context = Context::observe(
        guard,
        lock,
        &destination,
        direction,
        snapshot,
        &files::random_hex(16)?,
        receipt,
        &mut permission,
    )?;
    if let Some(expected) = expected {
        require(
            measure(&context, role, selected, &mut permission)? == *expected,
            "job-plan-changed",
        )?;
    }
    let replication = if direction == Direction::Replicate {
        Some(Replication::prepare(&context, &mut permission)?)
    } else {
        None
    };
    progress("transferring")?;
    let closed = super::backup_remote_client::launch(&context, &|| {
        authorize()?;
        guard.recheck()?;
        lock.recheck()?;
        configuration.recheck()
    })?;
    closed.require_context(&context, &mut permission)?;
    progress("finishing")?;
    let result = if let Some(replication) = replication {
        replication.complete(closed, &context, &mut permission)?
    } else {
        closed.complete_retrieval(&context, &mut permission)?
    };
    permission()?;
    if direction == Direction::Replicate {
        // Clean up the remote repository by the same policy; the closed result
        // fields stay as they are and the outcome is published as status.
        enzimos_policy::backup_restic_runtime::remote_retention::after_copy_locked(
            guard,
            lock,
            result["remote_snapshot"].as_str(),
            &mut permission,
        );
        permission()?;
    }
    // System1 retains the closed response shape used by clients and durable jobs.
    Ok(if direction == Direction::Replicate {
        value!({"status":result["status"],"source_snapshot":result["source_snapshot"],
            "remote_snapshot":result["remote_snapshot"],"repository_id":result["repository_id"]})
    } else {
        value!({"id":result["id"],"status":result["status"],"remote_snapshot":result["remote_snapshot"],
            "local_snapshot":result["local_snapshot"],"automatic_retry":false})
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A remote copy context as `Context::evidence` gives it, for a drive
    /// mounted with `mount` and a remote destination described by `remote`.
    fn context(mount: u64, remote: &Value, header: &str) -> Value {
        let directory = |inode: u64| value!({"device":mount,"inode":inode,"mount":mount,"mode":16832,"uid":0,"gid":0});
        value!({"schema":1,"role":"remote-copy-context","id":format!("{mount:032x}"),"receipt_id":"m5r1",
            "direction":"retrieve","snapshot":"a".repeat(64),"remote":remote,"source":{"root":"binding"},
            "destination":{"root":directory(256),"unique_mount":mount,"mount":{"id":mount,"options":"rw,nodev,nosuid,noexec"},
                "filesystem":{"filesystem_uuid":"770ad320-b812-4bcb-9301-b155047ff1c7"},
                "topology":{"leaves":["vdb"]},"pin":{"repository_sha256":"b".repeat(64)}},
            "local_configuration":{"sha":"c"},"local_pin":{"sha":"d"},
            "local_root":directory(256),"local_repository":directory(257),
            "local_header":{"identity":[mount,258,1],"sha256":header},
            "local_credential":{"inode":[1,2],"mount":7},"operation_lock":{"inode":[3,4],"mount":7},
            "remote_authenticated":false,"copy_complete":false,"worker_closed":false,"receipt_complete":false,
            "scheduler_enabled":false,"automatic_retry":false})
    }

    fn remotes() -> [Value; 2] {
        [
            value!({"boot_id":"boot","inputs":{"binding":{"configuration_sha256":"smb share"}},"pin":{"repository_id":"r"}}),
            value!({"boot_id":"boot","inputs":{"binding":{"configuration_sha256":"paired server"}},"pin":{"repository_id":"r"}}),
        ]
    }

    #[test]
    fn a_review_survives_a_second_temporary_mount_of_the_same_drive() {
        let selected = value!({"id":"m5r1","snapshot":"a".repeat(64)});
        for remote in remotes() {
            let review =
                measurement(&context(41, &remote, "h"), "remote-retrieve", &selected).unwrap();
            let job =
                measurement(&context(97, &remote, "h"), "remote-retrieve", &selected).unwrap();
            assert_eq!(review, job, "{remote}");
        }
    }

    #[test]
    fn a_review_still_binds_the_repository_and_the_destination() {
        let selected = value!({"id":"m5r1","snapshot":"a".repeat(64)});
        let [smb, server] = remotes();
        let review = measurement(&context(41, &smb, "h"), "remote-retrieve", &selected).unwrap();
        // Another repository header on the drive.
        assert_ne!(
            review,
            measurement(&context(41, &smb, "other"), "remote-retrieve", &selected).unwrap()
        );
        // The NAS share replaced by a paired server.
        assert_ne!(
            review,
            measurement(&context(41, &server, "h"), "remote-retrieve", &selected).unwrap()
        );
        // Another drive.
        let mut other = context(41, &smb, "h");
        other["destination"]["filesystem"]["filesystem_uuid"] =
            value!("00000000-0000-0000-0000-000000000000");
        assert_ne!(
            review,
            measurement(&other, "remote-retrieve", &selected).unwrap()
        );
    }
}
