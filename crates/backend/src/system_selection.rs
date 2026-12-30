// SPDX-License-Identifier: MIT
//! Stable per-version selection contracts for System1.
use super::system_wire::{hex, id, text, uuid};
use enzimos_platform::{Error, Result, json, require};
use serde_json::Value;
/// Backup retention tiers (see enzimos_policy::backup_retention).
pub(crate) const RETENTION_TIERS: [&str; 5] = ["last", "daily", "weekly", "monthly", "yearly"];

pub(crate) const fn has_client_selection(schema: u64) -> bool {
    !matches!(schema, 3 | 5 | 34 | 35 | 41 | 42 | 43)
}

fn fields(v: &Value, names: &str) -> Result<()> {
    json::fields(v, names).map_err(|_| Error("job-plan-invalid".into()))
}
fn exit(v: &Value) -> bool {
    matches!(v.as_str(), Some("reboot" | "poweroff"))
}
fn rotation(v: &Value) -> bool {
    matches!(v.as_str(), Some("abandon" | "switch" | "discard"))
}
fn image(v: &Value) -> bool {
    v.as_str()
        .and_then(|s| s.strip_prefix("ri-"))
        .is_some_and(|s| hex(s, 64))
}
fn safe(v: &Value, max: usize) -> bool {
    v.as_str().is_some_and(|s| id(s, max))
}
fn sha(v: &Value) -> bool {
    v.as_str().is_some_and(|s| hex(s, 64))
}
/// A dated live restore point: `pre-update-<seconds>-<uuid>`.
fn restore_point(v: &Value) -> bool {
    v.as_str()
        .and_then(|s| s.strip_prefix("pre-update-"))
        .and_then(|s| s.split_once('-'))
        .is_some_and(|(seconds, nonce)| {
            (1..=20).contains(&seconds.len())
                && seconds.bytes().all(|b| b.is_ascii_digit())
                && uuid(nonce)
        })
}
pub(crate) fn validate(schema: u64, v: &Value) -> Result<()> {
    if !has_client_selection(schema) {
        return require(v.is_null(), "job-plan-invalid");
    }
    let valid = match schema {
        4 => {
            fields(v, "birth generation")?;
            safe(&v["birth"], 81) && safe(&v["generation"], 81)
        }
        6 | 7 | 8 | 10 | 11 => {
            fields(
                v,
                match schema {
                    6 => "id grant_sha256",
                    8 => "id review_sha256",
                    11 => "id review_sha256 action",
                    _ => "id",
                },
            )?;
            safe(&v["id"], 81)
                && (schema != 6 || sha(&v["grant_sha256"]))
                && (!matches!(schema, 8 | 11) || sha(&v["review_sha256"]))
                && (schema != 11 || rotation(&v["action"]))
        }
        9 => {
            fields(v, "generation plan_sha256")?;
            safe(&v["generation"], 81) && sha(&v["plan_sha256"])
        }
        12 => {
            fields(v, "root_uuid plan_sha256")?;
            uuid(text(v, "root_uuid")?) && sha(&v["plan_sha256"])
        }
        13 | 14 => {
            fields(v, if schema == 13 { "id image exit" } else { "id" })?;
            text(v, "id")?
                .strip_prefix("root-")
                .is_some_and(|s| hex(s, 32))
                && (schema != 13 || image(&v["image"]) && exit(&v["exit"]))
        }
        15 | 16 => {
            fields(
                v,
                if schema == 16 {
                    "rotation review_sha256 action"
                } else {
                    "rotation"
                },
            )?;
            v["rotation"] == "remote"
                && (schema != 16 || sha(&v["review_sha256"]) && rotation(&v["action"]))
        }
        17 | 18 => {
            fields(
                v,
                if schema == 17 {
                    "id plan_sha256 image flavor exit"
                } else {
                    "id"
                },
            )?;
            safe(&v["id"], 48)
                && (schema != 17
                    || sha(&v["plan_sha256"])
                        && image(&v["image"])
                        && matches!(v["flavor"].as_str(), Some("linux" | "linux-lts"))
                        && exit(&v["exit"]))
        }
        19 | 20 | 21 | 24 | 29 => {
            fields(
                v,
                match schema {
                    20 => "id export uid",
                    21 => "id grant_sha256",
                    29 if v.get("source").is_some() => "id snapshot path source",
                    _ => "id snapshot path",
                },
            )?;
            safe(&v["id"], 81)
                && match schema {
                    20 => {
                        safe(&v["export"], 81)
                            && v["uid"]
                                .as_u64()
                                .is_some_and(|n| (1000..(1 << 31)).contains(&n))
                    }
                    21 => sha(&v["grant_sha256"]),
                    _ => {
                        sha(&v["snapshot"])
                            && v.get("source").is_none_or(sha)
                            && v["path"].as_str().is_some_and(|path| {
                                enzimos_platform::home_path::selected(path).is_ok()
                            })
                    }
                }
        }
        22 | 23 => {
            fields(
                v,
                if schema == 22 {
                    "snapshot"
                } else {
                    "id snapshot"
                },
            )?;
            sha(&v["snapshot"]) && (schema != 23 || safe(&v["id"], 81))
        }
        25 => {
            fields(v, "connection trusted")?;
            uuid(text(v, "connection")?) && v["trusted"].is_boolean()
        }
        26 | 27 => {
            fields(v, "enabled")?;
            v["enabled"].is_boolean()
        }
        28 => {
            fields(v, "action risk_acknowledged")?;
            let action = text(v, "action")?;
            matches!(
                action,
                "auto" | "suspend" | "hibernate" | "power-off" | "ignore"
            ) && v["risk_acknowledged"].as_bool() == Some(matches!(action, "suspend" | "ignore"))
        }
        30 => {
            fields(v, "hourly daily weekly monthly yearly manual")?;
            let rows = enzimos_platform::json::object(v)?;
            rows.values().all(|v| v.as_u64().is_some_and(|n| n <= 1000))
                && v["manual"].as_u64().is_some_and(|n| n > 0)
                && (1..=1000).contains(
                    &rows
                        .iter()
                        .filter(|(k, _)| k.as_str() != "manual")
                        .map(|(_, v)| v.as_u64().unwrap_or(1001))
                        .sum::<u64>(),
                )
        }
        31 => {
            // Mirrors enzimos_policy::backup_retention::validate; this crate is
            // also built without the policy crate.
            fields(v, "automatic last daily weekly monthly yearly")?;
            v["automatic"].is_boolean()
                && RETENTION_TIERS
                    .iter()
                    .all(|tier| v[*tier].is_u64() && v[*tier].as_u64().is_some_and(|n| n <= 1000))
                && v["last"].as_u64().is_some_and(|n| n >= 1)
        }
        32 => {
            fields(v, "mode risk_acknowledged")?;
            let mode = text(v, "mode")?;
            matches!(mode, "balanced" | "responsive" | "off")
                && v["risk_acknowledged"].as_bool() == Some(mode == "off")
        }
        33 => {
            fields(v, "mode")?;
            matches!(v["mode"].as_str(), Some("ram" | "disk"))
        }
        36 => {
            if let Some(limit) = v.get("metered_limit") {
                fields(v, "allow_metered metered_limit")?;
                v["allow_metered"] == true && limit.is_u64()
            } else {
                fields(v, "allow_metered")?;
                v["allow_metered"].is_boolean()
            }
        }
        37 => {
            fields(v, "review_sha256")?;
            sha(&v["review_sha256"])
        }
        38 => {
            fields(v, "id kernel")?;
            restore_point(&v["id"]) && matches!(v["kernel"].as_str(), Some("linux" | "linux-lts"))
        }
        39 => {
            fields(v, "id")?;
            restore_point(&v["id"])
        }
        40 => {
            fields(v, "id")?;
            v["id"]
                .as_str()
                .and_then(|s| s.strip_prefix("restored-"))
                .is_some_and(|s| hex(s, 24))
        }
        44 => {
            fields(v, "package change")?;
            let package = text(v, "package")?;
            matches!(text(v, "change")?, "install" | "remove")
                && enzimos_platform::ai_components::COMPONENTS
                    .iter()
                    .any(|row| row.package == package)
        }
        45 => {
            fields(v, "package change")?;
            let package = text(v, "package")?;
            matches!(text(v, "change")?, "install" | "remove" | "headers")
                && enzimos_platform::hardware_drivers::DRIVERS
                    .iter()
                    .any(|driver| driver.package() == package)
        }
        46 => {
            fields(v, "package kernel")?;
            let package = text(v, "package")?;
            let kernel = text(v, "kernel")?;
            !kernel.is_empty()
                && kernel.len() <= 128
                && !kernel.starts_with('.')
                && kernel
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                && enzimos_platform::hardware_drivers::DRIVERS
                    .iter()
                    .any(|driver| driver.package() == package && driver.dkms().is_some())
        }
        47 => {
            fields(v, "package change")?;
            matches!(text(v, "change")?, "install" | "remove")
                && enzimos_platform::mesh_providers::known(text(v, "package")?)
        }
        _ => false,
    };
    require(valid, "job-plan-invalid")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_file_restore_accepts_an_earlier_source() {
        let mut selection = serde_json::json!({
            "id": "restore", "snapshot": "a".repeat(64),
            "path": "/backup-source/home/test/report", "source": "b".repeat(64)
        });
        assert!(validate(29, &selection).is_ok());
        assert!(validate(19, &selection).is_err());
        selection["source"] = serde_json::Value::Null;
        assert!(validate(29, &selection).is_err());
        selection.as_object_mut().unwrap().remove("source");
        assert!(validate(29, &selection).is_ok());
    }

    #[test]
    fn live_restore_selections_name_only_dated_points() {
        let point = "pre-update-1764700000-0123abcd-0123-4567-89ab-0123456789ab";
        assert!(validate(36, &serde_json::json!({"allow_metered":true})).is_ok());
        assert!(validate(36, &Value::Null).is_err());
        assert!(validate(38, &serde_json::json!({"id":point,"kernel":"linux-lts"})).is_ok());
        assert!(validate(38, &serde_json::json!({"id":point,"kernel":"linux-zen"})).is_err());
        assert!(validate(39, &serde_json::json!({"id":"../etc"})).is_err());
        assert!(validate(39, &serde_json::json!({"id":"pre-update-1-x"})).is_err());
        assert!(
            validate(
                40,
                &serde_json::json!({"id":"restored-0123456789abcdef01234567"})
            )
            .is_ok()
        );
        assert!(validate(40, &serde_json::json!({"id":point})).is_err());
        assert!(validate(41, &serde_json::json!({})).is_err());
        assert!(validate(42, &Value::Null).is_ok());
        assert!(validate(42, &serde_json::json!({})).is_err());
    }
}
