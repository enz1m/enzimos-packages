// SPDX-License-Identifier: MIT
//! Public closed SMB share syntax, not an execution or credential actor.
//!
//! `/etc/enzimos/backup-remote.json` names the NAS share that holds the remote
//! Restic repository: `{"schema":2,"server":"nas.local","share":"backups",
//! "folder":"enzimos/laptop","user":"ann"}` plus an optional `"domain"`. The
//! share password is `/etc/enzimos/backup-remote.share-password` and the
//! repository password `/etc/enzimos/backup-remote.password` (both Root-only).
//! Recovery opens the same repository as `smb://server/share/folder`.
//!
//! A paired enzimOS Server is schema 3: `{"schema":3,"kind":"server",
//! "host":"tower.local","port":8443,"repository":"DEVICE-ID","ca_pem":"…"}`.
//! The same share-password file then holds the device certificate and key
//! (PEM), which only the backup relay reads.
use enzimos_platform::{Error, Result, json, remote_restic::Endpoint, require};
use serde_json::Value;
/// Status and refusal for a NAS backup still configured for SFTP, which the
/// OS no longer uses: the share has to be set up again.
pub(crate) const RECONFIGURE: &str = "remote-backup-reconfigure-as-smb: the NAS backup is set up for SFTP, which is no longer supported; set it up again as an SMB share";
/// Whether this is a pre-SMB (SFTP) remote configuration.
pub(crate) fn sftp(v: &Value) -> bool {
    v.is_object()
        && !server(v)
        && (v["schema"] == 1
            || ["address", "port", "path", "host_key_sha256"]
                .iter()
                .any(|key| v.get(*key).is_some()))
}
/// Refusal for the share-only workflows a paired server does not offer yet:
/// password rotation and recovery export need the server's cleanup window.
pub(crate) const SERVER_UNSUPPORTED: &str =
    "remote-share-unavailable: this is not available for backups on an enzimOS Server yet";
/// Whether the configured remote backup is a paired enzimOS Server.
pub(crate) fn configured_server() -> bool {
    enzimos_platform::files::read_optional(
        std::path::Path::new("/etc/enzimos/backup-remote.json"),
        32768,
        Some(0),
        true,
    )
    .ok()
    .flatten()
    .and_then(|b| json::decode(&b, 32768).ok())
    .is_some_and(|v| server(&v))
}
/// Whether this configuration names a paired enzimOS Server.
pub(crate) fn server(v: &Value) -> bool {
    v.get("kind").and_then(Value::as_str) == Some("server")
}
/// The server's certificate authority of a server configuration.
///
/// # Errors
/// Not a server configuration, or no authority.
pub(crate) fn ca_pem(v: &Value) -> Result<&str> {
    require(server(v), "server backup configuration")?;
    v["ca_pem"]
        .as_str()
        .ok_or_else(|| Error("remote backup server certificate authority required".into()))
}
/// # Errors
/// An SFTP configuration ([`RECONFIGURE`]), unknown or missing fields, or a
/// server, share, folder, user or domain outside the closed SMB syntax.
pub(crate) fn validate(v: &Value) -> Result<()> {
    endpoint(v).map(|_| ())
}
/// The validated share endpoint.
///
/// # Errors
/// As [`validate`].
pub(crate) fn endpoint(v: &Value) -> Result<Endpoint> {
    require(!sftp(v), RECONFIGURE)?;
    if server(v) {
        json::fields(v, "schema kind host port repository ca_pem")?;
        require(v["schema"].as_u64() == Some(3), "remote backup schema")?;
        let port = v["port"]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .ok_or_else(|| Error("remote backup port required".into()))?;
        let ca = ca_pem(v)?;
        require(
            enzimos_platform::server_relay::pem(ca.as_bytes(), false),
            "remote backup server certificate authority",
        )?;
        return Endpoint::paired_server(
            v["host"]
                .as_str()
                .ok_or_else(|| Error("remote backup host required".into()))?,
            port,
            v["repository"]
                .as_str()
                .ok_or_else(|| Error("remote backup repository required".into()))?,
        );
    }
    let domain = v.get("domain").is_some();
    json::fields(
        v,
        if domain {
            "schema server share folder user domain"
        } else {
            "schema server share folder user"
        },
    )?;
    require(v["schema"].as_u64() == Some(2), "remote backup schema")?;
    let text = |key: &str| {
        v[key]
            .as_str()
            .ok_or_else(|| Error(format!("remote backup {key} required")))
    };
    Endpoint::new(
        text("server")?,
        text("share")?,
        text("folder")?,
        text("user")?,
        if domain { Some(text("domain")?) } else { None },
    )
}
