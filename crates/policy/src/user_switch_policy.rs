// SPDX-License-Identifier: MIT
//! Typed local-session decisions. Data alone never grants D-Bus caller authority.
use enzimos_platform::{Error, Result, require};
/// A logind session as seen by user switching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    /// Logind session ID.
    pub id: String,
    /// Session object path.
    pub path: String,
    /// Owner user ID.
    pub uid: u32,
    /// Seat name.
    pub seat: String,
    /// Session class, such as `user` or `greeter`.
    pub kind: String,
    /// Session type, such as `wayland`, `x11` or `tty`.
    pub session_type: String,
    /// PAM service that opened the session.
    pub service: String,
    /// Virtual terminal number.
    pub vt: u32,
    /// Whether the session is active.
    pub active: bool,
    /// Whether the session is remote.
    pub remote: bool,
    /// Whether the session is locked.
    pub locked: bool,
}
/// Virtual terminals reserved for greeter sessions.
pub const POOL: [u32; 4] = [3, 4, 5, 6];
/// Require a local seat0 session of `uid` and `kind`, optionally active and locked as given.
///
/// # Errors
///
/// Fails with `Not authorized` for any other session, or `Session must be locked` when `locked`
/// does not match.
pub fn local(
    s: &Session,
    uid: u32,
    kind: &str,
    active: Option<bool>,
    locked: Option<bool>,
) -> Result<()> {
    require(
        uid < u32::MAX && s.uid == uid && s.seat == "seat0" && !s.remote && s.kind == kind,
        "Not authorized",
    )?;
    require(
        matches!(s.session_type.as_str(), "wayland" | "x11")
            || kind == "greeter" && s.session_type == "tty",
        "Not authorized",
    )?;
    require(
        !s.id.is_empty()
            && s.vt > 0
            && (kind != "greeter" || matches!(s.service.as_str(), "greetd" | "enzimos-greeter")),
        "Not authorized",
    )?;
    require(active.is_none_or(|v| s.active == v), "Not authorized")?;
    require(
        locked.is_none_or(|v| s.locked == v),
        "Session must be locked",
    )
}
/// How to reach a greeter.
#[derive(Debug, PartialEq, Eq)]
pub enum Choice {
    /// Activate the existing greeter session at this index.
    Activate(usize),
    /// Start a greeter on this virtual terminal.
    Start(u32),
}
/// Pick a free greeter session or an inactive greeter terminal from the pool.
///
/// # Errors
///
/// Fails when there are too many sessions, a greeter session is invalid, or no terminal is free.
pub fn choose(
    sessions: &[Session],
    states: &std::collections::BTreeMap<u32, String>,
    greeter: u32,
) -> Result<Choice> {
    require(sessions.len() <= 128, "Unavailable")?;
    for (i, row) in sessions.iter().enumerate() {
        if row.uid == greeter
            && row.kind == "greeter"
            && (row.vt == 1 || POOL.contains(&row.vt))
        {
            local(row, greeter, "greeter", None, None)?;
            if !sessions.iter().any(|s| s.vt == row.vt && s.kind == "user") {
                return Ok(Choice::Activate(i));
            }
        }
    }
    for vt in POOL {
        if !sessions.iter().any(|s| s.vt == vt)
            && states
                .get(&vt)
                .is_some_and(|s| matches!(s.as_str(), "inactive" | "failed"))
        {
            return Ok(Choice::Start(vt));
        }
    }
    Err(Error("No more sessions can be opened".into()))
}
/// Require a greeter caller and a locked user session of another user as target.
///
/// # Errors
///
/// As [`local`] for either session, or when the target is the greeter or the caller.
pub fn existing(caller: &Session, target: &Session, greeter: u32) -> Result<()> {
    local(caller, greeter, "greeter", Some(true), None)?;
    require(
        target.uid != greeter && target.id != caller.id,
        "Not authorized",
    )?;
    local(target, target.uid, "user", None, Some(true))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn row() -> Session {
        Session {
            id: "1".into(),
            path: "/session/1".into(),
            uid: 1000,
            seat: "seat0".into(),
            kind: "user".into(),
            session_type: "wayland".into(),
            service: "greetd".into(),
            vt: 3,
            active: true,
            remote: false,
            locked: true,
        }
    }
    #[test]
    fn refuse_remote_unlocked_wrong_seat_and_identity() {
        let mut s = row();
        assert!(local(&s, 1000, "user", Some(true), Some(true)).is_ok());
        s.remote = true;
        assert!(local(&s, 1000, "user", None, None).is_err());
        s.remote = false;
        s.locked = false;
        assert!(local(&s, 1000, "user", None, Some(true)).is_err());
        s.locked = true;
        s.seat = "seat1".into();
        assert!(local(&s, 1000, "user", None, None).is_err());
    }
    #[test]
    fn accept_primary_greeter_service_and_reuse_idle_vt1_greeter() {
        let mut greeter = row();
        greeter.id = "g1".into();
        greeter.path = "/session/g1".into();
        greeter.uid = 900;
        greeter.kind = "greeter".into();
        greeter.service = "enzimos-greeter".into();
        greeter.vt = 1;
        greeter.locked = false;

        let mut target = row();
        target.id = "u1".into();
        target.path = "/session/u1".into();
        target.vt = 3;
        target.active = false;
        target.locked = true;

        assert!(existing(&greeter, &target, 900).is_ok());

        let mut bad_service = greeter.clone();
        bad_service.service = "other".into();
        assert!(existing(&bad_service, &target, 900).is_err());

        let states = std::collections::BTreeMap::from([(3, "inactive".into())]);
        assert_eq!(
            choose(&[greeter.clone(), target.clone()], &states, 900).unwrap(),
            Choice::Activate(0)
        );

        let mut user_on_vt1 = target;
        user_on_vt1.vt = 1;
        assert_eq!(
            choose(&[greeter, user_on_vt1], &states, 900).unwrap(),
            Choice::Start(3)
        );
    }
}
