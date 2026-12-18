// SPDX-License-Identifier: MIT
use super::*;

const HELPER: &str = "/usr/lib/enzimos-lapis/unlock";

fn mode(header: &Value) -> Result<&'static str> {
    require(
        header["keyslots"]["0"].is_object(),
        "disk-unlock-unavailable",
    )?;
    let token = &header["tokens"]["31"];
    match (&header["keyslots"]["31"], token) {
        (Value::Null, Value::Null) => Ok("passphrase"),
        (Value::Object(_), _)
            if token["type"] == "enzimos-lapis-nv" && token["keyslots"] == value!(["31"]) =>
        {
            Ok("tpm")
        }
        _ => Err(Error("disk-unlock-unavailable".into())),
    }
}

fn available() -> bool {
    Path::new(HELPER).is_file() && Path::new("/dev/tpmrm0").exists()
}

fn view(mode: &str, fallback: bool) -> Value {
    value!({"available":true, "mode":mode, "backend":"lapis-nv", "passphrase_fallback":fallback})
}

pub(super) fn status() -> Result<Value> {
    if !available() {
        return Ok(value!({"available":false}));
    }
    let guard = Guard::observe()?;
    let uuid = recovery_run_stage::luks_uuid(&guard)?;
    let block = Block::by_mounted_luks_uuid(&uuid)?;
    let mode = mode(&header(&block)?)?;
    guard.recheck()?;
    Ok(view(
        mode,
        mode == "tpm"
            && !Path::new("/run/enzimos-lapis-unlocked").exists()
            && std::fs::read(REENROLLED).ok().as_deref() != Some(uuid.as_bytes()),
    ))
}

pub(super) fn change(
    requested: &str,
    secret: &[u8],
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<Value> {
    require(available() && requested != "pin", "disk-unlock-unavailable")?;
    authorize()?;
    let lock = operation::lock()?;
    let guard = Guard::observe()?;
    let uuid = recovery_run_stage::luks_uuid(&guard)?;
    let block = Block::by_mounted_luks_uuid(&uuid)?;
    let before = header(&block)?;
    mode(&before)?;
    let directory = files::directory(Path::new("/usr/lib/enzimos-lapis"), Some(0))?;
    let image = files::open_relative(&directory, Path::new("unlock"))?;
    let mut checkpoint = || {
        authorize()?;
        lock.recheck()?;
        guard.recheck()?;
        block.recheck_luks_write()?;
        require(
            crate::boot_management::depthcharge()?,
            "disk-unlock-unavailable",
        )
    };
    let result = process::run_pinned_with_checkpoint(
        HELPER,
        &image,
        &["@fd:0", requested],
        secret,
        Duration::from_secs(90),
        4096,
        &[block.file.as_fd()],
        &mut checkpoint,
    )?;
    let after = header(&block)?;
    require(
        before["keyslots"]["0"] == after["keyslots"]["0"],
        "original unlock slot changed",
    )?;
    require(result.status.code() != Some(2), "disk-passphrase-refused")?;
    require(
        result.status.success() && mode(&after)? == requested,
        if requested == "tpm" {
            "disk-tpm-enrollment-incomplete"
        } else {
            "disk-tpm-removal-incomplete"
        },
    )?;
    checkpoint()?;
    files::atomic(Path::new(REENROLLED), uuid.as_bytes(), 0o600, Some(0), true)?;
    Ok(view(requested, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_dedicated_token_can_own_the_disk_slot() {
        let mut h = value!({"keyslots":{"0":{}},"tokens":{}});
        assert_eq!(mode(&h).ok(), Some("passphrase"));
        h["keyslots"]["31"] = value!({});
        assert!(mode(&h).is_err());
        h["tokens"]["31"] = value!({"type":"enzimos-lapis-nv","keyslots":["0"]});
        assert!(mode(&h).is_err());
        h["tokens"]["31"]["keyslots"] = value!(["31"]);
        assert_eq!(mode(&h).ok(), Some("tpm"));
        h["keyslots"]["0"] = Value::Null;
        assert!(mode(&h).is_err());
    }
}
