// SPDX-License-Identifier: MIT
//! The UKI embeds the public policy key and authorizations for the initrd and installed phases.
use crate::{identity, operation};
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use openssl::{pkey::PKey, rsa::Rsa};
use std::{
    fs::File,
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
};
use zeroize::Zeroizing;

const KEY: &str = "pcr.key";
const PUBLIC: &str = "pcr.pem";
const ROTATED: &str = "rotated";
const SIZE: u32 = 2048;
const MAX: usize = 16384;
const MARKER: &str = "enzimos.pcr-policy=";
pub(crate) const PHASES: &str =
    "enter-initrd enter-initrd:leave-initrd:sysinit enter-initrd:leave-initrd:sysinit:ready";
const KEY_PATH: &str = "/var/lib/enzimos-control/tpm-policy/pcr.key";
const PUBLIC_PATH: &str = "/var/lib/enzimos-control/tpm-policy/pcr.pem";
const ROTATED_KEY_PATH: &str = "/var/lib/enzimos-control/tpm-policy/rotated/pcr.key";
const ROTATED_PUBLIC_PATH: &str = "/var/lib/enzimos-control/tpm-policy/rotated/pcr.pem";

fn crypto<T>(result: std::result::Result<T, openssl::error::ErrorStack>) -> Result<T> {
    result.map_err(|_| Error("TPM policy key operation refused".into()))
}

/// A private PCR policy key pair held in zeroed process memory.
pub struct PolicyKey {
    private: Zeroizing<Vec<u8>>,
    public: Vec<u8>,
}

impl PolicyKey {
    /// Generate an RSA 2048 key for a new machine's PCR policy.
    ///
    /// # Errors
    ///
    /// Fails if a key cannot be generated.
    pub fn generate() -> Result<Self> {
        // TPM 2.0 PC Client TPMs need only support RSA 2048; some refuse a 3072-bit LoadExternal.
        let key = crypto(PKey::from_rsa(crypto(Rsa::generate(SIZE))?))?;
        Ok(Self {
            private: Zeroizing::new(crypto(key.private_key_to_pem_pkcs8())?),
            public: crypto(key.public_key_to_pem())?,
        })
    }

    /// Read a matching key pair from the retained private directory.
    ///
    /// # Errors
    ///
    /// Fails when the credentials cross a mount, are unsafe or do not match.
    pub fn load(directory: &File) -> Result<Self> {
        let mount = mount_identity::id(directory.as_fd(), true)?;
        require(
            directory.metadata()?.mode() & 0o7777 == 0o700,
            "private PCR key directory required",
        )?;
        let private = files::open_relative(directory, Path::new(KEY))?;
        let public = files::open_relative(directory, Path::new(PUBLIC))?;
        require(
            mount_identity::id(private.as_fd(), true)? == mount
                && mount_identity::id(public.as_fd(), true)? == mount
                && private.metadata()?.mode() & 0o7777 == 0o600,
            "PCR key files cross a mount or are exposed",
        )?;
        let private = Zeroizing::new(files::read_file(&private, MAX, Some(0), true)?);
        let public = files::read_file(&public, MAX, Some(0), true)?;
        let key = crypto(PKey::private_key_from_pem(&private))?;
        require(
            crypto(key.public_key_to_pem())? == public,
            "PCR policy key mismatch",
        )?;
        Ok(Self { private, public })
    }

    /// Write the pair as new files in a private directory.
    ///
    /// # Errors
    ///
    /// Fails if the files already exist or cannot be published.
    pub fn write(&self, directory: &File) -> Result<()> {
        files::atomic_relative(
            directory,
            Path::new(KEY),
            &self.private,
            0o600,
            Some(0),
            false,
            MAX,
        )?;
        files::atomic_relative(
            directory,
            Path::new(PUBLIC),
            &self.public,
            0o600,
            Some(0),
            false,
            MAX,
        )?;
        directory.sync_all()?;
        Ok(())
    }

    /// Return the authenticated kernel command-line token for this key.
    pub fn boot_option(&self) -> String {
        format!("{MARKER}{}", json::sha256(&self.public))
    }

    fn bits(&self) -> Result<u32> {
        Ok(crypto(PKey::public_key_from_pem(&self.public))?.bits())
    }

    fn hash(&self) -> String {
        json::sha256(&self.public)
    }

    /// The retained key that `options` binds, with the private and public paths for ukify.
    pub(crate) fn for_options(options: &str) -> Result<Option<(Self, &'static str, &'static str)>> {
        let Some(hash) = policy_hash(options)? else {
            return Ok(None);
        };
        let directory = policy_directory()?;
        let original = Self::load(&directory)?;
        if original.hash() == hash {
            return Ok(Some((original, KEY_PATH, PUBLIC_PATH)));
        }
        let rotated = rotated(&directory)?
            .filter(|key| key.hash() == hash)
            .ok_or_else(|| Error("UKI bound to another TPM policy key".into()))?;
        Ok(Some((rotated, ROTATED_KEY_PATH, ROTATED_PUBLIC_PATH)))
    }
}

fn policy_directory() -> Result<File> {
    let control = files::directory(Path::new(operation::CONTROL), Some(0))?;
    let directory = files::directory_relative(&control, Path::new("tpm-policy"), Some(0))?;
    require(
        mount_identity::id(directory.as_fd(), true)? == mount_identity::id(control.as_fd(), true)?,
        "TPM policy directory crosses the encrypted control volume",
    )?;
    Ok(directory)
}

fn rotated(directory: &File) -> Result<Option<PolicyKey>> {
    let Some(rotated) = files::optional_directory_relative(directory, Path::new(ROTATED), Some(0))?
    else {
        return Ok(None);
    };
    require(
        mount_identity::id(rotated.as_fd(), true)? == mount_identity::id(directory.as_fd(), true)?,
        "rotated TPM policy key crosses a mount",
    )?;
    let key = PolicyKey::load(&rotated)?;
    require(key.bits()? == SIZE, "rotated TPM policy key size")?;
    Ok(Some(key))
}

/// Bind new boot generations to RSA 2048 when no enrolled TPM token depends on the existing key.
/// Existing entries keep their original binding for fallback boot.
pub(crate) fn rotated_options(
    options: &str,
    tpm_enrolled: impl FnOnce() -> Result<bool>,
) -> Result<String> {
    let Some((current, _, _)) = PolicyKey::for_options(options)? else {
        return Ok(options.into());
    };
    if !rotation_needed(&current, tpm_enrolled)? {
        return Ok(options.into());
    }
    let directory = policy_directory()?;
    let key = match rotated(&directory)? {
        Some(key) => key,
        None => {
            // A complete pair appears under its final name, or not at all.
            let staging = format!(".{ROTATED}-{}", files::random_hex(8)?);
            let created =
                files::create_directory_relative(&directory, Path::new(&staging), 0o700, 0)?;
            let key = PolicyKey::generate()?;
            key.write(&created)?;
            let parent = Path::new(operation::CONTROL).join("tpm-policy");
            std::fs::rename(parent.join(&staging), parent.join(ROTATED))?;
            directory.sync_all()?;
            rotated(&directory)?
                .filter(|loaded| loaded.public == key.public)
                .ok_or_else(|| Error("rotated TPM policy key readback differs".into()))?
        }
    };
    Ok(replace_binding(options, &key.boot_option()))
}

/// Whether an update since this boot rotated the policy key. A TPM token
/// enrolled from this boot's UKI would bind the replaced key, so the new
/// version and every later one would unlock only with the passphrase.
pub(crate) fn rotated_after_boot(options: &str) -> Result<bool> {
    let Some(hash) = policy_hash(options)? else {
        return Ok(false);
    };
    Ok(binds_replaced_key(
        hash,
        rotated(&policy_directory()?)?.as_ref(),
    ))
}

fn binds_replaced_key(hash: &str, rotated: Option<&PolicyKey>) -> bool {
    rotated.is_some_and(|key| key.hash() != hash)
}

fn rotation_needed(
    current: &PolicyKey,
    tpm_enrolled: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    Ok(current.bits()? != SIZE && !tpm_enrolled()?)
}

fn replace_binding(options: &str, binding: &str) -> String {
    crate::kernel_arguments::edit(options, |argument| {
        if argument.key() == MARKER.strip_suffix('=') {
            crate::kernel_arguments::Edit::Replace(binding.to_owned())
        } else {
            crate::kernel_arguments::Edit::Keep
        }
    })
}

fn policy_hash(options: &str) -> Result<Option<&str>> {
    let arguments = crate::kernel_arguments::arguments(options);
    let mut markers = arguments
        .iter()
        .filter(|argument| argument.parameter)
        .filter_map(|argument| {
            argument
                .key_value()
                .filter(|(key, _)| Some(*key) == MARKER.strip_suffix('='))
                .map(|(_, value)| value)
        });
    let hash = markers.next();
    require(
        markers.next().is_none(),
        "multiple TPM policy boot bindings",
    )?;
    if let Some(hash) = hash {
        identity::sha(hash)?;
    }
    Ok(hash)
}

pub(crate) fn verify(
    sections: &std::collections::BTreeMap<String, &[u8]>,
    options: &str,
) -> Result<()> {
    if let Some(hash) = policy_hash(options)? {
        let key = sections
            .get(".pcrpkey")
            .ok_or_else(|| Error("UKI PCR public key missing".into()))?;
        let signature = sections
            .get(".pcrsig")
            .ok_or_else(|| Error("UKI PCR signature missing".into()))?;
        require(
            json::sha256(key) == hash
                && json::decode(signature, MAX)?["sha256"]
                    .as_array()
                    .is_some_and(|rows| !rows.is_empty()),
            "UKI PCR signature or key binding differs",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_a_key_every_tpm_can_load() {
        let key = PolicyKey::generate().unwrap();
        let public = PKey::public_key_from_pem(&key.public).unwrap();
        assert_eq!(public.rsa().unwrap().size() * 8, 2048);
        assert_eq!(key.bits().unwrap(), SIZE);
    }

    fn rsa(bits: u32) -> PolicyKey {
        let key = PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap();
        PolicyKey {
            private: Zeroizing::new(key.private_key_to_pem_pkcs8().unwrap()),
            public: key.public_key_to_pem().unwrap(),
        }
    }

    #[test]
    fn rotates_only_an_unenrolled_key_that_is_not_rsa_2048() {
        let current = rsa(2048);
        assert!(!rotation_needed(&current, || panic!("no TPM check for an RSA 2048 key")).unwrap());
        let legacy = rsa(3072);
        assert!(rotation_needed(&legacy, || Ok(false)).unwrap());
        assert!(!rotation_needed(&legacy, || Ok(true)).unwrap());
    }

    #[test]
    fn a_boot_before_the_rotation_binds_the_replaced_key() {
        let original = rsa(3072);
        let rotated = rsa(SIZE);
        assert!(binds_replaced_key(&original.hash(), Some(&rotated)));
        assert!(!binds_replaced_key(&rotated.hash(), Some(&rotated)));
        assert!(!binds_replaced_key(&original.hash(), None));
    }

    #[test]
    fn replaces_only_the_policy_binding() {
        let old = format!("{MARKER}{}", "a".repeat(64));
        let new = format!("{MARKER}{}", "b".repeat(64));
        let options = format!("root=/dev/mapper/enzimos-crypt rw {old} panic=10");
        assert_eq!(
            replace_binding(&options, &new),
            format!("root=/dev/mapper/enzimos-crypt rw {new} panic=10")
        );
        assert_eq!(
            policy_hash(&replace_binding(&options, &new)).unwrap(),
            Some("b".repeat(64).as_str())
        );
    }

    #[test]
    fn options_without_a_policy_binding_are_unchanged() {
        let options = "root=/dev/mapper/enzimos-crypt rw lockdown=integrity";
        assert_eq!(
            rotated_options(options, || panic!("no TPM check without a binding")).unwrap(),
            options
        );
    }
}
