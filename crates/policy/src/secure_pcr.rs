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
const MAX: usize = 16384;
const MARKER: &str = "enzimos.pcr-policy=";
pub(crate) const PHASES: &str =
    "enter-initrd enter-initrd:leave-initrd:sysinit enter-initrd:leave-initrd:sysinit:ready";
pub(crate) const KEY_PATH: &str = "/var/lib/enzimos-control/tpm-policy/pcr.key";
pub(crate) const PUBLIC_PATH: &str = "/var/lib/enzimos-control/tpm-policy/pcr.pem";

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
        let key = crypto(PKey::from_rsa(crypto(Rsa::generate(2048))?))?;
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

    pub(crate) fn for_options(options: &str) -> Result<Option<Self>> {
        let Some(hash) = policy_hash(options)? else {
            return Ok(None);
        };
        let control = files::directory(Path::new(operation::CONTROL), Some(0))?;
        let directory = files::directory_relative(&control, Path::new("tpm-policy"), Some(0))?;
        require(
            mount_identity::id(directory.as_fd(), true)?
                == mount_identity::id(control.as_fd(), true)?,
            "TPM policy directory crosses the encrypted control volume",
        )?;
        let original = Self::load(&directory)?;
        require(
            json::sha256(&original.public) == hash,
            "UKI bound to another TPM policy key",
        )?;
        Ok(Some(original))
    }
}

fn policy_hash(options: &str) -> Result<Option<&str>> {
    let mut markers = options
        .split_whitespace()
        .filter_map(|word| word.strip_prefix(MARKER));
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
    }
}
