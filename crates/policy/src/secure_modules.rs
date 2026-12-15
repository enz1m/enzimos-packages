// SPDX-License-Identifier: MIT
//! Owner signatures for external modules installed by the package transaction.
use crate::{generation_stage, identity, operation, secure_boot::Material};
use enzimos_platform::{Error, Result, files, json, mount_identity, require};
use std::{collections::BTreeSet, fs::File, io::Read, os::fd::AsFd, path::Path};

const LIMIT: usize = 32 * 1024 * 1024;
const MARKER: &[u8] = b"~Module signature appended~\n";
const NVIDIA: &[&str] = &[
    "nvidia",
    "nvidia-drm",
    "nvidia-modeset",
    "nvidia-peermem",
    "nvidia-uvm",
];

fn unsigned(bytes: &[u8]) -> Result<&[u8]> {
    let Some(signed) = bytes.strip_suffix(MARKER) else {
        return Ok(bytes);
    };
    let (body, trailer) = signed
        .split_last_chunk::<12>()
        .ok_or_else(|| Error("module signature trailer missing".into()))?;
    require(
        trailer[..8] == [0, 0, 2, 0, 0, 0, 0, 0],
        "unsupported module signature trailer",
    )?;
    let length = u32::from_be_bytes(trailer[8..].try_into().unwrap()) as usize;
    require(length > 0 && length < body.len(), "module signature length")?;
    Ok(&body[..body.len() - length])
}

fn sign(body: &[u8], owner: &Material) -> Result<Vec<u8>> {
    let payload = unsigned(body)?;
    require(
        payload.starts_with(b"\x7fELF"),
        "module is not an ELF object",
    )?;
    let signature = owner.module_signature(payload)?;
    let mut signed = Vec::with_capacity(payload.len() + signature.len() + 12 + MARKER.len());
    signed.extend_from_slice(payload);
    signed.extend_from_slice(&signature);
    // Linux's modsig ABI uses a detached DER PKCS#7 signature and a big-endian length.
    signed.extend_from_slice(&[0, 0, 2, 0, 0, 0, 0, 0]);
    signed.extend_from_slice(
        &u32::try_from(signature.len())
            .map_err(|_| Error("module signature size".into()))?
            .to_be_bytes(),
    );
    signed.extend_from_slice(MARKER);
    Ok(signed)
}

fn compress_for_kmod(module: &[u8]) -> Result<Vec<u8>> {
    // libkmod uses the frame's recorded size to allocate the output buffer.
    Ok(zstd::bulk::compress(module, 3)?)
}

fn sign_set<'a>(
    root: &File,
    directory: &Path,
    names: impl IntoIterator<Item = &'a str>,
    owner: &Material,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    let parent = files::directory_relative(root, directory, Some(0))?;
    let mount = mount_identity::id(root.as_fd(), true)?;
    require(
        mount_identity::id(parent.as_fd(), true)? == mount,
        "module directory crosses another mount",
    )?;
    for module in names {
        authorize()?;
        let plain = format!("{module}.ko");
        let compressed = format!("{plain}.zst");
        let plain_file = files::optional_relative(&parent, Path::new(&plain))?;
        let compressed_file = files::optional_relative(&parent, Path::new(&compressed))?;
        let (name, file, zstd) = match (plain_file, compressed_file) {
            (Some(file), None) => (plain, file, false),
            (None, Some(file)) => (compressed, file, true),
            _ => return Err(Error(format!("missing or ambiguous module {module}"))),
        };
        require(
            mount_identity::id(file.as_fd(), true)? == mount,
            "module crosses another mount",
        )?;
        let original = files::read_file(&file, LIMIT, Some(0), true)?;
        let body = if zstd {
            let mut decoded = Vec::new();
            zstd::stream::read::Decoder::new(&original[..])?
                .take((LIMIT + 1) as u64)
                .read_to_end(&mut decoded)?;
            require(decoded.len() <= LIMIT, "expanded module size bound")?;
            decoded
        } else {
            original
        };
        let signed = sign(&body, owner)?;
        if signed == body {
            continue;
        }
        let output = if zstd {
            compress_for_kmod(&signed)?
        } else {
            signed
        };
        authorize()?;
        files::atomic_replace_original(
            &parent,
            Path::new(&name),
            &output,
            0o644,
            Some(0),
            LIMIT,
            &file,
        )?;
    }
    authorize()
}

fn dkms_modules(root: &File, directory: &Path) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let Some(parent) = files::optional_directory_relative(root, directory, Some(0))? else {
        return Ok(names);
    };
    require(
        mount_identity::id(parent.as_fd(), true)? == mount_identity::id(root.as_fd(), true)?,
        "DKMS module directory crosses another mount",
    )?;
    for filename in files::directory_names(&parent, 1024)? {
        let filename = filename
            .into_string()
            .map_err(|_| Error("DKMS module filename encoding".into()))?;
        if let Some(name) = filename
            .strip_suffix(".ko.zst")
            .or_else(|| filename.strip_suffix(".ko"))
        {
            names.insert(identity::safe_id(name)?.to_owned());
        } else {
            require(
                !filename.contains(".ko."),
                "unsupported DKMS module compression",
            )?;
        }
    }
    Ok(names)
}

/// Sign the supported external modules for both kernels in a prepared root.
///
/// # Errors
///
/// Fails for missing or ambiguous expected modules, unsafe paths or a signing failure.
pub fn sign_installed(
    root: &File,
    kernels: &serde_json::Value,
    owner: &Material,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    sign_external(root, kernels, owner, false, authorize)
}

pub(crate) fn sign_live(
    root: &File,
    kernels: &serde_json::Value,
    owner: &Material,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    sign_external(root, kernels, owner, true, authorize)
}

/// Sign the external modules of the running root with the owner key, when it has one, after
/// DKMS built a module outside a package transaction.
///
/// # Errors
///
/// Fails as [`sign_live`] does.
pub(crate) fn sign_current_root() -> Result<()> {
    let owner = crate::secure_owner_source::Owner::observe()?;
    let Some(material) = owner.material() else {
        return Ok(());
    };
    let kernels = crate::update_plan::installed_kernels()?;
    let root = files::directory(Path::new("/"), Some(0))?;
    sign_live(&root, &kernels, material, &mut || owner.recheck())
}

fn sign_external(
    root: &File,
    kernels: &serde_json::Value,
    owner: &Material,
    include_dkms: bool,
    authorize: &mut dyn FnMut() -> Result<()>,
) -> Result<()> {
    operation::root_only()?;
    let inventory = generation_stage::inventory(root)?;
    let installed = |name: &str| {
        inventory
            .lines()
            .any(|line| line.split_once(' ').is_some_and(|(pkg, _)| pkg == name))
    };
    for (flavor, nvidia) in [("linux", "nvidia-open"), ("linux-lts", "nvidia-open-lts")] {
        let release = identity::safe_id(json::string(&kernels[flavor])?)?;
        let modules = Path::new("usr/lib/modules").join(release);
        let directory = modules.join("updates/dkms");
        let mut dkms = if include_dkms {
            dkms_modules(root, &directory)?
        } else {
            BTreeSet::new()
        };
        // The installer builds IPTS itself and expects it; a live update signs what DKMS
        // built, so a module that failed to build for one kernel never blocks publication.
        if !include_dkms && installed("enzimos-driver-ipts") {
            dkms.insert("ipts".into());
        }
        if !dkms.is_empty() {
            sign_set(
                root,
                &directory,
                dkms.iter().map(String::as_str),
                owner,
                authorize,
            )?;
        }
        if installed(nvidia) {
            sign_set(
                root,
                &modules.join("extramodules"),
                NVIDIA.iter().copied(),
                owner,
                authorize,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_the_existing_signature_without_changing_the_module() {
        let module = b"\x7fELFtest module payload";
        let original_key = Material::generate().unwrap();
        let owner = Material::generate().unwrap();
        let original = sign(module, &original_key).unwrap();
        let replacement = sign(&original, &owner).unwrap();
        assert_ne!(replacement, original);
        assert_eq!(unsigned(&replacement).unwrap(), module);
        assert_eq!(sign(&replacement, &owner).unwrap(), replacement);
    }

    #[test]
    fn records_the_expanded_size_of_compressed_modules() {
        let module = b"module with an appended owner signature";
        let compressed = compress_for_kmod(module).unwrap();
        assert_eq!(
            zstd::zstd_safe::get_frame_content_size(&compressed).unwrap(),
            Some(module.len() as u64)
        );
        assert_eq!(
            zstd::bulk::decompress(&compressed, module.len()).unwrap(),
            module
        );
    }
}
