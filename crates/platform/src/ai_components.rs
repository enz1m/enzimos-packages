// SPDX-License-Identifier: MIT
//! Hardware selection for optional local inference packages.
use serde::Serialize;
use std::{fs, path::Path};

/// An optional native backend and the processing unit it serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Component {
    /// Fixed package name used by the package manager.
    pub package: &'static str,
    /// Processing unit identifier shared with inference.
    pub unit: &'static str,
    /// Approximate installed footprint in MiB, including the main runtime.
    pub installed_mib: u32,
}

const CPU: Component = Component {
    package: "enzimos-openvino",
    unit: "cpu",
    installed_mib: 175,
};
const GPU: Component = Component {
    package: "enzimos-openvino-gpu",
    unit: "gpu",
    installed_mib: 575,
};
const NPU: Component = Component {
    package: "enzimos-openvino-npu",
    unit: "npu",
    installed_mib: 335,
};

/// All components supported by the desktop and package transaction.
pub const COMPONENTS: [Component; 3] = [CPU, GPU, NPU];

/// Detect the optional backends that match this boot's hardware.
pub fn detect() -> Vec<Component> {
    let cpu = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    matches(&cpu, Path::new("/sys/bus/pci/devices"))
}

fn matches(cpu: &str, pci: &Path) -> Vec<Component> {
    let intel_cpu = cpu
        .lines()
        .filter_map(|line| line.split_once(':'))
        .any(|(key, value)| key.trim() == "vendor_id" && value.trim() == "GenuineIntel");
    let (mut intel_gpu, mut intel_npu) = (false, false);
    if let Ok(devices) = fs::read_dir(pci) {
        for entry in devices.filter_map(Result::ok) {
            let device = entry.path();
            if !fs::read_to_string(device.join("vendor")).is_ok_and(|s| s.trim() == "0x8086") {
                continue;
            }
            intel_gpu |= fs::read_to_string(device.join("class"))
                .is_ok_and(|s| s.trim().starts_with("0x03"));
            intel_npu |= fs::read_link(device.join("driver"))
                .is_ok_and(|path| path.file_name().is_some_and(|name| name == "intel_vpu"));
        }
    }
    [(CPU, intel_cpu), (GPU, intel_gpu), (NPU, intel_npu)]
        .into_iter()
        .filter_map(|(component, present)| present.then_some(component))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn only_intel_hardware_selects_openvino() {
        let pci = tempfile::tempdir().unwrap();
        let card = pci.path().join("0000:01:00.0");
        fs::create_dir(&card).unwrap();
        fs::write(card.join("vendor"), "0x1002\n").unwrap();
        fs::write(card.join("class"), "0x030000\n").unwrap();
        assert!(matches("vendor_id : AuthenticAMD", pci.path()).is_empty());
        assert_eq!(matches("vendor_id : GenuineIntel", pci.path()), [CPU]);
        fs::write(card.join("vendor"), "0x8086\n").unwrap();
        assert_eq!(matches("vendor_id : AuthenticAMD", pci.path()), [GPU]);

        let accelerator = pci.path().join("0000:00:0b.0");
        fs::create_dir(&accelerator).unwrap();
        fs::write(accelerator.join("vendor"), "0x8086\n").unwrap();
        fs::write(accelerator.join("class"), "0x120000\n").unwrap();
        assert_eq!(matches("vendor_id : GenuineIntel", pci.path()), [CPU, GPU]);
        symlink(
            "../../../bus/pci/drivers/intel_vpu",
            accelerator.join("driver"),
        )
        .unwrap();
        assert_eq!(matches("vendor_id : GenuineIntel", pci.path()), COMPONENTS);
    }
}
