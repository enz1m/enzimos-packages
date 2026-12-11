// SPDX-License-Identifier: MIT
//! Hardware-conditional driver packages, matched by kernel modalias like `ubuntu-drivers`.
//!
//! Each catalog entry names one signed `enzimos-os` package and the devices it serves. A device
//! matches through the modalias the kernel exports for it, or through a capability probe when no
//! identifier says enough (an infrared camera is an ordinary UVC function).
use serde::Serialize;
use std::{
    fs,
    path::{Path, PathBuf},
};

/// Whether a driver may be installed without asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Policy {
    /// Free and maintained: installed when the device is present, unless the user removed it.
    Automatic,
    /// Proprietary, beta or community: offered in Settings and installed only on request.
    Offered,
}

/// The licence class shown next to the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Licence {
    /// Free software throughout, including firmware redistributable under linux-firmware terms.
    Free,
    /// Contains a proprietary binary component.
    Proprietary,
}

/// How a device is recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Condition {
    /// Shell-style patterns (`*`, `?`) over a device or DMI modalias.
    Modalias(&'static [&'static str]),
    /// A video capture node that offers this V4L2 four-character pixel format.
    CaptureFormat(&'static [u8; 4]),
}

/// One driver package and the hardware it serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Driver {
    /// Stable identifier used in Settings and records.
    pub id: &'static str,
    /// Package in the signed enzimOS repository.
    pub package: &'static str,
    /// Install policy.
    pub policy: Policy,
    /// Licence class.
    pub licence: Licence,
    /// Device match.
    pub condition: Condition,
    /// Offer only for devices that no kernel driver has claimed.
    pub unbound_only: bool,
    /// Approximate installed size in MiB, including dependencies not in the base image. A DKMS
    /// driver also needs the compiler and the headers of both installed kernels.
    pub installed_mib: u32,
}

impl Serialize for Driver {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut row = serializer.serialize_struct("Driver", 5)?;
        row.serialize_field("id", self.id)?;
        row.serialize_field("package", self.package)?;
        row.serialize_field("policy", &self.policy)?;
        row.serialize_field("licence", &self.licence)?;
        row.serialize_field("installed_mib", &self.installed_mib)?;
        row.end()
    }
}

// Intel IPU6 PCI functions (Tiger Lake, Jasper Lake, Alder Lake P/N, Raptor Lake P, Meteor Lake).
const IPU6: &[&str] = &[
    "pci:v00008086d00009A19*",
    "pci:v00008086d00004E19*",
    "pci:v00008086d0000465D*",
    "pci:v00008086d0000462E*",
    "pci:v00008086d0000A75D*",
    "pci:v00008086d00007D19*",
];
// Intel IPU7 PCI functions (Lunar Lake, Panther Lake); the kernel driver is still in staging.
const IPU7: &[&str] = &["pci:v00008086d0000645D*", "pci:v00008086d0000B05D*"];
// Chips served by the Broadcom 802.11 Linux STA driver.
const BROADCOM_STA: &[&str] = &[
    "pci:v000014E4d00004311*",
    "pci:v000014E4d00004312*",
    "pci:v000014E4d00004313*",
    "pci:v000014E4d00004315*",
    "pci:v000014E4d00004328*",
    "pci:v000014E4d00004329*",
    "pci:v000014E4d0000432A*",
    "pci:v000014E4d0000432B*",
    "pci:v000014E4d0000432C*",
    "pci:v000014E4d0000432D*",
    "pci:v000014E4d00004353*",
    "pci:v000014E4d00004357*",
    "pci:v000014E4d00004358*",
    "pci:v000014E4d00004359*",
    "pci:v000014E4d00004365*",
    "pci:v000014E4d000043A0*",
    "pci:v000014E4d000043B1*",
];
// The Intel Precise Touch MEI client used by Surface touchscreens and pens.
const IPTS: &[&str] = &["mei:*:3e8d0870-271a-4208-8eb5-9acb9402ae04:*"];

/// Every driver the desktop and the package transaction may install.
pub const DRIVERS: &[Driver] = &[
    Driver {
        id: "intel-ipu6-camera",
        package: "enzimos-driver-intel-camera",
        policy: Policy::Automatic,
        licence: Licence::Free,
        condition: Condition::Modalias(IPU6),
        unbound_only: false,
        installed_mib: 15,
    },
    Driver {
        id: "intel-ipu7-camera",
        package: "enzimos-driver-intel-camera",
        policy: Policy::Offered,
        licence: Licence::Free,
        condition: Condition::Modalias(IPU7),
        unbound_only: false,
        installed_mib: 15,
    },
    Driver {
        id: "broadcom-sta-wifi",
        package: "enzimos-driver-broadcom-wl",
        policy: Policy::Offered,
        licence: Licence::Proprietary,
        condition: Condition::Modalias(BROADCOM_STA),
        unbound_only: true,
        installed_mib: 850,
    },
    Driver {
        id: "surface-touch",
        package: "enzimos-ipts-dkms",
        policy: Policy::Automatic,
        licence: Licence::Free,
        condition: Condition::Modalias(IPTS),
        unbound_only: false,
        installed_mib: 850,
    },
];

/// Whether `package` is a catalog driver package.
pub fn known(package: &str) -> bool {
    DRIVERS.iter().any(|driver| driver.package == package)
}

/// A device the kernel exports, reduced to what matching needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Device {
    /// Kernel modalias.
    pub modalias: String,
    /// Whether a kernel driver is bound.
    pub bound: bool,
}

/// The hardware facts matching reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inventory {
    /// Bus devices and the DMI record.
    pub devices: Vec<Device>,
    /// Pixel formats offered by video capture nodes.
    pub capture_formats: Vec<[u8; 4]>,
}

/// A driver that matches this machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Detected {
    /// Catalog entry.
    pub driver: Driver,
    /// The identifier that matched, for display and support.
    pub device: String,
}

const BUSES: &[&str] = &[
    "pci", "usb", "mei", "hid", "i2c", "acpi", "platform", "sdio",
];
const BUS_LIMIT: usize = 4096;

/// Match `text` against a pattern with `*` (any run) and `?` (one character).
pub fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti, mut star, mut mark) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(position) = star {
            pi = position + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

fn read_line(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let line = text.lines().next()?.trim();
    (!line.is_empty() && line.len() <= 512 && line.is_ascii()).then(|| line.to_owned())
}

fn bus_devices(sys: &Path) -> Vec<Device> {
    let mut devices = Vec::new();
    for bus in BUSES {
        let Ok(entries) = fs::read_dir(sys.join("bus").join(bus).join("devices")) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok).take(BUS_LIMIT) {
            let path = entry.path();
            if let Some(modalias) = read_line(&path.join("modalias")) {
                let bound = fs::symlink_metadata(path.join("driver")).is_ok();
                devices.push(Device { modalias, bound });
            }
        }
    }
    if let Some(modalias) = read_line(&sys.join("class/dmi/id/modalias")) {
        devices.push(Device {
            modalias,
            bound: true,
        });
    }
    devices
}

fn video_nodes(sys: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(sys.join("class/video4linux")) else {
        return Vec::new();
    };
    let mut nodes = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| {
            name.strip_prefix("video")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
        .take(64)
        .map(|name| Path::new("/dev").join(name))
        .collect::<Vec<_>>();
    nodes.sort();
    nodes
}

#[repr(C)]
struct FormatDescription {
    index: u32,
    kind: u32,
    flags: u32,
    description: [u8; 32],
    pixel_format: u32,
    mbus_code: u32,
    reserved: [u32; 3],
}

// _IOWR('V', 2, struct v4l2_fmtdesc)
const VIDIOC_ENUM_FMT: libc::c_ulong = 0xC040_5602;
const CAPTURE: u32 = 1;

#[allow(unsafe_code, reason = "Linux V4L2 ioctl ABI.")]
fn capture_formats(node: &Path) -> Vec<[u8; 4]> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    // Opening a capture node only queries it; nothing streams until a buffer is queued.
    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(node)
    else {
        return Vec::new();
    };
    let mut formats = Vec::new();
    for index in 0..32 {
        let mut description = FormatDescription {
            index,
            kind: CAPTURE,
            flags: 0,
            description: [0; 32],
            pixel_format: 0,
            mbus_code: 0,
            reserved: [0; 3],
        };
        // SAFETY: The structure matches struct v4l2_fmtdesc and outlives the call.
        if unsafe { libc::ioctl(file.as_raw_fd(), VIDIOC_ENUM_FMT, &raw mut description) } != 0 {
            break;
        }
        formats.push(description.pixel_format.to_le_bytes());
    }
    formats
}

/// Read this boot's devices and capture formats.
pub fn inventory() -> Inventory {
    let sys = Path::new("/sys");
    let mut capture = Vec::new();
    // Probe capture nodes only when an entry needs them, so routine checks never open a camera.
    let probe = DRIVERS
        .iter()
        .any(|driver| matches!(driver.condition, Condition::CaptureFormat(_)));
    for node in video_nodes(sys).into_iter().filter(|_| probe) {
        for format in capture_formats(&node) {
            if !capture.contains(&format) {
                capture.push(format);
            }
        }
    }
    Inventory {
        devices: bus_devices(sys),
        capture_formats: capture,
    }
}

/// Catalog drivers that serve this inventory, at most one row per driver.
pub fn matches(inventory: &Inventory) -> Vec<Detected> {
    select(DRIVERS, inventory)
}

fn select(catalog: &[Driver], inventory: &Inventory) -> Vec<Detected> {
    catalog
        .iter()
        .filter_map(|driver| {
            let device = match driver.condition {
                Condition::Modalias(patterns) => inventory
                    .devices
                    .iter()
                    .filter(|device| !driver.unbound_only || !device.bound)
                    .find(|device| patterns.iter().any(|p| glob(p, &device.modalias)))
                    .map(|device| device.modalias.clone()),
                Condition::CaptureFormat(format) => inventory
                    .capture_formats
                    .contains(format)
                    .then(|| format!("v4l2:{}", String::from_utf8_lossy(format))),
            }?;
            Some(Detected {
                driver: *driver,
                device,
            })
        })
        .collect()
}

/// Drivers that serve this boot's hardware.
pub fn detect() -> Vec<Detected> {
    matches(&inventory())
}

/// Whether `package` serves a device present on this boot.
pub fn detected(package: &str) -> bool {
    detect().iter().any(|row| row.driver.package == package)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn device(sys: &Path, bus: &str, name: &str, modalias: &str, driver: bool) {
        let path = sys.join("bus").join(bus).join("devices").join(name);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("modalias"), format!("{modalias}\n")).unwrap();
        if driver {
            symlink("../../drivers/x", path.join("driver")).unwrap();
        }
    }

    fn ids(inventory: &Inventory) -> Vec<&'static str> {
        matches(inventory).iter().map(|row| row.driver.id).collect()
    }

    #[test]
    fn globbing_follows_modalias_conventions() {
        assert!(glob(
            "pci:v00008086d0000A75D*",
            "pci:v00008086d0000A75Dsv00001028sd00000B1Abc04sc80i00"
        ));
        assert!(!glob(
            "pci:v00008086d0000A75D*",
            "pci:v00008086d0000A75Esv0bc04"
        ));
        assert!(glob(
            "mei:*:3e8d0870-271a-4208-8eb5-9acb9402ae04:*",
            "mei::3e8d0870-271a-4208-8eb5-9acb9402ae04:01:"
        ));
        assert!(!glob(
            "mei:*:3e8d0870-271a-4208-8eb5-9acb9402ae04:*",
            "mei::3e8d0870-271a-4208-8eb5-9acb9402ae05:01:"
        ));
        assert!(glob("usb:v0A5Cp58??*", "usb:v0A5Cp5843d0101dc00"));
        assert!(glob("*", ""));
        assert!(!glob("a", ""));
    }

    #[test]
    fn reads_bus_modaliases_and_bound_state() {
        let root = tempfile::tempdir().unwrap();
        let sys = root.path();
        device(
            sys,
            "pci",
            "0000:00:05.0",
            "pci:v00008086d0000A75Dsv0sd0bc04sc80i00",
            true,
        );
        device(sys, "usb", "1-6", "usb:v0BDAp5513d0021dcEFdsc02dp01", false);
        fs::create_dir_all(sys.join("bus/pci/devices/0000:00:1f.0")).unwrap();
        fs::create_dir_all(sys.join("class/dmi/id")).unwrap();
        fs::write(
            sys.join("class/dmi/id/modalias"),
            "dmi:bvnExampleVendor:svnExampleVendor:\n",
        )
        .unwrap();
        let mut devices = bus_devices(sys);
        devices.sort_by(|a, b| a.modalias.cmp(&b.modalias));
        assert_eq!(
            devices,
            [
                Device {
                    modalias: "dmi:bvnExampleVendor:svnExampleVendor:".into(),
                    bound: true
                },
                Device {
                    modalias: "pci:v00008086d0000A75Dsv0sd0bc04sc80i00".into(),
                    bound: true
                },
                Device {
                    modalias: "usb:v0BDAp5513d0021dcEFdsc02dp01".into(),
                    bound: false
                },
            ]
        );
    }

    #[test]
    fn selects_drivers_for_present_hardware_only() {
        let none = Inventory::default();
        assert!(matches(&none).is_empty());

        let ipu6 = Inventory {
            devices: vec![Device {
                modalias: "pci:v00008086d0000A75Dsv1sd2bc04sc80i00".into(),
                bound: true,
            }],
            ..Inventory::default()
        };
        assert_eq!(ids(&ipu6), ["intel-ipu6-camera"]);
        assert_eq!(matches(&ipu6)[0].driver.policy, Policy::Automatic);

        let ipu7 = Inventory {
            devices: vec![Device {
                modalias: "pci:v00008086d0000645Dsv1sd2bc04sc80i00".into(),
                bound: true,
            }],
            ..Inventory::default()
        };
        assert_eq!(ids(&ipu7), ["intel-ipu7-camera"]);
        assert_eq!(matches(&ipu7)[0].driver.policy, Policy::Offered);

        let surface = Inventory {
            devices: vec![Device {
                modalias: "mei::3e8d0870-271a-4208-8eb5-9acb9402ae04:01:".into(),
                bound: false,
            }],
            ..Inventory::default()
        };
        assert_eq!(ids(&surface), ["surface-touch"]);
    }

    #[test]
    fn offers_broadcom_sta_only_when_no_kernel_driver_claims_the_chip() {
        let chip = "pci:v000014E4d000043A0sv0000106Bsd00000117bc02sc80i00";
        let claimed = Inventory {
            devices: vec![Device {
                modalias: chip.into(),
                bound: true,
            }],
            ..Inventory::default()
        };
        assert!(matches(&claimed).is_empty());
        let unclaimed = Inventory {
            devices: vec![Device {
                modalias: chip.into(),
                bound: false,
            }],
            ..Inventory::default()
        };
        let rows = matches(&unclaimed);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].driver.licence, Licence::Proprietary);
        assert_eq!(rows[0].driver.policy, Policy::Offered);
    }

    #[test]
    fn proprietary_and_unmaintained_drivers_are_never_automatic() {
        for driver in DRIVERS {
            if driver.policy == Policy::Automatic {
                assert_eq!(driver.licence, Licence::Free, "{}", driver.id);
            }
            assert!(driver.package.starts_with("enzimos-"), "{}", driver.id);
            if let Condition::Modalias(patterns) = driver.condition {
                assert!(patterns.iter().all(|p| p.contains(':') && p.is_ascii()));
            }
        }
    }

    #[test]
    fn capture_format_condition_matches_listed_formats() {
        const GREY: Driver = Driver {
            id: "test-infrared",
            package: "enzimos-test",
            policy: Policy::Offered,
            licence: Licence::Free,
            condition: Condition::CaptureFormat(b"GREY"),
            unbound_only: false,
            installed_mib: 1,
        };
        let found = |formats: Vec<[u8; 4]>| {
            select(
                &[GREY],
                &Inventory {
                    capture_formats: formats,
                    ..Inventory::default()
                },
            )
        };
        let rows = found(vec![*b"YUYV", *b"GREY"]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].device, "v4l2:GREY");
        assert!(found(vec![*b"YUYV", *b"MJPG"]).is_empty());
    }

    #[test]
    fn lists_numbered_capture_nodes() {
        let root = tempfile::tempdir().unwrap();
        let class = root.path().join("class/video4linux");
        for name in ["video2", "video0", "v4l-subdev0", "video"] {
            fs::create_dir_all(class.join(name)).unwrap();
        }
        assert_eq!(
            video_nodes(root.path()),
            [Path::new("/dev/video0"), Path::new("/dev/video2")]
        );
    }
}
