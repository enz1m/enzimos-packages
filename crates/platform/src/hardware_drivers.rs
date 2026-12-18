// SPDX-License-Identifier: MIT
//! Hardware-conditional driver packages, matched by kernel modalias like `ubuntu-drivers`.
//!
//! Each catalog entry names one signed `enzimos-os` package and the devices it serves. A device
//! matches through the modalias the kernel exports for it, or through a capability probe when no
//! identifier says enough (an infrared camera is an ordinary UVC function).
use serde::{Deserialize, Serialize};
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

/// The licence and maintenance class shown next to the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Licence {
    /// Free software maintained by its upstream, with firmware redistributable under
    /// linux-firmware terms.
    Free,
    /// Free software maintained outside the device vendor and the distributions.
    Community,
    /// Contains a proprietary binary component.
    Proprietary,
}

/// The repository a driver package comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Repository {
    /// Arch Linux `core` or `extra`.
    Arch,
    /// The signed enzimOS system repository.
    Enzimos,
}

impl Repository {
    /// Whether a sync database name belongs to this repository.
    pub fn serves(self, database: &str) -> bool {
        match self {
            Self::Arch => matches!(database, "core" | "extra"),
            Self::Enzimos => database == "enzimos-os",
        }
    }
}

/// One way to provide a driver, in the catalog's order of preference.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A module package built by the distribution for one kernel package.
    Prebuilt {
        /// Kernel `pkgbase`, such as `linux` or `linux-lts`.
        kernel: &'static str,
        /// Package that carries the module for that kernel.
        package: &'static str,
        /// Origin of the package.
        repository: Repository,
    },
    /// Module source that DKMS builds on this computer for every installed kernel.
    Dkms {
        /// Package that installs the source under `/usr/src`.
        package: &'static str,
        /// Origin of the package.
        repository: Repository,
        /// DKMS module name (`PACKAGE_NAME` in `dkms.conf`).
        name: &'static str,
        /// Kernel module that the build produces.
        module: &'static str,
    },
    /// User-space support with no kernel module of its own.
    Package {
        /// Package name.
        package: &'static str,
        /// Origin of the package.
        repository: Repository,
    },
}

impl Source {
    /// Package that this source installs.
    pub fn package(self) -> &'static str {
        match self {
            Self::Prebuilt { package, .. }
            | Self::Dkms { package, .. }
            | Self::Package { package, .. } => package,
        }
    }

    /// Origin of the package.
    pub fn repository(self) -> Repository {
        match self {
            Self::Prebuilt { repository, .. }
            | Self::Dkms { repository, .. }
            | Self::Package { repository, .. } => repository,
        }
    }
}

/// How a device is recognised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Condition {
    /// Shell-style patterns (`*`, `?`) over a device or DMI modalias.
    Modalias(&'static [&'static str]),
    /// A video capture node that offers this V4L2 four-character pixel format.
    CaptureFormat(&'static [u8; 4]),
}

/// One driver and the hardware it serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Driver {
    /// Stable identifier used in Settings, records and the System1 request.
    pub id: &'static str,
    /// Ways to provide it, most preferred first: an Arch package built for the installed
    /// kernels, then an Arch DKMS package, then an enzimOS package.
    pub sources: &'static [Source],
    /// Install policy.
    pub policy: Policy,
    /// Licence and maintenance class.
    pub licence: Licence,
    /// Device match.
    pub condition: Condition,
    /// Offer only while no other kernel driver gives the device a network interface. Bus
    /// drivers such as `bcma` and `ssb` bind most Broadcom Wi-Fi chips without providing one.
    pub unserved_only: bool,
    /// Further enzimOS packages the driver's package depends on. The driver is offered only
    /// while every one of them is published too.
    pub requires: &'static [&'static str],
}

impl Driver {
    /// The package that identifies this driver in records and requests: its last source,
    /// which is available on every kernel.
    pub fn package(&self) -> &'static str {
        self.sources.last().map_or("", |source| source.package())
    }

    /// The DKMS source, if any.
    pub fn dkms(&self) -> Option<Source> {
        self.sources
            .iter()
            .copied()
            .find(|source| matches!(source, Source::Dkms { .. }))
    }
}

impl Serialize for Driver {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut row = serializer.serialize_struct("Driver", 4)?;
        row.serialize_field("id", self.id)?;
        row.serialize_field("package", self.package())?;
        row.serialize_field("policy", &self.policy)?;
        row.serialize_field("licence", &self.licence)?;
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
// Broadcom ControlVault 3 fingerprint reader (BCM58200).
const CONTROLVAULT3: &[&str] = &["usb:v0A5Cp5843*"];

// The camera stack is Arch's libcamera; our package adds the rule that hides the raw IPU nodes.
const INTEL_CAMERA: &[Source] = &[Source::Package {
    package: "enzimos-driver-intel-camera",
    repository: Repository::Enzimos,
}];

/// Every driver the desktop and the package transaction may install.
pub const DRIVERS: &[Driver] = &[
    Driver {
        id: "intel-ipu6-camera",
        sources: INTEL_CAMERA,
        policy: Policy::Automatic,
        licence: Licence::Free,
        condition: Condition::Modalias(IPU6),
        unserved_only: false,
        requires: &[],
    },
    Driver {
        id: "intel-ipu7-camera",
        sources: INTEL_CAMERA,
        policy: Policy::Offered,
        licence: Licence::Free,
        condition: Condition::Modalias(IPU7),
        unserved_only: false,
        requires: &[],
    },
    Driver {
        id: "broadcom-sta-wifi",
        sources: &[
            Source::Prebuilt {
                kernel: "linux",
                package: "broadcom-wl",
                repository: Repository::Arch,
            },
            Source::Dkms {
                package: "broadcom-wl-dkms",
                repository: Repository::Arch,
                name: "broadcom-wl",
                module: "wl",
            },
        ],
        policy: Policy::Offered,
        licence: Licence::Proprietary,
        condition: Condition::Modalias(BROADCOM_STA),
        unserved_only: true,
        requires: &[],
    },
    // Arch has no IPTS package; the source comes from the Linux Surface kernel patches.
    Driver {
        id: "surface-touch",
        sources: &[Source::Dkms {
            package: "enzimos-driver-ipts",
            repository: Repository::Enzimos,
            name: "ipts",
            module: "ipts",
        }],
        policy: Policy::Automatic,
        licence: Licence::Free,
        condition: Condition::Modalias(IPTS),
        unserved_only: false,
        requires: &[],
    },
    // A community libfprint TOD plugin. Arch's libfprint has no TOD loader; the plugin's
    // libfprint-tod-enzimos carries one for fprintd only, beside Arch's library.
    Driver {
        id: "broadcom-cv3-fingerprint",
        sources: &[Source::Package {
            package: "enzimos-driver-cv3-tod",
            repository: Repository::Enzimos,
        }],
        policy: Policy::Offered,
        licence: Licence::Community,
        condition: Condition::Modalias(CONTROLVAULT3),
        unserved_only: false,
        requires: &["libfprint-tod-enzimos"],
    },
    Driver {
        id: "google-fpmcu-fingerprint",
        sources: &[Source::Package {
            package: "enzimos-driver-fpmcu-tod",
            repository: Repository::Enzimos,
        }],
        policy: Policy::Offered,
        licence: Licence::Community,
        condition: Condition::Modalias(FPMCU),
        unserved_only: false,
        requires: &["libfprint-tod-enzimos"],
    },
    // Howdy is not in the Arch repositories.
    Driver {
        id: "face-unlock",
        sources: &[Source::Package {
            package: "howdy-enzimos",
            repository: Repository::Enzimos,
        }],
        policy: Policy::Offered,
        licence: Licence::Community,
        condition: Condition::CaptureFormat(b"GREY"),
        unserved_only: false,
        requires: &[],
    },
];

/// The catalog driver with this identifier.
pub fn driver(id: &str) -> Option<&'static Driver> {
    DRIVERS.iter().find(|driver| driver.id == id)
}

/// Whether `package` is a package Settings installs as some catalog driver. A package a driver
/// only requires is not: it is that driver's dependency, removed with it.
pub fn known(package: &str) -> bool {
    packages().contains(&package)
}

/// The repository a catalog package must come from.
pub fn repository(package: &str) -> Option<Repository> {
    DRIVERS
        .iter()
        .flat_map(|driver| driver.sources)
        .find(|source| source.package() == package)
        .map(|source| source.repository())
        .or_else(|| required().contains(&package).then_some(Repository::Enzimos))
}

/// Every further enzimOS package some catalog driver requires, each once.
pub fn required() -> Vec<&'static str> {
    let mut names = Vec::new();
    for name in DRIVERS.iter().flat_map(|driver| driver.requires) {
        if !names.contains(name) {
            names.push(*name);
        }
    }
    names
}

/// Every package any catalog driver can install, each once.
pub fn packages() -> Vec<&'static str> {
    let mut names = Vec::new();
    for source in DRIVERS.iter().flat_map(|driver| driver.sources) {
        if !names.contains(&source.package()) {
            names.push(source.package());
        }
    }
    names
}

/// An installed kernel: its module directory and the package that installed it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kernel {
    /// Release, the directory name under `/usr/lib/modules`.
    pub release: String,
    /// Kernel `pkgbase`, such as `linux`.
    pub pkgbase: String,
    /// Whether the kernel's build headers are installed.
    pub headers: bool,
}

impl Kernel {
    /// The package that carries this kernel's build headers.
    pub fn headers_package(&self) -> String {
        format!("{}-headers", self.pkgbase)
    }
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

/// Kernels installed under `root`: module directories that carry a kernel image and the
/// `pkgbase` file Arch kernel packages install.
pub fn kernels(root: &Path) -> Vec<Kernel> {
    let modules = root.join("usr/lib/modules");
    let Ok(entries) = fs::read_dir(&modules) else {
        return Vec::new();
    };
    let mut kernels = entries
        .filter_map(Result::ok)
        .take(64)
        .filter_map(|entry| {
            let release = entry.file_name().into_string().ok()?;
            let path = modules.join(&release);
            let pkgbase = read_line(&path.join("pkgbase"))?;
            (safe_name(&release) && safe_name(&pkgbase) && path.join("vmlinuz").is_file()).then(
                || Kernel {
                    headers: path.join("build/include").is_dir(),
                    release,
                    pkgbase,
                },
            )
        })
        .collect::<Vec<_>>();
    kernels.sort_by(|a, b| a.pkgbase.cmp(&b.pkgbase));
    kernels
}

/// How a driver is provided on the installed kernels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// `prebuilt`, `dkms` or `package`.
    pub variant: &'static str,
    /// Packages to install, the identifying package first.
    pub packages: Vec<&'static str>,
    /// Kernel header packages DKMS needs and that are not installed yet.
    pub headers: Vec<String>,
}

/// Choose the source for these kernels. A prebuilt module is used only when one is
/// published for every installed kernel, because a prebuilt package and its DKMS
/// counterpart conflict. `published` says whether a repository carries a package.
pub fn plan(driver: &Driver, kernels: &[Kernel], published: &dyn Fn(&str) -> bool) -> Option<Plan> {
    if !driver.requires.iter().all(|name| published(name)) {
        return None;
    }
    let prebuilt = kernels
        .iter()
        .map(|kernel| {
            driver.sources.iter().find_map(|source| match source {
                Source::Prebuilt {
                    kernel: base,
                    package,
                    ..
                } if *base == kernel.pkgbase && published(package) => Some(*package),
                _ => None,
            })
        })
        .collect::<Option<Vec<_>>>();
    if let Some(mut packages) = prebuilt.filter(|packages| !packages.is_empty()) {
        packages.dedup();
        return Some(Plan {
            variant: "prebuilt",
            packages,
            headers: Vec::new(),
        });
    }
    driver.sources.iter().find_map(|source| match source {
        Source::Dkms { package, .. } if published(package) => Some(Plan {
            variant: "dkms",
            packages: vec![*package],
            headers: kernels
                .iter()
                .filter(|kernel| !kernel.headers)
                .map(Kernel::headers_package)
                .filter(|name| published(name))
                .collect(),
        }),
        Source::Package { package, .. } if published(package) => Some(Plan {
            variant: "package",
            packages: vec![*package],
            headers: Vec::new(),
        }),
        _ => None,
    })
}

/// The build state of a DKMS module for one kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Build {
    /// Installed into the kernel's module tree.
    Built,
    /// DKMS is running.
    Building,
    /// The kernel's headers are not installed, so DKMS cannot build.
    HeadersMissing,
    /// The last build failed; its log is kept.
    Failed,
    /// Not built yet.
    Pending,
}

/// One kernel's state for a DKMS driver.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelBuild {
    /// Kernel release.
    pub release: String,
    /// Kernel `pkgbase`.
    pub pkgbase: String,
    /// Build state.
    pub state: Build,
    /// The build log of a failed build.
    pub log: Option<String>,
}

const MODULE_SUFFIXES: &[&str] = &[".ko", ".ko.zst", ".ko.xz", ".ko.gz"];

/// The DKMS source versions installed under `/usr/src` for module `name`.
fn dkms_versions(root: &Path, name: &str) -> Vec<String> {
    let Ok(entries) = fs::read_dir(root.join("usr/src")) else {
        return Vec::new();
    };
    let prefix = format!("{name}-");
    let mut versions = entries
        .filter_map(Result::ok)
        .take(4096)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter_map(|dir| dir.strip_prefix(&prefix).map(str::to_owned))
        .filter(|version| {
            safe_name(version)
                && root
                    .join(format!("usr/src/{prefix}{version}/dkms.conf"))
                    .is_file()
        })
        .collect::<Vec<_>>();
    versions.sort();
    versions
}

/// Per-kernel DKMS state of `source` under `root`; `building` says whether DKMS is running.
pub fn builds(root: &Path, source: Source, kernels: &[Kernel], building: bool) -> Vec<KernelBuild> {
    let Source::Dkms { name, module, .. } = source else {
        return Vec::new();
    };
    let versions = dkms_versions(root, name);
    kernels
        .iter()
        .map(|kernel| {
            let modules = root.join("usr/lib/modules").join(&kernel.release);
            let installed = ["updates/dkms", "updates", "extramodules"]
                .iter()
                .any(|dir| {
                    MODULE_SUFFIXES.iter().any(|suffix| {
                        modules
                            .join(dir)
                            .join(format!("{module}{suffix}"))
                            .is_file()
                    })
                });
            let log = versions.iter().rev().find_map(|version| {
                let path = root.join(format!("var/lib/dkms/{name}/{version}/build/make.log"));
                path.is_file()
                    .then(|| format!("/var/lib/dkms/{name}/{version}/build/make.log"))
            });
            let state = if installed {
                Build::Built
            } else if !kernel.headers {
                Build::HeadersMissing
            } else if building {
                Build::Building
            } else if log.is_some() {
                Build::Failed
            } else {
                Build::Pending
            };
            KernelBuild {
                release: kernel.release.clone(),
                pkgbase: kernel.pkgbase.clone(),
                state,
                log: (state == Build::Failed).then_some(log).flatten(),
            }
        })
        .collect()
}

/// Whether a DKMS build is running.
pub fn dkms_running() -> bool {
    let Ok(entries) = fs::read_dir("/proc") else {
        return false;
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        })
        .take(65536)
        .any(|entry| read_line(&entry.path().join("comm")).is_some_and(|comm| comm == "dkms"))
}

/// Whether a kernel module is loaded in the running kernel.
pub fn loaded(module: &str) -> bool {
    safe_name(module)
        && Path::new("/sys/module")
            .join(module.replace('-', "_"))
            .is_dir()
}

/// A device the kernel exports, reduced to what matching needs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Device {
    /// Kernel modalias.
    pub modalias: String,
    /// The kernel driver bound to the device, if any.
    pub driver: Option<String>,
    /// Whether the device, or a core beneath it, has a network interface.
    pub network: bool,
}

impl Device {
    /// Whether a kernel module other than `driver`'s own gives this device a network interface.
    fn served_by_other(&self, driver: &Driver) -> bool {
        let own = match driver.dkms() {
            Some(Source::Dkms { module, .. }) => Some(module),
            _ => None,
        };
        self.network && !(own.is_some() && self.driver.as_deref() == own)
    }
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

/// Return a supported Googlebook only if every available identity agrees.
pub fn verified_googlebook(sys: &Path) -> Option<String> {
    let dmi = sys.join("class/dmi/id");
    let field = |name| {
        fs::read_to_string(dmi.join(name))
            .ok()
            .map(|s| s.trim().to_owned())
    };
    let board = field("board_name")?;
    let prefix = format!("Google_{board}.");
    let firmware = |value: &str| {
        value.trim().strip_prefix(&prefix).is_some_and(|version| {
            version
                .split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        })
    };
    if sys.join("firmware/efi").try_exists().ok()?
        || !sys.join("bus/acpi/devices/GOOG0005:00").is_dir()
        || !matches!(board.as_str(), "Lapis" | "Moonstone" | "Ruby")
        || field("sys_vendor")? != "Google"
        || field("product_name")? != board
        || !firmware(&field("bios_version")?)
    {
        return None;
    }
    for entry in fs::read_dir(sys.join("bus/platform/devices")).ok()? {
        let device = entry.ok()?;
        let name = device.file_name();
        let name = name.to_str()?;
        if !name.starts_with("GOOG0016:") && !name.starts_with("GGL0001:") {
            continue;
        }
        for id in ["fwid", "frid", "hwid"] {
            let value = match fs::read_to_string(device.path().join(id)) {
                Ok(value) => value,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(_) => return None,
            };
            if id == "hwid" {
                if value.trim().split(' ').next()? != board.to_ascii_uppercase() {
                    return None;
                }
            } else if !firmware(&value) {
                return None;
            }
        }
    }
    Some(board)
}

const FPMCU: &[&str] = &[
    "usb:v18D1p5403*icFFisc5Aip00*",
    "usb:v18D1p5402*icFFisc5Aip00*",
];

fn internal_fpmcu(sys: &Path, interface: &Path) -> Option<()> {
    let path = interface.canonicalize().ok()?;
    let device = path.parent()?;
    let product = read_line(&device.join("idProduct"))?;
    // Moonstone can repurpose port 6 as external USB. Offer only on a fixed
    // internal route. Authentication has its own narrower, tested allowlist.
    let port = match (verified_googlebook(sys)?.as_str(), product.as_str()) {
        ("Lapis", "5403") | ("Ruby", "5402") => 7,
        ("Moonstone", "5402" | "5403") => 6,
        _ => return None,
    };
    let bus = read_line(&device.join("busnum"))?.parse::<u8>().ok()?;
    let controller = sys.join("devices/pci0000:00/0000:00:14.0");
    let expected = controller.join(format!("usb{bus}/{bus}-{port}/{bus}-{port}:1.0"));
    (bus != 0
        && path == expected
        && read_line(&device.join("removable"))? == "fixed"
        && read_line(&device.join("idVendor"))? == "18d1"
        && read_line(&device.join("devpath"))? == port.to_string())
    .then_some(())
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
                if FPMCU.iter().any(|pattern| glob(pattern, &modalias))
                    && internal_fpmcu(sys, &path).is_none()
                {
                    continue;
                }
                devices.push(Device {
                    modalias,
                    driver: fs::read_link(path.join("driver"))
                        .ok()
                        .and_then(|link| Some(link.file_name()?.to_str()?.to_owned())),
                    network: has_network(&path),
                });
            }
        }
    }
    if let Some(modalias) = read_line(&sys.join("class/dmi/id/modalias")) {
        devices.push(Device {
            modalias,
            ..Device::default()
        });
    }
    devices
}

/// Whether a network interface sits on the device or on a bus core one level beneath it,
/// where `bcma` and `ssb` put the Wi-Fi function.
fn has_network(device: &Path) -> bool {
    device.join("net").is_dir()
        || fs::read_dir(device).is_ok_and(|entries| {
            entries
                .filter_map(Result::ok)
                .take(256)
                .any(|entry| entry.path().join("net").is_dir())
        })
}

// Infrared face cameras are USB video class devices; other capture nodes (the many raw IPU
// nodes, for example) are never opened.
fn video_nodes(sys: &Path) -> Vec<PathBuf> {
    let class = sys.join("class/video4linux");
    let Ok(entries) = fs::read_dir(&class) else {
        return Vec::new();
    };
    let mut nodes = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| {
            name.strip_prefix("video")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter(|name| {
            fs::read_link(class.join(name).join("device/driver"))
                .is_ok_and(|driver| driver.file_name().is_some_and(|d| d == "uvcvideo"))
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

/// Read this boot's devices, and the capture formats of USB cameras when `probe_capture` is
/// set. Opening a camera only queries it, but callers ask only when a capture-format driver
/// could be offered or is installed.
pub fn inventory(probe_capture: bool) -> Inventory {
    let sys = Path::new("/sys");
    let mut capture = Vec::new();
    for node in video_nodes(sys).into_iter().filter(|_| probe_capture) {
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
                    .filter(|device| !driver.unserved_only || !device.served_by_other(driver))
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

/// Whether a capture-format driver uses `package`.
pub fn needs_capture_probe(package: &str) -> bool {
    DRIVERS.iter().any(|driver| {
        matches!(driver.condition, Condition::CaptureFormat(_))
            && driver
                .sources
                .iter()
                .any(|source| source.package() == package)
    })
}

/// Drivers that serve this boot's hardware. Capture-format drivers match only when
/// `probe_capture` lets the cameras be queried.
pub fn detect(probe_capture: bool) -> Vec<Detected> {
    matches(&inventory(probe_capture))
}

/// Whether some driver that `package` provides serves a device present on this boot.
pub fn detected(package: &str) -> bool {
    detect(needs_capture_probe(package)).iter().any(|row| {
        row.driver
            .sources
            .iter()
            .any(|source| source.package() == package)
    })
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
    fn googlebook_reader_offer_requires_fixed_internal_usb() {
        let temp = tempfile::tempdir().unwrap();
        let sys = temp.path();
        let dmi = sys.join("class/dmi/id");
        let alias = sys.join("bus/usb/devices");
        let acpi = sys.join("bus/platform/devices/GOOG0016:00");
        for path in [
            &dmi,
            &alias,
            &acpi,
            &sys.join("bus/acpi/devices/GOOG0005:00"),
        ] {
            fs::create_dir_all(path).unwrap();
        }
        fs::write(dmi.join("sys_vendor"), "Google").unwrap();
        for (board, port, pid) in [
            ("Moonstone", 6, "5402"),
            ("Ruby", 7, "5402"),
            ("Lapis", 7, "5403"),
        ] {
            fs::write(dmi.join("product_name"), board).unwrap();
            fs::write(dmi.join("board_name"), board).unwrap();
            fs::write(dmi.join("bios_version"), format!("Google_{board}.1")).unwrap();
            fs::write(acpi.join("hwid"), board.to_ascii_uppercase()).unwrap();
            let device = sys.join(format!("devices/pci0000:00/0000:00:14.0/usb1/1-{port}"));
            let interface = device.join(format!("1-{port}:1.0"));
            fs::create_dir_all(&interface).unwrap();
            symlink(&interface, alias.join("reader")).unwrap();
            fs::write(
                interface.join("modalias"),
                format!("usb:v18D1p{pid}d0404icFFisc5Aip00in00"),
            )
            .unwrap();
            fs::write(device.join("idVendor"), "18d1").unwrap();
            fs::write(device.join("idProduct"), pid).unwrap();
            fs::write(device.join("busnum"), "1").unwrap();
            fs::write(device.join("devpath"), port.to_string()).unwrap();
            fs::write(device.join("removable"), "fixed").unwrap();
            assert_eq!(bus_devices(sys).len(), 1);
            fs::write(device.join("removable"), "removable").unwrap();
            assert!(bus_devices(sys).is_empty());
            fs::write(device.join("removable"), "fixed").unwrap();
            fs::write(acpi.join("hwid"), "OTHER").unwrap();
            assert!(bus_devices(sys).is_empty());
            fs::remove_file(alias.join("reader")).unwrap();
        }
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
    fn reads_bus_modaliases_drivers_and_network_interfaces() {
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
        // A Wi-Fi core beneath its bus bridge, as bcma lays it out.
        device(
            sys,
            "pci",
            "0000:02:00.0",
            "pci:v000014E4d00004331sv0sd0bc02sc80i00",
            true,
        );
        fs::create_dir_all(sys.join("bus/pci/devices/0000:02:00.0/bcma0:1/net/wlan0")).unwrap();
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
                    ..Device::default()
                },
                Device {
                    modalias: "pci:v000014E4d00004331sv0sd0bc02sc80i00".into(),
                    driver: Some("x".into()),
                    network: true,
                },
                Device {
                    modalias: "pci:v00008086d0000A75Dsv0sd0bc04sc80i00".into(),
                    driver: Some("x".into()),
                    network: false,
                },
                Device {
                    modalias: "usb:v0BDAp5513d0021dcEFdsc02dp01".into(),
                    ..Device::default()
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
                ..Device::default()
            }],
            ..Inventory::default()
        };
        assert_eq!(ids(&ipu6), ["intel-ipu6-camera"]);
        assert_eq!(matches(&ipu6)[0].driver.policy, Policy::Automatic);

        let ipu7 = Inventory {
            devices: vec![Device {
                modalias: "pci:v00008086d0000645Dsv1sd2bc04sc80i00".into(),
                ..Device::default()
            }],
            ..Inventory::default()
        };
        assert_eq!(ids(&ipu7), ["intel-ipu7-camera"]);
        assert_eq!(matches(&ipu7)[0].driver.policy, Policy::Offered);

        let surface = Inventory {
            devices: vec![Device {
                modalias: "mei::3e8d0870-271a-4208-8eb5-9acb9402ae04:01:".into(),
                ..Device::default()
            }],
            ..Inventory::default()
        };
        assert_eq!(ids(&surface), ["surface-touch"]);

        // The fingerprint function of a ControlVault 3 as its kernel exports it.
        let controlvault = Inventory {
            devices: vec![Device {
                modalias: "usb:v0A5Cp5843d0101dc00dsc00dp00icFEisc00ip00in00".into(),
                ..Device::default()
            }],
            ..Inventory::default()
        };
        assert_eq!(ids(&controlvault), ["broadcom-cv3-fingerprint"]);
        assert_eq!(matches(&controlvault)[0].driver.policy, Policy::Offered);
        let fpmcu = Inventory {
            devices: vec![Device {
                modalias: "usb:v18D1p5403d0404dc00dsc00dp00icFFisc5Aip00in00".into(),
                ..Device::default()
            }],
            ..Inventory::default()
        };
        assert_eq!(ids(&fpmcu), ["google-fpmcu-fingerprint"]);
        assert_eq!(matches(&fpmcu)[0].driver.policy, Policy::Offered);
        let other_broadcom_usb = Inventory {
            devices: vec![Device {
                modalias: "usb:v0A5Cp5842d0101dc00dsc00dp00icFEisc00ip00in00".into(),
                ..Device::default()
            }],
            ..Inventory::default()
        };
        assert!(matches(&other_broadcom_usb).is_empty());
    }

    #[test]
    fn offers_broadcom_sta_unless_another_driver_provides_wifi() {
        let chip = "pci:v000014E4d000043A0sv0000106Bsd00000117bc02sc80i00";
        let inventory = |driver: Option<&str>, network: bool| Inventory {
            devices: vec![Device {
                modalias: chip.into(),
                driver: driver.map(str::to_owned),
                network,
            }],
            ..Inventory::default()
        };
        // A working kernel driver (brcmsmac or b43 on a bcma core) needs nothing more.
        assert!(matches(&inventory(Some("bcma-pci-bridge"), true)).is_empty());
        // bcma binds the chip at boot without giving it an interface; wl serves it once loaded.
        for (driver, network) in [
            (None, false),
            (Some("bcma-pci-bridge"), false),
            (Some("wl"), true),
        ] {
            let rows = matches(&inventory(driver, network));
            assert_eq!(rows.len(), 1, "{driver:?}");
            assert_eq!(rows[0].driver.licence, Licence::Proprietary);
            assert_eq!(rows[0].driver.policy, Policy::Offered);
        }
    }

    #[test]
    fn proprietary_and_unmaintained_drivers_are_never_automatic() {
        for driver in DRIVERS {
            if driver.policy == Policy::Automatic {
                assert_eq!(driver.licence, Licence::Free, "{}", driver.id);
            }
            for source in driver.sources {
                let package = source.package();
                let ours = package.starts_with("enzimos-") || package.ends_with("-enzimos");
                assert_eq!(
                    ours,
                    source.repository() == Repository::Enzimos,
                    "{}",
                    driver.id
                );
            }
            // The identifying package must work on every kernel.
            assert!(
                !matches!(driver.sources.last(), Some(Source::Prebuilt { .. }) | None),
                "{}",
                driver.id
            );
            if let Condition::Modalias(patterns) = driver.condition {
                assert!(patterns.iter().all(|p| p.contains(':') && p.is_ascii()));
            }
        }
    }

    #[test]
    fn lists_numbered_usb_camera_nodes_only() {
        let root = tempfile::tempdir().unwrap();
        let class = root.path().join("class/video4linux");
        let drivers = root.path().join("bus/drivers");
        for driver in ["uvcvideo", "intel-ipu6-isys"] {
            fs::create_dir_all(drivers.join(driver)).unwrap();
        }
        for (name, driver) in [
            ("video2", "uvcvideo"),
            ("video0", "uvcvideo"),
            ("video7", "intel-ipu6-isys"),
            ("v4l-subdev0", "uvcvideo"),
            ("video", "uvcvideo"),
            ("video9", ""),
        ] {
            let device = class.join(name).join("device");
            fs::create_dir_all(&device).unwrap();
            if !driver.is_empty() {
                symlink(drivers.join(driver), device.join("driver")).unwrap();
            }
        }
        assert_eq!(
            video_nodes(root.path()),
            [Path::new("/dev/video0"), Path::new("/dev/video2")]
        );
    }

    fn kernel(root: &Path, release: &str, pkgbase: &str, headers: bool) {
        let path = root.join("usr/lib/modules").join(release);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("pkgbase"), format!("{pkgbase}\n")).unwrap();
        fs::write(path.join("vmlinuz"), b"").unwrap();
        if headers {
            fs::create_dir_all(path.join("build/include")).unwrap();
        }
    }

    #[test]
    fn lists_installed_kernels_with_their_headers() {
        let root = tempfile::tempdir().unwrap();
        kernel(root.path(), "7.3.8-arch1-1", "linux", true);
        kernel(root.path(), "6.18.67-1-lts", "linux-lts", false);
        // A leftover module tree from an upgraded kernel has no image.
        fs::create_dir_all(root.path().join("usr/lib/modules/7.3.7-arch1-1/updates")).unwrap();
        let found = kernels(root.path());
        assert_eq!(
            found
                .iter()
                .map(|k| (k.pkgbase.as_str(), k.headers))
                .collect::<Vec<_>>(),
            [("linux", true), ("linux-lts", false)]
        );
        assert_eq!(found[1].headers_package(), "linux-lts-headers");
    }

    fn kernels_of(bases: &[(&str, bool)]) -> Vec<Kernel> {
        bases
            .iter()
            .map(|(base, headers)| Kernel {
                release: format!("1.0-{base}"),
                pkgbase: (*base).into(),
                headers: *headers,
            })
            .collect()
    }

    #[test]
    fn prefers_prebuilt_modules_only_when_every_kernel_has_one() {
        let wl = driver("broadcom-sta-wifi").unwrap();
        let all = |_: &str| true;
        let linux = kernels_of(&[("linux", false)]);
        let plan_linux = plan(wl, &linux, &all).unwrap();
        assert_eq!(plan_linux.variant, "prebuilt");
        assert_eq!(plan_linux.packages, ["broadcom-wl"]);
        assert!(plan_linux.headers.is_empty());

        // No prebuilt module for the LTS kernel: DKMS serves both, with only the missing headers.
        let both = kernels_of(&[("linux", true), ("linux-lts", false)]);
        let plan_both = plan(wl, &both, &all).unwrap();
        assert_eq!(plan_both.variant, "dkms");
        assert_eq!(plan_both.packages, ["broadcom-wl-dkms"]);
        assert_eq!(plan_both.headers, ["linux-lts-headers"]);

        // Arch publishes no prebuilt package today, so DKMS is used for the stock kernel too.
        let unpublished = |name: &str| name != "broadcom-wl";
        assert_eq!(plan(wl, &linux, &unpublished).unwrap().variant, "dkms");
        // A custom kernel without a published headers package still gets the DKMS source.
        let custom = kernels_of(&[("linux-custom", false)]);
        let no_custom = |name: &str| name != "linux-custom-headers";
        assert!(plan(wl, &custom, &no_custom).unwrap().headers.is_empty());
        assert!(plan(wl, &linux, &|_| false).is_none());

        let camera = driver("intel-ipu6-camera").unwrap();
        let plan_camera = plan(camera, &both, &all).unwrap();
        assert_eq!(plan_camera.variant, "package");
        assert!(plan_camera.headers.is_empty());
    }
}
