// SPDX-License-Identifier: MIT
//! Private network (mesh VPN) providers that Settings offers as optional packages.
//!
//! A provider is never installed on its own: it reaches the system only through a reviewed
//! System1 `mesh-provider-change`, and its removal deletes the daemon's state so the computer
//! keeps no node keys after the provider is gone.
use crate::hardware_drivers::Repository;
use serde::Serialize;

/// One provider package and the daemon it ships.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Provider {
    /// Stable identifier used by Settings and `dev.enzim.Mesh1`.
    pub id: &'static str,
    /// The package Settings installs.
    pub package: &'static str,
    /// The repository the package must come from.
    pub repository: Repository,
    /// The daemon's systemd unit.
    pub unit: &'static str,
    /// The tunnel interface the daemon creates.
    pub interface: &'static str,
    /// Directories that hold the daemon's node keys and configuration, removed after the
    /// package. Each is a direct child of a fixed system directory.
    #[serde(skip)]
    pub state: &'static [&'static str],
}

/// Providers in the order Settings lists them.
pub const PROVIDERS: &[Provider] = &[
    Provider {
        id: "tailscale",
        package: "tailscale",
        repository: Repository::Arch,
        unit: "tailscaled.service",
        interface: "tailscale0",
        state: &["/var/lib/tailscale", "/var/cache/tailscale"],
    },
    Provider {
        id: "netbird",
        package: "netbird",
        repository: Repository::Enzimos,
        unit: "netbird.service",
        interface: "wt0",
        state: &["/var/lib/netbird", "/etc/netbird"],
    },
];

/// The provider that installs `package`.
pub fn by_package(package: &str) -> Option<&'static Provider> {
    PROVIDERS
        .iter()
        .find(|provider| provider.package == package)
}

/// Whether `package` is a provider package.
pub fn known(package: &str) -> bool {
    by_package(package).is_some()
}

/// The repository a provider package must come from.
pub fn repository(package: &str) -> Option<Repository> {
    by_package(package).map(|provider| provider.repository)
}

/// The repository an optional package Settings installs by name must come from: a driver or
/// a private network provider.
pub fn optional_repository(package: &str) -> Option<Repository> {
    crate::hardware_drivers::repository(package).or_else(|| repository(package))
}
