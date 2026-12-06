// SPDX-License-Identifier: MIT
use enzimos_platform::{Error, Result, require};
use std::os::fd::OwnedFd;
use std::time::Duration;

pub(super) fn inhibit() -> Result<OwnedFd> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(10), acquire())
            .await
            .map_err(|_| Error("timed out preventing sleep for the live update".into()))?
    })
}

async fn acquire() -> Result<OwnedFd> {
    let unavailable = |error| {
        Error(format!(
            "could not prevent sleep for the live update: {error}"
        ))
    };
    let connection = zbus::Connection::system().await.map_err(unavailable)?;
    let manager: zbus::Proxy<'_> = zbus::proxy::Builder::new(&connection)
        .destination("org.freedesktop.login1")
        .map_err(unavailable)?
        .path("/org/freedesktop/login1")
        .map_err(unavailable)?
        .interface("org.freedesktop.login1.Manager")
        .map_err(unavailable)?
        .cache_properties(zbus::proxy::CacheProperties::No)
        .build()
        .await
        .map_err(unavailable)?;
    // Lid handling can ignore high-level sleep inhibitors.
    let fd: zbus::zvariant::OwnedFd = manager
        .call(
            "Inhibit",
            &(
                "sleep:handle-lid-switch",
                "enzimOS Updates",
                "Installing a system update",
                "block",
            ),
        )
        .await
        .map_err(unavailable)?;
    let preparing: bool = manager
        .get_property("PreparingForSleep")
        .await
        .map_err(unavailable)?;
    require(!preparing, "sleep already in progress")?;
    Ok(fd.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires a private login1 fixture"]
    fn inhibitor_lives_until_the_last_owner_is_dropped() {
        let control = |method: &str| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let connection = zbus::Connection::system().await.unwrap();
                connection
                    .call_method(
                        Some("org.freedesktop.login1"),
                        "/org/freedesktop/login1",
                        Some("org.freedesktop.login1.Manager"),
                        method,
                        &(),
                    )
                    .await
                    .unwrap()
                    .body()
                    .deserialize::<u32>()
                    .unwrap()
            })
        };

        assert_eq!(control("Held"), 0);
        let fd = inhibit().unwrap();
        assert_eq!(control("Held"), 1);
        drop(fd);
        assert_eq!(control("Held"), 0);

        control("Prepare");
        assert!(inhibit().is_err());
        assert_eq!(control("Held"), 0);
    }
}
