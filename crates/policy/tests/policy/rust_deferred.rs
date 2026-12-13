// SPDX-License-Identifier: MIT
//! Deferred work markers and start records.
use enzimos_policy::{deferred, deferred_start};
use serde_json::json as value;
const BOOT: &str = "11111111-1111-4111-8111-111111111111";
const OTHER: &str = "22222222-2222-4222-8222-222222222222";
#[test]
fn start_attempts_bind_exact_debt_and_cannot_replay_after_failure_or_caller_loss() {
    let marker = deferred::next(None, "authority", OTHER, 10).unwrap();
    let key = deferred_start::id("authority", &marker).unwrap();
    let intent = value!({"schema":1,"id":key,"action":"authority","boot_id":BOOT,
        "marker":marker,"phase":"intent"});
    deferred_start::transition(None, &intent, &key).unwrap();
    assert!(deferred_start::transition(Some(&intent), &intent, &key).is_err());
    for phase in ["requested", "uncertain"] {
        let mut terminal = intent.clone();
        terminal["phase"] = value!(phase);
        deferred_start::transition(Some(&intent), &terminal, &key).unwrap();
        assert!(deferred_start::transition(Some(&terminal), &intent, &key).is_err());
        assert!(deferred_start::transition(Some(&terminal), &terminal, &key).is_err());
        assert!(deferred_start::transition(None, &terminal, &key).is_err());
    }
    let mut changed = intent.clone();
    changed["marker"]["deferrals"] = value!(2);
    assert!(deferred_start::validate(&changed, &key).is_err());
    let mut current_boot = intent;
    current_boot["boot_id"] = value!(OTHER);
    assert!(deferred_start::validate(&current_boot, &key).is_err());
    let next = deferred::next(Some(&marker), "authority", OTHER, 11).unwrap();
    assert_ne!(deferred_start::id("authority", &next).unwrap(), key);
}

#[test]
fn authority_can_dispatch_the_same_debt_after_an_interrupted_boot() {
    let next_boot = "33333333-3333-4333-8333-333333333333";
    let marker = deferred::next(None, "authority", OTHER, 10).unwrap();
    let first = deferred_start::request_id("authority", &marker, BOOT).unwrap();
    let retry = deferred_start::request_id("authority", &marker, next_boot).unwrap();
    assert_ne!(first, retry);
    let intent = value!({"schema":1,"id":first,"action":"authority","boot_id":BOOT,
        "marker":marker,"phase":"intent"});
    deferred_start::transition(None, &intent, &first).unwrap();
    let mut resumed = intent.clone();
    resumed["boot_id"] = value!(next_boot);
    assert!(deferred_start::validate(&resumed, &first).is_err());
    resumed["id"] = value!(retry);
    deferred_start::transition(None, &resumed, &retry).unwrap();

    let trim = deferred::next(None, "trim", OTHER, 10).unwrap();
    assert_eq!(
        deferred_start::request_id("trim", &trim, BOOT).unwrap(),
        deferred_start::request_id("trim", &trim, next_boot).unwrap(),
    );
}

#[test]
fn authority_unit_waits_for_dispatch_and_retries_only_typed_contention() {
    let unit = include_str!(
        "../../../../native-policy/root/usr/lib/systemd/system/enzimos-authority-refresh.service"
    );
    for setting in [
        "After=enzimos-deferred.service",
        "Restart=no",
        "RestartForceExitStatus=75",
        "RestartMode=direct",
    ] {
        assert!(
            unit.lines().any(|line| line == setting),
            "missing {setting}"
        );
    }
}

#[test]
fn authority_unit_limits_contention_to_sixty_delayed_retries() {
    let unit = include_str!(
        "../../../../native-policy/root/usr/lib/systemd/system/enzimos-authority-refresh.service"
    );
    let (_, settings) = unit.split_once("[Unit]\n").unwrap();
    let (unit_settings, service_settings) = settings.split_once("[Service]\n").unwrap();
    assert!(
        unit_settings
            .lines()
            .any(|line| line == "StartLimitIntervalSec=infinity")
    );
    assert!(
        unit_settings
            .lines()
            .any(|line| line == "StartLimitBurst=61")
    );
    assert!(
        service_settings
            .lines()
            .any(|line| line == "RestartSec=30s")
    );
}
