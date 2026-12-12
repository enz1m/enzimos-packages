use super::*;
fn sh(script: &str, limit: usize) -> Result<Output> {
    run(
        "/usr/bin/sh",
        &["-c", script],
        &[],
        Duration::from_secs(10),
        limit,
    )
}
#[test]
fn exceeded_bounds_name_the_command_and_stream() {
    let Err(error) = sh("head -c 5000 /dev/zero", 4096) else {
        panic!("stdout bound not enforced")
    };
    assert!(
        error
            .0
            .starts_with("command output bound exceeded: /usr/bin/sh stdout"),
        "{}",
        error.0
    );
    let Err(error) = sh("head -c 70000 /dev/zero >&2", 32) else {
        panic!("stderr bound not enforced")
    };
    assert!(error.0.contains("/usr/bin/sh stderr"), "{}", error.0);
}

#[test]
fn command_progress_extends_inactivity_but_not_its_lifetime() {
    let start = Instant::now();
    let seconds = Duration::from_secs;
    let mut watchdog = Watchdog::new(start, seconds(60), Some(seconds(20)));
    for elapsed in [15, 30, 45, 59] {
        let now = start + seconds(elapsed);
        watchdog.check(now).unwrap();
        watchdog.activity(now);
    }
    assert!(
        watchdog
            .check(start + seconds(60))
            .unwrap_err()
            .0
            .contains("deadline")
    );
}

#[test]
fn command_without_progress_expires_at_the_inactivity_limit() {
    let start = Instant::now();
    let seconds = Duration::from_secs;
    let mut watchdog = Watchdog::new(start, seconds(60), Some(seconds(20)));
    watchdog.activity(start + seconds(10));
    watchdog.check(start + seconds(29)).unwrap();
    assert!(
        watchdog
            .check(start + seconds(30))
            .unwrap_err()
            .0
            .contains("stalled")
    );
}

#[test]
fn silent_child_work_renews_the_limit_but_sleep_does_not() {
    let run = |script| {
        run_with_inactivity(
            "/usr/bin/sh",
            &["-c", script],
            Duration::from_secs(8),
            Duration::from_millis(800),
            4096,
        )
    };
    let output =
        run("sh -c 'while :; do :; done' & pid=$!; sleep 2; kill $pid; wait $pid || :").unwrap();
    assert!(output.status.success());
    let Err(error) = run("sleep 4") else {
        panic!("sleep outlived inactivity limit")
    };
    assert!(error.0.contains("stalled"));
}
