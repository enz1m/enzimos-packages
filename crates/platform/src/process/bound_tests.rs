use super::*;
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
