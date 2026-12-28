use std::{
    cell::Cell,
    fs, io,
    process::{Child, Command},
    rc::Rc,
    time::{Duration, Instant},
};

use sentinel_governance::*;

use crate::rig::*;

const POLL: Duration = Duration::from_millis(10);

/// A real process that would run for about 30 seconds.
fn long_process() -> io::Result<Child> {
    if cfg!(windows) {
        Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
    } else {
        Command::new("sleep").arg("30").spawn()
    }
}

fn short_process() -> io::Result<Child> {
    if cfg!(windows) {
        Command::new("cmd").args(["/C", "exit"]).spawn()
    } else {
        Command::new("true").spawn()
    }
}

/// Counts calls to `stop`; finishes after `polls` checks.
struct Fake {
    polls: u32,
    stops: Rc<Cell<u32>>,
    poll_error: bool,
    stop_error: bool,
}

impl Fake {
    fn new(polls: u32) -> (Self, Rc<Cell<u32>>) {
        let stops = Rc::new(Cell::new(0));
        (Self { polls, stops: stops.clone(), poll_error: false, stop_error: false }, stops)
    }
}

impl RunningJob for Fake {
    fn is_finished(&mut self) -> io::Result<bool> {
        if self.poll_error {
            return Err(io::Error::other("lost contact"));
        }
        self.polls = self.polls.saturating_sub(1);
        Ok(self.polls == 0)
    }
    fn stop(&mut self) -> io::Result<()> {
        self.stops.set(self.stops.get() + 1);
        if self.stop_error { Err(io::Error::other("still running")) } else { Ok(()) }
    }
}

fn events(rig: &Rig) -> Vec<String> {
    fs::read_to_string(rig.audit_path())
        .unwrap()
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["body"]["event"].as_str().unwrap().to_owned()
        })
        .collect()
}

#[test]
fn a_job_that_finishes_is_reported_and_not_stopped() {
    let rig = Rig::new();
    let (fake, stops) = Fake::new(3);
    let outcome = rig.engine.run(rig.permit(&recon()), POLL, |_| Ok(fake)).unwrap();
    assert_eq!(outcome, RunOutcome::Finished);
    assert_eq!(stops.get(), 0);
    assert_eq!(events(&rig), ["job_permitted", "job_started", "job_finished"]);
}

#[test]
fn a_real_process_that_exits_is_noticed() {
    let rig = Rig::new();
    let outcome = rig.engine.run(rig.permit(&recon()), POLL, |_| short_process()).unwrap();
    assert_eq!(outcome, RunOutcome::Finished);
}

#[test]
fn stopping_a_real_process_leaves_it_dead() {
    let mut child = long_process().unwrap();
    RunningJob::stop(&mut child).unwrap();
    assert!(child.try_wait().unwrap().is_some(), "still running");
}

#[test]
fn flipping_the_kill_switch_ends_a_real_process_mid_run() {
    let rig = Rig::new();
    let permit = rig.permit(&recon());
    let kill = rig.kill.clone();
    let started = Instant::now();
    let outcome = std::thread::scope(|s| {
        s.spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            kill.engage(KillScope::Global).unwrap();
        });
        rig.engine.run(permit, POLL, |_| long_process()).unwrap()
    });
    assert_eq!(outcome, RunOutcome::Stopped(StopReason::KillSwitch(KillScope::Global)));
    assert!(started.elapsed() >= Duration::from_millis(300), "stopped before the switch flipped");
    assert!(started.elapsed() < Duration::from_secs(10), "process was not killed");
    assert_eq!(events(&rig), ["job_permitted", "job_started", "job_stopped"]);
}

#[test]
fn a_switch_flipped_after_the_permit_prevents_launch() {
    let rig = Rig::new();
    let permit = rig.permit(&recon());
    rig.kill.engage(KillScope::Global).unwrap();
    let outcome = rig
        .engine
        .run(permit, POLL, |_| -> io::Result<Fake> { panic!("launched despite the kill switch") })
        .unwrap();
    assert_eq!(outcome, RunOutcome::Stopped(StopReason::KillSwitch(KillScope::Global)));
}

#[test]
fn losing_sight_of_the_kill_switch_stops_the_job() {
    let rig = Rig::new();
    let (fake, stops) = Fake::new(u32::MAX);
    let kill_dir = rig.dir.path().join("kill");
    let outcome = rig
        .engine
        .run(rig.permit(&recon()), POLL, |_| {
            fs::remove_dir_all(kill_dir)?;
            Ok(fake)
        })
        .unwrap();
    assert_eq!(outcome, RunOutcome::Stopped(StopReason::KillSwitchUnavailable));
    assert_eq!(stops.get(), 1);
}

#[test]
fn a_job_is_stopped_at_its_deadline() {
    let rig = Rig::new();
    let (fake, stops) = Fake::new(u32::MAX);
    let outcome = rig
        .engine
        .run(rig.permit(&recon()), POLL, |_| {
            rig.clock.set("2027-01-10T11:10:00Z");
            Ok(fake)
        })
        .unwrap();
    assert_eq!(outcome, RunOutcome::Stopped(StopReason::DeadlineReached));
    assert_eq!(stops.get(), 1);
}

/// The test clock never moves here, as if someone froze or rewound system time.
#[test]
fn the_deadline_holds_even_if_the_wall_clock_stands_still() {
    let rig = Rig::new();
    let (fake, _) = Fake::new(u32::MAX);
    let started = Instant::now();
    let job = JobRequest { duration_secs: 1, ..recon() };
    let outcome = rig.engine.run(rig.permit(&job), POLL, |_| Ok(fake)).unwrap();
    assert_eq!(outcome, RunOutcome::Stopped(StopReason::DeadlineReached));
    assert!(started.elapsed() >= Duration::from_secs(1));
}

/// Runs for about 1.5 of its 600 seconds.
#[test]
fn a_job_well_inside_its_deadline_is_left_alone() {
    let rig = Rig::new();
    let (fake, stops) = Fake::new(150);
    let outcome = rig.engine.run(rig.permit(&recon()), POLL, |_| Ok(fake)).unwrap();
    assert_eq!(outcome, RunOutcome::Finished);
    assert_eq!(stops.get(), 0);
}

#[test]
fn a_permit_held_past_its_deadline_cannot_launch() {
    let rig = Rig::new();
    let permit = rig.permit(&recon());
    rig.clock.set("2027-01-10T11:10:00Z");
    let outcome =
        rig.engine.run(permit, POLL, |_| -> io::Result<Fake> { panic!("launched late") }).unwrap();
    assert_eq!(outcome, RunOutcome::Stopped(StopReason::DeadlineReached));
}

#[test]
fn a_job_we_can_no_longer_observe_is_stopped() {
    let rig = Rig::new();
    let (mut fake, stops) = Fake::new(1);
    fake.poll_error = true;
    let result = rig.engine.run(rig.permit(&recon()), POLL, |_| Ok(fake));
    assert!(matches!(result, Err(RunError::Poll(_))), "{result:?}");
    assert_eq!(stops.get(), 1);
    assert_eq!(events(&rig), ["job_permitted", "job_started", "job_failed"]);
}

#[test]
fn a_job_that_will_not_stop_is_retried_then_reported() {
    let rig = Rig::new();
    let (mut fake, stops) = Fake::new(u32::MAX);
    fake.stop_error = true;
    let result = rig.engine.run(rig.permit(&recon()), POLL, |_| {
        rig.kill.engage(KillScope::Global)?;
        Ok(fake)
    });
    assert!(matches!(result, Err(RunError::StopFailed(_))), "{result:?}");
    assert_eq!(stops.get(), 3);
    assert_eq!(events(&rig), ["job_permitted", "job_started", "job_failed"]);
}

#[test]
fn a_failed_launch_is_recorded() {
    let rig = Rig::new();
    let result = rig.engine.run(rig.permit(&recon()), POLL, |_| -> io::Result<Fake> {
        Err(io::Error::other("nmap not found"))
    });
    assert!(matches!(result, Err(RunError::Launch(_))), "{result:?}");
    assert_eq!(events(&rig), ["job_permitted", "job_started", "job_failed"]);
}

#[test]
fn a_job_whose_start_cannot_be_audited_is_not_launched() {
    let rig = Rig::new();
    let permit = rig.permit(&recon());
    fs::write(rig.audit_path(), "garbage\n").unwrap();
    let result =
        rig.engine.run(permit, POLL, |_| -> io::Result<Fake> { panic!("launched unaudited") });
    assert!(matches!(result, Err(RunError::Audit(_))), "{result:?}");
}
