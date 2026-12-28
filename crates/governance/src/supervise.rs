//! Runs a permitted job and stops it when it may no longer continue.

use std::{
    io,
    process::Child,
    thread,
    time::{Duration, Instant},
};

use serde::Serialize;

use crate::{AuditError, AuditEvent, JobPermit, KillScope, PolicyEngine};

/// The kill switch is checked at least this often, whatever the caller asks for.
const MAX_POLL: Duration = Duration::from_secs(1);
const STOP_ATTEMPTS: u32 = 3;

/// Something the engine can watch and stop: a process, a container, or a job
/// at a contracted provider.
pub trait RunningJob {
    fn is_finished(&mut self) -> io::Result<bool>;
    /// Stops the job. Return `Ok` only when it has really stopped.
    fn stop(&mut self) -> io::Result<()>;
}

/// Kills the direct child only. A tool that starts its own children should run
/// in a container and be stopped through that.
impl RunningJob for Child {
    fn is_finished(&mut self) -> io::Result<bool> {
        Ok(self.try_wait()?.is_some())
    }

    fn stop(&mut self) -> io::Result<()> {
        self.kill()?;
        self.wait().map(|_| ())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    KillSwitch(KillScope),
    KillSwitchUnavailable,
    DeadlineReached,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum RunOutcome {
    Finished,
    Stopped(StopReason),
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error(transparent)]
    Audit(#[from] AuditError),
    #[error("the job could not be launched: {0}")]
    Launch(io::Error),
    #[error("the job could not be observed, so it was stopped: {0}")]
    Poll(io::Error),
    #[error("THE JOB MAY STILL BE RUNNING, stopping it failed: {0}")]
    StopFailed(io::Error),
}

impl PolicyEngine {
    /// Launches a permitted job and watches it until it finishes, the kill
    /// switch flips, or its deadline passes. `launch` is the only code that
    /// receives the permit, so it is the only place that learns the target.
    pub fn run<J: RunningJob>(
        &self,
        permit: JobPermit,
        poll: Duration,
        launch: impl FnOnce(&JobPermit) -> io::Result<J>,
    ) -> Result<RunOutcome, RunError> {
        let job_id = permit.job().job_id;
        // Also measured on the monotonic clock, which can't be set back.
        let time_left = permit.deadline().secs_since(self.clock.now());
        let (started, time_left) = (Instant::now(), Duration::from_secs(time_left));
        let must_stop = || self.must_stop(&permit, started.elapsed() >= time_left);

        if let Some(reason) = must_stop() {
            self.record(AuditEvent::JobStopped { job_id, reason: reason.clone() })?;
            return Ok(RunOutcome::Stopped(reason));
        }
        self.record(AuditEvent::JobStarted { job_id })?;

        let result = launch(&permit).map_err(RunError::Launch).and_then(|mut job| {
            loop {
                match job.is_finished() {
                    Ok(true) => return Ok(RunOutcome::Finished),
                    Ok(false) => {}
                    Err(e) => return stop(&mut job).and(Err(RunError::Poll(e))),
                }
                if let Some(reason) = must_stop() {
                    return stop(&mut job).map(|()| RunOutcome::Stopped(reason));
                }
                thread::sleep(poll.min(MAX_POLL));
            }
        });

        self.record(match &result {
            Ok(RunOutcome::Finished) => AuditEvent::JobFinished { job_id },
            Ok(RunOutcome::Stopped(reason)) => {
                AuditEvent::JobStopped { job_id, reason: reason.clone() }
            }
            Err(e) => AuditEvent::JobFailed { job_id, error: e.to_string() },
        })
        // A job that may still be running matters more than a failed audit write.
        .or_else(|e| if result.is_err() { Ok(()) } else { Err(e) })?;
        result
    }

    fn must_stop(&self, permit: &JobPermit, out_of_time: bool) -> Option<StopReason> {
        match self.kill_switch.engaged(permit.job().assessment_id) {
            Err(_) => Some(StopReason::KillSwitchUnavailable),
            Ok(Some(scope)) => Some(StopReason::KillSwitch(scope)),
            Ok(None) if out_of_time || self.clock.now() >= permit.deadline() => {
                Some(StopReason::DeadlineReached)
            }
            Ok(None) => None,
        }
    }
}

fn stop(job: &mut impl RunningJob) -> Result<(), RunError> {
    let mut attempt = 1;
    loop {
        match job.stop() {
            Ok(()) => return Ok(()),
            Err(e) if attempt == STOP_ATTEMPTS => return Err(RunError::StopFailed(e)),
            Err(_) => attempt += 1,
        }
        thread::sleep(Duration::from_millis(100));
    }
}
