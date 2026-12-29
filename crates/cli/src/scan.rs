//! One port scan, from what was asked for to saved results.

use std::{
    fs, io,
    path::Path,
    process::Child,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use sentinel_governance::{
    AssessmentId, Clock, JobId, JobPermit, JobRequest, PolicyEngine, RiskMode, RunOutcome,
    RunningJob, SignedAuthorization, StopReason, SystemClock, Target, TestType, Timestamp,
};
use sentinel_nmap::{Host, Nmap};
use serde::{Deserialize, Serialize};

use crate::{assessment::ScanFiles, files::write_new_json, scope};

/// How often a running scan checks for a stop. Some apps allow a program less
/// than half a second to shut down.
const POLL: Duration = Duration::from_millis(100);

/// What someone asked for. Anything left out falls back to the signed scope.
#[derive(Default)]
pub struct Wanted {
    pub target: Option<String>,
    pub minutes: Option<u32>,
    pub rate: Option<u32>,
    pub parallel: Option<u32>,
}

/// A finished scan, as saved.
#[derive(Serialize, Deserialize)]
pub struct Scan {
    pub tool: String,
    pub nmap_version: String,
    pub job_id: JobId,
    pub assessment_id: AssessmentId,
    pub target: Target,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub hosts: Vec<Host>,
}

impl Scan {
    pub fn open_ports(&self) -> usize {
        self.hosts.iter().map(|h| h.open_ports().count()).sum()
    }
}

pub enum Ended {
    Finished(Scan),
    Stopped(StopReason),
}

/// Seconds allowed for the engine to decide after a request is made.
const SLACK: u64 = 2;

/// Turns a wish into a request. It carries no authority: the engine decides.
/// Call it just before asking, because it may use all the time that is left.
pub fn request(
    authorization: &SignedAuthorization,
    wanted: &Wanted,
    requested_by: &str,
) -> Result<JobRequest> {
    let grant = &authorization.grant;
    let target = match (&wanted.target, grant.targets.first()) {
        (Some(target), _) => target.trim().parse()?,
        (None, Some(only)) if grant.targets.len() == 1 => only.clone(),
        _ => anyhow::bail!("say which of these to scan: {}", scope::targets(grant)),
    };
    if !sentinel_nmap::supports(&target) {
        anyhow::bail!("a port scan needs an IP address or CIDR, not the name {target}");
    }
    // By default, whatever time the scope still allows.
    let left = grant.window.end.min(grant.expires_at).secs_since(SystemClock.now());
    let left = u32::try_from(left.saturating_sub(SLACK)).unwrap_or(u32::MAX).max(1);
    Ok(JobRequest {
        job_id: JobId::random(),
        authorization_id: grant.authorization_id,
        assessment_id: grant.assessment_id,
        requested_by: requested_by.to_owned(),
        test_type: TestType::Recon,
        target,
        risk: RiskMode::Safe,
        duration_secs: match wanted.minutes {
            Some(minutes) => minutes.saturating_mul(60),
            None => grant.limits.duration_secs.min(left),
        },
        rps: wanted.rate,
        concurrency: wanted.parallel,
    })
}

pub fn find_nmap(program: Option<&Path>) -> Result<Nmap> {
    let places = program.map_or_else(sentinel_nmap::usual_places, |p| vec![p.to_owned()]);
    sentinel_nmap::find(&places).context(
        "Nmap wasn't found on this computer; install it from https://nmap.org/download (on a \
             work computer, ask your IT team first)",
    )
}

/// Scans, and saves the results. Returns early if the engine stops the job or
/// `interrupted` becomes true.
pub fn run(
    engine: &PolicyEngine,
    permit: JobPermit,
    nmap: &Nmap,
    files: &ScanFiles,
    interrupted: &Arc<AtomicBool>,
) -> Result<Ended> {
    let (job, started_at) = (permit.job().clone(), SystemClock.now());
    let outcome = engine.run(permit, POLL, |permit| {
        let new = |path| fs::OpenOptions::new().write(true).create_new(true).open(path);
        let (output, messages) = (new(&files.evidence)?, new(&files.messages)?);
        let child = sentinel_nmap::launch(permit, &nmap.program, output, messages)?;
        Ok(Interruptible { child, interrupted: interrupted.clone() })
    });
    files.discard_empty()?;
    if let RunOutcome::Stopped(reason) = outcome? {
        return Ok(Ended::Stopped(reason));
    }
    // An empty file was just discarded, and reads as no output here.
    let output = fs::read_to_string(&files.evidence).unwrap_or_default();
    let hosts =
        sentinel_nmap::parse(&output, &job.target).map_err(|e| match files.last_words() {
            Some(said) => anyhow!("{e}. {said}"),
            None => e.into(),
        })?;
    let scan = Scan {
        tool: "nmap".into(),
        nmap_version: nmap.version.clone(),
        job_id: job.job_id,
        assessment_id: job.assessment_id,
        started_at,
        finished_at: SystemClock.now(),
        hosts,
        target: job.target,
    };
    write_new_json(&files.results, &scan)?;
    Ok(Ended::Finished(scan))
}

/// Why a scan ended early, in plain words.
pub fn explain(reason: &StopReason) -> &'static str {
    match reason {
        StopReason::KillSwitch(_) => "an emergency stop was given",
        StopReason::KillSwitchUnavailable => "the emergency stop could no longer be checked",
        StopReason::DeadlineReached => "it ran out of time",
    }
}

/// A flag that Ctrl+C or a request to terminate sets.
pub fn interruption() -> Result<Arc<AtomicBool>> {
    let interrupted = Arc::new(AtomicBool::new(false));
    let flag = interrupted.clone();
    ctrlc::set_handler(move || flag.store(true, Ordering::SeqCst))?;
    Ok(interrupted)
}

/// A child process that ends with this program, so it can't carry on with
/// nothing watching it.
struct Interruptible {
    child: Child,
    interrupted: Arc<AtomicBool>,
}

impl RunningJob for Interruptible {
    fn is_finished(&mut self) -> io::Result<bool> {
        if self.interrupted.load(Ordering::SeqCst) {
            return Err(io::Error::other("this program was told to quit"));
        }
        self.child.is_finished()
    }

    fn stop(&mut self) -> io::Result<()> {
        self.child.stop()
    }
}
