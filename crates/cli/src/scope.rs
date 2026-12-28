//! Drafting a scope and describing it to the person who will sign it.

use std::{fs, ops::RangeInclusive};

use anyhow::{Context, Result, bail};
use jiff::tz::TimeZone;
use sentinel_governance::{
    AssessmentId, AuditEvent, AuthorizationGrant, AuthorizationId, Clock, Limits, RiskMode,
    SystemClock, Target, TestType, TestWindow, Timestamp, sign_authorization,
};

use crate::{
    assessment::Assessment,
    files::{replace_json, write_new_json},
    person::confirm,
    state::State,
    terminal,
};

const HOURS: RangeInclusive<u64> = 1..=168;
const MINUTES: RangeInclusive<u64> = 1..=240;
const RATE: RangeInclusive<u64> = 1..=1000;
const PARALLEL: RangeInclusive<u64> = 1..=100;

/// What someone wants permission for.
pub struct Wanted {
    pub owner: String,
    pub targets: Vec<String>,
    /// With an offset, or else in this computer's time. `None` means now.
    pub start: Option<String>,
    pub hours: u32,
    pub max_minutes: u32,
    pub max_rate: u32,
    pub max_parallel: u32,
}

/// Writes a scope for a person to read and sign. It permits nothing by itself.
pub fn draft(assessment: &Assessment, wanted: &Wanted) -> Result<AuthorizationGrant> {
    if assessment.is_signed() {
        bail!(
            "the scope in {} is already signed; use a new folder for a new scope",
            assessment.dir().display()
        );
    }
    let grant = grant(wanted)?;
    fs::create_dir_all(assessment.dir()).with_context(|| assessment.dir().display().to_string())?;
    replace_json(&assessment.scope_file(), &grant)?;
    Ok(grant)
}

fn grant(wanted: &Wanted) -> Result<AuthorizationGrant> {
    if wanted.owner.trim().is_empty() {
        bail!("say who owns these systems, or who gave written permission to test them");
    }
    within_limits(wanted.hours, wanted.max_minutes, wanted.max_rate, wanted.max_parallel)?;
    let target = |text: &String| -> Result<Target> {
        let target: Target = text.trim().parse()?;
        if !sentinel_nmap::supports(&target) {
            bail!("a port scan needs an IP address or CIDR, not the name {target}");
        }
        Ok(target)
    };
    let start = wanted.start.as_deref().map_or_else(|| Ok(SystemClock.now()), moment)?;
    let end = start.plus_secs(wanted.hours * 3600);
    let grant = AuthorizationGrant {
        authorization_id: AuthorizationId::random(),
        assessment_id: AssessmentId::random(),
        issued_by: wanted.owner.trim().to_owned(),
        targets: wanted.targets.iter().map(target).collect::<Result<_>>()?,
        test_types: [TestType::Recon].into(),
        max_risk: RiskMode::Safe,
        window: TestWindow { start, end },
        limits: Limits {
            duration_secs: wanted.max_minutes * 60,
            rps: wanted.max_rate,
            concurrency: wanted.max_parallel,
        },
        expires_at: end,
    };
    grant.validate()?;
    Ok(grant)
}

/// The most that any scope may allow, however it was written.
fn within_limits(
    hours: impl Into<u64>,
    minutes: impl Into<u64>,
    rate: impl Into<u64>,
    parallel: impl Into<u64>,
) -> Result<()> {
    for (name, value, allowed) in [
        ("hours", hours.into(), HOURS),
        ("max-minutes", minutes.into(), MINUTES),
        ("max-rate", rate.into(), RATE),
        ("max-parallel", parallel.into(), PARALLEL),
    ] {
        if !allowed.contains(&value) {
            bail!("{name} must be within {allowed:?}, not {value}");
        }
    }
    Ok(())
}

fn moment(text: &str) -> Result<Timestamp> {
    let local = || TimeZone::system().to_timestamp(text.parse()?).map(Timestamp::from);
    text.parse().or_else(|_| local()).ok().with_context(|| {
        format!(
            "can't read the time {text:?}; write 2026-12-31 22:00 for this computer's time, \
             or 2026-12-31T22:00:00+05:30"
        )
    })
}

/// A moment in this computer's own time, for people.
pub fn local(t: Timestamp) -> String {
    TimeZone::system().to_datetime(t.into()).strftime("%a %-d %b %Y %H:%M").to_string()
}

pub fn window(grant: &AuthorizationGrant) -> String {
    let (start, end) = (grant.window.start, grant.window.end.min(grant.expires_at));
    format!("{} to {} (this computer's time)", local(start), local(end))
}

pub fn targets(grant: &AuthorizationGrant) -> String {
    grant.targets.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

pub fn limits(limits: Limits) -> String {
    let time = match limits.duration_secs {
        s if s.is_multiple_of(60) => format!("{} minutes", s / 60),
        s => format!("{s} seconds"),
    };
    format!("at most {time}, {} probes a second, {} at once", limits.rps, limits.concurrency)
}

/// What a person should think about before signing.
pub fn warnings(grant: &AuthorizationGrant) -> Vec<String> {
    let public: Vec<_> =
        grant.targets.iter().filter(|t| !t.is_private()).map(ToString::to_string).collect();
    if public.is_empty() {
        return vec![];
    }
    vec![format!(
        "This is on the public internet: {}. Scanning a system you don't own, without written \
         permission, may be illegal. A cloud or hosting provider may have rules too.",
        public.join(", ")
    )]
}

/// The whole scope in plain words. The person signing sees exactly this.
pub fn describe(grant: &AuthorizationGrant) -> String {
    let tests: Vec<_> = grant.test_types.iter().map(|t| test_name(*t)).collect();
    let mut text = format!(
        "Owner:      {}\nAddresses:  {}\nTests:      {}\nWhen:       {}\nEach scan:  {}\n",
        grant.issued_by,
        targets(grant),
        tests.join(", "),
        window(grant),
        limits(grant.limits),
    );
    if grant.max_risk == RiskMode::Elevated {
        text += "Risk:       ELEVATED jobs are possible, each only with your approval\n";
    }
    for warning in warnings(grant) {
        text += &format!("\nWARNING: {warning}\n");
    }
    text
}

pub fn test_name(test: TestType) -> &'static str {
    match test {
        TestType::Recon => "port scan",
        TestType::VulnerabilityScan => "vulnerability scan",
        TestType::Validation => "non-destructive validation",
        TestType::AdversaryEmulation => "ADVERSARY EMULATION (elevated risk)",
        TestType::LoadTest => "LOAD TEST (elevated risk)",
        TestType::DdosDefenseValidation => "DDOS DEFENSE VALIDATION (elevated risk)",
        TestType::DetectionCheck => "detection check",
    }
}

/// Shows the scope and signs it if the person at the terminal agrees.
pub fn sign(state: &State, assessment: &Assessment) -> Result<()> {
    if assessment.is_signed() {
        bail!("the scope in {} is already signed", assessment.dir().display());
    }
    // Checked before it is shown: the draft is an ordinary file, so it can hold
    // anything, including text that would change what the person sees.
    let grant = assessment.scope()?;
    grant.validate()?;
    let end = grant.window.end.min(grant.expires_at);
    let hours = end.secs_since(grant.window.start).div_ceil(3600);
    let Limits { duration_secs, rps, concurrency } = grant.limits;
    within_limits(hours, duration_secs.div_ceil(60), rps, concurrency)?;
    println!("{}", describe(&grant));
    if SystemClock.now() >= end {
        bail!("the time in this scope is already over; draft it again");
    }
    confirm(
        "Type authorized if you own every address above or have written permission to test it",
        "authorized",
    )?;
    state.ensure()?;
    // The scope that was shown, not the file, which may have changed since.
    let signed = sign_authorization(&state.key("authorization")?, grant.clone())?;
    state.audit_log()?.append(SystemClock.now(), &AuditEvent::AuthorizationSigned { grant })?;
    write_new_json(&assessment.authorization_file(), &signed)?;
    println!("Signed. Scans within this scope are possible until {}.", local(end));
    println!("To stop everything before then: {}", terminal::command(state, &["stop"])?);
    Ok(())
}
