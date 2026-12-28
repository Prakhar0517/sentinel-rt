//! The emergency stop.

use anyhow::Result;
use sentinel_governance::{
    AuditEvent, Clock, Denial, DenyReason, KillScope, KillSwitch, SystemClock,
};

use crate::{state::State, terminal};

/// Stops first and records second. The outer result says whether the stop is
/// in effect, the inner one whether it was recorded.
///
/// It doesn't go through the engine, which needs intact keys and an intact
/// audit log. A stop has to work when those are what broke.
pub fn stop(state: &State, scope: KillScope, by: &str, reason: &str) -> Result<Result<()>> {
    state.kill_switch()?.engage(scope)?;
    let cut = |text: &str| text.chars().take(200).collect();
    let event = AuditEvent::KillSwitchEngaged { scope, by: cut(by), reason: cut(reason) };
    Ok(state.audit_log().and_then(|log| {
        log.append(SystemClock.now(), &event)?;
        Ok(())
    }))
}

/// How a person lifts the stop that caused this refusal, if one did.
pub fn way_back(state: &State, denial: &Denial, folder: &str) -> Result<Option<String>> {
    let stopped = denial.reasons.iter().find_map(|reason| match reason {
        DenyReason::KillSwitchEngaged { scope } => Some(*scope),
        _ => None,
    });
    let args = match stopped {
        None => return Ok(None),
        Some(KillScope::Global) => vec!["resume"],
        Some(KillScope::Assessment(_)) => vec!["resume", "--only", folder],
    };
    terminal::command(state, &args).map(Some)
}
