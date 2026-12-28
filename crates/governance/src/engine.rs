//! The policy engine: deny by default, collect every reason, audit the result.

use std::{fmt, sync::Arc};

use serde::Serialize;

use crate::{
    ApprovalLedger, ApprovalToken, AuditError, AuditEvent, AuditLog, Clock, JobId, JobRequest,
    KillScope, KillSwitch, Limits, RiskMode, SecretKey, SignedAuthorization, Target, TestType,
    Timestamp,
};

/// Why a job was refused. Serialises with a stable `code` for the API and dashboard.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, thiserror::Error)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum DenyReason {
    #[error("an emergency stop is on, for {}", reach(scope))]
    KillSwitchEngaged { scope: KillScope },
    #[error("the emergency stop can't be read, so it counts as on: {error}")]
    KillSwitchUnavailable { error: String },

    #[error(
        "the signature on this scope is not valid: it was changed, or signed on another computer"
    )]
    InvalidSignature,
    #[error("the job names a different authorization")]
    AuthorizationMismatch,
    #[error("the job names a different assessment")]
    AssessmentMismatch,
    #[error("the signed time doesn't start until {opens}")]
    WindowNotOpen { opens: Timestamp },
    #[error("the signed time ended at {closed}")]
    WindowClosed { closed: Timestamp },
    #[error("the authorization expired at {expired}")]
    AuthorizationExpired { expired: Timestamp },
    #[error("it could run until {ends}, but the signed time ends at {limit}")]
    WouldOverrun { ends: Timestamp, limit: Timestamp },
    #[error("{target} is not in the signed scope")]
    TargetNotAllowed { target: Target },
    #[error("the signed scope doesn't allow this kind of test ({test_type:?})")]
    TestTypeNotAllowed { test_type: TestType },
    #[error("the job needs {required:?} risk but the authorization allows {granted:?}")]
    RiskExceedsGrant { required: RiskMode, granted: RiskMode },
    #[error("{} must be greater than zero", plain(field))]
    ZeroLimit { field: &'static str },
    #[error("{} must be stated for a test that generates load", plain(field))]
    LimitRequired { field: &'static str },
    #[error("{} is {requested}, over the signed limit of {max}", plain(field))]
    LimitExceeded { field: &'static str, requested: u32, max: u32 },

    #[error("an elevated-risk job needs a human approval")]
    ApprovalRequired,
    #[error("the approval's signature is not valid")]
    ApprovalInvalidSignature,
    #[error("the approval is for a different job, or the job changed after approval")]
    ApprovalForDifferentJob,
    #[error("the approval is dated in the future")]
    ApprovalNotYetValid,
    #[error("the approval expired at {expired}")]
    ApprovalExpired { expired: Timestamp },
    #[error("the approval has already been used")]
    ApprovalAlreadyUsed,
    #[error("the approval ledger is unavailable: {error}")]
    ApprovalLedgerUnavailable { error: String },

    #[error("the decision could not be audited: {error}")]
    AuditUnavailable { error: String },
}

fn reach(scope: &KillScope) -> &'static str {
    match scope {
        KillScope::Global => "all scans",
        KillScope::Assessment(_) => "this assessment",
    }
}

fn plain(field: &str) -> &str {
    match field {
        "duration_secs" => "the time in seconds",
        "rps" => "the rate per second",
        "concurrency" => "the number at once",
        other => other,
    }
}

/// A refusal, with every reason found.
#[derive(Debug)]
pub struct Denial {
    pub job_id: JobId,
    pub reasons: Vec<DenyReason>,
}

impl std::error::Error for Denial {}

impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "job {} denied", self.job_id)?;
        self.reasons.iter().try_for_each(|r| write!(f, "\n  - {r}"))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("authorizations and approvals must be signed with different keys")]
    KeysNotDistinct,
}

/// Proof that the engine approved one job. See the crate docs: it can't be
/// forged or cloned, and [`PolicyEngine::run`] consumes it.
#[derive(Debug)]
#[must_use = "a permit does nothing until it is run"]
pub struct JobPermit {
    job: JobRequest,
    limits: Limits,
    deadline: Timestamp,
}

impl JobPermit {
    pub fn job(&self) -> &JobRequest {
        &self.job
    }

    /// The only target the job may touch.
    pub fn target(&self) -> &Target {
        &self.job.target
    }

    /// Limits the adapter must enforce: what the job asked for, or the
    /// authorization's cap where it didn't say.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// The job is stopped at this moment. Waiting to start doesn't extend it.
    pub fn deadline(&self) -> Timestamp {
        self.deadline
    }
}

pub struct PolicyEngine {
    authorization_key: SecretKey,
    approval_key: SecretKey,
    ledger: Box<dyn ApprovalLedger>,
    pub(crate) kill_switch: Arc<dyn KillSwitch>,
    audit: AuditLog,
    pub(crate) clock: Arc<dyn Clock>,
}

impl PolicyEngine {
    pub fn new(
        authorization_key: SecretKey,
        approval_key: SecretKey,
        ledger: Box<dyn ApprovalLedger>,
        kill_switch: Arc<dyn KillSwitch>,
        audit: AuditLog,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, EngineError> {
        if authorization_key.same_as(&approval_key) {
            return Err(EngineError::KeysNotDistinct);
        }
        Ok(Self { authorization_key, approval_key, ledger, kill_switch, audit, clock })
    }

    /// Whether this authorization was signed with this engine's key and is
    /// unchanged. For showing a status only: `authorize` makes the decision.
    pub fn is_genuine(&self, authorization: &SignedAuthorization) -> bool {
        authorization.is_signed_by(&self.authorization_key)
    }

    /// Decides one job. The approval is used up only if everything else passes.
    pub fn authorize(
        &self,
        authorization: &SignedAuthorization,
        job: &JobRequest,
        approval: Option<&ApprovalToken>,
    ) -> Result<JobPermit, Denial> {
        let now = self.clock.now();
        let approval = approval.filter(|_| job.effective_risk() == RiskMode::Elevated);

        let mut reasons = self.kill_switch_reasons(job);
        reasons.extend(self.authorization_reasons(authorization, job, now));
        reasons.extend(self.approval_reasons(job, approval, now));
        if let (true, Some(token)) = (reasons.is_empty(), approval) {
            reasons.extend(match self.ledger.consume(token.id()) {
                Ok(true) => None,
                Ok(false) => Some(DenyReason::ApprovalAlreadyUsed),
                Err(e) => Some(DenyReason::ApprovalLedgerUnavailable { error: e.to_string() }),
            });
        }

        let caps = authorization.grant.limits;
        let permit = JobPermit {
            limits: Limits {
                duration_secs: job.duration_secs,
                rps: job.rps.unwrap_or(caps.rps),
                concurrency: job.concurrency.unwrap_or(caps.concurrency),
            },
            deadline: now.plus_secs(job.duration_secs),
            job: job.clone(),
        };
        let event = if reasons.is_empty() {
            AuditEvent::JobPermitted {
                job: job.clone(),
                limits: permit.limits,
                deadline: permit.deadline,
                approval_id: approval.map(ApprovalToken::id),
            }
        } else {
            AuditEvent::JobDenied { job: job.clone(), reasons: reasons.clone() }
        };
        if let Err(e) = self.audit.append(now, &event) {
            reasons.push(DenyReason::AuditUnavailable { error: e.to_string() });
        }

        if reasons.is_empty() { Ok(permit) } else { Err(Denial { job_id: job.job_id, reasons }) }
    }

    fn kill_switch_reasons(&self, job: &JobRequest) -> Vec<DenyReason> {
        match self.kill_switch.engaged(job.assessment_id) {
            Ok(None) => vec![],
            Ok(Some(scope)) => vec![DenyReason::KillSwitchEngaged { scope }],
            Err(e) => vec![DenyReason::KillSwitchUnavailable { error: e.to_string() }],
        }
    }

    fn authorization_reasons(
        &self,
        authorization: &SignedAuthorization,
        job: &JobRequest,
        now: Timestamp,
    ) -> Vec<DenyReason> {
        let grant = &authorization.grant;
        let mut reasons = vec![];
        let mut deny_if = |failed: bool, reason: DenyReason| {
            if failed {
                reasons.push(reason);
            }
        };

        deny_if(!authorization.is_signed_by(&self.authorization_key), DenyReason::InvalidSignature);
        deny_if(job.authorization_id != grant.authorization_id, DenyReason::AuthorizationMismatch);
        deny_if(job.assessment_id != grant.assessment_id, DenyReason::AssessmentMismatch);

        let (start, end, expiry) = (grant.window.start, grant.window.end, grant.expires_at);
        deny_if(now < start, DenyReason::WindowNotOpen { opens: start });
        deny_if(now >= end, DenyReason::WindowClosed { closed: end });
        deny_if(now >= expiry, DenyReason::AuthorizationExpired { expired: expiry });
        let (ends, limit) = (now.plus_secs(job.duration_secs), end.min(expiry));
        deny_if(now < limit && ends > limit, DenyReason::WouldOverrun { ends, limit });

        deny_if(
            !grant.targets.iter().any(|allowed| allowed.covers(&job.target)),
            DenyReason::TargetNotAllowed { target: job.target.clone() },
        );
        deny_if(
            !grant.test_types.contains(&job.test_type),
            DenyReason::TestTypeNotAllowed { test_type: job.test_type },
        );
        let (required, granted) = (job.effective_risk(), grant.max_risk);
        deny_if(required > granted, DenyReason::RiskExceedsGrant { required, granted });

        for (field, requested, max) in [
            ("duration_secs", Some(job.duration_secs), grant.limits.duration_secs),
            ("rps", job.rps, grant.limits.rps),
            ("concurrency", job.concurrency, grant.limits.concurrency),
        ] {
            match requested {
                Some(0) => deny_if(true, DenyReason::ZeroLimit { field }),
                Some(requested) => {
                    deny_if(requested > max, DenyReason::LimitExceeded { field, requested, max });
                }
                None => {
                    deny_if(job.test_type.generates_load(), DenyReason::LimitRequired { field })
                }
            }
        }
        reasons
    }

    fn approval_reasons(
        &self,
        job: &JobRequest,
        approval: Option<&ApprovalToken>,
        now: Timestamp,
    ) -> Vec<DenyReason> {
        let Some(token) = approval else {
            return match job.effective_risk() {
                RiskMode::Safe => vec![],
                RiskMode::Elevated => vec![DenyReason::ApprovalRequired],
            };
        };
        let mut reasons = vec![];
        if !token.is_signed_by(&self.approval_key) {
            reasons.push(DenyReason::ApprovalInvalidSignature);
        }
        if !token.is_for(job) {
            reasons.push(DenyReason::ApprovalForDifferentJob);
        }
        if now < token.issued_at() {
            reasons.push(DenyReason::ApprovalNotYetValid);
        }
        if now >= token.expires_at() {
            reasons.push(DenyReason::ApprovalExpired { expired: token.expires_at() });
        }
        reasons
    }

    pub(crate) fn record(&self, event: AuditEvent) -> Result<(), AuditError> {
        self.audit.append(self.clock.now(), &event).map(|_| ())
    }

    /// Stops first and records second, so a broken audit log can't block an
    /// emergency stop. An error can mean "stopped, but not recorded".
    pub fn engage_kill_switch(
        &self,
        scope: KillScope,
        by: &str,
        reason: &str,
    ) -> Result<(), AuditError> {
        self.kill_switch.engage(scope)?;
        self.record(AuditEvent::KillSwitchEngaged { scope, by: by.into(), reason: reason.into() })
    }

    /// Records first, so testing never resumes without a trace.
    pub fn release_kill_switch(
        &self,
        scope: KillScope,
        by: &str,
        reason: &str,
    ) -> Result<(), AuditError> {
        self.record(AuditEvent::KillSwitchReleased {
            scope,
            by: by.into(),
            reason: reason.into(),
        })?;
        Ok(self.kill_switch.release(scope)?)
    }
}
