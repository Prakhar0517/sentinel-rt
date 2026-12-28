//! Governance core for Sentinel-RT.
//!
//! Everything that touches a target goes through [`PolicyEngine`]. It is
//! deterministic, contains no LLM, denies by default, and reports every reason
//! for a denial instead of stopping at the first.
//!
//! The only way to learn which target a job may touch is to hold a
//! [`JobPermit`], and only the engine can create one. Adapters take a permit,
//! never a host string, so skipping the policy check is a compile error:
//!
//! ```compile_fail,E0451
//! use sentinel_governance::{JobPermit, JobRequest, Limits, Timestamp};
//! fn forge(job: JobRequest, limits: Limits, deadline: Timestamp) -> JobPermit {
//!     JobPermit { job, limits, deadline } // fields are private
//! }
//! ```
//!
//! A permit is also single-use: it can't be cloned, and running a job consumes it.
//!
//! ```compile_fail,E0599
//! fn reuse(permit: sentinel_governance::JobPermit) {
//!     let _second = permit.clone();
//! }
//! ```

mod approval;
mod audit;
mod authorization;
mod crypto;
mod engine;
mod ids;
mod job;
mod kill_switch;
mod lock;
mod supervise;
mod target;
mod time;

pub use approval::{
    ApprovalError, ApprovalLedger, ApprovalToken, FileApprovalLedger, MAX_APPROVAL_TTL_SECS,
    issue_approval,
};
pub use audit::{AuditError, AuditEvent, AuditLog, AuditSink, ChainHead, verify_chain};
pub use authorization::{
    AuthorizationGrant, GrantError, Limits, SignedAuthorization, TestWindow, sign_authorization,
};
pub use crypto::{KeyError, SecretKey, Signature};
pub use engine::{Denial, DenyReason, EngineError, JobPermit, PolicyEngine};
pub use ids::{ApprovalId, AssessmentId, AuthorizationId, JobId};
pub use job::{JobRequest, RiskMode, TestType};
pub use kill_switch::{FileKillSwitch, KillScope, KillSwitch};
pub use lock::FileLock;
pub use supervise::{RunError, RunOutcome, RunningJob, StopReason};
pub use target::{Target, TargetError};
pub use time::{Clock, SystemClock, Timestamp};
