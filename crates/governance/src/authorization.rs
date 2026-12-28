//! The signed authorization: the only source of targets in the system.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{
    AssessmentId, AuthorizationId, RiskMode, SecretKey, Signature, Target, TestType, Timestamp,
    crypto::Domain,
};

/// The longest name of an owner.
const MAX_OWNER: usize = 100;
/// The most targets in one scope.
const MAX_TARGETS: usize = 50;

/// Testing may happen from `start` up to, but not including, `end`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestWindow {
    pub start: Timestamp,
    pub end: Timestamp,
}

/// Quantitative caps. In a permit, these are the limits an adapter must enforce.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub duration_secs: u32,
    pub rps: u32,
    pub concurrency: u32,
}

/// What the asset owner agreed to. Field order is part of the signed form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizationGrant {
    pub authorization_id: AuthorizationId,
    pub assessment_id: AssessmentId,
    pub issued_by: String,
    pub targets: BTreeSet<Target>,
    pub test_types: BTreeSet<TestType>,
    pub max_risk: RiskMode,
    pub window: TestWindow,
    pub limits: Limits,
    pub expires_at: Timestamp,
}

/// A grant and its signature. Reading one proves nothing; only the engine
/// decides whether the signature holds.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedAuthorization {
    pub grant: AuthorizationGrant,
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum GrantError {
    #[error(
        "the owner's name must have 1 to {MAX_OWNER} characters, without line breaks or hidden ones"
    )]
    UnreadableOwner,
    #[error("the authorization names no targets")]
    NoTargets,
    #[error(
        "a scope can list at most {MAX_TARGETS} addresses or networks, so a person can check them"
    )]
    TooManyTargets,
    #[error("the authorization names no test types")]
    NoTestTypes,
    #[error("the testing window ends before it starts")]
    EmptyWindow,
    #[error("the authorization expires before its window opens")]
    ExpiresBeforeWindow,
    #[error("every limit must be greater than zero")]
    ZeroLimit,
}

impl AuthorizationGrant {
    /// Whether this grant could ever permit anything, and can be read by whoever signs it.
    pub fn validate(&self) -> Result<(), GrantError> {
        let Limits { duration_secs, rps, concurrency } = self.limits;
        if !is_readable(&self.issued_by) {
            return Err(GrantError::UnreadableOwner);
        }
        if self.targets.is_empty() {
            return Err(GrantError::NoTargets);
        }
        if self.targets.len() > MAX_TARGETS {
            return Err(GrantError::TooManyTargets);
        }
        if self.test_types.is_empty() {
            return Err(GrantError::NoTestTypes);
        }
        if self.window.end <= self.window.start {
            return Err(GrantError::EmptyWindow);
        }
        if self.expires_at <= self.window.start {
            return Err(GrantError::ExpiresBeforeWindow);
        }
        if [duration_secs, rps, concurrency].contains(&0) {
            return Err(GrantError::ZeroLimit);
        }
        Ok(())
    }
}

/// Whether a person who sees this name on a screen sees what it really says.
/// Line breaks and control characters can hide or redraw the text around them,
/// and direction marks can reorder it.
fn is_readable(name: &str) -> bool {
    let deceptive = |c: char| {
        c.is_control()
            || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{feff}')
            || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}')
    };
    !name.trim().is_empty() && name.chars().count() <= MAX_OWNER && !name.chars().any(deceptive)
}

/// Signs a grant, refusing one that could never permit anything. Call it only
/// when a person has said yes.
pub fn sign_authorization(
    key: &SecretKey,
    grant: AuthorizationGrant,
) -> Result<SignedAuthorization, GrantError> {
    grant.validate()?;
    let signature = key.sign(Domain::Authorization, &grant);
    Ok(SignedAuthorization { grant, signature })
}

impl SignedAuthorization {
    pub(crate) fn is_signed_by(&self, key: &SecretKey) -> bool {
        key.verifies(Domain::Authorization, &self.grant, &self.signature)
    }
}
