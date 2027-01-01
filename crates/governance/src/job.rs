//! What a caller (a person, the API or an agent) may ask for.

use serde::{Deserialize, Serialize};

use crate::{AssessmentId, AuthorizationId, JobId, Target};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestType {
    /// Port and service discovery.
    Recon,
    /// ZAP, OpenVAS or Nessus scanning.
    VulnerabilityScan,
    /// Non-destructive confirmation of a finding.
    Validation,
    /// Atomic Red Team or Caldera, on the operator's own endpoints.
    AdversaryEmulation,
    /// Single-origin load test.
    LoadTest,
    /// DDoS defense validation, delegated to a contracted provider.
    DdosDefenseValidation,
    /// Read-only check that telemetry and alerts fired.
    DetectionCheck,
    // New kinds go at the end: the order is part of what was signed.
    /// A few ordinary connection attempts, to see what a firewall lets through.
    FirewallTest,
    /// A handful of ordinary requests to a website, as a browser would send.
    WebsiteCheck,
}

/// `Safe < Elevated`; the ordering is used by the policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskMode {
    Safe,
    Elevated,
}

/// A request to run one job. It carries no authority: the engine checks every
/// field against the signed authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRequest {
    pub job_id: JobId,
    pub authorization_id: AuthorizationId,
    pub assessment_id: AssessmentId,
    pub requested_by: String,
    pub test_type: TestType,
    pub target: Target,
    pub risk: RiskMode,
    pub duration_secs: u32,
    /// Required for load tests and DDoS defense validation.
    #[serde(default)]
    pub rps: Option<u32>,
    /// Required for load tests and DDoS defense validation.
    #[serde(default)]
    pub concurrency: Option<u32>,
}

impl TestType {
    /// The least risk this kind of test can honestly be declared at.
    pub fn inherent_risk(self) -> RiskMode {
        match self {
            Self::Recon
            | Self::VulnerabilityScan
            | Self::Validation
            | Self::DetectionCheck
            | Self::FirewallTest
            | Self::WebsiteCheck => RiskMode::Safe,
            Self::AdversaryEmulation | Self::LoadTest | Self::DdosDefenseValidation => {
                RiskMode::Elevated
            }
        }
    }

    /// Tests that put load on a target must state their rate and concurrency.
    pub fn generates_load(self) -> bool {
        matches!(self, Self::LoadTest | Self::DdosDefenseValidation)
    }
}

impl JobRequest {
    /// The caller's declared risk, raised to the test type's inherent risk.
    pub fn effective_risk(&self) -> RiskMode {
        self.risk.max(self.test_type.inherent_risk())
    }
}
