//! A real engine on a temporary directory. Only the clock is fake.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use sentinel_governance::*;
use tempfile::TempDir;

pub const AUTHORIZATION: &str = "11111111-1111-4111-8111-111111111111";
pub const ASSESSMENT: &str = "22222222-2222-4222-8222-222222222222";
pub const JOB: &str = "33333333-3333-4333-8333-333333333333";
/// Any other valid id.
pub const OTHER: &str = "99999999-9999-4999-8999-999999999999";

pub fn at(s: &str) -> Timestamp {
    s.parse().unwrap()
}

pub fn target(s: &str) -> Target {
    s.parse().unwrap()
}

/// 32 bytes, all equal to `byte`.
pub fn key(byte: u8) -> SecretKey {
    SecretKey::from_hex(&format!("{byte:02x}").repeat(32)).unwrap()
}

pub struct TestClock(Mutex<Timestamp>);

impl TestClock {
    pub fn set(&self, t: &str) {
        *self.0.lock().unwrap() = at(t);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

/// Window 10:00-14:00, expires 15:00, 30 min / 500 rps / 50 concurrent.
pub fn grant() -> AuthorizationGrant {
    AuthorizationGrant {
        authorization_id: AUTHORIZATION.parse().unwrap(),
        assessment_id: ASSESSMENT.parse().unwrap(),
        issued_by: "ciso@example.com".into(),
        targets: ["203.0.113.10", "10.20.0.0/24", "app.example.com"].map(target).into(),
        test_types: [TestType::Recon, TestType::LoadTest].into(),
        max_risk: RiskMode::Elevated,
        window: TestWindow { start: at("2027-01-10T10:00:00Z"), end: at("2027-01-10T14:00:00Z") },
        limits: Limits { duration_secs: 1800, rps: 500, concurrency: 50 },
        expires_at: at("2027-01-10T15:00:00Z"),
    }
}

pub fn recon() -> JobRequest {
    JobRequest {
        job_id: JOB.parse().unwrap(),
        authorization_id: AUTHORIZATION.parse().unwrap(),
        assessment_id: ASSESSMENT.parse().unwrap(),
        requested_by: "agent:recon".into(),
        test_type: TestType::Recon,
        target: target("10.20.0.7"),
        risk: RiskMode::Safe,
        duration_secs: 600,
        rps: None,
        concurrency: None,
    }
}

pub fn load_test() -> JobRequest {
    JobRequest {
        test_type: TestType::LoadTest,
        target: target("app.example.com"),
        risk: RiskMode::Elevated,
        rps: Some(200),
        concurrency: Some(20),
        ..recon()
    }
}

pub struct Rig {
    pub dir: TempDir,
    pub clock: Arc<TestClock>,
    pub kill: Arc<FileKillSwitch>,
    pub engine: PolicyEngine,
}

impl Rig {
    /// Clock starts at 11:00, inside the window.
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        FileKillSwitch::create(dir.path().join("kill")).unwrap();
        FileApprovalLedger::create(dir.path().join("approvals")).unwrap();
        let clock = Arc::new(TestClock(Mutex::new(at("2027-01-10T11:00:00Z"))));
        let (engine, kill) = Self::engine(&dir, clock.clone());
        Self { dir, clock, kill, engine }
    }

    fn engine(dir: &TempDir, clock: Arc<TestClock>) -> (PolicyEngine, Arc<FileKillSwitch>) {
        let kill = Arc::new(FileKillSwitch::open(dir.path().join("kill")).unwrap());
        let engine = PolicyEngine::new(
            key(1),
            key(2),
            Box::new(FileApprovalLedger::open(dir.path().join("approvals")).unwrap()),
            kill.clone(),
            AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
            clock,
        )
        .unwrap();
        (engine, kill)
    }

    /// A second engine over the same state, as after a process restart.
    pub fn restarted(&self) -> PolicyEngine {
        Self::engine(&self.dir, self.clock.clone()).0
    }

    pub fn audit_path(&self) -> PathBuf {
        self.dir.path().join("audit.jsonl")
    }

    /// Reasons for denying `job` under a properly signed `grant`; empty if permitted.
    pub fn reasons(
        &self,
        grant: AuthorizationGrant,
        job: &JobRequest,
        token: Option<&ApprovalToken>,
    ) -> Vec<DenyReason> {
        self.reasons_signed(&signed(grant), job, token)
    }

    pub fn reasons_signed(
        &self,
        auth: &SignedAuthorization,
        job: &JobRequest,
        token: Option<&ApprovalToken>,
    ) -> Vec<DenyReason> {
        match self.engine.authorize(auth, job, token) {
            Ok(_) => vec![],
            Err(denial) => denial.reasons,
        }
    }

    pub fn permit(&self, job: &JobRequest) -> JobPermit {
        self.engine.authorize(&signed(grant()), job, None).unwrap()
    }
}

pub fn signed(grant: AuthorizationGrant) -> SignedAuthorization {
    sign_authorization(&key(1), grant).unwrap()
}

/// Issued at 11:00, valid for 15 minutes.
pub fn approve(job: &JobRequest) -> ApprovalToken {
    issue_approval(&key(2), job, "prakhar", at("2027-01-10T11:00:00Z"), 900).unwrap()
}
