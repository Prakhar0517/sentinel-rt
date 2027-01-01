//! A policy engine of its own for each test, because there is no permit without one.
#![allow(clippy::unwrap_used, dead_code)]

use std::sync::Arc;

use sentinel_governance::*;

pub struct Rig {
    _dir: tempfile::TempDir,
    pub kill: Arc<FileKillSwitch>,
    pub engine: PolicyEngine,
}

impl Rig {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let kill = Arc::new(FileKillSwitch::create(dir.path().join("kill")).unwrap());
        let engine = PolicyEngine::new(
            SecretKey::from_hex(&"01".repeat(32)).unwrap(),
            SecretKey::from_hex(&"02".repeat(32)).unwrap(),
            Box::new(FileApprovalLedger::create(dir.path().join("approvals")).unwrap()),
            kill.clone(),
            AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
            Arc::new(SystemClock),
        )
        .unwrap();
        Self { _dir: dir, kill, engine }
    }

    pub fn permit(&self, on: &str, test_type: TestType, rps: u32) -> JobPermit {
        let now = SystemClock.now();
        let target: Target = on.parse().unwrap();
        let grant = AuthorizationGrant {
            authorization_id: AuthorizationId::random(),
            assessment_id: AssessmentId::random(),
            issued_by: "test".into(),
            targets: [target.clone()].into(),
            test_types: [test_type].into(),
            max_risk: RiskMode::Safe,
            window: TestWindow { start: now, end: now.plus_secs(3600) },
            limits: Limits { duration_secs: 600, rps, concurrency: 20 },
            expires_at: now.plus_secs(3600),
        };
        let job = JobRequest {
            job_id: JobId::random(),
            authorization_id: grant.authorization_id,
            assessment_id: grant.assessment_id,
            requested_by: "test".into(),
            test_type,
            target,
            risk: RiskMode::Safe,
            duration_secs: 60,
            rps: None,
            concurrency: None,
        };
        let key = SecretKey::from_hex(&"01".repeat(32)).unwrap();
        let signed = sign_authorization(&key, grant).unwrap();
        self.engine.authorize(&signed, &job, None).unwrap()
    }
}
