use sentinel_governance::{DenyReason::*, *};

use crate::rig::*;

#[test]
fn an_in_scope_safe_job_is_permitted() {
    let rig = Rig::new();
    let permit = rig.permit(&recon());
    assert_eq!(permit.target(), &target("10.20.0.7"));
    // Issued 11:00 + 600 s.
    assert_eq!(permit.deadline(), at("2027-01-10T11:10:00Z"));
    // Limits the job didn't state fall back to the grant's caps.
    assert_eq!(permit.limits(), Limits { duration_secs: 600, rps: 500, concurrency: 50 });
}

#[test]
fn a_permit_carries_the_requested_limits_not_the_caps() {
    let rig = Rig::new();
    let job = load_test();
    let permit = rig.engine.authorize(&signed(grant()), &job, Some(&approve(&job))).unwrap();
    assert_eq!(permit.limits(), Limits { duration_secs: 600, rps: 200, concurrency: 20 });
}

#[test]
fn unauthorized_target_is_denied() {
    let rig = Rig::new();
    let job = JobRequest { target: target("198.51.100.1"), ..recon() };
    assert_eq!(
        rig.reasons(grant(), &job, None),
        [TargetNotAllowed { target: target("198.51.100.1") }]
    );
}

#[test]
fn target_one_address_outside_the_cidr_is_denied() {
    let rig = Rig::new();
    let inside = JobRequest { target: target("10.20.0.255"), ..recon() };
    let outside = JobRequest { target: target("10.20.1.0"), ..recon() };
    assert_eq!(rig.reasons(grant(), &inside, None), []);
    assert_eq!(
        rig.reasons(grant(), &outside, None),
        [TargetNotAllowed { target: target("10.20.1.0") }]
    );
}

#[test]
fn the_window_includes_its_start_and_excludes_its_end() {
    let rig = Rig::new();
    let job = JobRequest { duration_secs: 1, ..recon() };

    rig.clock.set("2027-01-10T09:59:59Z");
    let opens = at("2027-01-10T10:00:00Z");
    assert_eq!(rig.reasons(grant(), &job, None), [WindowNotOpen { opens }]);

    rig.clock.set("2027-01-10T10:00:00Z");
    assert_eq!(rig.reasons(grant(), &job, None), []);

    rig.clock.set("2027-01-10T13:59:59Z");
    assert_eq!(rig.reasons(grant(), &job, None), []);

    rig.clock.set("2027-01-10T14:00:00Z");
    let closed = at("2027-01-10T14:00:00Z");
    assert_eq!(rig.reasons(grant(), &job, None), [WindowClosed { closed }]);
}

#[test]
fn a_job_that_would_run_past_the_window_is_denied() {
    let rig = Rig::new();
    rig.clock.set("2027-01-10T13:50:01Z");
    assert_eq!(
        rig.reasons(grant(), &recon(), None),
        [WouldOverrun { ends: at("2027-01-10T14:00:01Z"), limit: at("2027-01-10T14:00:00Z") }]
    );
}

#[test]
fn an_expired_authorization_is_denied_inside_its_window() {
    let rig = Rig::new();
    let expired = at("2027-01-10T11:00:00Z");
    let g = AuthorizationGrant { expires_at: expired, ..grant() };
    assert_eq!(rig.reasons(g, &recon(), None), [AuthorizationExpired { expired }]);
}

#[test]
fn a_job_that_would_run_past_expiry_is_denied() {
    let rig = Rig::new();
    let limit = at("2027-01-10T11:05:00Z");
    let g = AuthorizationGrant { expires_at: limit, ..grant() };
    assert_eq!(
        rig.reasons(g, &recon(), None),
        [WouldOverrun { ends: at("2027-01-10T11:10:00Z"), limit }]
    );
}

#[test]
fn a_job_for_another_authorization_or_assessment_is_denied() {
    let rig = Rig::new();
    let job = JobRequest { authorization_id: OTHER.parse().unwrap(), ..recon() };
    assert_eq!(rig.reasons(grant(), &job, None), [AuthorizationMismatch]);
    let job = JobRequest { assessment_id: OTHER.parse().unwrap(), ..recon() };
    assert_eq!(rig.reasons(grant(), &job, None), [AssessmentMismatch]);
}

#[test]
fn a_test_type_outside_the_grant_is_denied() {
    let rig = Rig::new();
    let job = JobRequest { test_type: TestType::VulnerabilityScan, ..recon() };
    assert_eq!(
        rig.reasons(grant(), &job, None),
        [TestTypeNotAllowed { test_type: TestType::VulnerabilityScan }]
    );
}

#[test]
fn quantities_at_the_cap_pass_and_one_over_is_denied() {
    let rig = Rig::new();
    let at_cap =
        JobRequest { duration_secs: 1800, rps: Some(500), concurrency: Some(50), ..load_test() };
    assert_eq!(rig.reasons(grant(), &at_cap, Some(&approve(&at_cap))), []);

    let over =
        JobRequest { duration_secs: 1801, rps: Some(501), concurrency: Some(51), ..load_test() };
    assert_eq!(
        rig.reasons(grant(), &over, Some(&approve(&over))),
        [
            LimitExceeded { field: "duration_secs", requested: 1801, max: 1800 },
            LimitExceeded { field: "rps", requested: 501, max: 500 },
            LimitExceeded { field: "concurrency", requested: 51, max: 50 },
        ]
    );
}

#[test]
fn zero_quantities_are_denied() {
    let rig = Rig::new();
    let job = JobRequest { duration_secs: 0, rps: Some(0), concurrency: Some(0), ..recon() };
    assert_eq!(
        rig.reasons(grant(), &job, None),
        [
            ZeroLimit { field: "duration_secs" },
            ZeroLimit { field: "rps" },
            ZeroLimit { field: "concurrency" },
        ]
    );
}

#[test]
fn load_generating_jobs_must_state_rate_and_concurrency() {
    let rig = Rig::new();
    let mut g = grant();
    g.test_types.insert(TestType::DdosDefenseValidation);
    for test_type in [TestType::LoadTest, TestType::DdosDefenseValidation] {
        let job = JobRequest { test_type, rps: None, concurrency: None, ..load_test() };
        assert_eq!(
            rig.reasons(g.clone(), &job, Some(&approve(&job))),
            [LimitRequired { field: "rps" }, LimitRequired { field: "concurrency" }]
        );
    }
}

#[test]
fn elevated_risk_needs_a_grant_that_permits_it_even_with_approval() {
    let rig = Rig::new();
    let g = AuthorizationGrant { max_risk: RiskMode::Safe, ..grant() };
    let job = load_test();
    assert_eq!(
        rig.reasons(g, &job, Some(&approve(&job))),
        [RiskExceedsGrant { required: RiskMode::Elevated, granted: RiskMode::Safe }]
    );
}

#[test]
fn a_printed_stop_says_how_far_it_reaches() {
    let rig = Rig::new();
    let said = |scope| {
        rig.kill.engage(scope).unwrap();
        let denial = rig.engine.authorize(&signed(grant()), &recon(), None).unwrap_err();
        rig.kill.release(scope).unwrap();
        denial.reasons[0].to_string()
    };
    assert_eq!(said(KillScope::Global), "an emergency stop is on, for all scans");
    let one = KillScope::Assessment(ASSESSMENT.parse().unwrap());
    assert_eq!(said(one), "an emergency stop is on, for this assessment");
}

/// Otherwise a planner could skip human approval by labelling a load test safe.
#[test]
fn risky_test_types_cannot_be_declared_safe() {
    let rig = Rig::new();
    let mut g = grant();
    g.test_types.extend([TestType::DdosDefenseValidation, TestType::AdversaryEmulation]);
    for test_type in
        [TestType::LoadTest, TestType::DdosDefenseValidation, TestType::AdversaryEmulation]
    {
        let job = JobRequest { test_type, risk: RiskMode::Safe, ..load_test() };
        assert_eq!(rig.reasons(g.clone(), &job, None), [ApprovalRequired], "{test_type:?}");
    }
}

#[test]
fn a_safe_test_type_can_be_declared_elevated_and_then_needs_approval() {
    let rig = Rig::new();
    let job = JobRequest { risk: RiskMode::Elevated, ..recon() };
    assert_eq!(rig.reasons(grant(), &job, None), [ApprovalRequired]);
}

#[test]
fn every_failure_is_reported_together() {
    let rig = Rig::new();
    rig.clock.set("2027-01-11T00:00:00Z");
    rig.kill.engage(KillScope::Global).unwrap();
    let auth = sign_authorization(&key(9), grant()).unwrap();
    let job = JobRequest {
        authorization_id: OTHER.parse().unwrap(),
        assessment_id: OTHER.parse().unwrap(),
        test_type: TestType::AdversaryEmulation,
        target: target("198.51.100.1"),
        duration_secs: 9999,
        ..recon()
    };
    assert_eq!(
        rig.reasons_signed(&auth, &job, None),
        [
            KillSwitchEngaged { scope: KillScope::Global },
            InvalidSignature,
            AuthorizationMismatch,
            AssessmentMismatch,
            WindowClosed { closed: at("2027-01-10T14:00:00Z") },
            AuthorizationExpired { expired: at("2027-01-10T15:00:00Z") },
            TargetNotAllowed { target: target("198.51.100.1") },
            TestTypeNotAllowed { test_type: TestType::AdversaryEmulation },
            LimitExceeded { field: "duration_secs", requested: 9999, max: 1800 },
            ApprovalRequired,
        ]
    );
}

#[test]
fn a_typo_in_a_job_file_is_an_error_not_an_ignored_field() {
    let mut json = serde_json::to_value(recon()).unwrap();
    json["max_rps"] = 10.into();
    assert!(serde_json::from_value::<JobRequest>(json).is_err());
}

#[test]
fn the_same_key_cannot_sign_authorizations_and_approvals() {
    let dir = tempfile::tempdir().unwrap();
    let rig = Rig::new();
    let result = PolicyEngine::new(
        key(1),
        key(1),
        Box::new(FileApprovalLedger::create(dir.path().join("approvals")).unwrap()),
        rig.kill.clone(),
        AuditLog::open(dir.path().join("audit.jsonl")).unwrap(),
        rig.clock.clone(),
    );
    assert!(matches!(result, Err(EngineError::KeysNotDistinct)));
}

#[test]
fn a_printed_denial_lists_every_reason() {
    let rig = Rig::new();
    let job = JobRequest { target: target("198.51.100.1"), duration_secs: 9999, ..recon() };
    let text = rig.engine.authorize(&signed(grant()), &job, None).unwrap_err().to_string();
    assert!(text.contains("198.51.100.1 is not in the signed scope"), "{text}");
    assert!(text.contains("the time in seconds is 9999, over the signed limit of 1800"), "{text}");
}
