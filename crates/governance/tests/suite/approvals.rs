use std::sync::Barrier;

use sentinel_governance::{DenyReason::*, *};

use crate::rig::*;

#[test]
fn elevated_job_without_approval_is_denied() {
    let rig = Rig::new();
    assert_eq!(rig.reasons(grant(), &load_test(), None), [ApprovalRequired]);
}

#[test]
fn an_approval_works_once() {
    let rig = Rig::new();
    let job = load_test();
    let token = approve(&job);
    assert_eq!(rig.reasons(grant(), &job, Some(&token)), []);
    assert_eq!(rig.reasons(grant(), &job, Some(&token)), [ApprovalAlreadyUsed]);
}

#[test]
fn replay_is_still_denied_after_a_restart() {
    let rig = Rig::new();
    let job = load_test();
    let token = approve(&job);
    assert_eq!(rig.reasons(grant(), &job, Some(&token)), []);
    let denial = rig.restarted().authorize(&signed(grant()), &job, Some(&token)).unwrap_err();
    assert_eq!(denial.reasons, [ApprovalAlreadyUsed]);
}

#[test]
fn concurrent_submissions_with_one_approval_yield_one_permit() {
    let rig = Rig::new();
    let job = load_test();
    let token = approve(&job);
    let auth = signed(grant());
    let engines: Vec<_> = (0..8).map(|_| rig.restarted()).collect();
    let gate = Barrier::new(engines.len());
    let permits = std::thread::scope(|s| {
        let threads: Vec<_> = engines
            .iter()
            .map(|e| {
                s.spawn(|| {
                    gate.wait();
                    e.authorize(&auth, &job, Some(&token)).is_ok()
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).filter(|ok| *ok).count()
    });
    assert_eq!(permits, 1);
}

#[test]
fn an_approval_is_bound_to_the_exact_job() {
    let rig = Rig::new();
    let token = approve(&load_test());
    for changed in [
        JobRequest { job_id: OTHER.parse().unwrap(), ..load_test() },
        JobRequest { target: target("203.0.113.10"), ..load_test() },
        JobRequest { rps: Some(201), ..load_test() },
        JobRequest { concurrency: Some(21), ..load_test() },
        JobRequest { duration_secs: 601, ..load_test() },
        JobRequest { requested_by: "agent:other".into(), ..load_test() },
    ] {
        assert_eq!(rig.reasons(grant(), &changed, Some(&token)), [ApprovalForDifferentJob]);
    }
    // None of those attempts used it up.
    assert_eq!(rig.reasons(grant(), &load_test(), Some(&token)), []);
}

#[test]
fn a_denied_job_does_not_use_up_its_approval() {
    let rig = Rig::new();
    let job = load_test();
    let token = approve(&job);
    rig.kill.engage(KillScope::Global).unwrap();
    assert_eq!(
        rig.reasons(grant(), &job, Some(&token)),
        [KillSwitchEngaged { scope: KillScope::Global }]
    );
    rig.kill.release(KillScope::Global).unwrap();
    assert_eq!(rig.reasons(grant(), &job, Some(&token)), []);
}

#[test]
fn approvals_expire() {
    let rig = Rig::new();
    let job = load_test();
    let token = approve(&job); // valid 11:00:00 to 11:15:00
    rig.clock.set("2027-01-10T11:15:00Z");
    let expired = at("2027-01-10T11:15:00Z");
    assert_eq!(rig.reasons(grant(), &job, Some(&token)), [ApprovalExpired { expired }]);
    rig.clock.set("2027-01-10T11:14:59Z");
    assert_eq!(rig.reasons(grant(), &job, Some(&token)), []);
}

#[test]
fn an_approval_dated_in_the_future_is_denied() {
    let rig = Rig::new();
    let job = load_test();
    let token = approve(&job);
    rig.clock.set("2027-01-10T10:59:59Z");
    assert_eq!(rig.reasons(grant(), &job, Some(&token)), [ApprovalNotYetValid]);
}

#[test]
fn changing_any_approval_field_breaks_it() {
    let rig = Rig::new();
    let job = load_test();
    let original = serde_json::to_value(approve(&job)).unwrap();
    for (field, value) in [
        ("approval_id", OTHER),
        ("approver", "mallory"),
        ("issued_at", "2027-01-10T10:59:00Z"),
        ("expires_at", "2027-01-10T23:00:00Z"),
    ] {
        let mut edited = original.clone();
        edited["claims"][field] = value.into();
        let token: ApprovalToken = serde_json::from_value(edited).unwrap();
        assert_eq!(rig.reasons(grant(), &job, Some(&token)), [ApprovalInvalidSignature], "{field}");
    }
}

#[test]
fn unknown_approval_fields_are_rejected() {
    let mut json = serde_json::to_value(approve(&load_test())).unwrap();
    json["claims"]["note"] = "only the staging slot".into();
    assert!(serde_json::from_value::<ApprovalToken>(json).is_err());
}

#[test]
fn an_approval_signed_with_the_authorization_key_is_denied() {
    let rig = Rig::new();
    let job = load_test();
    let token = issue_approval(&key(1), &job, "prakhar", at("2027-01-10T11:00:00Z"), 900).unwrap();
    assert_eq!(rig.reasons(grant(), &job, Some(&token)), [ApprovalInvalidSignature]);
}

#[test]
fn an_unreadable_ledger_denies() {
    let rig = Rig::new();
    let job = load_test();
    std::fs::remove_dir_all(rig.dir.path().join("approvals")).unwrap();
    let reasons = rig.reasons(grant(), &job, Some(&approve(&job)));
    assert!(matches!(reasons[..], [ApprovalLedgerUnavailable { .. }]), "{reasons:?}");
}

#[test]
fn an_approval_needs_a_named_person_and_a_bounded_lifetime() {
    let now = at("2027-01-10T11:00:00Z");
    let token = issue_approval(&key(2), &load_test(), " prakhar ", now, 900).unwrap();
    assert_eq!(token.approver(), "prakhar");
    let issue = |who, ttl| issue_approval(&key(2), &load_test(), who, now, ttl).map(|_| ());
    assert_eq!(issue("  ", 900), Err(ApprovalError::NoApprover));
    assert_eq!(issue("prakhar", 0), Err(ApprovalError::BadTtl));
    assert_eq!(issue("prakhar", 86_401), Err(ApprovalError::BadTtl));
    assert_eq!(issue("prakhar", 86_400), Ok(()));
}
