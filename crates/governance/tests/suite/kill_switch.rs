use sentinel_governance::{DenyReason::*, *};

use crate::rig::*;

#[test]
fn the_global_switch_overrides_an_otherwise_valid_job() {
    let rig = Rig::new();
    let job = load_test();
    rig.kill.engage(KillScope::Global).unwrap();
    assert_eq!(
        rig.reasons(grant(), &job, Some(&approve(&job))),
        [KillSwitchEngaged { scope: KillScope::Global }]
    );
    rig.kill.release(KillScope::Global).unwrap();
    assert_eq!(rig.reasons(grant(), &job, Some(&approve(&job))), []);
}

#[test]
fn an_assessment_switch_stops_only_that_assessment() {
    let rig = Rig::new();
    rig.kill.engage(KillScope::Assessment(OTHER.parse().unwrap())).unwrap();
    assert_eq!(rig.reasons(grant(), &recon(), None), []);
    let scope = KillScope::Assessment(ASSESSMENT.parse().unwrap());
    rig.kill.engage(scope).unwrap();
    assert_eq!(rig.reasons(grant(), &recon(), None), [KillSwitchEngaged { scope }]);
}

#[test]
fn releasing_an_assessment_switch_leaves_the_global_one_engaged() {
    let rig = Rig::new();
    let scope = KillScope::Assessment(ASSESSMENT.parse().unwrap());
    rig.kill.engage(KillScope::Global).unwrap();
    rig.kill.engage(scope).unwrap();
    rig.kill.release(scope).unwrap();
    assert_eq!(
        rig.reasons(grant(), &recon(), None),
        [KillSwitchEngaged { scope: KillScope::Global }]
    );
}

#[test]
fn engaging_or_releasing_twice_is_fine() {
    let rig = Rig::new();
    for _ in 0..2 {
        rig.kill.engage(KillScope::Global).unwrap();
    }
    for _ in 0..2 {
        rig.kill.release(KillScope::Global).unwrap();
    }
    assert_eq!(rig.reasons(grant(), &recon(), None), []);
}

#[test]
fn a_missing_switch_directory_denies() {
    let rig = Rig::new();
    std::fs::remove_dir_all(rig.dir.path().join("kill")).unwrap();
    let reasons = rig.reasons(grant(), &recon(), None);
    assert!(matches!(reasons[..], [KillSwitchUnavailable { .. }]), "{reasons:?}");
}

#[test]
fn opening_a_missing_switch_directory_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    assert!(FileKillSwitch::open(dir.path().join("typo")).is_err());
    assert!(FileApprovalLedger::open(dir.path().join("typo")).is_err());
}

#[test]
fn a_broken_audit_log_cannot_prevent_an_emergency_stop() {
    let rig = Rig::new();
    std::fs::write(rig.audit_path(), "garbage\n").unwrap();
    assert!(rig.engine.engage_kill_switch(KillScope::Global, "prakhar", "stop").is_err());
    assert_eq!(rig.kill.engaged(ASSESSMENT.parse().unwrap()).unwrap(), Some(KillScope::Global));
}

#[test]
fn a_switch_is_not_released_unless_the_release_is_audited() {
    let rig = Rig::new();
    rig.engine.engage_kill_switch(KillScope::Global, "prakhar", "stop").unwrap();
    std::fs::write(rig.audit_path(), "garbage\n").unwrap();
    assert!(rig.engine.release_kill_switch(KillScope::Global, "prakhar", "resume").is_err());
    assert_eq!(rig.kill.engaged(ASSESSMENT.parse().unwrap()).unwrap(), Some(KillScope::Global));
}

/// A directory in the switch's place can't be removed as a file.
#[test]
fn a_release_that_fails_is_reported_and_the_switch_stays_on() {
    let rig = Rig::new();
    std::fs::create_dir(rig.dir.path().join("kill/global.stop")).unwrap();
    assert!(rig.kill.release(KillScope::Global).is_err());
    assert_eq!(
        rig.reasons(grant(), &recon(), None),
        [KillSwitchEngaged { scope: KillScope::Global }]
    );
}

#[test]
fn each_switch_can_be_read_by_itself() {
    let rig = Rig::new();
    let one = KillScope::Assessment(ASSESSMENT.parse().unwrap());
    rig.kill.engage(one).unwrap();
    assert!(rig.kill.is_engaged(one).unwrap());
    assert!(!rig.kill.is_engaged(KillScope::Global).unwrap());
    std::fs::remove_dir_all(rig.dir.path().join("kill")).unwrap();
    assert!(rig.kill.is_engaged(KillScope::Global).is_err());
}
