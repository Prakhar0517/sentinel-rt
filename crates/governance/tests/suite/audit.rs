use std::{
    fs,
    sync::{Arc, Mutex},
};

use sentinel_governance::*;

use crate::rig::*;

fn event(n: u32) -> AuditEvent {
    AuditEvent::KillSwitchEngaged {
        scope: KillScope::Global,
        by: "prakhar".into(),
        reason: format!("drill {n}"),
    }
}

/// A log of `n` records, and the chain head after each one.
fn log_of(n: u32) -> (tempfile::TempDir, std::path::PathBuf, Vec<ChainHead>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path).unwrap();
    let heads =
        (1..=n).map(|i| log.append(at("2027-01-10T11:00:00Z"), &event(i)).unwrap()).collect();
    (dir, path, heads)
}

fn corrupt_record(result: Result<ChainHead, AuditError>) -> u64 {
    match result {
        Err(AuditError::Corrupt { record, .. }) => record,
        other => panic!("expected corruption, got {other:?}"),
    }
}

#[test]
fn an_intact_log_verifies_to_its_last_head() {
    let (_dir, path, heads) = log_of(3);
    let head = verify_chain(&path, None).unwrap();
    assert_eq!(head.records, 3);
    assert_eq!(Some(&head), heads.last());
}

/// Recomputes the chain by hand from the documented format.
#[test]
fn each_hash_is_sha256_of_the_stored_body_which_names_the_previous_hash() {
    use sha2::{Digest, Sha256};
    let (_dir, path, _) = log_of(3);
    let mut prev = "0".repeat(64);
    for line in fs::read_to_string(path).unwrap().lines() {
        let (hash, body) = line
            .strip_prefix(r#"{"hash":""#)
            .and_then(|l| l.strip_suffix('}'))
            .and_then(|l| l.split_once(r#"","body":"#))
            .unwrap();
        assert!(body.contains(&format!(r#""prev_hash":"{prev}""#)));
        assert_eq!(hash, hex::encode(Sha256::digest(body)));
        prev = hash.to_owned();
    }
}

#[test]
fn editing_removing_or_reordering_records_is_detected() {
    let (_dir, path, _) = log_of(4);
    let original = fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = original.lines().collect();
    let check = |lines: Vec<&str>| {
        fs::write(&path, lines.join("\n") + "\n").unwrap();
        corrupt_record(verify_chain(&path, None))
    };

    let edited = lines[1].replace("drill 2", "drill 9");
    assert_eq!(check(vec![lines[0], &edited, lines[2], lines[3]]), 2);
    assert_eq!(check(vec![lines[0], lines[2], lines[3]]), 2);
    assert_eq!(check(vec![lines[1], lines[2], lines[3]]), 1);
    assert_eq!(check(vec![lines[0], lines[2], lines[1], lines[3]]), 2);
    assert_eq!(check(vec![lines[0], lines[0], lines[1], lines[2]]), 2);
}

/// An edited record with a freshly computed hash still breaks the next link.
#[test]
fn rehashing_an_edited_record_does_not_hide_it() {
    use sha2::{Digest, Sha256};
    let (_dir, path, _) = log_of(3);
    let text = fs::read_to_string(&path).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let body = lines[1].split_once(r#","body":"#).unwrap().1.strip_suffix('}').unwrap();
    let body = body.replace("drill 2", "drill 9");
    lines[1] = format!(r#"{{"hash":"{}","body":{body}}}"#, hex::encode(Sha256::digest(&body)));
    fs::write(&path, lines.join("\n") + "\n").unwrap();
    assert_eq!(corrupt_record(verify_chain(&path, None)), 3);
}

/// The chain alone can't show that its end was cut off; a saved head can.
#[test]
fn truncation_is_caught_by_a_saved_head() {
    let (_dir, path, heads) = log_of(4);
    let text = fs::read_to_string(&path).unwrap();
    let kept: String = text.split_inclusive('\n').take(2).collect();
    fs::write(&path, kept).unwrap();
    assert_eq!(verify_chain(&path, None).unwrap(), heads[1]);
    assert_eq!(corrupt_record(verify_chain(&path, Some(&heads[3]))), 4);
}

#[test]
fn a_saved_head_stays_valid_as_the_log_grows_and_rejects_a_rewritten_log() {
    let (_dir, path, heads) = log_of(4);
    assert_eq!(verify_chain(&path, Some(&heads[1])).unwrap(), heads[3]);
    assert_eq!(verify_chain(&path, Some(&heads[3])).unwrap(), heads[3]);
    // A complete, self-consistent log with different contents.
    fs::remove_file(&path).unwrap();
    let log = AuditLog::open(&path).unwrap();
    for i in 10..14 {
        log.append(at("2027-01-10T11:00:00Z"), &event(i)).unwrap();
    }
    assert!(verify_chain(&path, None).is_ok());
    assert_eq!(corrupt_record(verify_chain(&path, Some(&heads[1]))), 2);
}

#[test]
fn a_half_written_last_line_is_corruption() {
    let (_dir, path, _) = log_of(2);
    let text = fs::read_to_string(&path).unwrap();
    fs::write(&path, text.trim_end()).unwrap();
    assert_eq!(corrupt_record(verify_chain(&path, None)), 2);
}

#[test]
fn a_head_survives_being_written_down() {
    let (_dir, _path, heads) = log_of(2);
    assert_eq!(heads[1].to_string().parse::<ChainHead>().unwrap(), heads[1]);
    for bad in ["", "2", "x:00", "2:00", &format!("2:{}", "g".repeat(64))] {
        assert!(bad.parse::<ChainHead>().is_err(), "{bad:?}");
    }
}

/// As when the whole folder was copied to write-once storage.
#[test]
fn a_read_only_copy_can_be_verified() {
    let (_dir, path, heads) = log_of(2);
    for file in [&path, &path.with_added_extension("lock")] {
        let mut permissions = fs::metadata(file).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(file, permissions).unwrap();
    }
    let result = verify_chain(&path, None);
    for file in [&path, &path.with_added_extension("lock")] {
        // Windows can't delete a read-only file when the test cleans up.
        #[allow(clippy::permissions_set_readonly_false)]
        {
            let mut permissions = fs::metadata(file).unwrap().permissions();
            permissions.set_readonly(false);
            fs::set_permissions(file, permissions).unwrap();
        }
    }
    assert_eq!(result.unwrap(), heads[1]);
}

#[test]
fn verifying_a_missing_log_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(verify_chain(dir.path().join("none"), None), Err(AuditError::Io(_))));
}

#[test]
fn a_corrupt_log_cannot_be_opened() {
    let (_dir, path, _) = log_of(2);
    fs::write(&path, "garbage\n").unwrap();
    assert_eq!(corrupt_record(AuditLog::open(&path).map(|_| unreachable!())), 1);
}

#[test]
fn separate_writers_share_one_chain() {
    let (_dir, path, _) = log_of(1);
    let logs: Vec<_> = (0..4).map(|_| AuditLog::open(&path).unwrap()).collect();
    std::thread::scope(|s| {
        for log in &logs {
            s.spawn(move || {
                for i in 0..10 {
                    log.append(at("2027-01-10T11:00:00Z"), &event(i)).unwrap();
                }
            });
        }
    });
    assert_eq!(verify_chain(&path, None).unwrap().records, 41);
}

#[test]
fn a_log_truncated_while_open_refuses_new_records() {
    let (_dir, path, _) = log_of(3);
    let log = AuditLog::open(&path).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    fs::write(&path, text.split_inclusive('\n').take(1).collect::<String>()).unwrap();
    assert!(matches!(
        log.append(at("2027-01-10T11:00:00Z"), &event(9)),
        Err(AuditError::Corrupt { .. })
    ));
}

struct Collect(Arc<Mutex<Vec<String>>>);
impl AuditSink for Collect {
    fn forward(&self, line: &str) -> Result<(), String> {
        self.0.lock().unwrap().push(line.into());
        Ok(())
    }
}

struct Broken;
impl AuditSink for Broken {
    fn forward(&self, _: &str) -> Result<(), String> {
        Err("SIEM unreachable".into())
    }
}

#[test]
fn sinks_receive_exactly_the_stored_lines() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let seen = Arc::new(Mutex::new(vec![]));
    let log = AuditLog::open(&path).unwrap().with_sink(Box::new(Collect(seen.clone())));
    log.append(at("2027-01-10T11:00:00Z"), &event(1)).unwrap();
    log.append(at("2027-01-10T11:00:00Z"), &event(2)).unwrap();
    let stored = fs::read_to_string(&path).unwrap();
    assert_eq!(*seen.lock().unwrap(), stored.lines().collect::<Vec<_>>());
}

#[test]
fn no_permit_is_issued_when_the_record_cannot_be_forwarded() {
    let rig = Rig::new();
    let engine = PolicyEngine::new(
        key(1),
        key(2),
        Box::new(FileApprovalLedger::open(rig.dir.path().join("approvals")).unwrap()),
        rig.kill.clone(),
        AuditLog::open(rig.audit_path()).unwrap().with_sink(Box::new(Broken)),
        rig.clock.clone(),
    )
    .unwrap();
    let denial = engine.authorize(&signed(grant()), &recon(), None).unwrap_err();
    assert!(matches!(denial.reasons[..], [DenyReason::AuditUnavailable { .. }]));
}

#[test]
fn every_decision_is_recorded_with_its_outcome() {
    let rig = Rig::new();
    let job = load_test();
    let token = approve(&job);
    rig.reasons(grant(), &job, None);
    rig.reasons(grant(), &job, Some(&token));
    let text = fs::read_to_string(rig.audit_path()).unwrap();
    let records: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["body"].take())
        .collect();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["event"], "job_denied");
    assert_eq!(records[0]["reasons"][0]["code"], "approval_required");
    assert_eq!(records[0]["at"], "2027-01-10T11:00:00Z");
    assert_eq!(records[1]["event"], "job_permitted");
    assert_eq!(records[1]["job"]["target"], "app.example.com");
    assert_eq!(records[1]["approval_id"], serde_json::to_value(token.id()).unwrap());
}
