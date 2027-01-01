//! Check-ups through the connector, the way an AI app asks for them. They find
//! the made-up server of the sample, so the tests run on any system.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::fs;

use common::{app::App, *};
use serde_json::{Value, json};

const BEFORE: &str = "Sentinel-RT/sample/a-month-earlier.json";
const NOW: &str = "Sentinel-RT/sample/checkup.json";
/// Names in the sample. None of them may reach an AI.
const REAL_NAMES: &[&str] = &[
    "ctx-vda-014",
    "corp\\",
    "corp.example",
    "helpdesk2",
    "svc-scan",
    "jansen",
    "10.40.",
    "adm-berg",
];

/// A computer on which a check-up finds the sample.
fn computer() -> Computer {
    let computer = Computer::new();
    computer.ok(&["sample"]);
    computer
}

/// An app that has made a check-up, and what it heard at the end.
fn after_a_checkup(computer: &Computer, facts: &str) -> (App, Value) {
    let mut app = App::where_a_checkup_finds(computer, facts);
    app.call("sentinel_rt_start_checkup", json!({"as_administrator": false})).unwrap();
    let result = app.call("sentinel_rt_checkup_result", json!({"wait_seconds": 45})).unwrap();
    assert_eq!(result["status"], "finished", "{result}");
    (app, result)
}

fn part(app: &mut App, arguments: Value) -> String {
    let answer = app.call("sentinel_rt_read_checkup", arguments).unwrap();
    answer["text"].as_str().unwrap().to_owned()
}

#[test]
fn a_checkup_is_started_and_summed_up() {
    let computer = computer();
    let (mut app, result) = after_a_checkup(&computer, NOW);
    assert!(result["summary"].as_str().unwrap().starts_with("6 to fix now"), "{result}");
    let findings = result["findings"].as_str().unwrap();
    assert!(findings.contains("LOG-03: Somebody tried many passwords"), "{findings}");
    let id = result["checkup"].as_str().unwrap();
    assert!(id.starts_with("2027-01-0"), "a time, without the computer's name: {id}");
    // It is a check-up like any other, with a report and a record.
    assert!(computer.ok(&["verify"]).contains("unchanged"));
    let status = app.call("sentinel_rt_status", json!({})).unwrap();
    assert_eq!(status["checkups"], json!([id]));
    // And it can be read again by name, in any later conversation.
    app.disconnect();
    let mut app = App::connect(&computer);
    let again = app.call("sentinel_rt_checkup_result", json!({"checkup": id})).unwrap();
    assert_eq!(again["summary"], result["summary"]);
}

#[test]
fn a_checkup_is_read_part_by_part() {
    let computer = computer();
    let (mut app, _) = after_a_checkup(&computer, NOW);
    let text = part(&mut app, json!({"part": "findings", "area": "exposure"}));
    assert!(text.contains("### EXP-04: ") && !text.contains("HARD-"), "{text}");
    for (name, expected) in [
        ("overview", "## The machine"),
        ("findings", "### LOG-03: "),
        ("changes", "first check-up"),
        ("reachable", "## Ports that others can reach"),
        ("accounts", "## Accounts"),
        ("starts_by_itself", "## What starts by itself"),
        ("software", "## Installed software"),
        ("events", "### Important moments"),
        ("other_events", "### Other kinds of events"),
    ] {
        let text = part(&mut app, json!({"part": name}));
        assert!(text.contains(expected), "{name}: {text}");
    }
    let error = app
        .call("sentinel_rt_read_checkup", json!({"part": "ports", "area": "exposure"}))
        .unwrap_err();
    assert!(error.contains("reachable"), "says what there is: {error}");
    let error = app
        .call("sentinel_rt_read_checkup", json!({"part": "events", "area": "logs"}))
        .unwrap_err();
    assert!(error.contains("findings"), "an area belongs to findings: {error}");
}

#[test]
fn a_long_part_comes_in_pages_that_can_be_put_together() {
    let computer = computer();
    let (mut app, _) = after_a_checkup(&computer, NOW);
    let first = app.call("sentinel_rt_read_checkup", json!({"part": "findings"})).unwrap();
    let pages = first["pages"].as_u64().unwrap();
    assert!(pages > 1, "the sample is long enough for two");
    let mut all = String::new();
    for page in 1..=pages {
        let answer = app
            .call("sentinel_rt_read_checkup", json!({"part": "findings", "page": page}))
            .unwrap();
        let text = answer["text"].as_str().unwrap();
        assert!(text.len() < 25_000, "{} bytes", text.len());
        assert_eq!(text.matches("```").count() % 2, 0, "a page ends inside a command");
        all += text;
    }
    let brief = newest_brief(&computer);
    assert!(brief.contains(all.trim()), "the pages are not the whole");
    let error = app
        .call("sentinel_rt_read_checkup", json!({"part": "findings", "page": pages + 1}))
        .unwrap_err();
    assert!(error.contains("pages"), "{error}");
}

fn newest_brief(computer: &Computer) -> String {
    let checkups = fs::read_dir(computer.path("Sentinel-RT/checkups")).unwrap();
    let mut all: Vec<_> = checkups.map(|e| e.unwrap().path().join("for-claude.md")).collect();
    all.retain(|path| path.exists());
    all.sort();
    fs::read_to_string(all.last().unwrap()).unwrap()
}

#[test]
fn events_can_be_searched() {
    let computer = computer();
    let (mut app, _) = after_a_checkup(&computer, NOW);
    let answer = app.call("sentinel_rt_find_events", json!({"search": "4625"})).unwrap();
    let text = answer["text"].as_str().unwrap();
    assert!(text.contains("A sign-in failed (event 4625"), "{text}");
}

#[test]
fn two_checkups_can_be_compared() {
    let computer = computer();
    let (app, before) = after_a_checkup(&computer, BEFORE);
    app.disconnect();
    let (mut app, after) = after_a_checkup(&computer, NOW);
    let text = part(&mut app, json!({"part": "changes"}));
    assert!(text.contains("Got worse: HARD-15"), "since the one before: {text}");
    let back = json!({"before": after["checkup"], "after": before["checkup"]});
    let answer = app.call("sentinel_rt_compare", back).unwrap();
    assert!(answer["text"].as_str().unwrap().contains("Fixed: HARD-15"), "{answer}");
}

/// The promise in the README: the chat never learns who and where.
#[test]
fn no_answer_holds_a_real_name() {
    let computer = computer();
    let (app, _) = after_a_checkup(&computer, BEFORE);
    app.disconnect();
    let mut app = App::where_a_checkup_finds(&computer, NOW);
    let mut answers = vec![
        app.call("sentinel_rt_start_checkup", json!({"as_administrator": false})).unwrap(),
        app.call("sentinel_rt_checkup_result", json!({"wait_seconds": 45})).unwrap(),
        app.call("sentinel_rt_compare", json!({})).unwrap(),
        app.call("sentinel_rt_audit_log", json!({})).unwrap(),
    ];
    for name in [
        "overview",
        "findings",
        "changes",
        "reachable",
        "accounts",
        "starts_by_itself",
        "software",
        "events",
        "other_events",
    ] {
        for page in 1..=9 {
            match app.call("sentinel_rt_read_checkup", json!({"part": name, "page": page})) {
                Ok(answer) => answers.push(answer),
                Err(_) => break,
            }
        }
    }
    for search in ["4625", "service", "USER-1", "user-2", "PRIVATE-IP-1", "sign-in"] {
        answers.push(app.call("sentinel_rt_find_events", json!({"search": search})).unwrap());
    }
    assert!(answers.len() > 15);
    for answer in answers {
        let text = answer.to_string().to_lowercase();
        for name in REAL_NAMES {
            let found = text.find(&name.replace('\\', "\\\\"));
            let near = found.map(|at| &text[at.saturating_sub(60)..(at + 40).min(text.len())]);
            assert!(near.is_none(), "{name} is in an answer: {near:?}");
        }
    }
}

/// Every stand-in that an AI can mention must be in the list that the person has.
#[test]
fn who_is_who_is_in_the_report() {
    let computer = computer();
    let (mut app, _) = after_a_checkup(&computer, NOW);
    let mut text = String::new();
    for name in ["overview", "findings", "accounts", "events", "other_events", "software"] {
        text += &part(&mut app, json!({"part": name}));
    }
    let report = newest_brief(&computer).is_empty().to_string() + &newest_report(&computer);
    let stand_ins =
        text.split(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-'));
    let mut seen = 0;
    for stand_in in stand_ins.filter(|w| w.starts_with("USER-") || w.contains("-IP-")) {
        assert!(report.contains(&format!("<td>{stand_in}</td>")), "{stand_in} is not in the list");
        seen += 1;
    }
    assert!(seen > 10);
}

fn newest_report(computer: &Computer) -> String {
    let checkups = fs::read_dir(computer.path("Sentinel-RT/checkups")).unwrap();
    let mut all: Vec<_> = checkups.map(|e| e.unwrap().path().join("report.html")).collect();
    all.retain(|path| path.exists());
    all.sort();
    fs::read_to_string(all.last().unwrap()).unwrap()
}

#[test]
fn one_checkup_at_a_time() {
    let computer = computer();
    let mut app = App::where_a_checkup_finds(&computer, NOW);
    let error = app.call("sentinel_rt_checkup_result", json!({})).unwrap_err();
    assert!(error.contains("sentinel_rt_start_checkup"), "{error}");
    for days in [0, 366] {
        let wanted = json!({"as_administrator": false, "days": days});
        let error = app.call("sentinel_rt_start_checkup", wanted).unwrap_err();
        assert!(error.contains("1 to 365"), "{error}");
    }
    let error = app.call("sentinel_rt_start_checkup", json!({})).unwrap_err();
    assert!(error.contains("as_administrator"), "it must be chosen: {error}");
}

#[test]
fn a_checkup_that_fails_says_why() {
    let computer = Computer::new();
    let mut app = App::where_a_checkup_finds(&computer, "no-such-file.json");
    app.call("sentinel_rt_start_checkup", json!({"as_administrator": false})).unwrap();
    let result = app.call("sentinel_rt_checkup_result", json!({"wait_seconds": 20})).unwrap();
    assert_eq!(result["status"], "failed");
    assert!(result["note"].as_str().unwrap().contains("no-such-file.json"), "{result}");
}

#[test]
fn the_audit_log_says_whether_a_checkup_was_changed() {
    let computer = computer();
    let (mut app, result) = after_a_checkup(&computer, NOW);
    let log = app.call("sentinel_rt_audit_log", json!({})).unwrap();
    let id = result["checkup"].as_str().unwrap();
    assert_eq!(log["checkups"], json!([{"checkup": id, "state": "unchanged"}]));
    let folder = fs::read_dir(computer.path("Sentinel-RT/checkups")).unwrap();
    let folder = folder.map(|e| e.unwrap().path()).find(|p| p.is_dir()).unwrap();
    fs::write(folder.join("report.html"), "All is well").unwrap();
    let log = app.call("sentinel_rt_audit_log", json!({})).unwrap();
    let state = log["checkups"][0]["state"].as_str().unwrap();
    assert!(state.contains("CHANGED: report.html"), "{state}");
}

/// The report opens where the person sits. A stand-in for the browser says which file.
#[cfg(target_os = "linux")]
#[test]
fn the_report_can_be_opened_for_the_person() {
    use std::os::unix::fs::PermissionsExt;
    let computer = computer();
    let (app, _) = after_a_checkup(&computer, NOW);
    app.disconnect();
    let browser = computer.path("xdg-open");
    fs::write(&browser, "#!/bin/sh\necho \"$1\" > \"$HOME/opened\"\n").unwrap();
    fs::set_permissions(&browser, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:/usr/bin:/bin", computer.home.path().display());
    let mut app = App::on_path(&computer, &path);
    let answer = app.call("sentinel_rt_open_report", json!({})).unwrap();
    assert_eq!(answer["opened"], true);
    let opened = || fs::read_to_string(computer.path("opened")).unwrap_or_default();
    for _ in 0..100 {
        if !opened().is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(opened().trim().ends_with("report.html"), "{}", opened());
}

#[cfg(not(windows))]
#[test]
fn administrator_rights_are_a_matter_of_windows() {
    let computer = computer();
    let mut app = App::connect(&computer);
    let wanted = json!({"as_administrator": false});
    let error = app.call("sentinel_rt_start_checkup", wanted).unwrap_err();
    assert!(error.contains("Windows"), "{error}");
}
