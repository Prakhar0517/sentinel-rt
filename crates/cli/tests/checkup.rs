//! The check-up as a person uses it, with the made-up server instead of a real one.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::{fs, path::PathBuf};

use common::*;

impl Computer {
    /// With the sample, and both of its moments saved as check-ups.
    fn with_two_checkups() -> Self {
        let computer = Self::new();
        computer.ok(&["sample"]);
        computer.ok(&["checkup", "--from", "Sentinel-RT/sample/a-month-earlier.json"]);
        computer.ok(&["checkup", "--from", "Sentinel-RT/sample/checkup.json"]);
        computer
    }

    /// The folders of all check-ups, the oldest first.
    fn checkups(&self) -> Vec<PathBuf> {
        let entries = fs::read_dir(self.path("Sentinel-RT/checkups")).unwrap();
        let mut all: Vec<_> = entries.map(|e| e.unwrap().path()).filter(|p| p.is_dir()).collect();
        all.sort();
        all
    }
}

#[test]
fn the_sample_shows_what_a_report_looks_like() {
    let computer = Computer::new();
    let said = computer.ok(&["sample"]);
    assert!(said.contains("made-up") && said.contains("report.html"), "{said}");
    let report = fs::read_to_string(computer.path("Sentinel-RT/sample/report.html")).unwrap();
    assert!(report.contains("This is a sample with made-up data"));
    assert!(report.contains("Since the last check-up on 26 November 2026"));
    // Nothing real happened, so there is nothing to record. And it can be made again.
    assert!(!computer.path(".sentinel-rt").exists());
    computer.ok(&["sample"]);
}

#[test]
fn a_checkup_leaves_a_report_a_version_for_claude_and_a_record() {
    let computer = Computer::with_two_checkups();
    let all = computer.checkups();
    let names: Vec<_> = all.iter().map(|p| p.file_name().unwrap().to_str().unwrap()).collect();
    assert_eq!(names.len(), 2);
    assert!(names[0].starts_with("ctx-vda-014-2026-11-2"), "{names:?}");
    assert!(names[1].starts_with("ctx-vda-014-2027-01-0"), "{names:?}");

    let report = fs::read_to_string(all[1].join("report.html")).unwrap();
    assert!(report.contains("CTX-VDA-014 has 6 things to fix now"));
    assert!(report.contains("Since the last check-up"), "compared without being asked");
    assert!(report.contains("USER-1") && report.contains("adm-berg"), "who is who");
    assert!(report.contains(&format!("verify {}", names[1])), "how to prove it");
    assert!(!report.contains("made-up"));

    let brief = fs::read_to_string(all[1].join("for-claude.md")).unwrap();
    assert!(brief.contains("USER-1") && !brief.contains("adm-berg") && !brief.contains("CTX-VDA"));

    let log = fs::read_to_string(computer.path(".sentinel-rt/audit.jsonl")).unwrap();
    assert!(log.contains("checkup_saved") && log.contains(names[1]));
}

#[test]
fn says_what_to_fix_and_where_the_report_is() {
    let computer = Computer::new();
    computer.ok(&["sample"]);
    let said = computer.ok(&["checkup", "--from", "Sentinel-RT/sample/checkup.json"]);
    for part in [
        "CTX-VDA-014: 6 to fix now",
        "LOG-03",
        "Somebody tried many passwords, and one may have worked",
        "report.html",
        "for-claude.md",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    assert!(!said.contains("Since the last check-up"), "there is no earlier one: {said}");
}

#[test]
fn someone_keeps_the_same_stand_in() {
    let computer = Computer::with_two_checkups();
    let stand_in = |checkup: &PathBuf| {
        let report = fs::read_to_string(checkup.join("report.html")).unwrap();
        let (before, _) = report.split_once("<td>svc-scan</td>").unwrap();
        before.rsplit("<td>").next().unwrap().trim_end_matches("</td>").to_owned()
    };
    let all = computer.checkups();
    assert_eq!(stand_in(&all[0]), stand_in(&all[1]));
}

#[test]
fn words_of_your_own_stay_out_of_what_claude_sees() {
    let computer = Computer::new();
    computer.ok(&["sample"]);
    let from = ["checkup", "--from", "Sentinel-RT/sample/checkup.json"];
    computer.ok(&[&from[..], &["--hide", "LabelPrint", "--hide", "Label Print"]].concat());
    let brief = fs::read_to_string(computer.checkups()[0].join("for-claude.md")).unwrap();
    assert!(brief.contains("HIDDEN-1") && !brief.contains("LabelPrint"), "{brief}");
    // It is remembered, because a name that must be hidden today must be hidden tomorrow.
    computer.ok(&from);
    let brief = fs::read_to_string(computer.checkups()[1].join("for-claude.md")).unwrap();
    assert!(!brief.contains("LabelPrint") && !brief.contains("Label Print"));
}

#[test]
fn compares_the_last_two_or_any_two() {
    let computer = Computer::with_two_checkups();
    let said = computer.ok(&["compare"]);
    for part in [
        "Got worse",
        "HARD-15",
        "No antivirus watches the files",
        "Fixed",
        "HARD-01",
        r"+ CTX-VDA-014\helpdesk2",
        "+ UpdHelper",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    let names: Vec<_> = computer
        .checkups()
        .iter()
        .map(|p| p.file_name().unwrap().to_str().unwrap().to_owned())
        .collect();
    let back = computer.ok(&["compare", &names[1], &names[0]]);
    assert!(back.contains(r"- CTX-VDA-014\helpdesk2"), "the other way round: {back}");
    let same = computer.ok(&["compare", &names[0], &names[0]]);
    assert!(same.contains("Nothing has changed"), "{same}");
    assert!(computer.fails(&["compare", "nope", &names[0]]).contains("no check-up named nope"));
}

#[test]
fn comparing_needs_two() {
    let computer = Computer::new();
    assert!(computer.fails(&["compare"]).contains("no check-up has been made yet"));
    computer.ok(&["sample"]);
    computer.ok(&["checkup", "--from", "Sentinel-RT/sample/checkup.json"]);
    assert!(computer.fails(&["compare"]).contains("only one check-up"));
}

#[test]
fn proves_that_nobody_changed_a_report() {
    let computer = Computer::with_two_checkups();
    let said = computer.ok(&["verify"]);
    assert_eq!(said.matches("unchanged").count(), 2, "{said}");

    let report = computer.checkups()[1].join("report.html");
    let text = fs::read_to_string(&report).unwrap();
    fs::write(&report, text.replace("6 things to fix now", "nothing to fix right now")).unwrap();
    let said = computer.fails(&["verify"]);
    assert!(said.contains("CHANGED: report.html"), "{said}");
    assert!(said.contains("unchanged"), "the other one is still sound: {said}");

    fs::remove_file(&report).unwrap();
    assert!(computer.fails(&["verify"]).contains("MISSING: report.html"));
}

#[test]
fn a_checkup_that_nobody_recorded_proves_nothing() {
    let computer = Computer::with_two_checkups();
    let all = computer.checkups();
    let forged = all[1].with_file_name("ctx-vda-014-2027-01-03-0900");
    fs::create_dir(&forged).unwrap();
    fs::copy(all[1].join("checkup.json"), forged.join("checkup.json")).unwrap();
    let said = computer.fails(&["verify", "ctx-vda-014-2027-01-03-0900"]);
    assert!(said.contains("not in the audit log"), "{said}");
    // Files put beside the recorded ones are named too.
    fs::write(all[0].join("report-2.html"), "x").unwrap();
    let name = all[0].file_name().unwrap().to_str().unwrap();
    assert!(computer.fails(&["verify", name]).contains("ADDED: report-2.html"));
}

#[test]
#[cfg(not(windows))]
fn elsewhere_it_says_that_it_needs_windows() {
    assert!(Computer::new().fails(&["checkup"]).contains("Windows"));
}

#[test]
fn a_stand_in_can_be_looked_up() {
    let computer = Computer::with_two_checkups();
    let all = computer.ok(&["names"]);
    let line = all.lines().find(|line| line.ends_with(" svc-scan")).unwrap();
    let stand_in = line.split_whitespace().next().unwrap();
    let one = computer.ok(&["names", &stand_in.to_lowercase()]);
    assert_eq!(one.trim(), line.trim());
    assert!(computer.fails(&["names", "USER-999"]).contains("no such stand-in"));
}

/// The names of check-ups are long, and the time says enough.
#[test]
fn a_checkup_can_be_named_by_its_time() {
    let computer = Computer::with_two_checkups();
    let all = computer.checkups();
    let name = |n: usize| all[n].file_name().unwrap().to_str().unwrap().to_owned();
    let time = |n: usize| name(n).trim_start_matches("ctx-vda-014-").to_owned();
    let by_name = computer.ok(&["compare", &name(0), &name(1)]);
    assert_eq!(computer.ok(&["compare", &time(0), &time(1)]), by_name);
    assert!(computer.fails(&["compare", "2020-01-01-0000"]).contains("no check-up named"));
}
