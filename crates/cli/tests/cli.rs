//! Drives the real program the way a person at a terminal would.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::{fs, time::Instant};

use common::*;
use sentinel_governance::{
    AssessmentId, AuthorizationGrant, Clock, JobId, JobRequest, Limits, RiskMode, SystemClock,
    TestType, issue_approval,
};

// ---- Drafting a scope

#[test]
fn a_draft_is_not_permission() {
    let computer = Computer::new();
    let said = computer.draft("lab", &["127.0.0.1"]);
    assert!(said.contains("sign"), "{said}");
    assert!(computer.path("lab/scope.json").exists());
    assert!(!computer.path("lab/authorization.json").exists());
    let out = computer.scan("lab", &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out).contains("hasn't been signed"), "{}", text(&out));
}

#[test]
fn a_draft_defaults_to_a_short_gentle_port_scan() {
    let computer = Computer::new();
    computer.draft("lab", &["192.168.1.0/24", "10.0.0.5"]);
    let grant: AuthorizationGrant = computer.read("lab/scope.json");
    assert_eq!(grant.issued_by, "Prakhar");
    assert_eq!(grant.targets.len(), 2);
    assert_eq!(grant.test_types, [TestType::Recon].into());
    assert_eq!(grant.max_risk, RiskMode::Safe);
    assert_eq!(grant.window.end.secs_since(grant.window.start), 4 * 3600);
    assert_eq!(grant.expires_at, grant.window.end);
    assert_eq!(grant.limits.duration_secs, 30 * 60);
    assert_eq!((grant.limits.rps, grant.limits.concurrency), (100, 20));
}

#[test]
fn a_draft_can_be_redone_until_it_is_signed() {
    let computer = Computer::new();
    computer.draft("lab", &["127.0.0.1"]);
    computer.draft("lab", &["127.0.0.3"]);
    let grant: AuthorizationGrant = computer.read("lab/scope.json");
    assert_eq!(grant.targets, ["127.0.0.3".parse().unwrap()].into());
    computer.sign("lab");
    let said = computer.fails(&["draft", "lab", "--owner", "Me", "--target", "127.0.0.4"]);
    assert!(said.contains("already signed"), "{said}");
}

#[test]
fn unusable_scopes_are_refused_with_a_reason() {
    let computer = Computer::new();
    for (extra, reason) in [
        (["--target", "example.com"], "needs an IP address"),
        (["--target", "0.0.0.0/0"], "too wide"),
        (["--target", "https://10.0.0.1"], "not a plain host name"),
        (["--hours", "0"], "1..=168"),
        (["--hours", "169"], "1..=168"),
        (["--max-rate", "1001"], "1..=1000"),
        (["--start", "tomorrow"], "2026-12-31 22:00"),
    ] {
        let mut args = vec!["draft", "lab", "--owner", "Prakhar"];
        args.extend(extra);
        if extra[0] != "--target" {
            args.extend(["--target", "127.0.0.1"]);
        }
        let out = computer.run(&args);
        assert!(!out.status.success(), "{extra:?} was accepted");
        assert!(text(&out).contains(reason), "{extra:?}: {}", text(&out));
    }
    let said = computer.fails(&["draft", "lab", "--owner", " ", "--target", "127.0.0.1"]);
    assert!(said.contains("who owns"), "{said}");
    assert!(!computer.path("lab/scope.json").exists());
}

/// An AI app chooses these words, and a person signs what the screen shows.
#[test]
fn a_name_that_could_change_what_the_signer_sees_is_refused() {
    let computer = Computer::new();
    for owner in ["Asha\nAddresses:  127.0.0.1", "Asha\u{1b}[8m"] {
        let said = computer.fails(&["draft", "lab", "--owner", owner, "--target", "203.0.113.10"]);
        assert!(said.contains("owner's name"), "{said}");
        assert!(!said.contains('\u{1b}'), "{said:?}");
    }
    assert!(!computer.path("lab/scope.json").exists());
}

#[test]
fn a_start_without_an_offset_is_this_computers_time() {
    let computer = Computer::new();
    for (folder, start) in [("a", "2027-01-10 15:30"), ("b", "2027-01-10T15:30:00+05:30")] {
        let out = computer
            .command(&["draft", folder, "--owner", "Me", "--target", "127.0.0.1", "--start", start])
            .env("TZ", "Asia/Kolkata")
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out));
        // Shown in local time, stored in UTC.
        assert!(text(&out).contains("Sun 10 Jan 2027 15:30"), "{}", text(&out));
        let grant: AuthorizationGrant = computer.read(&format!("{folder}/scope.json"));
        assert_eq!(grant.window.start.to_string(), "2027-01-10T10:00:00Z");
    }
}

#[test]
fn an_internet_address_is_pointed_out() {
    let computer = Computer::new();
    assert!(computer.draft("a", &["203.0.113.10"]).contains("on the public internet"));
    assert!(!computer.draft("b", &["192.168.1.0/24"]).contains("on the public internet"));
}

// ---- Keys and state

#[test]
fn keys_are_made_once_in_the_home_folder() {
    let computer = Computer::new();
    computer.draft("a", &["127.0.0.1"]);
    let path = computer.path(".sentinel-rt/keys/authorization.key");
    let key = fs::read(&path).unwrap();
    computer.draft("b", &["127.0.0.1"]);
    assert_eq!(fs::read(&path).unwrap(), key);
}

#[test]
fn a_folder_that_is_not_ours_is_never_filled_with_keys() {
    let computer = Computer::new();
    fs::create_dir(computer.path("photos")).unwrap();
    let args = ["--state", "photos", "draft", "lab", "--owner", "Me", "--target", "127.0.0.1"];
    let said = computer.fails(&args);
    assert!(said.contains("has no Sentinel-RT keys"), "{said}");
    assert_eq!(fs::read_dir(computer.path("photos")).unwrap().count(), 0);
}

#[test]
fn first_use_by_several_programs_at_once_leaves_one_set_of_keys() {
    let computer = Computer::new();
    let folders: Vec<String> = (0..6).map(|n| format!("lab{n}")).collect();
    let children: Vec<_> = folders
        .iter()
        .map(|f| {
            let args = ["draft", f.as_str(), "--owner", "Me", "--target", "127.0.0.1"];
            computer.command(&args).spawn().unwrap()
        })
        .collect();
    for child in children {
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", text(&out));
    }
    let leftovers: Vec<_> = fs::read_dir(computer.home.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with(".sentinel-rt") && name != ".sentinel-rt")
        .collect();
    assert_eq!(leftovers, [] as [String; 0]);
    computer.sign("lab0");
    assert!(computer.scan("lab0", &[]).status.success());
}

#[cfg(unix)]
#[test]
fn only_the_owner_can_reach_the_keys() {
    use std::os::unix::fs::PermissionsExt;
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    for p in ["", "/keys/authorization.key", "/keys/approval.key"] {
        let mode = fs::metadata(computer.path(&format!(".sentinel-rt{p}"))).unwrap().permissions();
        assert_eq!(mode.mode() & 0o077, 0, "{p}");
    }
}

// ---- Decisions that belong to a person

/// An approval request for a job that no tool here can run yet.
fn load_test(grant: &AuthorizationGrant) -> JobRequest {
    JobRequest {
        job_id: JobId::random(),
        authorization_id: grant.authorization_id,
        assessment_id: grant.assessment_id,
        requested_by: "test\u{1b}[8m".into(),
        test_type: TestType::LoadTest,
        target: "127.0.0.1".parse().unwrap(),
        risk: RiskMode::Elevated,
        duration_secs: 60,
        rps: Some(10),
        concurrency: Some(2),
    }
}

/// A signed scope that allows load tests, and a request for one in `job.json`.
fn with_load_test() -> Computer {
    let computer = Computer::new();
    computer.draft("lab", &["127.0.0.1"]);
    let mut grant: AuthorizationGrant = computer.read("lab/scope.json");
    grant.test_types.insert(TestType::LoadTest);
    grant.max_risk = RiskMode::Elevated;
    computer.write("job.json", &load_test(&grant));
    computer.write("lab/scope.json", &grant);
    computer.sign("lab");
    computer
}

const APPROVE: [&str; 6] = ["approve", "job.json", "--approver", "prakhar", "--out", "yes.json"];
const SUBMIT: [&str; 5] =
    ["submit", "--authorization", "lab/authorization.json", "--job", "job.json"];

/// An AI agent runs commands with piped input. It must not be able to grant
/// itself scope or approval, or lift an emergency stop.
#[test]
fn a_persons_decisions_cannot_be_piped_in() {
    let computer = with_load_test();
    computer.draft("unsigned", &["127.0.0.1"]);
    computer.ok(&["stop"]);
    for (args, answer) in [
        (&["sign", "unsigned"][..], "authorized\n"),
        (&APPROVE[..], "127.0.0.1\n"),
        (&["resume"][..], "resume\n"),
    ] {
        let out = computer.run_with_input(args, answer);
        assert!(!out.status.success(), "{args:?} accepted piped input");
        assert!(text(&out).contains("needs a person at a terminal"), "{}", text(&out));
    }
    assert!(!computer.path("unsigned/authorization.json").exists());
    assert!(!computer.path("yes.json").exists());
    assert!(computer.path(".sentinel-rt/kill/global.stop").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn a_person_at_a_terminal_can_sign_approve_and_resume() {
    let computer = with_load_test();
    computer.draft("other", &["203.0.113.10"]);
    let type_into = |args: &[&str], answer: &str| {
        at_a_terminal(&computer, &format!("{SENTINEL} {}", args.join(" ")), answer)
    };

    let out = type_into(&["sign", "other"], "yes\n");
    assert!(!out.status.success());
    // What is being signed must be on screen before the question.
    let said = text(&out);
    for shown in ["Prakhar", "203.0.113.10", "on the public internet", "30 minutes", "100 probes"] {
        assert!(said.contains(shown), "{shown:?} not in: {said}");
    }
    assert!(!computer.path("other/authorization.json").exists());
    assert!(type_into(&["sign", "other"], "authorized\n").status.success());
    assert!(computer.path("other/authorization.json").exists());

    let refused = type_into(&APPROVE, "yes\n");
    assert!(!refused.status.success());
    assert!(!computer.path("yes.json").exists());
    // Whoever wrote the job chose this text, so it must not reach the screen raw.
    assert!(!text(&refused).contains('\u{1b}'), "{:?}", text(&refused));
    assert!(type_into(&APPROVE, "127.0.0.1\n").status.success());
    assert!(computer.path("yes.json").exists());

    computer.ok(&["stop"]);
    assert!(!type_into(&["resume"], "yes\n").status.success());
    assert!(computer.path(".sentinel-rt/kill/global.stop").exists());
    assert!(type_into(&["resume"], "resume\n").status.success());
    assert!(!computer.path(".sentinel-rt/kill/global.stop").exists());

    let events: Vec<_> = computer.audit_events().iter().map(|e| e["event"].clone()).collect();
    for event in ["authorization_signed", "approval_issued", "kill_switch_released"] {
        assert!(events.contains(&event.into()), "{event} was not recorded");
    }
}

/// People who installed only the desktop app have no `sentinel` on their PATH,
/// so each command that is suggested must work exactly as it is printed.
#[cfg(target_os = "linux")]
#[test]
fn every_suggested_command_works_as_printed() {
    let computer = Computer::new();
    let suggested = |said: &str, before: &str| {
        let (_, rest) =
            said.split_once(before).unwrap_or_else(|| panic!("no {before:?} in: {said}"));
        rest.lines().next().unwrap().trim().to_owned()
    };
    let shell = |command: &str| {
        let mut shell = std::process::Command::new("sh");
        let out = shell.args(["-c", command]).current_dir("/").env("HOME", computer.home.path());
        out.output().unwrap()
    };

    let sign = suggested(&computer.draft("my lab", &["127.0.0.1"]), "sign this scope: ");
    let signed = at_a_terminal(&computer, &sign, "authorized\n");
    assert!(signed.status.success(), "{sign}: {}", text(&signed));

    let stopped = shell(&suggested(&text(&signed), "before then: "));
    assert!(text(&stopped).contains("STOPPED"), "{}", text(&stopped));
    let resume = suggested(&text(&stopped), "again with: ");
    let resumed = at_a_terminal(&computer, &resume, "resume\n");
    assert!(resumed.status.success(), "{resume}: {}", text(&resumed));
}

/// The same on Windows, where the command is for PowerShell. It gets as far as
/// asking for a person, so PowerShell found both the program and the folder.
#[cfg(windows)]
#[test]
fn the_suggested_sign_command_works_in_powershell() {
    let computer = Computer::new();
    let said = computer.draft("Asha's lab", &["127.0.0.1"]);
    let command = said.split_once("sign this scope: ").unwrap().1.lines().next().unwrap();
    let mut shell = std::process::Command::new("powershell");
    shell.args(["-NoProfile", "-Command", command]).env("USERPROFILE", computer.home.path());
    let out = shell.stdin(std::process::Stdio::null()).output().unwrap();
    assert!(text(&out).contains("needs a person at a terminal"), "{command}: {}", text(&out));
}

/// PowerShell completes a folder's name with a backslash at the end, and passes
/// on a quoted word that ends in one wrongly.
#[test]
fn a_separator_after_the_folder_is_dropped() {
    let computer = Computer::new();
    let said = computer.draft(&format!("my lab{}", std::path::MAIN_SEPARATOR), &["127.0.0.1"]);
    let command = said.split_once("sign this scope: ").unwrap().1.lines().next().unwrap();
    assert!(command.ends_with("my lab'"), "{command}");
}

/// Otherwise the suggested command would look for keys and stops elsewhere.
#[test]
fn suggestions_keep_a_custom_state_folder() {
    let computer = Computer::new();
    let args = ["--state", "keys", "draft", "lab", "--owner", "Me", "--target", "127.0.0.1"];
    let said = computer.ok(&args);
    let command = said.split_once("sign this scope: ").unwrap().1.lines().next().unwrap();
    let folder = computer.path("keys").display().to_string();
    assert!(command.contains("--state") && command.contains(&folder), "{command}");
    assert!(!computer.path(".sentinel-rt").exists());
}

/// Someone who typed `sentinel` can keep typing just that.
#[cfg(target_os = "linux")]
#[test]
fn suggestions_are_short_when_the_program_is_on_the_path() {
    let computer = Computer::new();
    let folder = std::path::Path::new(SENTINEL).parent().unwrap();
    let path = format!("{}:/usr/bin:/bin", folder.display());
    let out = std::process::Command::new("sh")
        .args(["-c", "sentinel draft lab --owner Me --target 127.0.0.1"])
        .current_dir(&computer.home)
        .env("HOME", computer.home.path())
        .env("PATH", path)
        .output()
        .unwrap();
    assert!(text(&out).contains("sign this scope: sentinel sign "), "{}", text(&out));
}

/// A draft is an ordinary file, so an AI or a slip can put anything in it. It
/// is refused before it is shown, so none of it reaches the screen.
#[test]
fn an_edited_draft_meets_the_same_limits_when_it_is_signed() {
    let computer = Computer::new();
    computer.draft("lab", &["127.0.0.1"]);
    let original: AuthorizationGrant = computer.read("lab/scope.json");
    type Edit = fn(&mut AuthorizationGrant);
    let edits: [(Edit, &str); 9] = [
        (|g| g.limits.rps = 1001, "1..=1000"),
        (|g| g.limits.concurrency = 101, "1..=100"),
        (|g| g.limits.duration_secs = 240 * 60 + 1, "1..=240"),
        (|g| g.window.end = g.window.start.plus_secs(168 * 3600 + 1), "1..=168"),
        (|g| g.issued_by = "Asha\u{1b}[8m".into(), "owner's name"),
        (|g| g.issued_by.clear(), "owner's name"),
        (|g| g.max_risk = RiskMode::Elevated, "ELEVATED"),
        // Shown exactly, not rounded to minutes.
        (|g| g.limits.duration_secs = 90, "at most 90 seconds"),
        // At every limit but not over it, so only the missing terminal is wrong.
        (
            |g| {
                g.limits = Limits { duration_secs: 240 * 60, rps: 1000, concurrency: 100 };
                g.window.end = g.window.start.plus_secs(168 * 3600);
            },
            "needs a person at a terminal",
        ),
    ];
    for (edit, reason) in edits {
        let mut grant = original.clone();
        edit(&mut grant);
        grant.expires_at = grant.window.end;
        computer.write("lab/scope.json", &grant);
        let said = computer.fails(&["sign", "lab"]);
        assert!(said.contains(reason), "{reason}: {said}");
        assert!(!said.contains('\u{1b}'), "{said:?}");
    }
    assert!(!computer.path("lab/authorization.json").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn a_scope_whose_time_is_over_cannot_be_signed() {
    let computer = Computer::new();
    let args = ["draft", "lab", "--owner", "Me", "--target", "127.0.0.1", "--start"];
    computer.ok(&[&args[..], &["2020-01-01T00:00:00Z"]].concat());
    let out = at_a_terminal(&computer, &format!("{SENTINEL} sign lab"), "authorized\n");
    assert!(!out.status.success());
    assert!(text(&out).contains("already over"), "{}", text(&out));
}

#[test]
fn a_risky_job_needs_an_approval_that_works_once() {
    let computer = with_load_test();
    let out = computer.run(&SUBMIT);
    assert_eq!(out.status.code(), DENIED);
    assert!(text(&out).contains("needs a human approval"));

    let job: JobRequest = computer.read("job.json");
    let token =
        issue_approval(&computer.key("approval"), &job, "me", SystemClock.now(), 900).unwrap();
    computer.write("yes.json", &token);
    let with_approval = [&SUBMIT[..], &["--approval", "yes.json"]].concat();
    assert!(computer.run(&with_approval).status.success());
    let replay = computer.run(&with_approval);
    assert_eq!(replay.status.code(), DENIED);
    assert!(text(&replay).contains("already been used"));
}

// ---- Scanning

#[test]
fn a_signed_scope_can_be_scanned_and_results_are_kept() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    let out = computer.scan("lab", &[]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("8080/tcp"), "{}", text(&out));
    let scan: serde_json::Value = computer.read("lab/scan-1.json");
    assert_eq!(scan["target"], "127.0.0.1");
    assert_eq!(scan["nmap_version"], "0.0-fake");
    assert_eq!(scan["hosts"][0]["ports"][0]["port"], 8080);
    assert!(fs::read_to_string(computer.path("lab/scan-1.xml")).unwrap().contains("nmaprun"));

    // A second scan never replaces the first.
    let first = fs::read(computer.path("lab/scan-1.json")).unwrap();
    assert!(computer.scan("lab", &[]).status.success());
    assert!(computer.path("lab/scan-2.json").exists());
    assert_eq!(fs::read(computer.path("lab/scan-1.json")).unwrap(), first);
}

#[test]
fn with_several_targets_the_scan_must_name_one() {
    let computer = Computer::with_signed_scope(&["127.0.0.1", "127.0.0.3"]);
    let out = computer.scan("lab", &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out).contains("127.0.0.1, 127.0.0.3"), "{}", text(&out));
    assert!(computer.scan("lab", &["--target", "127.0.0.3"]).status.success());
}

#[test]
fn an_address_outside_the_scope_is_denied_before_nmap_starts() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    let out = computer.scan("lab", &["--target", "10.20.0.7"]);
    assert_eq!(out.status.code(), DENIED, "{}", text(&out));
    assert!(text(&out).contains("10.20.0.7 is not in the signed scope"));
    assert!(!computer.path("lab/scan-1.xml").exists());
}

#[test]
fn a_scan_cannot_exceed_the_signed_limits() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    let out = computer.scan("lab", &["--rate", "101", "--parallel", "21", "--minutes", "31"]);
    assert_eq!(out.status.code(), DENIED);
    for reason in ["rate per second is 101", "number at once is 21", "time in seconds is 1860"] {
        assert!(text(&out).contains(reason), "{}", text(&out));
    }
}

#[test]
fn an_edited_authorization_is_denied() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    let path = computer.path("lab/authorization.json");
    let edited = fs::read_to_string(&path).unwrap().replace("127.0.0.1", "198.51.100.1");
    fs::write(&path, edited).unwrap();
    let out = computer.scan("lab", &[]);
    assert_eq!(out.status.code(), DENIED);
    assert!(text(&out).contains("signature on this scope is not valid"));
}

/// Unless asked for more, a scan takes what is left of the window.
#[test]
fn a_scan_near_the_end_of_the_window_gets_the_time_that_is_left() {
    let computer = Computer::new();
    computer.draft("lab", &["127.0.0.1"]);
    let mut grant: AuthorizationGrant = computer.read("lab/scope.json");
    grant.window.end = SystemClock.now().plus_secs(120);
    grant.expires_at = grant.window.end;
    computer.write("lab/scope.json", &grant);
    computer.sign("lab");
    assert!(computer.scan("lab", &[]).status.success());
    let out = computer.scan("lab", &["--minutes", "10"]);
    assert_eq!(out.status.code(), DENIED);
    assert!(text(&out).contains("the signed time ends at"), "{}", text(&out));
}

#[test]
fn a_missing_nmap_says_where_to_get_it_and_leaves_nothing_behind() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    let said = computer.fails(&["scan", "lab", "--nmap", "no-such-nmap"]);
    assert!(said.contains("https://nmap.org/download"), "{said}");
    assert!(said.contains("work computer"), "{said}");
    assert!(!computer.path("lab/scan-1.xml").exists());
    assert_eq!(computer.audit_events().len(), 0);
}

#[test]
fn a_failed_scan_passes_on_what_nmap_said() {
    let computer = Computer::with_signed_scope(&["127.0.0.1", "127.0.0.9"]);
    let out = computer.scan("lab", &["--target", "127.0.0.9"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains("No network interface found. QUITTING!"), "{}", text(&out));
    assert!(!text(&out).contains('\u{1b}'), "{:?}", text(&out));
    // The empty results file is gone, and what Nmap said is kept.
    assert!(!computer.path("lab/scan-1.xml").exists());
    assert!(computer.path("lab/scan-1.log").exists());

    assert!(computer.scan("lab", &["--target", "127.0.0.1"]).status.success());
    assert!(computer.path("lab/scan-2.json").exists());
    assert!(!computer.path("lab/scan-2.log").exists(), "Nmap said nothing this time");
}

/// Otherwise several scans together could exceed the rate that was signed.
#[test]
fn only_one_scan_runs_at_a_time() {
    let computer = Computer::with_signed_scope(&["127.0.0.1", "127.0.0.2"]);
    let first = computer.endless_scan();
    let out = computer.scan("lab", &["--target", "127.0.0.1"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out).contains("another scan is running"), "{}", text(&out));
    computer.ok(&["stop"]);
    first.wait_with_output().unwrap();
}

// ---- Stopping

#[test]
fn stop_alone_ends_a_running_scan_and_blocks_new_ones() {
    let computer = Computer::with_signed_scope(&["127.0.0.1", "127.0.0.2"]);
    let scan = computer.endless_scan();
    let asked = Instant::now();
    assert!(computer.ok(&["stop"]).contains("STOPPED"));
    let out = scan.wait_with_output().unwrap();
    assert!(asked.elapsed().as_secs() < 5, "took {:?}", asked.elapsed());
    assert_eq!(out.status.code(), STOPPED_EARLY, "{}", text(&out));
    computer.assert_nothing_is_scanning();
    assert!(!computer.path("lab/scan-1.json").exists());

    let out = computer.scan("lab", &["--target", "127.0.0.1"]);
    assert_eq!(out.status.code(), DENIED);
    assert!(text(&out).contains("DENIED: port scan of 127.0.0.1"), "{}", text(&out));
    assert!(text(&out).contains("an emergency stop is on"), "{}", text(&out));
    assert!(text(&out).contains("Allow scans again with: "), "{}", text(&out));
}

#[test]
fn stop_can_be_limited_to_one_assessment() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    computer.draft("other", &["127.0.0.1"]);
    computer.sign("other");
    let said = computer.ok(&["stop", "--only", "lab"]);
    let folder = computer.path("lab").display().to_string();
    assert!(said.contains("resume --only") && said.contains(&folder), "{said}");
    assert_eq!(computer.scan("lab", &[]).status.code(), DENIED);
    assert!(computer.scan("other", &[]).status.success());
}

/// The moment you most need the stop button is when something is already wrong.
#[test]
fn stop_works_with_a_corrupt_audit_log_and_missing_keys() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    fs::write(computer.path(".sentinel-rt/audit.jsonl"), "garbage\n").unwrap();
    fs::remove_dir_all(computer.path(".sentinel-rt/keys")).unwrap();
    let out = computer.run(&["stop"]);
    assert!(computer.path(".sentinel-rt/kill/global.stop").exists());
    assert!(text(&out).contains("STOPPED"));
    assert!(!out.status.success(), "the audit failure must not be silent");
}

#[test]
fn the_log_names_people_by_their_user_name() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    let stopped_by = |user: &str| {
        let mut stop = computer.command(&["stop"]);
        for variable in ["USERNAME", "USER", "LOGNAME"] {
            stop.env(variable, user);
        }
        assert!(stop.output().unwrap().status.success());
        computer.audit_events().last().unwrap()["by"].clone()
    };
    assert_eq!(stopped_by("asha"), "asha");
    assert_eq!(stopped_by(""), "unknown");
}

/// Never a reason to refuse a stop, but it must not fill the log either.
#[test]
fn a_very_long_reason_is_cut_not_refused() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    let long = "é".repeat(5000);
    computer.ok(&["stop", "--by", &long, "--reason", &long]);
    let events = computer.audit_events();
    let event = events.iter().find(|e| e["event"] == "kill_switch_engaged").unwrap();
    for field in ["by", "reason"] {
        assert_eq!(event[field].as_str().unwrap().chars().count(), 200, "{field}");
    }
}

#[test]
fn a_computer_with_nothing_set_up_says_so_plainly() {
    let computer = Computer::new();
    for args in [["stop"], ["audit"]] {
        let said = computer.fails(&args);
        assert_eq!(said.trim(), "error: nothing has been signed or scanned on this computer yet");
    }
    computer.draft("lab", &["127.0.0.1"]);
    let said = computer.fails(&["sign", "elsewhere"]);
    assert!(said.contains("there is no scope in"), "{said}");
}

#[test]
fn an_error_names_its_cause_once() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    fs::remove_file(computer.path(".sentinel-rt/audit.jsonl")).unwrap();
    let said = computer.fails(&["audit"]);
    assert_eq!(said.matches("os error").count(), 1, "{said}");
}

/// A mistyped folder must not look like a successful stop.
#[test]
fn stopping_somewhere_unknown_is_an_error() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    let said = computer.fails(&["--state", "typo", "stop"]);
    assert!(!said.contains("STOPPED"), "{said}");
    assert!(!computer.path("typo").exists());
    let missing = AssessmentId::random().to_string();
    assert!(!computer.fails(&["stop", "--only", &missing]).contains("STOPPED"));
}

/// A closed window or a tool's timeout must not leave Nmap running unwatched.
#[cfg(unix)]
#[test]
fn ending_sentinel_also_ends_nmap() {
    let computer = Computer::with_signed_scope(&["127.0.0.2"]);
    let mut scan = computer.endless_scan();
    let pid = scan.id().to_string();
    std::process::Command::new("kill").arg(pid).status().unwrap();
    assert!(!scan.wait().unwrap().success());
    computer.assert_nothing_is_scanning();
    assert!(!computer.path("lab/scan-1.json").exists());
}

// ---- The audit log

#[test]
fn the_audit_log_catches_edits_and_truncation() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    computer.scan("lab", &[]);
    let said = computer.ok(&["audit"]);
    let head = said.split_whitespace().last().unwrap().to_owned();
    computer.ok(&["audit", "--head", &head]);

    let log = computer.path(".sentinel-rt/audit.jsonl");
    let original = fs::read_to_string(&log).unwrap();
    fs::write(&log, original.split_inclusive('\n').take(1).collect::<String>()).unwrap();
    computer.ok(&["audit"]);
    assert!(computer.fails(&["audit", "--head", &head]).contains("missing from the log"));

    fs::write(&log, original.replace("127.0.0.1", "127.0.0.9")).unwrap();
    assert!(computer.fails(&["audit"]).contains("corrupt"));
}

#[test]
#[ignore = "needs nmap"]
fn a_real_scan_finds_a_real_service() {
    let computer = Computer::with_signed_scope(&["127.0.0.1"]);
    let _listener = std::net::TcpListener::bind("127.0.0.1:8088").unwrap();
    let said = computer.ok(&["scan", "lab"]);
    assert!(said.contains("8088/tcp"), "{said}");
}

// ---- The firewall test and the website check

/// A scope for one kind of test, drafted by the program and signed by the library.
fn signed_for(test: &str, target: &str) -> Computer {
    let computer = Computer::new();
    computer.ok(&["draft", "lab", "--owner", "Prakhar", "--target", target, "--test", test]);
    computer.sign("lab");
    computer
}

#[test]
fn a_scope_says_which_tests_it_is_for() {
    let computer = Computer::new();
    let mut args = vec!["draft", "lab", "--owner", "Prakhar", "--target", "10.0.0.5"];
    args.extend(["--test", "firewall-test", "--test", "port-scan"]);
    let said = computer.ok(&args);
    assert!(said.contains("port scan, firewall test"), "{said}");
    let grant: AuthorizationGrant = computer.read("lab/scope.json");
    assert_eq!(grant.test_types, [TestType::Recon, TestType::FirewallTest].into());
}

#[test]
fn a_name_is_only_for_a_website_check() {
    let computer = Computer::new();
    let draft = |test: &str, target: &str| {
        computer.run(&["draft", "lab", "--owner", "Me", "--target", target, "--test", test])
    };
    assert!(draft("website-check", "shop.example").status.success());
    for (test, target, reason) in [
        ("port-scan", "shop.example", "not the name"),
        ("firewall-test", "shop.example", "not the name"),
        ("firewall-test", "10.0.0.0/24", "one address at a time"),
        ("website-check", "10.0.0.0/24", "one address at a time"),
        ("flood", "10.0.0.5", "possible values"),
    ] {
        let out = draft(test, target);
        assert!(!out.status.success(), "{test} {target} was accepted");
        assert!(text(&out).contains(reason), "{test} {target}: {}", text(&out));
    }
}

#[test]
fn a_firewall_test_compares_what_it_sees_with_what_should_be() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap().port().to_string();
    let computer = signed_for("firewall-test", "127.0.0.1");
    let said = computer.ok(&["firewall-test", "lab", "--open", &open]);
    assert!(said.contains("as expected"), "{said}");
    assert!(said.contains("this computer itself"), "says that this proves little: {said}");
    let said = computer.ok(&["firewall-test", "lab", "--blocked", &open]);
    assert!(said.contains("NOT AS EXPECTED"), "{said}");
    assert!(computer.path("lab/firewall-1.json").exists());
    assert!(computer.path("lab/firewall-2.json").exists());
    let log = fs::read_to_string(computer.path(".sentinel-rt/audit.jsonl")).unwrap();
    assert!(log.contains("firewall_test") && log.contains("job_finished"));
}

#[test]
fn a_firewall_test_needs_its_own_signature() {
    let scan_only = Computer::with_signed_scope(&["127.0.0.1"]);
    let out = scan_only.run(&["firewall-test", "lab", "--open", "443"]);
    assert_eq!(out.status.code(), DENIED);
    assert!(text(&out).contains("doesn't allow this kind of test"), "{}", text(&out));
    let computer = signed_for("firewall-test", "127.0.0.1");
    let out = computer.run(&["firewall-test", "lab", "--open", "443", "--target", "127.0.0.9"]);
    assert_eq!(out.status.code(), DENIED, "{}", text(&out));
    assert!(computer.fails(&["firewall-test", "lab"]).contains("at least one port"));
    assert!(computer.fails(&["firewall-test", "lab", "--open", "x"]).contains("not a port"));
}

#[test]
fn a_website_check_says_what_it_found() {
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let computer = signed_for("website-check", "localhost");
    let said = computer.ok(&["website-check", "lab", "--port", &port.to_string()]);
    assert!(said.contains("WEB-01") && said.contains("no connection"), "{said}");
    assert!(computer.path("lab/website-1.json").exists());
    let out = Computer::with_signed_scope(&["127.0.0.1"]).run(&["website-check", "lab"]);
    assert_eq!(out.status.code(), DENIED, "{}", text(&out));
}

#[test]
fn an_emergency_stop_blocks_the_new_tests_too() {
    let computer = signed_for("firewall-test", "127.0.0.1");
    computer.ok(&["stop"]);
    let out = computer.run(&["firewall-test", "lab", "--open", "443"]);
    assert_eq!(out.status.code(), DENIED);
    assert!(text(&out).contains("emergency stop"), "{}", text(&out));
}
