//! Drives `sentinel mcp` the way an AI app does: protocol messages over
//! standard input and output, one JSON object a line.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdin},
    sync::mpsc::{Receiver, channel},
    thread,
    time::{Duration, Instant},
};

use common::*;
use sentinel_governance::AuthorizationGrant;
use serde_json::{Value, json};

struct App {
    child: Child,
    stdin: Option<ChildStdin>,
    messages: Receiver<Value>,
    next_id: u64,
    hello: Value,
}

impl App {
    fn connect(computer: &Computer) -> Self {
        Self::open(computer, "2025-06-18", &fake_nmap())
    }

    fn open(computer: &Computer, protocol: &str, nmap: &Path) -> Self {
        let mut child =
            computer.command(&["mcp", "--nmap", nmap.to_str().unwrap()]).spawn().unwrap();
        let (send, messages) = channel();
        let stdout = child.stdout.take().unwrap();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                // Anything else on standard output would break the connection.
                let message = serde_json::from_str(&line)
                    .unwrap_or_else(|_| panic!("not a protocol message: {line}"));
                if send.send(message).is_err() {
                    return;
                }
            }
        });
        let stdin = child.stdin.take();
        let mut app = Self { child, stdin, messages, next_id: 0, hello: Value::Null };
        let client = json!({"name": "Test App", "version": "1"});
        app.hello = app.request(
            "initialize",
            json!({"protocolVersion": protocol, "capabilities": {}, "clientInfo": client}),
        );
        app.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        app
    }

    fn send(&mut self, message: Value) {
        writeln!(self.stdin.as_mut().unwrap(), "{message}").unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let mut message = self.messages.recv_timeout(Duration::from_secs(60)).unwrap();
            if message["id"] == id {
                assert!(message["error"].is_null(), "{method}: {message}");
                return message["result"].take();
            }
        }
    }

    /// The tool's structured result, or the message it failed with.
    fn call(&mut self, tool: &str, arguments: Value) -> Result<Value, String> {
        let mut result = self.request("tools/call", json!({"name": tool, "arguments": arguments}));
        let text = result["content"][0]["text"].as_str().unwrap().to_owned();
        if result["isError"] == true {
            return Err(text);
        }
        // Apps that don't read structured results get the same thing as text.
        let structured = result["structuredContent"].take();
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), structured);
        Ok(structured)
    }

    fn draft(&mut self, name: &str, targets: &[&str]) -> Value {
        let arguments = json!({"assessment": name, "owner": "Prakhar", "targets": targets});
        self.call("sentinel_rt_draft_scope", arguments).unwrap()
    }

    fn start(&mut self, target: &str) -> Result<Value, String> {
        self.call("sentinel_rt_start_scan", json!({"assessment": "lab", "target": target}))
    }

    fn result(&mut self, scan: &str, wait: u32) -> Value {
        let arguments = json!({"assessment": "lab", "scan": scan, "wait_seconds": wait});
        self.call("sentinel_rt_scan_result", arguments).unwrap()
    }

    /// Closes the connection, as an app does when it quits.
    fn disconnect(mut self) {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.child.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "still running after the app disconnected");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const FOLDER: &str = "Sentinel-RT";

/// An app connected to a computer where `lab` is signed for `targets`.
fn ready(targets: &[&str]) -> (Computer, App) {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    app.draft("lab", targets);
    computer.sign(&format!("{FOLDER}/lab"));
    (computer, app)
}

// ---- What an AI app is offered

#[test]
fn the_tools_are_exactly_these_and_none_makes_a_persons_decision() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    let tools = app.request("tools/list", json!({}))["tools"].take();
    let tools = tools.as_array().unwrap();
    let mut names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    // Adding one here is a security decision. There is no way to sign, approve
    // or resume, and there must not be.
    assert_eq!(
        names,
        [
            "sentinel_rt_audit_log",
            "sentinel_rt_draft_scope",
            "sentinel_rt_scan_result",
            "sentinel_rt_start_scan",
            "sentinel_rt_status",
            "sentinel_rt_stop",
        ]
    );
    for tool in tools {
        let name = &tool["name"];
        assert!(tool["description"].as_str().unwrap().len() > 40, "{name}");
        assert!(tool["annotations"]["title"].is_string(), "{name}");
        assert!(tool["annotations"]["readOnlyHint"].is_boolean(), "{name}");
        assert_eq!(tool["inputSchema"]["type"], "object", "{name}");
    }
    assert!(app.hello["instructions"].as_str().unwrap().contains("sign"));
    assert_eq!(app.hello["serverInfo"]["name"], "sentinel-rt");
}

/// Some AI apps can't read a schema in which a value has two types.
#[test]
fn every_input_has_a_single_type() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    for tool in app.request("tools/list", json!({}))["tools"].as_array().unwrap() {
        let Some(properties) = tool["inputSchema"]["properties"].as_object() else { continue };
        for (name, input) in properties {
            let single = input["type"].as_str().is_some_and(|t| t != "null");
            assert!(single, "{} {name}: {input}", tool["name"]);
            assert!(input.get("default").is_none(), "{} {name}: {input}", tool["name"]);
            assert!(input["description"].is_string(), "{} {name}: {input}", tool["name"]);
        }
    }
}

/// What people see before installing must match what they get.
#[test]
fn the_bundle_describes_the_same_tools_and_version() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    let served = app.request("tools/list", json!({}))["tools"].take();
    let short = |tool: &Value| {
        let description = tool["description"].as_str().unwrap();
        (
            tool["name"].clone(),
            description.split(". ").next().unwrap().trim_end_matches('.').to_owned(),
        )
    };
    let mut served: Vec<_> = served.as_array().unwrap().iter().map(short).collect();
    let manifest: Value =
        serde_json::from_str(include_str!("../../../connector/manifest.json")).unwrap();
    let mut listed: Vec<_> = manifest["tools"].as_array().unwrap().iter().map(short).collect();
    served.sort_by_key(|(name, _)| name.to_string());
    listed.sort_by_key(|(name, _)| name.to_string());
    assert_eq!(served, listed);
    assert_eq!(app.hello["serverInfo"]["version"], manifest["version"]);
}

#[test]
fn older_apps_can_connect() {
    let computer = Computer::new();
    let mut app = App::open(&computer, "2024-11-05", &fake_nmap());
    assert_eq!(app.request("tools/list", json!({}))["tools"].as_array().unwrap().len(), 6);
}

// ---- Status

#[test]
fn looking_changes_nothing() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    let status = app.call("sentinel_rt_status", json!({})).unwrap();
    assert_eq!(status["nmap"], "0.0-fake");
    assert_eq!(status["emergency_stop"], false);
    assert_eq!(status["assessments"], json!([]));
    assert_eq!(status["audit_log"], "nothing recorded yet");
    let error = app.call("sentinel_rt_audit_log", json!({})).unwrap_err();
    assert!(error.contains("nothing has been recorded yet"), "{error}");
    assert_eq!(fs::read_dir(computer.home.path()).unwrap().count(), 0);
}

#[test]
fn status_follows_an_assessment_from_draft_to_scan() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    let status = |app: &mut App| {
        let status = app.call("sentinel_rt_status", json!({})).unwrap();
        status["assessments"][0].clone()
    };
    app.draft("lab", &["127.0.0.1"]);
    let lab = status(&mut app);
    assert_eq!(lab["name"], "lab");
    assert_eq!(lab["status"], "waiting for the user's signature");

    computer.sign("Sentinel-RT/lab");
    assert!(status(&mut app)["status"].as_str().unwrap().starts_with("signed, open until"));
    app.start("127.0.0.1").unwrap();
    app.result("scan-1", 30);
    assert_eq!(status(&mut app)["scans"], json!(["scan-1"]));

    let path = computer.path("Sentinel-RT/lab/authorization.json");
    let edited = fs::read_to_string(&path).unwrap().replace("127.0.0.1", "10.0.0.1");
    fs::write(&path, edited).unwrap();
    assert!(status(&mut app)["status"].as_str().unwrap().starts_with("signature not valid"));
}

/// Nmap on a work computer can get someone into trouble, so that question
/// comes before the download address.
#[test]
fn without_nmap_the_advice_starts_with_work_computers() {
    let computer = Computer::new();
    let mut app = App::open(&computer, "2025-06-18", Path::new("no-such-nmap"));
    let status = app.call("sentinel_rt_status", json!({})).unwrap();
    assert_eq!(status["nmap"], Value::Null);
    let advice = status["next_step"].as_str().unwrap();
    let work = advice.find("work computer").unwrap_or_else(|| panic!("{advice}"));
    assert!(work < advice.find("https://nmap.org/download").unwrap(), "{advice}");
}

#[test]
fn status_says_when_a_scope_opens_or_has_closed() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    for (name, start, expected) in [
        ("later", "2099-01-01T00:00:00Z", "signed, opens "),
        ("over", "2020-01-01T00:00:00Z", "signed, closed since "),
    ] {
        let arguments =
            json!({"assessment": name, "owner": "Me", "targets": ["127.0.0.1"], "start": start});
        app.call("sentinel_rt_draft_scope", arguments).unwrap();
        computer.sign(&format!("{FOLDER}/{name}"));
        let status = app.call("sentinel_rt_status", json!({})).unwrap();
        let listed = status["assessments"].as_array().unwrap();
        let this = listed.iter().find(|a| a["name"] == name).unwrap();
        assert!(this["status"].as_str().unwrap().starts_with(expected), "{this}");
    }
}

// ---- Drafting

#[test]
fn drafting_returns_what_the_user_must_read_and_run() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    let draft = app
        .call(
            "sentinel_rt_draft_scope",
            json!({
                "assessment": "lab", "owner": "Prakhar", "targets": ["203.0.113.10"],
                "start": "2027-01-10T10:00:00Z", "hours": 2, "max_rate": 50,
                "max_parallel": 5, "max_minutes": 10
            }),
        )
        .unwrap();
    assert_eq!(draft["window_utc"], "2027-01-10T10:00:00Z to 2027-01-10T12:00:00Z");
    assert_eq!(draft["limits_per_scan"], "at most 10 minutes, 50 probes a second, 5 at once");
    assert!(draft["warnings"][0].as_str().unwrap().contains("on the public internet"));
    let command = draft["sign_command"].as_str().unwrap();
    assert!(command.contains("sign") && command.contains("lab"), "{command}");
    let grant: AuthorizationGrant = computer.read("Sentinel-RT/lab/scope.json");
    assert_eq!(grant.limits.duration_secs, 600);
    assert!(!computer.path("Sentinel-RT/lab/authorization.json").exists());
}

/// The AI fills these in, and whoever signs sees them on a screen.
#[test]
fn a_draft_that_could_mislead_the_signer_is_refused() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    let many: Vec<_> = (0..51).map(|n| format!("10.0.0.{n}")).collect();
    for (owner, targets, reason) in [
        ("Me\nAddresses:  127.0.0.1", vec!["203.0.113.10".to_owned()], "owner's name"),
        ("Me", many, "at most 50"),
    ] {
        let arguments = json!({"assessment": "lab", "owner": owner, "targets": targets});
        let error = app.call("sentinel_rt_draft_scope", arguments).unwrap_err();
        assert!(error.contains(reason), "{error}");
    }
    assert!(!computer.path("Sentinel-RT/lab").exists());
}

/// Runs the command exactly as given, in a real terminal.
#[cfg(target_os = "linux")]
#[test]
fn the_sign_command_works_as_given() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    let draft = app.draft("lab", &["127.0.0.1"]);
    let out = at_a_terminal(&computer, draft["sign_command"].as_str().unwrap(), "authorized\n");
    assert!(out.status.success(), "{}", text(&out));
    app.start("127.0.0.1").unwrap();
}

/// The name becomes a folder, so it must not be able to point anywhere else.
#[test]
fn an_assessment_name_cannot_leave_the_folder() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    let long = "a".repeat(41);
    for name in [
        "", ".", "..", "../x", "a/b", r"a\b", r"C:\x", "/tmp/x", "a b", "Lab", "-a", "con", "lpt1",
        &long,
    ] {
        for (tool, more) in [
            ("sentinel_rt_draft_scope", json!({"owner": "Me", "targets": ["127.0.0.1"]})),
            ("sentinel_rt_start_scan", json!({})),
            ("sentinel_rt_scan_result", json!({"scan": "scan-1"})),
        ] {
            let mut arguments = more;
            arguments["assessment"] = name.into();
            let error = app.call(tool, arguments).unwrap_err();
            assert!(error.contains("lower-case letters"), "{tool} {name:?}: {error}");
        }
    }
    for scan in ["../../secret", "scan-0", "scan-", "scan-1x", "keys", ""] {
        let arguments = json!({"assessment": "lab", "scan": scan});
        let error = app.call("sentinel_rt_scan_result", arguments).unwrap_err();
        assert!(error.contains("scan-1"), "{scan:?}: {error}");
    }
    assert_eq!(fs::read_dir(computer.home.path()).unwrap().count(), 0);
}

#[test]
fn ordinary_names_are_accepted() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    for name in ["home-lab", "web2", "2027-01", "comet", &"a".repeat(40)] {
        app.draft(name, &["127.0.0.1"]);
        assert!(computer.path(&format!("{FOLDER}/{name}/scope.json")).exists());
    }
}

#[test]
fn a_signed_scope_is_never_replaced() {
    let (computer, mut app) = ready(&["127.0.0.1"]);
    let signed = fs::read(computer.path("Sentinel-RT/lab/authorization.json")).unwrap();
    let arguments = json!({"assessment": "lab", "owner": "Me", "targets": ["10.0.0.1"]});
    let error = app.call("sentinel_rt_draft_scope", arguments).unwrap_err();
    assert!(error.contains("already signed"), "{error}");
    assert_eq!(fs::read(computer.path("Sentinel-RT/lab/authorization.json")).unwrap(), signed);
}

// ---- Scanning

#[test]
fn an_unsigned_scope_cannot_be_scanned() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    app.draft("lab", &["127.0.0.1"]);
    let error = app.start("127.0.0.1").unwrap_err();
    assert!(error.contains("hasn't been signed"), "{error}");
}

#[test]
fn a_signed_scope_can_be_scanned() {
    let (computer, mut app) = ready(&["127.0.0.1"]);
    let started = app.call("sentinel_rt_start_scan", json!({"assessment": "lab"})).unwrap();
    assert_eq!(started["scan"], "scan-1");
    assert_eq!(started["target"], "127.0.0.1");
    let report = app.result("scan-1", 30);
    assert_eq!(report["status"], "finished");
    // The user's own time, then UTC for a report.
    for time in [&started["must_end_by"], &report["started_at"], &report["finished_at"]] {
        let time = time.as_str().unwrap();
        assert!(time.contains("(this computer's time), 20") && time.ends_with('Z'), "{time}");
    }
    assert_eq!((&report["hosts_up"], &report["open_ports"]), (&json!(1), &json!(1)));
    assert_eq!(
        report["hosts"],
        json!([{"address": "127.0.0.1", "open_ports": [
            {"port": 8080, "protocol": "tcp", "service": "http", "product": "FakeServer", "version": "1.0"}
        ]}])
    );
    // The log says which app asked.
    let events = computer.audit_events();
    let permitted = events.iter().find(|e| e["event"] == "job_permitted").unwrap();
    assert_eq!(permitted["job"]["requested_by"], "Test App, through the connector");
}

#[test]
fn a_scan_outside_the_scope_is_denied_with_every_reason() {
    let (computer, mut app) = ready(&["127.0.0.1"]);
    let arguments = json!({"assessment": "lab", "target": "10.20.0.7", "rate": 5000});
    let error = app.call("sentinel_rt_start_scan", arguments).unwrap_err();
    assert!(error.contains("DENIED"), "{error}");
    assert!(error.contains("10.20.0.7 is not in the signed scope"), "{error}");
    assert!(error.contains("rate per second is 5000, over the signed limit of 100"), "{error}");
    assert!(!computer.path("Sentinel-RT/lab/scan-1.xml").exists());
}

#[test]
fn results_outlive_the_connection() {
    let (computer, mut app) = ready(&["127.0.0.1"]);
    app.start("127.0.0.1").unwrap();
    let before = app.result("scan-1", 30);
    app.disconnect();
    let after = App::connect(&computer).result("scan-1", 0);
    assert_eq!(before, after);
}

#[test]
fn long_results_come_in_pages() {
    let (_computer, mut app) = ready(&["10.9.8.0/24"]);
    app.start("10.9.8.0/24").unwrap();
    app.result("scan-1", 30);
    let mut seen = vec![];
    let mut offset = json!(0);
    while !offset.is_null() {
        let arguments = json!({"assessment": "lab", "scan": "scan-1", "offset": offset});
        let page = app.call("sentinel_rt_scan_result", arguments).unwrap();
        assert_eq!((&page["hosts_up"], &page["open_ports"]), (&json!(120), &json!(119)));
        let hosts = page["hosts"].as_array().unwrap();
        assert!(hosts.len() <= 50);
        seen.extend(hosts.iter().map(|h| h["address"].as_str().unwrap().to_owned()));
        offset = page["next_offset"].clone();
    }
    // The last host has nothing open, so it is counted but not listed.
    let with_ports: Vec<_> = (1..120).map(|n| format!("10.9.8.{n}")).collect();
    assert_eq!(seen, with_ports);
}

#[test]
fn asking_for_a_scan_that_never_ran_is_an_error() {
    let (_computer, mut app) = ready(&["127.0.0.1"]);
    let arguments = json!({"assessment": "lab", "scan": "scan-7"});
    let error = app.call("sentinel_rt_scan_result", arguments).unwrap_err();
    assert!(error.contains("no scan-7"), "{error}");
}

// ---- Stopping

#[test]
fn a_running_scan_can_be_watched_and_stopped() {
    let (computer, mut app) = ready(&["127.0.0.1", "127.0.0.2"]);
    app.start("127.0.0.2").unwrap();
    computer.wait_until_scanning();
    let report = app.result("scan-1", 0);
    assert_eq!(report["status"], "running");
    assert!(report["note"].as_str().unwrap().contains("Call this again"), "{report}");
    let status = app.call("sentinel_rt_status", json!({})).unwrap();
    assert_eq!(status["running"]["scan"], "scan-1");
    assert!(app.start("127.0.0.1").unwrap_err().contains("another scan is running"));

    let stopped = app.call("sentinel_rt_stop", json!({"reason": "drill"})).unwrap();
    assert_eq!((&stopped["stopped"], &stopped["recorded"]), (&json!(true), &json!(true)));
    let report = app.result("scan-1", 10);
    assert_eq!(report["status"], "stopped");
    assert!(report["note"].as_str().unwrap().contains("emergency stop"), "{report}");
    computer.assert_nothing_is_scanning();

    // Only the user can lift it, and not from here.
    let error = app.start("127.0.0.1").unwrap_err();
    assert!(error.contains("an emergency stop is on") && error.contains(" resume"), "{error}");
    assert_eq!(app.call("sentinel_rt_status", json!({})).unwrap()["emergency_stop"], true);
    let event = computer.audit_events();
    let event = event.iter().find(|e| e["event"] == "kill_switch_engaged").unwrap();
    assert_eq!(event["by"], "Test App, through the connector");
    assert_eq!(event["reason"], "drill");
}

/// Each assessment numbers its own scans, so two can have the same name.
#[test]
fn another_assessments_scan_can_be_read_while_one_runs() {
    let (computer, mut app) = ready(&["127.0.0.1"]);
    app.start("127.0.0.1").unwrap();
    app.result("scan-1", 30);
    app.draft("other", &["127.0.0.2"]);
    computer.sign(&format!("{FOLDER}/other"));
    app.call("sentinel_rt_start_scan", json!({"assessment": "other"})).unwrap();
    computer.wait_until_scanning();
    assert_eq!(app.result("scan-1", 0)["status"], "finished");
}

#[test]
fn a_failed_scan_is_reported_with_the_reason() {
    let (computer, mut app) = ready(&["127.0.0.9"]);
    app.start("127.0.0.9").unwrap();
    let report = app.result("scan-1", 20);
    assert!(report["note"].as_str().unwrap().contains("ended without any results"), "{report}");
    app.disconnect();
    // Now, and from a connection that knows only what is on disk.
    for report in [report, App::connect(&computer).result("scan-1", 0)] {
        assert_eq!(report["status"], "failed", "{report}");
        let note = report["note"].as_str().unwrap();
        for part in ["No network interface found", "different from finding nothing"] {
            assert!(note.contains(part), "{note}");
        }
    }
}

/// Two apps, or an app and a terminal, share one computer.
#[test]
fn a_scan_started_elsewhere_is_reported_as_running_not_failed() {
    let (computer, mut app) = ready(&["127.0.0.2"]);
    app.start("127.0.0.2").unwrap();
    computer.wait_until_scanning();
    let mut other = App::connect(&computer);
    assert_eq!(other.result("scan-1", 0)["status"], "running");
    assert!(other.start("127.0.0.2").unwrap_err().contains("another scan is running"));
    other.call("sentinel_rt_stop", json!({"reason": "drill"})).unwrap();
    assert_eq!(app.result("scan-1", 10)["status"], "stopped");
    assert_eq!(other.result("scan-1", 0)["status"], "failed");
}

/// Quitting the app must not leave Nmap running with nothing watching it.
#[test]
fn disconnecting_ends_the_running_scan() {
    let (computer, mut app) = ready(&["127.0.0.2"]);
    app.start("127.0.0.2").unwrap();
    computer.wait_until_scanning();
    app.disconnect();
    computer.assert_nothing_is_scanning();
    let events = computer.audit_events();
    assert_eq!(events.last().unwrap()["event"], "job_failed", "{events:?}");
    let report = App::connect(&computer).result("scan-1", 0);
    assert_eq!(report["status"], "failed", "a cut-off scan must not look like an empty one");
}

#[cfg(unix)]
#[test]
fn a_request_to_quit_ends_the_running_scan() {
    let (computer, mut app) = ready(&["127.0.0.2"]);
    app.start("127.0.0.2").unwrap();
    computer.wait_until_scanning();
    let pid = app.child.id().to_string();
    std::process::Command::new("kill").args(["-INT", &pid]).status().unwrap();
    app.child.wait().unwrap();
    computer.assert_nothing_is_scanning();
}

/// The user's own `sentinel stop` reaches scans that an app started.
#[test]
fn a_stop_from_a_terminal_reaches_the_app() {
    let (computer, mut app) = ready(&["127.0.0.2"]);
    app.start("127.0.0.2").unwrap();
    computer.wait_until_scanning();
    computer.ok(&["stop"]);
    assert_eq!(app.result("scan-1", 10)["status"], "stopped");
}

// ---- The audit log

#[test]
fn the_audit_log_can_be_read_and_checked() {
    let (computer, mut app) = ready(&["127.0.0.1"]);
    app.start("127.0.0.1").unwrap();
    app.result("scan-1", 30);
    let log = app.call("sentinel_rt_audit_log", json!({"last": 2})).unwrap();
    assert_eq!(log["intact"], true);
    assert_eq!(log["records"], 3);
    assert!(log["head"].as_str().unwrap().starts_with("3:"));
    let events: Vec<_> =
        log["recent"].as_array().unwrap().iter().map(|r| r["event"].clone()).collect();
    assert_eq!(events, ["job_started", "job_finished"]);

    let path = computer.path(".sentinel-rt/audit.jsonl");
    fs::write(&path, fs::read_to_string(&path).unwrap().replace("127.0.0.1", "127.0.0.9")).unwrap();
    let log = app.call("sentinel_rt_audit_log", json!({})).unwrap();
    assert_eq!(log["intact"], false);
    assert_eq!(log["records"], 0, "the first record is the bad one");
    assert!(log["problem"].as_str().unwrap().contains("record 1"), "{log}");
    let status = app.call("sentinel_rt_status", json!({})).unwrap();
    assert!(status["audit_log"].as_str().unwrap().starts_with("PROBLEM"), "{status}");
    assert!(app.start("127.0.0.1").is_err(), "scanned without a trustworthy log");

    fs::remove_file(&path).unwrap();
    let error = app.call("sentinel_rt_audit_log", json!({})).unwrap_err();
    assert!(error.contains("can't be used"), "{error}");
}

#[test]
#[ignore = "needs nmap"]
fn a_real_scan_through_the_connector() {
    let computer = Computer::new();
    let mut app = App::connect(&computer);
    app.draft("lab", &["127.0.0.1"]);
    computer.sign("Sentinel-RT/lab");
    app.disconnect();
    // Again, with the real Nmap instead of the stand-in.
    let mut child = computer.command(&["mcp"]).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut ask = |id: u32, method: &str, params: Value| -> Value {
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
        )
        .unwrap();
        serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap()
    };
    let _listener = std::net::TcpListener::bind("127.0.0.1:8089").unwrap();
    let client = json!({"name": "t", "version": "1"});
    ask(
        1,
        "initialize",
        json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": client}),
    );
    ask(
        2,
        "tools/call",
        json!({"name": "sentinel_rt_start_scan", "arguments": {"assessment": "lab"}}),
    );
    let mut report = Value::Null;
    for id in 3..9 {
        let arguments = json!({"assessment": "lab", "scan": "scan-1", "wait_seconds": 45});
        let answer = ask(
            id,
            "tools/call",
            json!({"name": "sentinel_rt_scan_result", "arguments": arguments}),
        );
        report = answer["result"]["structuredContent"].clone();
        if report["status"] != "running" {
            break;
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(report["status"], "finished", "{report}");
    let ports = report["hosts"][0]["open_ports"].as_array().unwrap();
    assert!(ports.iter().any(|p| p["port"] == 8089), "{report}");
}
