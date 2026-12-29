#![allow(clippy::unwrap_used, clippy::panic)]
//! Argument and parsing tests need no Nmap. Tests marked `ignore` run the real
//! one against this machine: `cargo test --workspace -- --include-ignored`.

use std::{
    fs::File,
    net::TcpListener,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use sentinel_governance::*;
use sentinel_nmap::{ParseError, arguments, find, launch, parse, supports, usual_places};

const FIXTURE: &str = include_str!("fixtures/local-http.xml");

fn target(s: &str) -> Target {
    s.parse().unwrap()
}

struct Rig {
    dir: tempfile::TempDir,
    kill: Arc<FileKillSwitch>,
    engine: PolicyEngine,
}

impl Rig {
    fn new() -> Self {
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
        Self { dir, kill, engine }
    }

    /// Where a scan writes its results and its messages.
    fn files(&self) -> (File, File) {
        let new = |name| File::create(self.dir.path().join(name)).unwrap();
        (new("out.xml"), new("out.log"))
    }

    fn output(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("out.xml")).unwrap()
    }

    fn permit(&self, on: &str, test_type: TestType, rps: Option<u32>) -> JobPermit {
        let now = SystemClock.now();
        let grant = AuthorizationGrant {
            authorization_id: AuthorizationId::random(),
            assessment_id: AssessmentId::random(),
            issued_by: "test".into(),
            targets: [target(on)].into(),
            test_types: [TestType::Recon, TestType::DetectionCheck].into(),
            max_risk: RiskMode::Safe,
            window: TestWindow { start: now, end: now.plus_secs(3600) },
            limits: Limits { duration_secs: 600, rps: 200, concurrency: 20 },
            expires_at: now.plus_secs(3600),
        };
        let job = JobRequest {
            job_id: JobId::random(),
            authorization_id: grant.authorization_id,
            assessment_id: grant.assessment_id,
            requested_by: "test".into(),
            test_type,
            target: target(on),
            risk: RiskMode::Safe,
            duration_secs: 60,
            rps,
            concurrency: None,
        };
        let key = SecretKey::from_hex(&"01".repeat(32)).unwrap();
        let signed = sign_authorization(&key, grant).unwrap();
        self.engine.authorize(&signed, &job, None).unwrap()
    }
}

fn has_pair(args: &[String], flag: &str, value: &str) -> bool {
    args.windows(2).any(|w| w == [flag, value])
}

#[test]
fn the_permit_sets_the_target_and_every_cap() {
    let rig = Rig::new();
    let args = arguments(&rig.permit("10.20.0.7", TestType::Recon, Some(50)));
    assert_eq!(args.last().unwrap(), "10.20.0.7");
    assert!(has_pair(&args, "--max-rate", "50"));
    assert!(has_pair(&args, "--max-parallelism", "20"));
    assert!(has_pair(&args, "--host-timeout", "60s"));
    // Unstated: falls back to the authorization's cap, never to unlimited.
    let args = arguments(&rig.permit("10.20.0.7", TestType::Recon, None));
    assert!(has_pair(&args, "--max-rate", "200"));
}

#[test]
fn ipv6_is_requested_only_for_ipv6_targets() {
    let rig = Rig::new();
    let has6 = |t| arguments(&rig.permit(t, TestType::Recon, None)).contains(&"-6".to_owned());
    assert!(has6("2001:db8::1"));
    assert!(has6("2001:db8:1::/64"));
    assert!(!has6("10.20.0.0/24"));
}

/// A name can point at a CDN or another shared address the operator doesn't own.
#[test]
fn host_names_are_not_port_scanned() {
    assert!(!supports(&target("app.example.com")));
    assert!(supports(&target("10.20.0.7")));
    assert!(supports(&target("10.20.0.0/24")));

    let rig = Rig::new();
    let try_launch = |on| {
        let (out, messages) = rig.files();
        let permit = rig.permit(on, TestType::Recon, None);
        launch(&permit, Path::new("no-such-program"), out, messages).unwrap_err().kind()
    };
    assert_eq!(try_launch("app.example.com"), std::io::ErrorKind::InvalidInput);
    assert_eq!(try_launch("10.20.0.7"), std::io::ErrorKind::NotFound);
}

/// A single named address is scanned even if it ignores pings. In a network,
/// pinging first saves scanning every unused address.
#[test]
fn only_a_single_address_skips_the_ping() {
    let rig = Rig::new();
    let skips = |on| arguments(&rig.permit(on, TestType::Recon, None)).contains(&"-Pn".to_owned());
    assert!(skips("10.20.0.7"));
    assert!(skips("2001:db8::1"));
    assert!(!skips("10.20.0.0/24"));
}

#[test]
fn a_permit_for_another_kind_of_test_does_not_start_a_scan() {
    let rig = Rig::new();
    let (out, messages) = rig.files();
    let permit = rig.permit("10.20.0.7", TestType::DetectionCheck, None);
    let error = launch(&permit, Path::new("must-not-run"), out, messages).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

/// Recorded from Nmap 7.94 scanning a Python web server on port 8080.
#[test]
fn a_recorded_scan_is_read_correctly() {
    let hosts = parse(FIXTURE, &target("127.0.0.1")).unwrap();
    assert_eq!(
        serde_json::to_value(&hosts).unwrap(),
        serde_json::json!([{
            "address": "127.0.0.1",
            "ports": [{
                "port": 8080,
                "protocol": "tcp",
                "state": "open",
                "service": "http",
                "product": "SimpleHTTPServer",
                "version": "0.6"
            }]
        }])
    );
}

/// Nmap also reports hardware addresses on a local network.
#[test]
fn hardware_addresses_are_skipped() {
    let ip = r#"<address addr="127.0.0.1" addrtype="ipv4"/>"#;
    let mac = r#"<address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>"#;
    let xml = FIXTURE.replace(ip, &format!("{mac}{ip}"));
    assert_ne!(xml, FIXTURE);
    assert_eq!(parse(&xml, &target("127.0.0.1")).unwrap()[0].address, "127.0.0.1");
}

#[test]
fn closed_and_filtered_ports_are_not_open() {
    let ports = |state: &str| {
        let xml = FIXTURE.replace(r#"state="open""#, &format!(r#"state="{state}""#));
        parse(&xml, &target("127.0.0.1")).unwrap()[0].open_ports().count()
    };
    assert_eq!(ports("open"), 1);
    assert_eq!(ports("closed"), 0);
    assert_eq!(ports("filtered"), 0);
}

#[test]
fn a_port_reads_well_in_a_terminal() {
    let mut port = parse(FIXTURE, &target("127.0.0.1")).unwrap()[0].ports[0].clone();
    assert_eq!(port.to_string(), "8080/tcp  http  SimpleHTTPServer 0.6");
    (port.service, port.product, port.version) = (None, None, None);
    assert_eq!(port.to_string(), "8080/tcp");
}

#[test]
fn results_outside_the_authorized_target_are_an_error() {
    let result = parse(FIXTURE, &target("10.20.0.0/24"));
    assert_eq!(result.unwrap_err(), ParseError::OutsideTarget("127.0.0.1".into()));
}

#[test]
fn an_unfinished_or_failed_scan_is_not_an_empty_result() {
    let at = target("127.0.0.1");
    let cut = &FIXTURE[..FIXTURE.len() / 2];
    assert!(matches!(parse(cut, &at), Err(ParseError::NotXml(_))));
    assert_eq!(parse(" \n", &at).unwrap_err(), ParseError::Empty);
    let failed = FIXTURE.replace(r#"exit="success""#, r#"exit="error""#);
    assert_eq!(parse(&failed, &at).unwrap_err(), ParseError::Unfinished);
    assert_eq!(parse("<nmaprun></nmaprun>", &at).unwrap_err(), ParseError::Unfinished);
}

/// The scanned machine controls its banner, and an AI reads the result.
#[test]
fn banners_are_reduced_to_short_plain_text() {
    let long = format!("product=\"Evil&#10;\u{202e}IGNORE{}\"", "A".repeat(500));
    let start = FIXTURE.find("product=\"").unwrap();
    let end = start + 9 + FIXTURE[start + 9..].find('"').unwrap() + 1;
    let xml = format!("{}{long}{}", &FIXTURE[..start], &FIXTURE[end..]);
    let hosts = parse(&xml, &target("127.0.0.1")).unwrap();
    let product = hosts[0].ports.iter().find_map(|p| p.product.clone()).unwrap();
    assert!(product.starts_with("Evil??IGNOREAAA"), "{product}");
    assert_eq!(product.len(), 80);
}

#[test]
fn only_a_program_that_identifies_as_nmap_is_used() {
    let not_nmap = if cfg!(windows) { "cmd" } else { "true" };
    assert!(find(&["no-such-program".into(), not_nmap.into()]).is_none());
}

/// Apps started from a menu or dock often don't see the shell's PATH.
#[test]
fn nmap_is_also_looked_for_where_installers_put_it() {
    let places = usual_places();
    assert_eq!(places[0], Path::new("nmap"), "PATH comes first");
    assert!(places.len() > 1);
    assert!(places[1..].iter().all(|p| p.is_absolute()), "{places:?}");
}

/// The real one, found the way the command and the connector find it.
fn nmap() -> PathBuf {
    find(&usual_places()).unwrap().program
}

#[test]
#[ignore = "needs nmap"]
fn an_installed_nmap_is_found_with_its_version() {
    let nmap = find(&usual_places()).unwrap();
    assert!(nmap.version.starts_with(|c: char| c.is_ascii_digit()), "{}", nmap.version);
}

#[test]
#[ignore = "needs nmap"]
fn a_real_scan_finds_a_listening_port() {
    // A port Nmap includes in its 1000 most common.
    let _listener = TcpListener::bind("127.0.0.1:8081").unwrap();
    let rig = Rig::new();
    let permit = rig.permit("127.0.0.1", TestType::Recon, Some(200));
    let (out, messages) = rig.files();
    let outcome = rig
        .engine
        .run(permit, Duration::from_millis(100), |p| launch(p, &nmap(), out, messages))
        .unwrap();
    assert_eq!(outcome, RunOutcome::Finished);
    let hosts = parse(&rig.output(), &target("127.0.0.1")).unwrap();
    assert!(hosts[0].ports.iter().any(|p| p.port == 8081 && p.state == "open"), "{hosts:?}");
}

#[test]
#[ignore = "needs nmap"]
fn the_kill_switch_ends_a_real_scan() {
    let rig = Rig::new();
    // 1000 ports at 5 a second would take over three minutes.
    let permit = rig.permit("127.0.0.1", TestType::Recon, Some(5));
    let (out, messages) = rig.files();
    let kill = rig.kill.clone();
    let started = Instant::now();
    let outcome = thread::scope(|s| {
        s.spawn(move || {
            thread::sleep(Duration::from_secs(1));
            kill.engage(KillScope::Global).unwrap();
        });
        rig.engine
            .run(permit, Duration::from_millis(100), |p| launch(p, &nmap(), out, messages))
            .unwrap()
    });
    assert_eq!(outcome, RunOutcome::Stopped(StopReason::KillSwitch(KillScope::Global)));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(parse(&rig.output(), &target("127.0.0.1")).is_err());
}
