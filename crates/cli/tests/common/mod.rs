//! A private computer for each test: its own home folder, and a stand-in for Nmap.
#![allow(clippy::unwrap_used, clippy::panic, dead_code)]

pub mod app;

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

use sentinel_governance::{AuthorizationGrant, SecretKey, sign_authorization};
use tempfile::TempDir;

pub const SENTINEL: &str = env!("CARGO_BIN_EXE_sentinel");
pub const DENIED: Option<i32> = Some(2);
pub const STOPPED_EARLY: Option<i32> = Some(3);

/// The example is built beside the program under test.
pub fn fake_nmap() -> PathBuf {
    let name = format!("fake_nmap{}", std::env::consts::EXE_SUFFIX);
    Path::new(SENTINEL).parent().unwrap().join("examples").join(name)
}

pub struct Computer {
    pub home: TempDir,
}

impl Computer {
    pub fn new() -> Self {
        Self { home: tempfile::tempdir().unwrap() }
    }

    /// With a signed scope for `targets` in `lab`.
    pub fn with_signed_scope(targets: &[&str]) -> Self {
        let computer = Self::new();
        computer.draft("lab", targets);
        computer.sign("lab");
        computer
    }

    pub fn path(&self, p: &str) -> PathBuf {
        self.home.path().join(p)
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(SENTINEL);
        command
            .args(args)
            .current_dir(&self.home)
            .env("HOME", self.home.path())
            .env("USERPROFILE", self.home.path())
            .env("FAKE_NMAP_HEARTBEAT", self.path("heartbeat"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    pub fn run_with_input(&self, args: &[&str], input: &str) -> Output {
        let mut child = self.command(args).spawn().unwrap();
        // The program may exit without reading its input.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.run_with_input(args, "")
    }

    pub fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(out.status.success(), "{args:?}: {}", text(&out));
        text(&out)
    }

    /// Runs a command that must fail, and returns what it said.
    pub fn fails(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", text(&out));
        text(&out)
    }

    pub fn draft(&self, folder: &str, targets: &[&str]) -> String {
        let mut args = vec!["draft", folder, "--owner", "Prakhar"];
        targets.iter().for_each(|t| args.extend(["--target", t]));
        self.ok(&args)
    }

    /// Signing needs a person at a terminal, so tests sign with the library.
    pub fn sign(&self, folder: &str) {
        let grant: AuthorizationGrant = self.read(&format!("{folder}/scope.json"));
        let signed = sign_authorization(&self.key("authorization"), grant).unwrap();
        self.write(&format!("{folder}/authorization.json"), &signed);
    }

    pub fn key(&self, name: &str) -> SecretKey {
        let path = self.path(&format!(".sentinel-rt/keys/{name}.key"));
        SecretKey::from_hex(&fs::read_to_string(path).unwrap()).unwrap()
    }

    pub fn read<T: serde::de::DeserializeOwned>(&self, p: &str) -> T {
        serde_json::from_str(&fs::read_to_string(self.path(p)).unwrap()).unwrap()
    }

    pub fn write(&self, p: &str, value: &impl serde::Serialize) {
        fs::write(self.path(p), serde_json::to_string(value).unwrap()).unwrap();
    }

    pub fn scan_command(&self, folder: &str, extra: &[&str]) -> Command {
        let nmap = fake_nmap();
        let mut args = vec!["scan", folder, "--nmap", nmap.to_str().unwrap()];
        args.extend(extra);
        self.command(&args)
    }

    pub fn scan(&self, folder: &str, extra: &[&str]) -> Output {
        self.scan_command(folder, extra).stdin(Stdio::null()).output().unwrap()
    }

    /// Starts the scan that never finishes, and waits until it is under way.
    pub fn endless_scan(&self) -> Child {
        let child = self.scan_command("lab", &["--target", "127.0.0.2"]).spawn().unwrap();
        self.wait_until_scanning();
        child
    }

    pub fn wait_until_scanning(&self) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.heartbeat() == 0 {
            assert!(Instant::now() < deadline, "the scan never started");
            sleep(Duration::from_millis(20));
        }
    }

    fn heartbeat(&self) -> u64 {
        fs::metadata(self.path("heartbeat")).map_or(0, |m| m.len())
    }

    /// Fails if Nmap's stand-in is still alive after a grace period.
    pub fn assert_nothing_is_scanning(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let before = self.heartbeat();
            sleep(Duration::from_millis(300));
            if self.heartbeat() == before {
                return;
            }
            assert!(Instant::now() < deadline, "the scan is still running");
        }
    }

    pub fn audit_events(&self) -> Vec<serde_json::Value> {
        fs::read_to_string(self.path(".sentinel-rt/audit.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["body"].take())
            .collect()
    }
}

pub fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
}

/// Types `answer` into a real terminal, which `script` provides.
#[cfg(target_os = "linux")]
pub fn at_a_terminal(computer: &Computer, command: &str, answer: &str) -> Output {
    let mut child = Command::new("script")
        .args(["-qec", command, "/dev/null"])
        .current_dir(&computer.home)
        .env("HOME", computer.home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(answer.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}
