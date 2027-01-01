//! An AI app, as far as the connector can tell: protocol messages over standard
//! input and output, one JSON object a line.

use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdin, Command},
    sync::mpsc::{Receiver, channel},
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use super::{Computer, fake_nmap};

pub struct App {
    pub child: Child,
    stdin: Option<ChildStdin>,
    messages: Receiver<Value>,
    next_id: u64,
    pub hello: Value,
}

impl App {
    pub fn connect(computer: &Computer) -> Self {
        Self::open(computer, "2025-06-18", &fake_nmap())
    }

    pub fn open(computer: &Computer, protocol: &str, nmap: &Path) -> Self {
        Self::with(computer, protocol, &["--nmap", nmap.to_str().unwrap()])
    }

    /// Its check-ups find these facts, and not those of the computer that runs the tests.
    pub fn where_a_checkup_finds(computer: &Computer, facts: &str) -> Self {
        Self::with(computer, "2025-06-18", &["--facts", facts])
    }

    /// Finds other programs only there.
    pub fn on_path(computer: &Computer, path: &str) -> Self {
        Self::of(computer.command(&["mcp"]).env("PATH", path), "2025-06-18")
    }

    fn with(computer: &Computer, protocol: &str, options: &[&str]) -> Self {
        Self::of(&mut computer.command(&[&["mcp"], options].concat()), protocol)
    }

    fn of(command: &mut Command, protocol: &str) -> Self {
        let mut child = command.spawn().unwrap();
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

    pub fn request(&mut self, method: &str, params: Value) -> Value {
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
    pub fn call(&mut self, tool: &str, arguments: Value) -> Result<Value, String> {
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

    pub fn draft(&mut self, name: &str, targets: &[&str]) -> Value {
        let arguments = json!({"assessment": name, "owner": "Prakhar", "targets": targets});
        self.call("sentinel_rt_draft_scope", arguments).unwrap()
    }

    pub fn start(&mut self, target: &str) -> Result<Value, String> {
        self.call("sentinel_rt_start_scan", json!({"assessment": "lab", "target": target}))
    }

    pub fn result(&mut self, scan: &str, wait: u32) -> Value {
        let arguments = json!({"assessment": "lab", "scan": scan, "wait_seconds": wait});
        self.call("sentinel_rt_scan_result", arguments).unwrap()
    }

    /// Closes the connection, as an app does when it quits.
    pub fn disconnect(mut self) {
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
