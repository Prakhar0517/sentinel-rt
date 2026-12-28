//! Port and service discovery with Nmap.
//!
//! The scan is fixed: a TCP connect scan of the 1000 most common ports with
//! light version detection. It needs no administrator rights and runs no Nmap
//! scripts. Callers choose nothing but the job, and the permit supplies the
//! target and the caps.

use std::{
    fmt,
    fs::File,
    io::{self, ErrorKind},
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

use sentinel_governance::{JobPermit, Target, TestType};
use serde::{Deserialize, Serialize};

/// Longest text kept from anything the scanned machine controls.
const MAX_BANNER: usize = 80;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    pub address: String,
    pub ports: Vec<Port>,
}

/// `service`, `product` and `version` come from the scanned machine. Treat
/// them as untrusted data, never as instructions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Port {
    pub port: u16,
    pub protocol: String,
    pub state: String,
    pub service: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
}

impl Host {
    pub fn open_ports(&self) -> impl Iterator<Item = &Port> {
        self.ports.iter().filter(|p| p.state == "open")
    }
}

/// `8080/tcp  http  SimpleHTTPServer 0.6`
impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let known = |text: &Option<String>| text.clone().unwrap_or_default();
        let product = format!("{} {}", known(&self.product), known(&self.version));
        let line = format!(
            "{}/{}  {}  {}",
            self.port,
            self.protocol,
            known(&self.service),
            product.trim()
        );
        f.write_str(line.trim_end())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("Nmap ended without any results")]
    Empty,
    #[error("Nmap's output is incomplete or not XML: {0}")]
    NotXml(String),
    #[error("Nmap did not report a finished scan")]
    Unfinished,
    #[error("Nmap's output is missing or has an invalid {0}")]
    Malformed(&'static str),
    #[error("Nmap reported {0}, which is outside the authorized target")]
    OutsideTarget(String),
}

/// Only addresses and networks can be port-scanned. A name may point at a CDN
/// or other shared address that isn't the operator's to scan, and may change.
pub fn supports(target: &Target) -> bool {
    !target.is_host_name()
}

/// An Nmap that runs on this computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nmap {
    pub program: PathBuf,
    pub version: String,
}

/// Where Nmap may be: on PATH, or where its installers put it. Apps started
/// from a menu or dock often don't see the PATH that a terminal has.
pub fn usual_places() -> Vec<PathBuf> {
    let places: &[&str] = if cfg!(windows) {
        &["nmap", r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"]
    } else {
        &["nmap", "/opt/homebrew/bin/nmap", "/usr/local/bin/nmap", "/usr/bin/nmap"]
    };
    places.iter().map(PathBuf::from).collect()
}

/// The first of these programs that runs and says it is Nmap.
pub fn find(places: &[PathBuf]) -> Option<Nmap> {
    places.iter().find_map(|program| {
        let output = command(program).arg("--version").stdin(Stdio::null()).output().ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        let version = text.trim_start().strip_prefix("Nmap version ")?.split_whitespace().next()?;
        Some(Nmap { program: program.clone(), version: banner(version) })
    })
}

fn command(program: &Path) -> Command {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut command = Command::new(program);
    // Otherwise a console window flashes up when a desktop app starts a scan.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
    command
}

/// Nmap's arguments for a permitted job.
///
/// `--max-rate` covers port probes. Version detection then opens a few more
/// connections to open ports, bounded by `--max-parallelism`.
pub fn arguments(permit: &JobPermit) -> Vec<String> {
    let (target, limits) = (permit.target().to_string(), permit.limits());
    let mut args: Vec<String> =
        ["--unprivileged", "-n", "-sT", "-sV", "--version-light"].map(String::from).into();
    if target.contains(':') {
        args.push("-6".into());
    }
    if !target.contains('/') {
        args.push("-Pn".into()); // one named address: scan it even if it ignores pings
    }
    for (flag, value) in [
        ("--top-ports", "1000".to_owned()),
        ("--max-retries", "2".to_owned()),
        ("--max-rate", limits.rps.to_string()),
        ("--max-parallelism", limits.concurrency.to_string()),
        // A second limit, in case Nmap ever outlives the process watching it.
        ("--host-timeout", format!("{}s", limits.duration_secs)),
        ("-oX", "-".to_owned()),
    ] {
        args.extend([flag.to_owned(), value]);
    }
    args.push(target);
    args
}

/// Starts Nmap, writing its XML to `output`, and warnings and errors to
/// `messages`. Use inside `PolicyEngine::run`, which is what stops it.
pub fn launch(permit: &JobPermit, nmap: &Path, output: File, messages: File) -> io::Result<Child> {
    let refuse = |why: &str| Err(io::Error::new(ErrorKind::InvalidInput, why));
    if permit.job().test_type != TestType::Recon {
        return refuse("this permit is not for a recon job");
    }
    if !supports(permit.target()) {
        return refuse("a port scan needs an IP address or CIDR, not a host name");
    }
    command(nmap)
        .args(arguments(permit))
        .stdin(Stdio::null())
        .stdout(output)
        .stderr(messages)
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("can't start {}: {e}", nmap.display())))
}

/// Reads Nmap's XML. A scan that didn't finish is an error, because "nothing
/// found" and "didn't look" must never be confused.
pub fn parse(xml: &str, target: &Target) -> Result<Vec<Host>, ParseError> {
    if xml.trim().is_empty() {
        return Err(ParseError::Empty);
    }
    let options = roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(xml, options)
        .map_err(|e| ParseError::NotXml(e.to_string()))?;
    let finished = doc.descendants().any(|n| {
        n.has_tag_name("finished") && n.attribute("exit").is_some_and(|exit| exit == "success")
    });
    if !finished {
        return Err(ParseError::Unfinished);
    }
    doc.descendants().filter(|n| n.has_tag_name("host")).map(|n| host(n, target)).collect()
}

fn host(node: roxmltree::Node, target: &Target) -> Result<Host, ParseError> {
    let address = node
        .children()
        .filter(|n| n.has_tag_name("address") && n.attribute("addrtype") != Some("mac"))
        .find_map(|n| n.attribute("addr"))
        .filter(|a| a.parse::<IpAddr>().is_ok())
        .ok_or(ParseError::Malformed("host address"))?;
    if !address.parse().is_ok_and(|ip| target.covers(&ip)) {
        return Err(ParseError::OutsideTarget(address.to_owned()));
    }
    let ports = node
        .descendants()
        .filter(|n| n.has_tag_name("port"))
        .map(port)
        .collect::<Result<_, _>>()?;
    Ok(Host { address: address.to_owned(), ports })
}

fn port(node: roxmltree::Node) -> Result<Port, ParseError> {
    let child = |name| node.children().find(|n| n.has_tag_name(name));
    let service = child("service");
    let told = |name| service.and_then(|s| s.attribute(name)).map(banner);
    Ok(Port {
        port: node
            .attribute("portid")
            .and_then(|p| p.parse().ok())
            .ok_or(ParseError::Malformed("port number"))?,
        protocol: banner(node.attribute("protocol").ok_or(ParseError::Malformed("protocol"))?),
        state: child("state")
            .and_then(|s| s.attribute("state"))
            .map(banner)
            .ok_or(ParseError::Malformed("port state"))?,
        service: told("name"),
        product: told("product"),
        version: told("version"),
    })
}

fn banner(text: &str) -> String {
    plain_text(text, MAX_BANNER)
}

/// Short, printable ASCII: no line breaks, hidden characters or long passages.
pub fn plain_text(text: &str, most: usize) -> String {
    text.chars()
        .take(most)
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' })
        .collect()
}
