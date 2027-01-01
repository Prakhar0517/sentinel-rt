//! The website check: what a browser would notice about a site, and what it
//! wouldn't tell its user.
//!
//! It makes at most eight connections, one after the other, and reads only the
//! start of each answer. Everything a site sends is untrusted text.

mod ask;
mod judge;

use std::{
    io::{self, ErrorKind},
    net::IpAddr,
    sync::Arc,
};

use rustls_platform_verifier::Verifier;
use sentinel_governance::{JobPermit, TestType};
use serde::{Deserialize, Serialize};
use tokio_rustls::rustls::{
    client::danger::ServerCertVerifier,
    crypto::{CryptoProvider, ring},
};

use crate::running::Running;

pub type Slot = crate::running::Slot<WebsiteCheck>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebsiteCheck {
    /// The name or address as it was signed.
    pub site: String,
    pub port: u16,
    /// The address behind the name when it was checked.
    pub address: Option<IpAddr>,
    /// The page that answered, after redirects within the same site.
    pub page: Option<String>,
    /// Another site that it sends visitors to. That one wasn't checked.
    pub sends_to: Option<String>,
    pub certificate: Option<Certificate>,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    /// The names it is for.
    pub names: Vec<String>,
    pub issued_by: String,
    /// Such as `2027-01-02`.
    pub starts: String,
    pub ends: String,
    pub days_left: i64,
    /// How many days it is valid in all.
    pub lifetime: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    High,
    Medium,
    Low,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Failed,
    NotChecked,
    Passed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub status: Status,
    pub title: String,
    /// The evidence. It may hold text that the site sent.
    pub found: String,
    pub why: String,
    pub steps: String,
    pub reference: String,
}

impl WebsiteCheck {
    pub fn count(&self, status: Status) -> usize {
        self.findings.iter().filter(|f| f.status == status).count()
    }
}

/// Starts the check. Use inside `PolicyEngine::run`, which is what stops it.
pub fn launch(permit: &JobPermit, port: u16, slot: Slot) -> io::Result<Running> {
    let refuse = |why: &str| Err(io::Error::new(ErrorKind::InvalidInput, why));
    if permit.job().test_type != TestType::WebsiteCheck {
        return refuse("this permit is not for a website check");
    }
    let site = permit.target().to_string();
    if site.contains('/') {
        return refuse("a website check needs one name or address, not a network");
    }
    // Asks Windows itself whom it trusts, so that the authority of a company counts too.
    let trust = Verifier::new(cryptography()).map_err(io::Error::other)?;
    Running::start(check(site, port, permit.limits().rps, Arc::new(trust)), slot)
}

/// The library calls this set old, because it can't resist the quantum computers
/// of the future. Nothing secret goes over these connections, so that is no loss,
/// and unlike the newer set it needs no extra tools to build on Windows.
#[allow(deprecated)]
fn cryptography() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

async fn check(
    site: String,
    port: u16,
    rate: u32,
    trust: Arc<dyn ServerCertVerifier>,
) -> WebsiteCheck {
    let seen = ask::ask(&site, port, rate, trust).await;
    let findings = judge::judge(&seen);
    let https = seen.https.ok();
    WebsiteCheck {
        site,
        port,
        address: seen.address.ok(),
        page: https.as_ref().map(|h| h.page.clone()),
        sends_to: https.as_ref().and_then(|h| h.elsewhere.clone()),
        certificate: https.map(|h| h.certificate),
        findings,
    }
}

/// Short, printable ASCII. A site could send anything, also text that tries to
/// give an AI orders or to redraw a terminal.
fn plain(text: &str, most: usize) -> String {
    let printable = |c: char| if c.is_ascii_graphic() || c == ' ' { c } else { '?' };
    let mut plain: String = text.trim().chars().take(most).map(printable).collect();
    if text.trim().chars().count() > most {
        plain.push_str("...");
    }
    plain
}

#[cfg(test)]
mod tests;
