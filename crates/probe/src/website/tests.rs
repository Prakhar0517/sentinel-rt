//! The website check against a real server with real encryption, on this computer.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        RootCertStore, ServerConfig,
        client::WebPkiServerVerifier,
        pki_types::{CertificateDer, PrivateKeyDer},
    },
};

use super::{
    ask::{Old, Plain, Seen},
    *,
};

const GOOD: &str = "HTTP/1.1 200 OK\r\n\
    Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n\
    X-Content-Type-Options: nosniff\r\n\
    Content-Security-Policy: default-src 'self'; frame-ancestors 'none'\r\n\
    Set-Cookie: session=secret; Secure; HttpOnly; SameSite=Lax\r\n\
    Server: nginx\r\n\r\n";

/// An authority of our own, and a certificate from it for `localhost`.
struct Authority {
    root: CertificateDer<'static>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl Authority {
    fn new(days: i64) -> Self {
        let mut ca = CertificateParams::new(vec![]).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
        let mut own = CertificateParams::new(vec!["localhost".into()]).unwrap();
        let now = std::time::SystemTime::now();
        let day = Duration::from_secs(86_400);
        own.not_before = (now - day * 60).into();
        own.not_after = if days < 0 {
            now - day * u32::try_from(-days).unwrap()
        } else {
            now + day * u32::try_from(days).unwrap() + Duration::from_secs(60)
        }
        .into();
        let key = KeyPair::generate().unwrap();
        let certificate = own.signed_by(&key, &ca).unwrap();
        Self {
            root: ca.der().clone(),
            chain: vec![certificate.der().clone()],
            key: PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
        }
    }

    fn trust(&self) -> Arc<dyn ServerCertVerifier> {
        let mut roots = RootCertStore::empty();
        roots.add(self.root.clone()).unwrap();
        WebPkiServerVerifier::builder_with_provider(roots.into(), cryptography()).build().unwrap()
    }
}

/// Serves `answer` for every path, and counts the connections.
async fn serve(
    authority: &Authority,
    answer: impl Fn(&str) -> String + Send + Sync + 'static,
) -> (u16, Arc<AtomicUsize>) {
    let config = ServerConfig::builder_with_provider(cryptography())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(authority.chain.clone(), authority.key.clone_key())
        .unwrap();
    let (acceptor, listener) =
        (TlsAcceptor::from(Arc::new(config)), TcpListener::bind("127.0.0.1:0").await.unwrap());
    let (port, count) = (listener.local_addr().unwrap().port(), Arc::new(AtomicUsize::new(0)));
    let (counter, answer) = (count.clone(), Arc::new(answer));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let (acceptor, answer) = (acceptor.clone(), answer.clone());
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(stream).await else { return };
                let mut request = vec![0; 4096];
                let n = stream.read(&mut request).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..n]).into_owned();
                let _ = stream.write_all(answer(&request).as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, count)
}

async fn check_it(authority: &Authority, answer: &'static str) -> WebsiteCheck {
    let (port, _) = serve(authority, move |_| answer.to_owned()).await;
    check("localhost".into(), port, 100, authority.trust()).await
}

fn failed(check: &WebsiteCheck) -> Vec<&str> {
    check.findings.iter().filter(|f| f.status == Status::Failed).map(|f| f.id.as_str()).collect()
}

fn found<'a>(check: &'a WebsiteCheck, id: &str) -> &'a Finding {
    check.findings.iter().find(|f| f.id == id).unwrap()
}

#[tokio::test]
async fn a_well_kept_site_passes() {
    let check = check_it(&Authority::new(60), GOOD).await;
    assert_eq!(failed(&check), [""; 0], "{:#?}", check.findings);
    assert!(found(&check, "WEB-04").status == Status::Passed, "{:?}", found(&check, "WEB-04"));
    let certificate = check.certificate.as_ref().unwrap();
    assert_eq!(
        (certificate.names.as_slice(), certificate.days_left),
        (&["localhost".to_owned()][..], 60)
    );
    assert!(!format!("{check:?}").contains("secret"), "the value of a cookie is never kept");
}

#[tokio::test]
async fn a_bare_site_gets_a_finding_for_each_gap() {
    let bare = "HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\nX-Powered-By: ASP.NET\r\n\
        Set-Cookie: ASP.NET_SessionId=x; path=/; HttpOnly\r\n\r\n";
    let check = check_it(&Authority::new(60), bare).await;
    assert_eq!(failed(&check), ["WEB-06", "WEB-07", "WEB-08", "WEB-09", "WEB-10", "WEB-11"]);
    assert_eq!(found(&check, "WEB-10").found, "ASP.NET_SessionId lacks Secure, SameSite.");
    assert_eq!(found(&check, "WEB-11").found, "server: Microsoft-IIS/10.0; x-powered-by: ASP.NET");
}

#[tokio::test]
async fn a_certificate_that_nobody_trusts_is_a_finding_and_not_the_end() {
    let (ours, theirs) = (Authority::new(60), Authority::new(60));
    let (port, _) = serve(&theirs, |_| GOOD.to_owned()).await;
    let check = check("localhost".into(), port, 100, ours.trust()).await;
    assert_eq!(failed(&check), ["WEB-01"]);
    assert!(check.page.is_some(), "the rest was still looked at");
}

#[tokio::test]
async fn a_certificate_near_its_end_is_noticed() {
    assert_eq!(failed(&check_it(&Authority::new(5), GOOD).await), ["WEB-02"]);
    let over = check_it(&Authority::new(-5), GOOD).await;
    assert_eq!(failed(&over), ["WEB-01", "WEB-02"]);
    assert!(found(&over, "WEB-02").found.starts_with("It ended on "));
    // It lives for 70 days, so "soon" is less than 11 days.
    assert_eq!(failed(&check_it(&Authority::new(10), GOOD).await), ["WEB-02"]);
    assert_eq!(failed(&check_it(&Authority::new(20), GOOD).await), [""; 0]);
}

#[tokio::test]
async fn never_goes_to_another_site() {
    let authority = Authority::new(60);
    let (port, count) = serve(&authority, |_| {
        "HTTP/1.1 302 Found\r\nLocation: https://elsewhere.example/\r\n\r\n".into()
    })
    .await;
    let check = check("localhost".into(), port, 100, authority.trust()).await;
    assert_eq!(check.sends_to.as_deref(), Some("https://elsewhere.example/"));
    assert_eq!(count.load(Ordering::SeqCst), 3, "one page and two old hellos");
}

#[tokio::test]
async fn stops_going_round_in_circles() {
    let authority = Authority::new(60);
    let (port, count) = serve(&authority, |request| {
        let turn = request.split_whitespace().nth(1).unwrap().len();
        format!("HTTP/1.1 302 Found\r\nLocation: /{}\r\n\r\n", "a".repeat(turn))
    })
    .await;
    check("localhost".into(), port, 100, authority.trust()).await;
    assert_eq!(count.load(Ordering::SeqCst), 4 + 2);
}

#[tokio::test]
async fn something_else_on_the_port_is_said_plainly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await;
        }
    });
    let check = check("localhost".into(), port, 100, Authority::new(1).trust()).await;
    assert_eq!(failed(&check), ["WEB-01"]);
    assert!(found(&check, "WEB-01").found.contains("There is no encrypted page"));
    assert_eq!(found(&check, "WEB-07").status, Status::NotChecked);
}

#[tokio::test]
async fn a_name_without_an_address_is_nobodys_fault() {
    let check = check("nothing.invalid".into(), 443, 100, Authority::new(1).trust()).await;
    assert_eq!(check.count(Status::NotChecked), check.findings.len());
}

/// What one rule says about a page with these headers, and how much it matters.
async fn about(authority: &Authority, id: &str, headers: &str) -> (Status, Severity, String) {
    let answer = format!("HTTP/1.1 200 OK\r\n{headers}\r\n\r\n");
    let (port, _) = serve(authority, move |_| answer.clone()).await;
    let check = check("localhost".into(), port, 100, authority.trust()).await;
    let finding = found(&check, id);
    (finding.status, finding.severity, finding.found.clone())
}

#[tokio::test]
async fn each_header_is_read_for_what_it_says() {
    use Severity::{Low, Medium};
    use Status::{Failed, Passed};
    let authority = Authority::new(60);
    let policy = "Content-Security-Policy";
    for (id, headers, status, severity, says) in [
        ("WEB-06", "Strict-Transport-Security: max-age=15768000", Passed, Medium, "15768000"),
        (
            "WEB-06",
            "Strict-Transport-Security: max-age=\"300\"",
            Failed,
            Low,
            "less than half a year",
        ),
        ("WEB-06", "Strict-Transport-Security: preload", Failed, Low, "preload"),
        ("WEB-07", "X-Content-Type-Options: NoSniff", Passed, Low, "nosniff"),
        ("WEB-07", "X-Content-Type-Options: sniff", Failed, Low, "says \"sniff\""),
        ("WEB-08", "X-Frame-Options: DENY", Passed, Medium, "forbids"),
        ("WEB-08", "X-Frame-Options: ALLOWALL", Failed, Medium, "allowall"),
        ("WEB-08", &format!("{policy}: img-src *"), Failed, Medium, "Neither"),
        ("WEB-08", &format!("{policy}: Frame-Ancestors 'self'"), Passed, Medium, "policy"),
        ("WEB-09", &format!("{policy}: img-src *"), Failed, Low, "none"),
        ("WEB-09", &format!("{policy}: script-src 'self'"), Passed, Low, "one"),
        ("WEB-09", &format!("{policy}: default-src 'self'"), Passed, Low, "one"),
        ("WEB-09", &format!("{policy}-Report-Only: default-src *"), Failed, Low, "only reports"),
        ("WEB-10", "X-Other: 1", Passed, Low, "sets none"),
        ("WEB-10", "Set-Cookie: a=1; secure; httponly; samesite=lax", Passed, Low, "All 1 are"),
        ("WEB-10", "Set-Cookie: a=1; Secure; SameSite=Lax", Failed, Low, "a lacks HttpOnly."),
        (
            "WEB-10",
            "Set-Cookie: a=1; HttpOnly; SameSite=Lax\r\nSet-Cookie: b=1; Secure; SameSite=Lax",
            Failed,
            Medium,
            "a lacks Secure; b lacks HttpOnly.",
        ),
        ("WEB-11", "Server: nginx", Passed, Low, "doesn't"),
        ("WEB-11", "Server: nginx/1.27", Failed, Low, "nginx/1.27"),
    ] {
        let (is, matters, found) = about(&authority, id, headers).await;
        assert_eq!((is, matters), (status, severity), "{id} {headers}: {found}");
        assert!(found.contains(says), "{id} {headers}: {found}");
    }
}

/// A server of fifteen years ago. It answers a hello in the version it was offered.
#[tokio::test]
async fn an_old_version_of_tls_is_offered_and_recognized() {
    async fn offered(answer: fn(u8) -> Vec<u8>, minor: u8) -> Old {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut hello = vec![0; 1024];
            let n = stream.read(&mut hello).await.unwrap();
            hello.truncate(n);
            let _ = stream.write_all(&answer(hello[10])).await;
            hello
        });
        let mut line = ask::Line {
            address,
            next: tokio::time::Instant::now(),
            pause: Duration::from_millis(1),
        };
        let heard = ask::offer(&mut line, "shop.example", address.port(), minor).await;
        let hello = server.await.unwrap();
        // A handshake record, whose lengths agree with what was sent.
        assert_eq!((hello[0], hello[5], hello[9], hello[10]), (0x16, 1, 3, minor));
        assert_eq!(usize::from(u16::from_be_bytes([hello[3], hello[4]])), hello.len() - 5);
        assert_eq!(u32::from_be_bytes([0, hello[6], hello[7], hello[8]]) as usize, hello.len() - 9);
        assert!(String::from_utf8_lossy(&hello).contains("shop.example"));
        heard
    }
    let agrees = |minor| vec![0x16, 3, minor, 0, 80, 2, 0, 0, 76, 3, minor];
    for minor in [1, 2] {
        assert_eq!(offered(agrees, minor).await, Old::Accepted);
        // It answers in another version, or with an alert, or hangs up.
        assert_eq!(
            offered(|_| vec![0x16, 3, 3, 0, 80, 2, 0, 0, 76, 3, 3], minor).await,
            Old::Refused
        );
        assert_eq!(offered(|_| vec![0x15, 3, 1, 0, 2, 2, 70], minor).await, Old::Refused);
        assert_eq!(offered(|_| vec![], minor).await, Old::Refused);
    }
}

#[test]
fn a_certificate_can_be_for_addresses() {
    use x509_parser::prelude::GeneralName;
    let name = |bytes: &'static [u8]| ask::name(&GeneralName::IPAddress(bytes));
    assert_eq!(name(&[10, 0, 0, 5]).as_deref(), Some("10.0.0.5"));
    let six = &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    assert_eq!(name(six).as_deref(), Some("2001:db8::1"));
    assert_eq!(name(&[1, 2, 3]), None);
}

// ---- The rules, without a network

fn seen(http: Plain, old: Old) -> Seen {
    let https = Err("none".into());
    let old_tls = [("TLS 1.0", old), ("TLS 1.1", Old::Refused)];
    Seen {
        site: "shop.example".into(),
        address: Ok([10, 0, 0, 1].into()),
        https,
        http: Some(http),
        old_tls,
    }
}

#[test]
fn judges_the_page_without_encryption() {
    let status = |http| {
        let findings = judge::judge(&seen(http, Old::Refused));
        findings.into_iter().find(|f| f.id == "WEB-03").unwrap().status
    };
    assert_eq!(status(Plain::Closed), Status::Passed);
    assert_eq!(status(Plain::Redirects("https://shop.example/".into())), Status::Passed);
    assert_eq!(status(Plain::Redirects("http://www.shop.example/".into())), Status::Failed);
    assert_eq!(status(Plain::Answers(200)), Status::Failed);
    assert_eq!(status(Plain::Answers(403)), Status::Passed);
    assert_eq!(status(Plain::Strange), Status::NotChecked);
}

#[test]
fn judges_old_versions_of_tls() {
    let status = |old| {
        let findings = judge::judge(&seen(Plain::Closed, old));
        findings.into_iter().find(|f| f.id == "WEB-04").unwrap().status
    };
    assert_eq!(status(Old::Accepted), Status::Failed);
    assert_eq!(status(Old::Unknown), Status::NotChecked, "unknown is never fine");
    assert_eq!(status(Old::Refused), Status::Passed);
}

#[test]
fn every_rule_explains_itself() {
    for finding in judge::judge(&seen(Plain::Closed, Old::Refused)) {
        assert!(finding.why.ends_with('.') && finding.steps.ends_with('.'), "{}", finding.id);
        assert!(finding.reference.starts_with("https://"), "{}", finding.id);
    }
}

#[test]
fn what_a_site_sends_is_only_text() {
    assert_eq!(plain("a\u{1b}[2Jb\r\nc", 50), "a?[2Jb??c");
    assert_eq!(plain("x".repeat(300).as_str(), 5), "xxxxx...");
}
