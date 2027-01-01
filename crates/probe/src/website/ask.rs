//! Asking a site, as a browser would.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use jiff::Timestamp;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, sleep_until, timeout},
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, DigitallySignedStruct, Error, ProtocolVersion, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        pki_types::{CertificateDer, ServerName, UnixTime},
    },
};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use super::{Certificate, cryptography, plain};

const PATIENCE: Duration = Duration::from_secs(8);
/// As much of an answer as is read. The headers come first.
const MOST_READ: usize = 64 * 1024;
const MOST_HEADERS: usize = 100;
const MOST_REDIRECTS: usize = 3;

/// Everything the site answered, before any judgement.
pub struct Seen {
    pub site: String,
    pub address: Result<IpAddr, String>,
    pub https: Result<Https, String>,
    /// What port 80 does. `None` if another port was checked.
    pub http: Option<Plain>,
    /// For TLS 1.0 and 1.1.
    pub old_tls: [(&'static str, Old); 2],
}

pub struct Https {
    pub newest_tls: bool,
    pub trusted: Result<(), String>,
    pub certificate: Certificate,
    pub page: String,
    /// Where it sends visitors, if that is another site.
    pub elsewhere: Option<String>,
    pub status: u16,
    /// In lower case, with text as the site sent it.
    pub headers: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Plain {
    /// Nothing answers there.
    Closed,
    Redirects(String),
    Answers(u16),
    /// Something else than a website.
    Strange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Old {
    Accepted,
    Refused,
    Unknown,
}

/// Opens one connection at a time, and not more a second than was signed.
pub struct Line {
    pub address: SocketAddr,
    pub next: Instant,
    pub pause: Duration,
}

impl Line {
    async fn connect(&mut self, port: u16) -> io::Result<TcpStream> {
        sleep_until(self.next).await;
        self.next = Instant::now() + self.pause;
        let address = SocketAddr::new(self.address.ip(), port);
        timeout(PATIENCE, TcpStream::connect(address)).await?
    }
}

pub async fn ask(site: &str, port: u16, rate: u32, trust: Arc<dyn ServerCertVerifier>) -> Seen {
    let unknown = [("TLS 1.0", Old::Unknown), ("TLS 1.1", Old::Unknown)];
    let address = match find(site, port).await {
        Ok(address) => address,
        Err(why) => {
            let (site, https) = (site.to_owned(), Err(why.clone()));
            return Seen { site, address: Err(why), https, http: None, old_tls: unknown };
        }
    };
    let pause = Duration::from_secs(1) / rate.max(1);
    // The same address for everything, whatever the name points to a second later.
    let mut line = Line { address, next: Instant::now(), pause };
    let https = browse(&mut line, site, port, trust).await;
    let http = if port == 443 { Some(unencrypted(&mut line, site).await) } else { None };
    let mut old_tls = unknown;
    // Without a working site there, a refusal would say nothing.
    if https.is_ok() {
        for (minor, (_, old)) in (1..).zip(&mut old_tls) {
            *old = offer(&mut line, site, port, minor).await;
        }
    }
    Seen { site: site.to_owned(), address: Ok(address.ip()), https, http, old_tls }
}

/// The address behind a name. IPv4 first, because more networks let it through.
async fn find(site: &str, port: u16) -> Result<SocketAddr, String> {
    if let Ok(ip) = site.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let found = timeout(PATIENCE, tokio::net::lookup_host((site, port))).await;
    let mut found: Vec<_> = match found {
        Ok(Ok(found)) => found.collect(),
        Ok(Err(e)) => return Err(format!("the name can't be looked up: {e}")),
        Err(_) => return Err("the name can't be looked up: no answer".into()),
    };
    found.sort_by_key(SocketAddr::is_ipv6);
    found.first().copied().ok_or_else(|| "the name has no address".into())
}

/// Opens the site's first page and follows it within the same site.
async fn browse(
    line: &mut Line,
    site: &str,
    port: u16,
    trust: Arc<dyn ServerCertVerifier>,
) -> Result<Https, String> {
    let mut path = "/".to_owned();
    for turn in 0.. {
        let mut page = fetch(line, site, port, &path, trust.clone()).await?;
        let location = page.header("location").map(str::to_owned);
        let Some(location) = location.filter(|_| (300..400).contains(&page.status)) else {
            return Ok(page);
        };
        match follow(&location, site, port) {
            Ok(next) if turn < MOST_REDIRECTS => path = next,
            Ok(_) => return Ok(page),
            Err(elsewhere) => {
                page.elsewhere = Some(elsewhere);
                return Ok(page);
            }
        }
    }
    unreachable!("the last turn returns")
}

/// The path of a redirect within this site, or the other site as an error.
fn follow(location: &str, site: &str, port: u16) -> Result<String, String> {
    if location.starts_with('/') && !location.starts_with("//") {
        return Ok(path(location));
    }
    let rest = location.strip_prefix("https:").unwrap_or(location);
    let Some(rest) = rest.strip_prefix("//") else {
        // Another scheme, such as http, or a path without a slash in front.
        return if location.contains(':') {
            Err(plain(location, 200))
        } else {
            Ok(path(&format!("/{location}")))
        };
    };
    let (host, rest) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let (name, to) = match host.rsplit_once(':') {
        Some((name, to)) if to.bytes().all(|b| b.is_ascii_digit()) => (name, to.parse().ok()),
        _ => (host, Some(443)),
    };
    if name.eq_ignore_ascii_case(site) && to == Some(port) {
        Ok(path(if rest.starts_with('/') { rest } else { "/" }))
    } else {
        Err(plain(location, 200))
    }
}

/// Without what comes after #, and without anything that could split a request.
fn path(text: &str) -> String {
    let text = text.split('#').next().unwrap_or("/");
    text.chars().take_while(char::is_ascii_graphic).take(1000).collect()
}

async fn fetch(
    line: &mut Line,
    site: &str,
    port: u16,
    path: &str,
    trust: Arc<dyn ServerCertVerifier>,
) -> Result<Https, String> {
    let witness = Arc::new(Witness { trust, saw: Mutex::default() });
    let config = ClientConfig::builder_with_provider(cryptography())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(witness.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(site.to_owned()).map_err(|e| e.to_string())?;
    let stream = line.connect(port).await.map_err(|e| format!("no connection: {e}"))?;
    let connected = TlsConnector::from(Arc::new(config)).connect(name, stream);
    let mut stream = match timeout(PATIENCE, connected).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return Err(format!("no encrypted connection: {}", plain(&e.to_string(), 200)));
        }
        Err(_) => return Err("no encrypted connection: no answer".into()),
    };
    let newest_tls = stream.get_ref().1.protocol_version() == Some(ProtocolVersion::TLSv1_3);
    let (status, headers) = request(&mut stream, &host(site, port, 443), path).await?;
    let saw = witness.saw.lock().unwrap_or_else(PoisonError::into_inner).take();
    let (der, trusted) = saw.ok_or("the site showed no certificate")?;
    Ok(Https {
        newest_tls,
        trusted,
        certificate: read(&der).ok_or("the certificate can't be read")?,
        page: format!("https://{}{}", host(site, port, 443), plain(path, 200)),
        elsewhere: None,
        status,
        headers,
    })
}

/// What port 80 does, without encryption.
async fn unencrypted(line: &mut Line, site: &str) -> Plain {
    let Ok(mut stream) = line.connect(80).await else { return Plain::Closed };
    match request(&mut stream, &host(site, 80, 80), "/").await {
        Ok((status, headers)) => {
            let to = headers.iter().find(|(name, _)| name == "location");
            match to.filter(|_| (300..400).contains(&status)) {
                Some((_, location)) => Plain::Redirects(plain(location, 200)),
                None => Plain::Answers(status),
            }
        }
        Err(_) => Plain::Strange,
    }
}

/// The host as a browser names it: without the usual port, and IPv6 in brackets.
fn host(site: &str, port: u16, usual: u16) -> String {
    let site = if site.contains(':') { format!("[{site}]") } else { site.to_owned() };
    if port == usual { site } else { format!("{site}:{port}") }
}

type Answer = (u16, Vec<(String, String)>);

async fn request(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    host: &str,
    path: &str,
) -> Result<Answer, String> {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Sentinel-RT website check\r\n\
         Accept: text/html,*/*\r\nConnection: close\r\n\r\n"
    );
    let exchange = async {
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;
        let mut answer = vec![];
        let mut part = [0; 4096];
        while answer.len() < MOST_READ && !answer.windows(4).any(|end| end == b"\r\n\r\n") {
            match stream.read(&mut part).await {
                Ok(0) => break,
                Ok(n) => answer.extend_from_slice(&part[..n]),
                // Many servers hang up without saying goodbye properly.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !answer.is_empty() => break,
                Err(e) => return Err(e),
            }
        }
        Ok(answer)
    };
    let answer = match timeout(PATIENCE, exchange).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(e)) => return Err(format!("no answer: {}", plain(&e.to_string(), 200))),
        Err(_) => return Err("no answer in time".into()),
    };
    headers(&answer).ok_or_else(|| "the answer isn't a web page".into())
}

fn headers(answer: &[u8]) -> Option<Answer> {
    let mut headers = [httparse::EMPTY_HEADER; MOST_HEADERS];
    let mut response = httparse::Response::new(&mut headers);
    response.parse(answer).ok()?;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_owned();
    let all = response.headers.iter().filter(|h| !h.name.is_empty());
    let all = all.map(|h| (h.name.to_ascii_lowercase(), text(h.value))).collect();
    Some((response.code?, all))
}

/// Lets every certificate through, because a bad one is a finding and not the
/// end of the check. Nothing secret is ever sent over such a connection.
#[derive(Debug)]
struct Witness {
    trust: Arc<dyn ServerCertVerifier>,
    saw: Mutex<Option<Shown>>,
}

/// The certificate that a site showed, and why it can't be trusted, if so.
type Shown = (Vec<u8>, Result<(), String>);

impl ServerCertVerifier for Witness {
    fn verify_server_cert(
        &self,
        own: &CertificateDer<'_>,
        others: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let verdict = self.trust.verify_server_cert(own, others, name, ocsp, now);
        let verdict = verdict.map(|_| ()).map_err(|e| plain(&e.to_string(), 200));
        *self.saw.lock().unwrap_or_else(PoisonError::into_inner) = Some((own.to_vec(), verdict));
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.trust.verify_tls12_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.trust.verify_tls13_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.trust.supported_verify_schemes()
    }
}

fn read(der: &[u8]) -> Option<Certificate> {
    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    let mut names: Vec<String> = match certificate.subject_alternative_name().ok().flatten() {
        Some(names) => names.value.general_names.iter().filter_map(name).take(20).collect(),
        None => vec![],
    };
    let common = certificate.subject().iter_common_name().find_map(|n| n.as_str().ok());
    if names.is_empty() {
        names.extend(common.map(|name| plain(name, 100)));
    }
    let (starts, ends) = (certificate.validity().not_before, certificate.validity().not_after);
    let day = |secs: i64| {
        Timestamp::from_second(secs)
            .map_or("unknown".into(), |t| t.strftime("%Y-%m-%d").to_string())
    };
    Some(Certificate {
        names,
        issued_by: plain(&certificate.issuer().to_string(), 200),
        starts: day(starts.timestamp()),
        ends: day(ends.timestamp()),
        days_left: (ends.timestamp() - Timestamp::now().as_second()).div_euclid(86_400),
        lifetime: (ends.timestamp() - starts.timestamp()) / 86_400,
    })
}

pub fn name(name: &GeneralName) -> Option<String> {
    match name {
        GeneralName::DNSName(name) => Some(plain(name, 100)),
        GeneralName::IPAddress(bytes) => match bytes.len() {
            4 => <[u8; 4]>::try_from(*bytes).ok().map(|b| IpAddr::from(b).to_string()),
            16 => <[u8; 16]>::try_from(*bytes).ok().map(|b| IpAddr::from(b).to_string()),
            _ => None,
        },
        _ => None,
    }
}

/// Says hello in an old version of TLS, and looks at whether the site agrees.
/// The library here is too careful to speak them, so the hello is made by hand.
pub async fn offer(line: &mut Line, site: &str, port: u16, minor: u8) -> Old {
    let Ok(mut stream) = line.connect(port).await else { return Old::Unknown };
    let hello = hello(site, minor);
    let exchange = async {
        stream.write_all(&hello).await?;
        let mut answer = [0; 11];
        let mut got = 0;
        while got < answer.len() {
            match stream.read(&mut answer[got..]).await? {
                0 => break,
                n => got += n,
            }
        }
        io::Result::Ok(answer[..got].to_vec())
    };
    match timeout(PATIENCE, exchange).await {
        // A handshake record with the site's own hello, in the version we offered.
        Ok(Ok(answer)) => match answer[..] {
            [0x16, _, _, _, _, 0x02, _, _, _, 3, version] if version == minor => Old::Accepted,
            _ => Old::Refused,
        },
        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset => Old::Refused,
        _ => Old::Unknown,
    }
}

/// A hello as an old browser would send it. `minor` is 1 for TLS 1.0, 2 for TLS 1.1.
fn hello(site: &str, minor: u8) -> Vec<u8> {
    let sized = |bytes: &[u8], width: usize| {
        let length = u32::try_from(bytes.len()).unwrap_or(0).to_be_bytes();
        [&length[4 - width..], bytes].concat()
    };
    // Those that servers of that time knew, with and without forward secrecy.
    let ciphers: [u16; 7] = [0xc014, 0xc013, 0xc00a, 0xc009, 0x0035, 0x002f, 0x000a];
    let ciphers: Vec<u8> = ciphers.iter().flat_map(|c| c.to_be_bytes()).collect();
    let extension =
        |kind: u16, content: &[u8]| [&kind.to_be_bytes()[..], &sized(content, 2)].concat();
    let mut extensions = vec![];
    if site.parse::<IpAddr>().is_err() {
        let name = [&[0][..], &sized(site.as_bytes(), 2)].concat();
        extensions.extend(extension(0x0000, &sized(&name, 2)));
    }
    extensions.extend(extension(0x000a, &sized(&[0, 0x1d, 0, 0x17, 0, 0x18], 2))); // curves
    extensions.extend(extension(0x000b, &sized(&[0], 1))); // how points are written
    extensions.extend(extension(0xff01, &[0])); // safe renegotiation
    let body = [
        &[3, minor][..],
        // Meant to be random. Nothing here is secret, and the handshake ends at once.
        &[0x53; 32],
        &[0], // no earlier session
        &sized(&ciphers, 2),
        &[1, 0], // no compression
        &sized(&extensions, 2),
    ]
    .concat();
    let handshake = [&[1][..], &sized(&body, 3)].concat();
    [&[0x16, 3, 1][..], &sized(&handshake, 2)].concat()
}

impl Https {
    /// The first header of that name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.all(name).next()
    }

    pub fn all<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        self.headers.iter().filter(move |(n, _)| n == name).map(|(_, value)| value.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_only_within_the_same_site() {
        let to = |location| follow(location, "shop.example", 443);
        assert_eq!(to("/login?x=1#top"), Ok("/login?x=1".into()));
        assert_eq!(to("start"), Ok("/start".into()));
        assert_eq!(to("https://shop.example"), Ok("/".into()));
        assert_eq!(to("https://SHOP.example:443/a"), Ok("/a".into()));
        for elsewhere in [
            "https://www.shop.example/",
            "//evil.example/",
            "http://shop.example/",
            "https://shop.example:8443/",
            "https://shop.example@evil.example/",
            "https://shop.example.evil.example/",
        ] {
            assert!(to(elsewhere).is_err(), "{elsewhere}");
        }
        assert_eq!(to("/a\r\nHost: evil.example"), Ok("/a".into()), "no second request");
    }

    #[test]
    fn a_hello_is_well_formed() {
        let hello = hello("shop.example", 1);
        assert_eq!(hello[..3], [0x16, 3, 1]);
        let record = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
        assert_eq!(hello.len(), 5 + record);
        let handshake =
            usize::from(hello[6]) << 16 | usize::from(hello[7]) << 8 | usize::from(hello[8]);
        assert_eq!((hello[5], record), (1, handshake + 4));
        assert!(hello.windows(12).any(|w| w == b"shop.example"));
    }

    #[test]
    fn names_the_host_as_browsers_do() {
        assert_eq!(host("shop.example", 443, 443), "shop.example");
        assert_eq!(host("shop.example", 8443, 443), "shop.example:8443");
        assert_eq!(host("2001:db8::1", 443, 443), "[2001:db8::1]");
    }
}
