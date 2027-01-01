//! What the answers of a site mean: fixed rules, without any connection.

use super::{
    Finding, Severity, Status,
    ask::{Https, Old, Plain, Seen},
    plain,
};

struct Rule {
    id: &'static str,
    severity: Severity,
    /// How it should be.
    title: &'static str,
    /// The title when it isn't.
    problem: &'static str,
    why: &'static str,
    steps: &'static str,
    reference: &'static str,
    judge: fn(&Seen) -> Verdict,
}

enum Verdict {
    Passed(String),
    Failed(String),
    FailedAt(Severity, String),
    NotChecked(String),
}

use Verdict::{Failed, FailedAt, NotChecked, Passed};

const TLS: &str =
    "https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/TLS";
/// Half a year, in seconds. Shorter, and a visitor who comes rarely is never protected.
const HALF_A_YEAR: u64 = 15_552_000;

const RULES: &[Rule] = &[
    Rule {
        id: "WEB-01",
        severity: Severity::High,
        title: "The certificate is valid and trusted",
        problem: "The certificate isn't valid, or isn't trusted",
        why: "It proves to visitors that they are talking to your site. Without a valid one, browsers warn them away, and nobody can tell your site from a false one.",
        steps: "Get a certificate for exactly this name from an authority that your visitors' computers trust, and install it together with its intermediate certificates.",
        reference: TLS,
        judge: |seen| match &seen.https {
            Err(why) => Failed(format!("There is no encrypted page: {why}.")),
            Ok(https) => match &https.trusted {
                Ok(()) => Passed(format!("Issued by {}.", https.certificate.issued_by)),
                Err(why) => Failed(format!(
                    "{why}. It is for {}, issued by {}.",
                    https.certificate.names.join(", "),
                    https.certificate.issued_by
                )),
            },
        },
    },
    Rule {
        id: "WEB-02",
        severity: Severity::High,
        title: "The certificate doesn't end soon",
        problem: "The certificate ends soon",
        why: "On the day it ends, every visitor sees a warning instead of your site.",
        steps: "Renew it now, and let a program do it from then on. Certificates get shorter lives every year.",
        reference: TLS,
        judge: |seen| {
            with(seen, |https| {
                let certificate = &https.certificate;
                let (left, ends) = (certificate.days_left, &certificate.ends);
                // Some live only for days, so what "soon" is depends on that.
                let soon = (certificate.lifetime / 6).clamp(1, 30);
                match left {
                    ..0 => Failed(format!("It ended on {ends}.")),
                    _ if left < soon => Failed(format!("It ends on {ends}, in {left} days.")),
                    _ => Passed(format!("It ends on {ends}, in {left} days.")),
                }
            })
        },
    },
    Rule {
        id: "WEB-03",
        severity: Severity::High,
        title: "Nobody can use the site without encryption",
        problem: "The site also works without encryption",
        why: "Whoever is in the same network, such as a hotel's, can read and change pages that aren't encrypted, passwords included.",
        steps: "Answer on port 80 only with a permanent redirect (301) to https.",
        reference: TLS,
        judge: |seen| match &seen.http {
            None => NotChecked("Only for a site on the usual port.".into()),
            Some(Plain::Closed) => Passed("Port 80 doesn't answer.".into()),
            Some(Plain::Redirects(to)) if to.to_ascii_lowercase().starts_with("https:") => {
                Passed(format!("Port 80 sends visitors to {to}"))
            }
            Some(Plain::Redirects(to)) => Failed(format!("Port 80 sends visitors to {to}")),
            Some(Plain::Answers(status)) if *status >= 400 => {
                Passed(format!("Port 80 refuses, with status {status}."))
            }
            Some(Plain::Answers(status)) => {
                Failed(format!("Port 80 shows a page, with status {status}."))
            }
            Some(Plain::Strange) => {
                NotChecked("Something answers on port 80, but it isn't a website.".into())
            }
        },
    },
    Rule {
        id: "WEB-04",
        severity: Severity::Medium,
        title: "Old versions of TLS are refused",
        problem: "Old versions of TLS are accepted",
        why: "TLS 1.0 and 1.1 have known weaknesses. The internet's standards body has withdrawn both, and browsers no longer speak them.",
        steps: "Turn both off on whatever holds the certificate: the web server, a load balancer or a gateway such as Azure Front Door or NetScaler.",
        reference: "https://www.rfc-editor.org/rfc/rfc8996",
        judge: |seen| {
            let with = |wanted: Old| {
                let found = seen.old_tls.iter().filter(|(_, old)| *old == wanted);
                found.map(|(name, _)| *name).collect::<Vec<_>>().join(" and ")
            };
            match (with(Old::Accepted), with(Old::Unknown)) {
                (accepted, _) if !accepted.is_empty() => Failed(format!("It accepts {accepted}.")),
                (_, unknown) if !unknown.is_empty() => {
                    NotChecked(format!("No clear answer for {unknown}."))
                }
                _ => Passed("It refuses TLS 1.0 and 1.1.".into()),
            }
        },
    },
    Rule {
        id: "WEB-05",
        severity: Severity::Low,
        title: "The newest version of TLS is offered",
        problem: "The newest version of TLS isn't offered",
        why: "TLS 1.3 is faster and leaves out everything in which weaknesses were found. TLS 1.2 is still safe if it is set up well.",
        steps: "Turn on TLS 1.3. Windows servers have it since Server 2022.",
        reference: TLS,
        judge: |seen| {
            with(seen, |https| {
                if https.newest_tls {
                    Passed("It speaks TLS 1.3.".into())
                } else {
                    Failed("It speaks TLS 1.2 at most.".into())
                }
            })
        },
    },
    Rule {
        id: "WEB-06",
        severity: Severity::Medium,
        title: "Browsers are told to use only encryption",
        problem: "Browsers aren't told to use only encryption",
        why: "Without this header (Strict-Transport-Security), someone in the same network can catch a visitor's first step to the site, before the redirect to https.",
        steps: "Send the header Strict-Transport-Security: max-age=31536000. Start with a short time, because browsers then refuse the site without encryption.",
        reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Strict-Transport-Security",
        judge: |seen| {
            if seen.site.parse::<std::net::IpAddr>().is_ok() {
                return NotChecked("Browsers use it only for names, not for addresses.".into());
            }
            with(seen, |https| {
                let Some(header) = https.header("strict-transport-security") else {
                    return Failed("The header is missing.".into());
                };
                let age = header.split(';').find_map(|part| {
                    let (name, value) = part.trim().split_once('=')?;
                    let value = value.trim().trim_matches('"').parse::<u64>().ok()?;
                    name.trim().eq_ignore_ascii_case("max-age").then_some(value)
                });
                match age {
                    Some(age) if age >= HALF_A_YEAR => {
                        Passed(format!("It says: {}", plain(header, 150)))
                    }
                    _ => FailedAt(
                        Severity::Low,
                        format!(
                            "It says \"{}\", which is less than half a year.",
                            plain(header, 150)
                        ),
                    ),
                }
            })
        },
    },
    Rule {
        id: "WEB-07",
        severity: Severity::Low,
        title: "Browsers don't guess what a file is",
        problem: "Browsers may guess what a file is",
        why: "If a browser guesses, an uploaded picture can turn out to be a script that runs on your site.",
        steps: "Send the header X-Content-Type-Options: nosniff.",
        reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-Content-Type-Options",
        judge: |seen| {
            with(seen, |https| match https.header("x-content-type-options") {
                Some(value) if value.trim().eq_ignore_ascii_case("nosniff") => {
                    Passed("It says nosniff.".into())
                }
                Some(value) => Failed(format!("The header says \"{}\".", plain(value, 100))),
                None => Failed("The header is missing.".into()),
            })
        },
    },
    Rule {
        id: "WEB-08",
        severity: Severity::Medium,
        title: "Other sites can't show this one inside their own",
        problem: "Other sites can show this one inside their own",
        why: "A false site can lay yours invisibly over its own buttons, so that a visitor clicks something on your site without knowing.",
        steps: "Send the header Content-Security-Policy: frame-ancestors 'self'. Leave out nobody who shows your site in a frame for good reason, such as a portal.",
        reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/frame-ancestors",
        judge: |seen| {
            with(seen, |https| {
                let policy = https
                    .all("content-security-policy")
                    .any(|p| directives(p).any(|d| d == "frame-ancestors"));
                let old = https.header("x-frame-options").map(|v| v.trim().to_ascii_lowercase());
                match old.as_deref() {
                    _ if policy => Passed("Its policy says who may.".into()),
                    Some("deny" | "sameorigin") => Passed("X-Frame-Options forbids it.".into()),
                    Some(other) => {
                        Failed(format!("X-Frame-Options says \"{}\".", plain(other, 100)))
                    }
                    None => Failed("Neither header that forbids it is there.".into()),
                }
            })
        },
    },
    Rule {
        id: "WEB-09",
        severity: Severity::Low,
        title: "A policy says which scripts may run",
        problem: "No policy says which scripts may run",
        why: "If someone manages to put a script into one of your pages, such a policy (Content-Security-Policy) is what still stops it.",
        steps: "Start with Content-Security-Policy-Report-Only, which only reports what it would block. Make it strict when the reports are quiet.",
        reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy",
        judge: |seen| {
            with(seen, |https| {
                let limits =
                    |policy| directives(policy).any(|d| d == "script-src" || d == "default-src");
                if https.all("content-security-policy").any(limits) {
                    Passed("There is one.".into())
                } else if https.header("content-security-policy-report-only").is_some() {
                    Failed("There is one, but it only reports.".into())
                } else {
                    Failed("There is none.".into())
                }
            })
        },
    },
    Rule {
        id: "WEB-10",
        severity: Severity::Low,
        title: "Cookies are protected",
        problem: "A cookie isn't protected",
        why: "A cookie often is what keeps a visitor signed in. Secure keeps it off connections without encryption, HttpOnly away from scripts, and SameSite away from other sites.",
        steps: "Set the three words on each cookie. Leave out HttpOnly only for one that a script of yours has to read.",
        reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie",
        judge: |seen| {
            with(seen, |https| {
                let (mut found, mut total, mut open) = (vec![], 0, false);
                for cookie in https.all("set-cookie") {
                    total += 1;
                    let mut parts = cookie.split(';').map(str::trim);
                    // Only its name. The value is the visitor's business.
                    let name = parts.next().and_then(|p| p.split('=').next()).unwrap_or_default();
                    let words: Vec<String> = parts
                        .map(|p| p.split('=').next().unwrap_or(p).trim().to_ascii_lowercase())
                        .collect();
                    let missing: Vec<_> = ["Secure", "HttpOnly", "SameSite"]
                        .into_iter()
                        .filter(|word| !words.contains(&word.to_ascii_lowercase()))
                        .collect();
                    open |= missing.contains(&"Secure");
                    if !missing.is_empty() {
                        found.push(format!("{} lacks {}", plain(name, 60), missing.join(", ")));
                    }
                }
                match (total, found.is_empty()) {
                    (0, _) => Passed("The first page sets none.".into()),
                    (_, true) => Passed(format!("All {total} are.")),
                    _ if open => FailedAt(Severity::Medium, format!("{}.", found.join("; "))),
                    _ => Failed(format!("{}.", found.join("; "))),
                }
            })
        },
    },
    Rule {
        id: "WEB-11",
        severity: Severity::Low,
        title: "The site doesn't say which version of which program it runs",
        problem: "The site says which version of which program it runs",
        why: "It saves an attacker the search: when a hole in that version becomes known, lists of such sites already exist.",
        steps: "Remove these headers on the web server or the gateway in front of it. In IIS, set removeServerHeader and delete X-Powered-By.",
        reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Server",
        judge: |seen| {
            with(seen, |https| {
                let server =
                    https.header("server").filter(|v| v.contains(|c: char| c.is_ascii_digit()));
                let more = ["x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"];
                let told: Vec<_> = server
                    .map(|value| ("server", value))
                    .into_iter()
                    .chain(more.iter().filter_map(|name| Some((*name, https.header(name)?))))
                    .map(|(name, value)| format!("{name}: {}", plain(value, 80)))
                    .collect();
                if told.is_empty() { Passed("It doesn't.".into()) } else { Failed(told.join("; ")) }
            })
        },
    },
];

/// For rules that need a page.
fn with(seen: &Seen, judge: impl FnOnce(&Https) -> Verdict) -> Verdict {
    match &seen.https {
        Ok(https) => judge(https),
        Err(_) => NotChecked("There was no encrypted page to look at.".into()),
    }
}

/// The names of the directives in a Content-Security-Policy.
fn directives(policy: &str) -> impl Iterator<Item = String> {
    policy.split(';').filter_map(|d| Some(d.split_whitespace().next()?.to_ascii_lowercase()))
}

pub fn judge(seen: &Seen) -> Vec<Finding> {
    // Without an address there is nothing to judge, and it isn't the site's fault.
    let lost = seen.address.as_ref().err();
    let all = RULES.iter().map(|rule| {
        let verdict = match lost {
            Some(why) => NotChecked(format!("The site wasn't found: {why}.")),
            None => (rule.judge)(seen),
        };
        let (status, severity, found) = match verdict {
            Passed(found) => (Status::Passed, rule.severity, found),
            Failed(found) => (Status::Failed, rule.severity, found),
            FailedAt(severity, found) => (Status::Failed, severity, found),
            NotChecked(found) => (Status::NotChecked, rule.severity, found),
        };
        Finding {
            id: rule.id.into(),
            severity,
            status,
            title: if status == Status::Failed { rule.problem } else { rule.title }.into(),
            found,
            why: rule.why.into(),
            steps: rule.steps.into(),
            reference: rule.reference.into(),
        }
    });
    all.collect()
}
