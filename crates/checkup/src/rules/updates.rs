//! Whether Windows and other software still get their repairs.

use jiff::{Timestamp, civil::Date, tz::TimeZone};

use super::{
    Area, Check, Fix, NotRead, Severity, ago, count, days, fail, look, pass, quoted, set, some,
};
use crate::{Certificate, Facts, lifecycle};

/// Microsoft repairs Windows every month. After this many days one is missing.
const TOO_LONG: i64 = 45;

pub const CHECKS: &[Check] = &[
    Check {
        id: "PATCH-01",
        area: Area::Updates,
        severity: Severity::High,
        title: "Microsoft still repairs this version of Windows",
        problem: "Microsoft no longer repairs this version of Windows",
        why: "After the end of support, every new hole stays open for ever. Attackers keep the best ones until that day.",
        steps: "Plan the move to a newer version. If you need more time, ask for Extended Security Updates.",
        careful: "Programs on it may need a newer version too. Plan some weeks.",
        reference: "https://learn.microsoft.com/en-us/lifecycle/products/",
        run: |facts, now| {
            let machine = facts.machine()?;
            let Some(support) = lifecycle::windows(machine) else {
                return Err(NotRead(format!(
                    "build {} isn't in this program's table. Look it up on Microsoft's lifecycle page",
                    machine.build
                )));
            };
            let left = days_until(support.ends, now);
            let (product, ends) = (&support.product, support.ends.strftime("%-d %B %Y"));
            let paid = support.paid_until.filter(|until| days_until(*until, now) >= 0);
            let paid = paid.map(|until| {
                format!("Paid updates are possible until {}.", until.strftime("%-d %B %Y"))
            });
            match left {
                ..0 => fail(
                    [format!("Support for {product} ended on {ends}.")].into_iter().chain(paid),
                )
                .ok(),
                0..=90 => fail(
                    [format!("Support for {product} ends on {ends}, in {left} days.")]
                        .into_iter()
                        .chain(paid),
                )
                .titled("Microsoft soon stops repairing this version of Windows")
                .ok(),
                91..=365 => fail(
                    [format!("Support for {product} ends on {ends}, in {} months.", left / 30)]
                        .into_iter()
                        .chain(paid),
                )
                .severity(Severity::Medium)
                .titled("Microsoft soon stops repairing this version of Windows")
                .ok(),
                _ => pass(format!("{product} is supported until {ends}.")).ok(),
            }
        },
    },
    Check {
        id: "PATCH-02",
        area: Area::Updates,
        severity: Severity::High,
        title: "The latest monthly update is installed",
        problem: "The latest monthly update is missing",
        why: "Microsoft publishes repairs on the second Tuesday of every month. From then on, attackers know the holes too, and try them within days.",
        steps: "Install it in Settings, Windows Update, or approve it in the tool that your organization uses, such as WSUS, Configuration Manager, Intune or Azure Update Manager.",
        careful: "An update needs a restart. On a server, plan it for a quiet hour.",
        reference: "https://learn.microsoft.com/en-us/windows/release-health/",
        run: |facts, now| {
            let Some((when, what)) = latest_update(facts)? else {
                return fail(["No installed update was found."]).ok();
            };
            let age = -days_until(when, now);
            let machine = facts.machine()?;
            let found = format!(
                "Last one: {what}, {}. Windows is at build {}.{}.",
                match age {
                    ..=0 => "today".into(),
                    1 => "yesterday".into(),
                    _ => format!("{age} days ago"),
                },
                machine.build,
                machine.revision
            );
            if age > TOO_LONG { fail([found]).ok() } else { pass(found).ok() }
        },
    },
    Check {
        id: "PATCH-03",
        area: Area::Updates,
        severity: Severity::Medium,
        title: "No update is waiting",
        problem: "Updates are waiting to be installed",
        why: "These updates are known to this computer, but not installed.",
        steps: "Install them in Settings, Windows Update, or approve them in the tool that your organization uses.",
        careful: "An update may need a restart.",
        reference: "https://learn.microsoft.com/en-us/windows/deployment/update/",
        run: |facts, _| {
            let waiting = facts.updates_waiting()?;
            if waiting.is_empty() {
                return pass(
                    "This computer knows of none. It wasn't asked to look for new ones now.",
                )
                .ok();
            }
            // Microsoft calls nearly every security update "Important", every month.
            let critical = |u: &crate::WaitingUpdate| u.severity.as_deref() == Some("Critical");
            let severity =
                if waiting.iter().any(critical) { Severity::High } else { Severity::Medium };
            let titles = waiting.iter().map(|u| match &u.severity {
                Some(severity) => format!("{} ({severity})", u.title),
                None => u.title.clone(),
            });
            fail(some(titles, 10)).severity(severity).ok()
        },
    },
    Check {
        id: "PATCH-04",
        area: Area::Updates,
        severity: Severity::Medium,
        title: "No restart is overdue",
        problem: "A restart is overdue",
        why: "Until the restart, the old files stay in use and the hole stays open, although the update counts as installed.",
        steps: "Tell the people who work on it, then run: Restart-Computer",
        careful: "Choose a time when nobody works here.",
        reference: "https://learn.microsoft.com/en-us/windows/deployment/update/waas-restart",
        run: |facts, now| {
            let reasons = facts.restart_needed()?;
            let started =
                facts.machine()?.started_at.map(|at| format!("Last started {}.", ago(at, now)));
            if reasons.is_empty() {
                return pass(format!("None is waiting. {}", started.unwrap_or_default()).trim())
                    .ok();
            }
            fail(
                [format!("A restart is needed for: {}.", reasons.join(", "))]
                    .into_iter()
                    .chain(started),
            )
            .ok()
        },
    },
    Check {
        id: "PATCH-05",
        area: Area::Updates,
        severity: Severity::High,
        title: "Windows can update itself",
        problem: "Windows can't update itself",
        why: "Without automatic updates, somebody has to remember every month.",
        steps: "",
        careful: "Some organizations turn this off on purpose and update with another tool. If so, make sure that tool really reaches this computer.",
        reference: "https://learn.microsoft.com/en-us/windows/deployment/update/waas-wu-settings",
        run: |facts, _| {
            let service =
                facts.services()?.iter().find(|s| s.name.eq_ignore_ascii_case("wuauserv"));
            if service.is_some_and(|s| s.start.as_deref() == Some("Disabled")) {
                return fail(["The Windows Update service is disabled."])
                    .fix(Fix {
                        run: vec!["Set-Service -Name wuauserv -StartupType Manual".into()],
                        undo: vec!["Set-Service -Name wuauserv -StartupType Disabled".into()],
                        restart: false,
                    })
                    .ok();
            }
            let server = facts.number("update_server_used")? == Some(1);
            let name = facts.setting("update_server")?.text().filter(|_| server);
            if facts.number("update_automatic_off")? == Some(1) && name.is_none() {
                return fail(["Automatic updates are turned off by a policy."])
                    .fix(set(facts, "update_automatic_off", 0)?)
                    .ok();
            }
            pass(match name {
                Some(name) => format!("It gets its updates from {name}."),
                None => "Automatic updates are on.".into(),
            })
            .ok()
        },
    },
    Check {
        id: "PATCH-06",
        area: Area::Updates,
        severity: Severity::Medium,
        title: "No update keeps failing",
        problem: "An update keeps failing",
        why: "An update that fails again and again leaves its hole open, and nobody notices.",
        steps: "Free some disk space, restart and try again. If it still fails, look up its error code in the update history, and run as administrator: DISM /Online /Cleanup-Image /RestoreHealth",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/troubleshoot/windows-client/installing-updates-features-roles/troubleshoot-windows-update-issues",
        run: |facts, _| {
            let history = facts.updates_history()?;
            // The newest attempt for each update decides. The list begins with the newest.
            let mut seen: Vec<&str> = vec![];
            let mut failed = vec![];
            for update in history.iter().filter(|u| u.operation == 1) {
                if seen.contains(&update.title.as_str()) {
                    continue;
                }
                seen.push(&update.title);
                if matches!(update.result, 4 | 5) {
                    let times =
                        history.iter().filter(|u| u.title == update.title && u.result == 4).count();
                    failed.push(format!(
                        "{} ({})",
                        update.title,
                        count(times.max(1), "failure", "failures")
                    ));
                }
            }
            if failed.is_empty() {
                pass("The last attempt of each update worked.").ok()
            } else {
                fail(some(failed, 8)).ok()
            }
        },
    },
    Check {
        id: "PATCH-07",
        area: Area::Updates,
        severity: Severity::Medium,
        title: "No other software is past its end",
        problem: "Other software is past its end",
        why: "Software without support keeps its holes, just like Windows.",
        steps: "Update or remove each one. It gets no more repairs, not even for holes that everyone knows.",
        careful: "Another program may need exactly this version. Ask its maker before you remove it.",
        reference: "https://learn.microsoft.com/en-us/lifecycle/end-of-support/end-of-support-2026",
        run: |facts, now| {
            let software = facts.software()?;
            let mut ended: Vec<_> = software
                .iter()
                .filter_map(|s| lifecycle::software(&s.name).map(|support| (s, support)))
                .filter(|(_, support)| days_until(support.ends, now) < 0)
                .map(|(s, support)| {
                    format!("{}: support ended on {}.", s.name, support.ends.strftime("%-d %B %Y"))
                })
                .collect();
            ended.sort();
            ended.dedup();
            if ended.is_empty() {
                return pass(format!("None of the {} programs is on the list of well-known products without support. That list is short: ask for the others by name.", software.len())).ok();
            }
            fail(some(ended, 12)).ok()
        },
    },
    Check {
        id: "PATCH-08",
        area: Area::Updates,
        severity: Severity::Medium,
        title: "No certificate has expired or is about to",
        problem: "A certificate is about to end",
        why: "On the day a certificate ends, websites, remote access and services that use it stop working.",
        steps: "Renew it with whoever issued it, and give the new one to the program that uses it. Then remove the old one.",
        careful: "Find out which program uses a certificate before you replace or delete it.",
        reference: "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/about/about_certificate_provider",
        run: |facts, now| {
            let certificates: Vec<_> = facts.certificates()?.iter().filter(|c| c.has_key).collect();
            let soon = now + days(30);
            let (mut ending, mut ended) = (vec![], vec![]);
            for certificate in &certificates {
                let Some(ends) = certificate.ends_at else { continue };
                // Cloud agents and tests make certificates that live only for a day or so.
                let short = certificate
                    .starts_at
                    .is_some_and(|starts| ends.duration_since(starts) < days(8));
                if ends < now && !short {
                    ended.push(format!("{} ended {}.", name(certificate), ago(ends, now)));
                } else if ends >= now && ends < soon && !short {
                    ending.push(format!(
                        "{} ends in {} days.",
                        name(certificate),
                        ends.duration_since(now).as_hours() / 24
                    ));
                }
            }
            if ending.is_empty() && ended.is_empty() {
                return pass(format!(
                    "{} on this computer, none of them near its end.",
                    count(certificates.len(), "certificate", "certificates")
                ))
                .ok();
            }
            let verdict = if ending.is_empty() {
                look(ended).titled("Is one of these expired certificates still in use?")
            } else {
                fail(ending.into_iter().chain(ended)).severity(Severity::High)
            };
            verdict.ok()
        },
    },
    Check {
        id: "PATCH-09",
        area: Area::Updates,
        severity: Severity::Low,
        title: "No certificate uses outdated methods",
        problem: "A certificate uses outdated methods",
        why: "SHA-1 signatures can be forged, and RSA keys below 2048 bits can be broken. Modern programs refuse both.",
        steps: "Have a new one issued, with SHA-256 and a key of at least 2048 bits.",
        careful: "Find out which program uses a certificate before you replace it.",
        reference: "https://learn.microsoft.com/en-us/security/trusted-root/program-requirements",
        run: |facts, now| {
            let current = facts
                .certificates()?
                .iter()
                .filter(|c| c.has_key && c.ends_at.is_none_or(|ends| ends > now));
            let weak = current.filter_map(|c| {
                let algorithm = c.algorithm.as_deref().unwrap_or_default().to_ascii_lowercase();
                let old = algorithm.starts_with("sha1") || algorithm.starts_with("md5");
                // Keys of the newer kind are short by nature.
                let short = c
                    .key_bits
                    .filter(|bits| (512..2048).contains(bits) && algorithm.contains("rsa"));
                match (old, short) {
                    (true, _) => Some(format!("{} is signed with {algorithm}.", name(c))),
                    (_, Some(bits)) => Some(format!("{} has a key of only {bits} bits.", name(c))),
                    _ => None,
                }
            });
            let weak: Vec<_> = weak.collect();
            if weak.is_empty() { pass("None does.").ok() } else { fail(some(weak, 8)).ok() }
        },
    },
];

/// Days from now until a date. Negative if it has passed.
fn days_until(date: Date, now: Timestamp) -> i64 {
    let today = TimeZone::UTC.to_datetime(now).date();
    (date - today).get_days().into()
}

/// The newest update of Windows itself, from two lists that Windows keeps.
fn latest_update(facts: &Facts) -> Result<Option<(Date, String)>, NotRead> {
    let hotfixes =
        facts.hotfixes.iter().flatten().filter_map(|h| Some((h.installed?, h.id.clone())));
    let history = facts.updates_history.iter().flatten().filter(|u| {
        let windows = [
            "Cumulative Update",
            "Monthly Rollup",
            "Security Update for Windows",
            "Security Update (KB",
        ];
        u.operation == 1
            && matches!(u.result, 2 | 3)
            && windows.iter().any(|kind| u.title.contains(kind))
    });
    let history =
        history.filter_map(|u| Some((TimeZone::UTC.to_datetime(u.at?).date(), u.title.clone())));
    let latest = hotfixes.chain(history).max_by_key(|(when, _)| *when);
    if latest.is_none() {
        facts.hotfixes()?;
    }
    Ok(latest)
}

/// How people would call a certificate: by the name it is for.
fn name(certificate: &Certificate) -> String {
    let subject = certificate.subject.split(", ").find_map(|part| part.strip_prefix("CN="));
    quoted(subject.unwrap_or(&certificate.subject))
}
