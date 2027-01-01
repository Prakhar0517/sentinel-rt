//! What the event logs show, and whether they will show the next attack.

use super::{
    Area, Check, NotRead, Severity, all, command, count, days, fail, look, pass, quoted, set, some,
};
use crate::events::{Events, Moment, is_public};

const AUDIT: &str = "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/audit-policy-recommendations";
const SECURITY: &str = "Microsoft-Windows-Security-Auditing";
const SERVICES: &str = "Service Control Manager";
const DEFENDER: &str = "Microsoft-Windows-Windows Defender";
const FIREWALL: &str = "Microsoft-Windows-Windows Firewall With Advanced Security";

/// The kinds of events that an investigation needs: the id, what they show,
/// and whether success (1), failure (2) or both (3) should be recorded.
const NEEDED: &[(&str, &str, u8)] = &[
    ("0CCE9215", "sign-ins", 3),
    ("0CCE9216", "sign-outs", 1),
    ("0CCE921B", "sign-ins with administrator rights", 1),
    ("0CCE923F", "checked passwords", 3),
    ("0CCE9235", "changes to accounts", 1),
    ("0CCE9237", "changes to groups", 1),
    ("0CCE922B", "started programs", 1),
    ("0CCE922F", "changes to what is recorded", 1),
    ("0CCE9230", "changes to rights", 1),
    ("0CCE9210", "starts and stops of Windows", 1),
    ("0CCE9211", "new services", 1),
    ("0CCE9227", "new scheduled tasks", 1),
];

pub const CHECKS: &[Check] = &[
    Check {
        id: "LOG-01",
        area: Area::Logs,
        severity: Severity::Medium,
        title: "Every event log could be read",
        problem: "Some event logs could not be read",
        why: "A check of the logs is only as good as the logs it saw. This one names every log that it couldn't read.",
        steps: "",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log",
        run: |facts, _| {
            let events = facts.events()?;
            let unread: Vec<_> = events
                .logs
                .iter()
                .filter_map(|l| Some(format!("{}: {}", l.name, l.problem.as_ref()?)))
                .collect();
            if !unread.is_empty() {
                let names = some(unread, 6).join("; ");
                return Err(NotRead(format!("Not every log could be read. {names}")));
            }
            let with_events = events.logs.iter().filter(|l| l.records != Some(0)).count();
            pass(format!(
                "{} events in {}, out of {} on this computer. The others are empty.",
                crate::words::thousands(events.total()),
                count(with_events, "log", "logs"),
                events.logs.len()
            ))
            .ok()
        },
    },
    Check {
        id: "LOG-02",
        area: Area::Logs,
        severity: Severity::High,
        title: "Nobody has emptied a log",
        problem: "Somebody emptied a log",
        why: "Administrators rarely need to. Attackers do it to remove their traces.",
        steps: "Ask the person named here why. If nobody knows, treat this computer as broken into: take it off the network, leave it running, and tell your security team.",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102",
        run: |facts, _| {
            let events = facts.events()?;
            let found = moments(
                events,
                "Microsoft-Windows-Eventlog",
                &[104, 1102],
                |m| match m.id {
                    1102 => "the Security log was emptied".into(),
                    _ => format!("the log {} was emptied", value(m, "Channel")),
                },
                "SubjectUserName",
            );
            if !found.is_empty() {
                return fail(some(found, 8)).ok();
            }
            readable(events, "Security")?;
            pass("None was emptied in this period.").ok()
        },
    },
    Check {
        id: "LOG-03",
        area: Area::Logs,
        severity: Severity::Medium,
        title: "Nobody is guessing passwords",
        problem: "Somebody is guessing passwords",
        why: "Ten or more wrong passwords from one place within ten minutes are no typing mistake. Most often it is a program that tries lists of common passwords.",
        steps: "Find the computer behind the address, and stop the program there. If the address isn't yours, block it. Change the password of every account that got in from there.",
        careful: "An old password saved in a service, phone or script looks the same. Look at the account first.",
        reference: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625",
        run: |facts, _| {
            let events = facts.events()?;
            let guessing = &events.sign_ins.guessing;
            if guessing.is_empty() {
                readable(events, "Security")?;
                return pass("There were no bursts of wrong passwords.").ok();
            }
            let worked = guessing.iter().any(|g| g.then_worked.is_some());
            let outside = guessing.iter().any(|g| is_public(&g.from));
            let found = guessing.iter().take(8).flat_map(|g| {
                let (tries, worked) = crate::words::tried(facts, events, g);
                [Some(tries), worked].into_iter().flatten()
            });
            let more = guessing.len().saturating_sub(8);
            let more =
                (more > 0).then(|| format!("and {}", count(more, "more place", "more places")));
            let verdict = fail(found.chain(more));
            match (worked, outside) {
                (true, _) => verdict
                    .severity(Severity::High)
                    .titled("Somebody tried many passwords, and one may have worked")
                    .ok(),
                (false, true) => verdict.severity(Severity::High).ok(),
                (false, false) => verdict.ok(),
            }
        },
    },
    Check {
        id: "LOG-04",
        area: Area::Logs,
        severity: Severity::High,
        title: "Nobody used Remote Desktop straight from the internet",
        problem: "Somebody used Remote Desktop straight from the internet",
        why: "Remote Desktop that the whole internet can reach is one of the most common ways in for ransomware.",
        steps: "Close port 3389 to the internet, and give your people a VPN, a Remote Desktop gateway or Azure Bastion instead.",
        careful: "If these were your own people, give them a VPN or a gateway before you close the port.",
        reference: "https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-outside-access",
        run: |facts, _| {
            let events = facts.events()?;
            readable(events, "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational")?;
            let outside: Vec<_> =
                events.sign_ins.remote.iter().filter(|r| is_public(&r.from)).collect();
            if outside.is_empty() {
                let inside: u64 = events.sign_ins.remote.iter().map(|r| r.count).sum();
                return pass(match inside {
                    0 => "Nobody used it over the network in this period.".into(),
                    n => format!("{n} sign-ins, all from inside addresses."),
                })
                .ok();
            }
            fail(some(
                outside.iter().map(|r| {
                    format!(
                        "{} from {}, {} times, last on {}",
                        r.user,
                        r.from,
                        r.count,
                        events.local(r.last)
                    )
                }),
                10,
            ))
            .ok()
        },
    },
    Check {
        id: "LOG-05",
        area: Area::Logs,
        severity: Severity::High,
        title: "The antivirus found nothing",
        problem: "The antivirus found malware",
        why: "One find can be luck. Several, or one that came back, mean that something is still here or keeps coming in.",
        steps: "Scan everything: Start-MpScan -ScanType FullScan. Then find out how the file got here: a download, an attachment, a USB stick or another computer.",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus",
        run: |facts, _| {
            let events = facts.events()?;
            let open = events.count(DEFENDER, &[1008, 1118, 1119]);
            let mut found = moments(
                events,
                DEFENDER,
                &[1006, 1015, 1116, 1008, 1118, 1119],
                |m| {
                    let what = value(m, "Threat Name");
                    let place = value(m, "Path");
                    match m.id {
                        1008 | 1118 | 1119 => format!("COULD NOT REMOVE {what} ({place})"),
                        _ => format!("found {what} ({place})"),
                    }
                },
                "",
            );
            if found.is_empty() {
                readable(events, "Microsoft-Windows-Windows Defender/Operational")?;
                return pass("Microsoft Defender reported nothing in this period.").ok();
            }
            found = some(found, 8);
            if open == 0 {
                found.push("Each find was dealt with.".into());
                return fail(found).severity(Severity::Medium).ok();
            }
            fail(found).ok()
        },
    },
    Check {
        id: "LOG-06",
        area: Area::Logs,
        severity: Severity::High,
        title: "No protection was switched off",
        problem: "Do you know who switched off this protection?",
        why: "Before they do damage, attackers turn off the antivirus, the firewall and the recording of events.",
        steps: "Compare the time with your own work. An update or another antivirus is a harmless reason. If nobody knows, treat it as a sign of a break-in.",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus",
        run: |facts, _| {
            let events = facts.events()?;
            let mut found = moments(
                events,
                DEFENDER,
                &[5001, 5008, 5010, 5012],
                |_| "Defender's protection stopped".into(),
                "",
            );
            found.extend(moments(
                events,
                SECURITY,
                &[5025],
                |_| "the firewall service stopped".into(),
                "",
            ));
            found.extend(moments(
                events,
                FIREWALL,
                &[2033, 2059],
                |m| {
                    let with = m.value("ModifyingApplication").unwrap_or("an unknown program");
                    format!("all firewall rules were deleted with {with}")
                },
                "",
            ));
            found.extend(moments(
                events,
                SECURITY,
                &[4719],
                |_| "what Windows records was changed".into(),
                "SubjectUserName",
            ));
            if found.is_empty() {
                readable(events, "Security")?;
                return pass("None was, in this period.").ok();
            }
            found.sort();
            look(some(found, 10)).ok()
        },
    },
    Check {
        id: "LOG-07",
        area: Area::Logs,
        severity: Severity::Medium,
        title: "You know every new account and every new member of a group",
        problem: "Do you know these new accounts and group members?",
        why: "An account of their own, or a place among the administrators, is how attackers make sure that they can come back.",
        steps: "Ask the person named here, or look for the request behind it. Turn off an account that nobody knows: net user NAME /active:no",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732",
        run: |facts, _| {
            let events = facts.events()?;
            let mut found = moments(
                events,
                SECURITY,
                &[4720],
                |m| format!("the account {} was created", value(m, "TargetUserName")),
                "SubjectUserName",
            );
            // Elsewhere, 4728 is only Windows putting a new account into the group "None".
            let in_domain = facts.is_domain_controller()?;
            let ids: &[u32] = if in_domain { &[4728, 4732] } else { &[4732] };
            found.extend(moments(
                events,
                SECURITY,
                ids,
                |m| {
                    let member = [value(m, "MemberName"), value(m, "MemberSid")]
                        .into_iter()
                        .find(|v| *v != "?")
                        .unwrap_or("someone");
                    let member = facts.name_of(member).unwrap_or(member);
                    format!("{member} was added to the group {}", value(m, "TargetUserName"))
                },
                "SubjectUserName",
            ));
            if found.is_empty() {
                readable(events, "Security")?;
                return pass("There were none in this period.").ok();
            }
            look(some(found, 12)).ok()
        },
    },
    Check {
        id: "LOG-08",
        area: Area::Logs,
        severity: Severity::Medium,
        title: "You know every new service and scheduled task",
        problem: "Do you know these new services and tasks?",
        why: "Both start a program by themselves, often with full rights. New software adds them, and so does malware.",
        steps: "Compare each one with the software that was installed at that time. Look twice at a program that runs from Temp, Downloads, ProgramData or the folder of a user.",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4697",
        run: |facts, _| {
            let events = facts.events()?;
            readable(events, "System")?;
            // Some come back again and again, such as the driver of Defender. One line for each.
            let mut services: Vec<(&Moment, u64)> = vec![];
            let all = events.moments.iter();
            for new in all.clone().filter(|m| m.source == SERVICES && m.id == 7045) {
                match services.iter_mut().find(|(known, _)| known.values == new.values) {
                    Some((_, times)) => *times += new.count,
                    None => services.push((new, new.count)),
                }
            }
            // The Security log knows who did it, if it records such things.
            let installer = |new: &Moment| {
                let mut told = all.clone().filter(|m| m.source == SECURITY && m.id == 4697);
                let told = told.find(|m| {
                    m.value("ServiceName") == new.value("ServiceName")
                        || m.new_program() == new.new_program()
                })?;
                Some(format!(" by {}", value(told, "SubjectUserName")))
            };
            let mut found: Vec<_> = services
                .into_iter()
                .map(|(last, times)| {
                    let service = value(last, "ServiceName");
                    let who = installer(last).unwrap_or_default();
                    let times = if times > 1 { format!(" ({times} times)") } else { String::new() };
                    format!(
                        "{}: the service {service} was installed{who}: {}{times}",
                        events.local(last.at),
                        value(last, "ImagePath")
                    )
                })
                .collect();
            found.extend(moments(
                events,
                SECURITY,
                &[4698],
                |m| format!("the task {} was created", value(m, "TaskName")),
                "SubjectUserName",
            ));
            if found.is_empty() {
                pass("There were none in this period.").ok()
            } else {
                look(some(found, 15)).ok()
            }
        },
    },
    Check {
        id: "LOG-09",
        area: Area::Logs,
        severity: Severity::Medium,
        title: "The Security log reaches back 30 days",
        problem: "The Security log doesn't reach back 30 days",
        why: "Break-ins are often noticed only after weeks. If the log has overwritten itself by then, nobody can say how it happened.",
        steps: "",
        careful: "The file can grow to the new size. Group policy may set the old size again.",
        reference: "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil",
        run: |facts, _| {
            let events = facts.events()?;
            readable(events, "Security")?;
            let log =
                events.log("Security").ok_or_else(|| NotRead("there is no Security log".into()))?;
            let (Some(oldest), Some(size)) = (log.oldest, log.max_bytes) else {
                return Err(NotRead("Windows didn't say how far back the log goes".into()));
            };
            let megabytes = |bytes: u64| bytes.div_ceil(1024 * 1024);
            let held = events.until.duration_since(oldest).as_hours();
            let found = format!(
                "It reaches back to {} and may grow to {} MB.",
                events.local(oldest),
                megabytes(size)
            );
            // On a new computer, or after someone emptied it, a short log says nothing about its size.
            let installed = facts.machine()?.installed_at;
            let young = installed.is_some_and(|at| oldest.duration_since(at) < days(2));
            let emptied = events.count("Microsoft-Windows-Eventlog", &[1102]) > 0;
            if held >= 30 * 24 || young || emptied {
                let note = if young {
                    " Windows was installed only then."
                } else if emptied {
                    " It was emptied then."
                } else {
                    ""
                };
                return pass(format!("{found}{note}")).ok();
            }
            // As much as 30 days need at this pace, and a fifth more. At most 4 GB.
            let pace =
                size.saturating_mul(30 * 24 * 6) / (u64::try_from(held).unwrap_or(1).max(1) * 5);
            let unit = 64 * 1024 * 1024;
            let wanted =
                (pace.div_ceil(unit) * unit).clamp(192 * 1024 * 1024, 4096 * 1024 * 1024).max(size);
            let resize = |bytes: u64| format!("wevtutil sl Security /ms:{bytes}");
            fail([found, format!("For 30 days it needs about {} MB.", megabytes(wanted))])
                .fix(command(resize(wanted), resize(size)))
                .ok()
        },
    },
    Check {
        id: "LOG-10",
        area: Area::Logs,
        severity: Severity::Medium,
        title: "Windows records what an investigation needs",
        problem: "Windows doesn't record what an investigation needs",
        why: "Windows writes down only what it is told to. What was never recorded can't be found later.",
        steps: "",
        careful: "The Security log grows faster. In a domain, set this by group policy, or it may be changed back.",
        reference: AUDIT,
        run: |facts, _| {
            let policy = facts.audit_policy()?;
            let (mut missing, mut fixes) = (vec![], vec![]);
            for (id, what, wanted) in NEEDED {
                let Some((guid, now)) = policy.iter().find(|(guid, _)| guid.starts_with(id)) else {
                    continue;
                };
                if now & wanted == *wanted {
                    continue;
                }
                let half = if *now == 0 || *wanted != 3 {
                    ""
                } else if *now == 1 {
                    " that failed"
                } else {
                    " that worked"
                };
                missing.push(format!("{what}{half}"));
                let word = |on| if on { "enable" } else { "disable" };
                let switch = |bits: u8| {
                    format!(
                        "auditpol /set /subcategory:\"{{{guid}}}\" /success:{} /failure:{}",
                        word(bits & 1 != 0),
                        word(bits & 2 != 0)
                    )
                };
                fixes.push(command(switch(now | wanted), switch(*now)));
            }
            match all(fixes) {
                None => {
                    pass("Sign-ins, accounts, rights, programs, services and tasks are recorded.")
                        .ok()
                }
                Some(fix) => fail([format!("Not recorded: {}.", missing.join(", "))]).fix(fix).ok(),
            }
        },
    },
    Check {
        id: "LOG-11",
        area: Area::Logs,
        severity: Severity::Low,
        title: "The record of a started program shows its whole command",
        problem: "The record of a started program lacks its command",
        why: "\"PowerShell was started\" says little. The command behind it says what it did.",
        steps: "",
        careful: "Passwords typed into a command are then in the Security log too.",
        reference: "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing",
        run: |facts, _| {
            if facts.number("process_command_line")? == Some(1) {
                return pass("It does.").ok();
            }
            fail(["Only the name of the program is recorded."])
                .fix(set(facts, "process_command_line", 1)?)
                .ok()
        },
    },
    Check {
        id: "LOG-12",
        area: Area::Logs,
        severity: Severity::High,
        title: "No important log stops when it is full",
        problem: "An important log stops when it is full",
        why: "A log that isn't allowed to overwrite its oldest events ends one day, without telling anyone.",
        steps: "",
        careful: "The oldest events are then overwritten. If you must keep them, collect them on another computer.",
        reference: "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wevtutil",
        run: |facts, _| {
            let events = facts.events()?;
            let stopping = events.logs.iter().filter(|l| {
                l.stops_when_full
                    && ["Security", "System", "Application"].contains(&l.name.as_str())
            });
            let stopping: Vec<_> = stopping.map(|l| l.name.as_str()).collect();
            let fixes = stopping.iter().map(|log| {
                let keep = |to| format!("wevtutil sl {} /rt:{to}", quoted(log));
                command(keep("false"), keep("true"))
            });
            match all(fixes) {
                None => pass("They overwrite their oldest events.").ok(),
                Some(fix) => {
                    fail([format!("These stop when they are full: {}.", stopping.join(", "))])
                        .fix(fix)
                        .ok()
                }
            }
        },
    },
    Check {
        id: "LOG-13",
        area: Area::Logs,
        severity: Severity::Medium,
        title: "Windows never stopped without warning",
        problem: "Windows stopped without warning",
        why: "A crash or a loss of power can damage data. Repeated ones point to a bad driver, failing hardware or trouble on the host.",
        steps: "Look up the code of a blue screen, and update drivers and firmware. For a virtual machine, ask whoever runs the host what happened at that moment.",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart",
        run: |facts, _| {
            let events = facts.events()?;
            readable(events, "System")?;
            let mut found = moments(
                events,
                "Microsoft-Windows-WER-SystemErrorReporting",
                &[1001],
                |m| format!("a blue screen, {}", value(m, "param1")),
                "",
            );
            found.extend(moments(
                events,
                "Microsoft-Windows-Kernel-Power",
                &[41],
                |_| "it started again after a sudden stop".into(),
                "",
            ));
            if found.is_empty() {
                pass("Every stop in this period was a proper one.").ok()
            } else {
                fail(some(found, 8)).ok()
            }
        },
    },
    Check {
        id: "LOG-14",
        area: Area::Logs,
        severity: Severity::Medium,
        title: "No program or service keeps crashing",
        problem: "A program or service keeps crashing",
        why: "It may be a simple fault. But some break-ins show themselves only by a program that crashes again and again while someone tries to get in through it.",
        steps: "Look for an update of the program. If others can reach it over the network, also look at who connected just before the crashes.",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/windows/win32/wer/collecting-user-mode-dumps",
        run: |facts, _| {
            let events = facts.events()?;
            readable(events, "System")?;
            let mut often: Vec<(u64, String)> = vec![];
            for (source, ids, what) in [
                (SERVICES, &[7031, 7034][..], "The service"),
                ("Application Error", &[1000], "The program"),
            ] {
                let mut by_name: std::collections::BTreeMap<&str, u64> =
                    std::collections::BTreeMap::new();
                for (name, n) in events
                    .groups_of(source, ids)
                    .filter_map(|g| g.values.first())
                    .flat_map(|v| &v.top)
                {
                    *by_name.entry(name).or_default() += n;
                }
                often.extend(
                    by_name
                        .into_iter()
                        .filter(|(_, n)| *n >= 5)
                        .map(|(name, n)| (n, format!("{what} {name} crashed {n} times."))),
                );
            }
            often.sort_by(|a, b| b.cmp(a));
            if often.is_empty() {
                pass("None crashed five times or more.").ok()
            } else {
                fail(some(often.into_iter().map(|(_, line)| line), 8)).ok()
            }
        },
    },
    Check {
        id: "LOG-15",
        area: Area::Logs,
        severity: Severity::High,
        title: "Disks, memory and processor report no fault",
        problem: "A disk, memory or the processor reports a fault",
        why: "These messages often come days before a disk fails. They are the last chance for a backup.",
        steps: "Make a backup today. Then have the part checked. For a virtual machine, the fault is in the host or its storage.",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/troubleshoot/windows-server/backup-and-storage/troubleshoot-data-corruption-and-disk-errors",
        run: |facts, _| {
            let events = facts.events()?;
            readable(events, "System")?;
            let mut found = vec![];
            for (source, ids, what) in [
                ("disk", &[7, 11, 52, 154][..], "errors of a disk"),
                ("Ntfs", &[55], "reports of a damaged file system"),
                ("Microsoft-Windows-Ntfs", &[55], "reports of a damaged file system"),
                (
                    "Microsoft-Windows-WHEA-Logger",
                    &[1, 18, 20, 46],
                    "serious errors of the hardware",
                ),
            ] {
                let n = events.count(source, ids);
                if n > 0 {
                    let last =
                        events.groups_of(source, ids).map(|g| g.last).max().unwrap_or(events.until);
                    found.push(format!("{n} {what}, last on {}", events.local(last)));
                }
            }
            if found.is_empty() {
                pass("They reported none in this period.").ok()
            } else {
                fail(found).ok()
            }
        },
    },
    Check {
        id: "LOG-16",
        area: Area::Logs,
        severity: Severity::Medium,
        title: "The rules of the organization reach this computer",
        problem: "The rules of the organization don't reach this computer",
        why: "If group policy can't be read, security settings from the organization are missing or old here.",
        steps: "Run gpupdate /force and read what it says. Then check the connection to the domain: Test-ComputerSecureChannel",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/troubleshoot/windows-server/group-policy/applying-group-policy-troubleshooting-guidance",
        run: |facts, _| {
            if !facts.machine()?.in_domain {
                return super::not_needed("This computer isn't in a domain.").ok();
            }
            let events = facts.events()?;
            readable(events, "System")?;
            let failed = events.count(
                "Microsoft-Windows-GroupPolicy",
                &[1006, 1030, 1053, 1054, 1055, 1058, 1129],
            );
            let alone = events.count("NETLOGON", &[3210, 5719, 5721, 5783]);
            let mut found = vec![];
            if failed >= 5 {
                found.push(format!("Group policy could not be read {failed} times."));
            }
            if alone >= 5 {
                found.push(format!("No domain controller answered {alone} times."));
            }
            if found.is_empty() {
                pass(match failed + alone {
                    0 => "They were always read in this period.".into(),
                    n => format!("They do. It failed {n} times, which is normal around a restart."),
                })
                .ok()
            } else {
                fail(found).ok()
            }
        },
    },
    Check {
        id: "LOG-17",
        area: Area::Logs,
        severity: Severity::Medium,
        title: "Every user gets their own profile",
        problem: "A user got no profile of their own",
        why: "With a temporary profile, everything that someone saves is gone when they sign out. On virtual desktops this is a typical sign of trouble with profile storage.",
        steps: "Look at the disk or share that holds the profiles: is it full, slow or out of reach? With FSLogix, see whether another session host still holds the profile disk.",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/windows-server/storage/folder-redirection/troubleshoot-user-profiles-events",
        run: |facts, _| {
            let events = facts.events()?;
            readable(events, "Application")?;
            let ids = [1500, 1502, 1505, 1508, 1511, 1515];
            let n = events.count("Microsoft-Windows-User Profiles Service", &ids);
            if n == 0 {
                return pass("They did, in this period.").ok();
            }
            let last = events
                .groups_of("Microsoft-Windows-User Profiles Service", &ids)
                .map(|g| g.last)
                .max()
                .unwrap_or(events.until);
            fail([format!("A profile failed to load {n} times, last on {}.", events.local(last))])
                .ok()
        },
    },
];

/// Ends the check if a log that it needs could not be read.
fn readable(events: &Events, log: &str) -> Result<(), NotRead> {
    match events.log(log).and_then(|log| log.problem.as_deref()) {
        Some(problem) => Err(NotRead(format!("the log {log}: {problem}"))),
        None => Ok(()),
    }
}

/// One line for each moment: when, what, and by whom if a name is given.
fn moments(
    events: &Events,
    source: &str,
    ids: &[u32],
    what: impl Fn(&Moment) -> String,
    by: &str,
) -> Vec<String> {
    let found = events.moments.iter().filter(|m| m.source == source && ids.contains(&m.id));
    let found = found.filter(|m| !m.is_daily_work());
    found
        .map(|m| {
            let times = if m.count > 1 { format!(" ({} times)", m.count) } else { String::new() };
            let who = if by.is_empty() { String::new() } else { format!(" by {}", value(m, by)) };
            format!("{}: {}{who}{times}", events.local(m.at), what(m))
        })
        .collect()
}

fn value<'a>(moment: &'a Moment, name: &str) -> &'a str {
    moment.values.iter().find(|(n, _)| n == name).map_or("?", |(_, v)| v.as_str())
}
