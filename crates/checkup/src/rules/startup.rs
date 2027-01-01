//! What starts by itself, and who could misuse that.

use std::collections::{BTreeMap, BTreeSet};

use super::{Area, Check, Fix, NotRead, Severity, all, command, fail, look, pass, quoted, some};
use crate::{
    Facts, Guard, platform,
    sddl::{self, Kind},
};

const SERVICES: &str =
    "https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights";
const ICACLS: &str =
    "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/icacls";
const AUTORUNS: &str = "https://learn.microsoft.com/en-us/sysinternals/downloads/autoruns";

pub const CHECKS: &[Check] = &[
    Check {
        id: "START-01",
        area: Area::Startup,
        severity: Severity::High,
        title: "Ordinary users can't change programs that run with full rights",
        problem: "Ordinary users can change a program that runs with full rights",
        why: "Whoever can replace such a program decides what runs with full rights at the next start. This is a common way from a normal account to full control.",
        steps: "",
        careful: "The program may write into its own folder. If it stops working, undo the change and ask its maker.",
        reference: ICACLS,
        run: |facts, _| {
            let (mut found, mut fixes, mut unknown) = (vec![], vec![], vec![]);
            for (program, starters) in privileged(facts)? {
                if !is_there(facts, &program) {
                    continue;
                }
                let Guard::Known(sddl) = facts.guard(&program)? else {
                    unknown.push(program);
                    continue;
                };
                let writers = ordinary_writers(facts, sddl, Kind::File);
                if writers.is_empty() {
                    continue;
                }
                found.push(format!(
                    "{program} can be changed by {}. It is started by {}.",
                    writers.join(", "),
                    some(starters, 4).join(", ")
                ));
                fixes.push(read_only(&program, sddl, &writers, Kind::File));
            }
            match all(fixes) {
                None => none_open(unknown, "None can be changed by them."),
                Some(fix) => fail(some(found, 12)).fix(fix).ok(),
            }
        },
    },
    Check {
        id: "START-02",
        area: Area::Startup,
        severity: Severity::Medium,
        title: "Ordinary users can't put files beside those programs",
        problem: "Ordinary users can put files beside a program with full rights",
        why: "Many programs load libraries from their own folder. A false library put there runs with the same full rights.",
        steps: "",
        careful: "The program may keep its data in the same folder, and then it needs this right. Try it on one computer first.",
        reference: ICACLS,
        run: |facts, _| {
            let (mut folders, mut fixes, mut unknown) = (BTreeMap::new(), vec![], BTreeSet::new());
            for (program, _) in privileged(facts)? {
                let Some((folder, _)) = program.rsplit_once('\\') else { continue };
                // In small letters, because Windows writes the same folder in several ways.
                let key = folder.to_ascii_lowercase();
                if folders.contains_key(&key) || !is_there(facts, &program) {
                    continue;
                }
                let Guard::Known(sddl) = facts.guard(folder)? else {
                    unknown.insert(folder.to_owned());
                    continue;
                };
                let writers = ordinary_writers(facts, sddl, Kind::Folder);
                if !writers.is_empty() {
                    fixes.push(read_only(folder, sddl, &writers, Kind::Folder));
                    folders.insert(key, format!("{folder} is open to {}.", writers.join(", ")));
                }
            }
            match all(fixes) {
                None => none_open(unknown, "They can't."),
                Some(fix) => fail(some(folders.into_values(), 12)).fix(fix).ok(),
            }
        },
    },
    Check {
        id: "START-03",
        area: Area::Startup,
        severity: Severity::Low,
        title: "The path of every service is in quotes",
        problem: "The path of a service isn't in quotes",
        why: "Without quotes, Windows tries C:\\Program.exe before C:\\Program Files\\App\\app.exe. Whoever can put a file there gets full rights.",
        steps: "",
        careful: "The service uses the new path at its next start.",
        reference: SERVICES,
        run: |facts, _| {
            facts.permissions()?;
            let (mut found, mut fixes, mut severity) = (vec![], vec![], Severity::Low);
            for service in facts.services()? {
                let (Some(line), Some(program)) = (&service.command, &service.program) else {
                    continue;
                };
                let unquoted = !line.trim_start().starts_with('"')
                    && program.contains(' ')
                    && line.contains(program.as_str());
                if !unquoted {
                    continue;
                }
                // The folders in which Windows would look for a program first.
                let first = program.match_indices(' ').filter_map(|(space, _)| {
                    program[..space].rsplit_once('\\').map(|(folder, _)| folder)
                });
                let open = first.into_iter().find(|folder| {
                    let Ok(Guard::Known(sddl)) = facts.guard(folder) else { return false };
                    !ordinary_writers(facts, sddl, Kind::Folder).is_empty()
                });
                found.push(match open {
                    Some(folder) => format!(
                        "{}: {line}. Ordinary users can put files into {folder}.",
                        service.name
                    ),
                    None => format!("{}: {line}", service.name),
                });
                if open.is_some() {
                    severity = Severity::High;
                }
                let key =
                    quoted(&format!(r"HKLM:\SYSTEM\CurrentControlSet\Services\{}", service.name));
                let write = |path: &str| {
                    format!(
                        "Set-ItemProperty -Path {key} -Name ImagePath -Value {} -Type ExpandString",
                        quoted(path)
                    )
                };
                fixes.push(command(
                    write(&line.replacen(program.as_str(), &format!("\"{program}\""), 1)),
                    write(line),
                ));
            }
            match all(fixes) {
                None => pass("It is.").ok(),
                Some(fix) => fail(some(found, 12)).severity(severity).fix(fix).ok(),
            }
        },
    },
    Check {
        id: "START-04",
        area: Area::Startup,
        severity: Severity::Medium,
        title: "Programs that start by themselves are signed by their maker",
        problem: "Do you know these programs without a signature?",
        why: "Malware wants to survive a restart, so it must be somewhere in this list. Most of it has no valid signature. Some honest in-house programs don't either.",
        steps: "Ask the maker of each program or whoever installed it. For a file that nobody knows, run Get-FileHash and look up the result on virustotal.com. That tells nobody what is in the file.",
        careful: "",
        reference: AUTORUNS,
        run: |facts, _| {
            facts.programs()?;
            let (mut changed, mut unsigned) = (vec![], vec![]);
            for (path, starters) in starters(facts)? {
                let Some(program) = facts.program(&path).filter(|p| p.exists) else { continue };
                let line = format!("{path}, started by {}", some(starters, 3).join(", "));
                match program.signature.as_deref() {
                    Some("HashMismatch") => {
                        changed.push(format!("Changed after it was signed: {line}"))
                    }
                    Some("Valid" | "UnknownError") | None => {}
                    Some(_) => unsigned.push(line),
                }
            }
            if !changed.is_empty() {
                return fail(changed.into_iter().chain(some(unsigned, 10)))
                    .severity(Severity::High)
                    .titled("A program was changed after it was signed")
                    .ok();
            }
            if unsigned.is_empty() {
                pass("All of them are.").ok()
            } else {
                look(some(unsigned, 15)).ok()
            }
        },
    },
    Check {
        id: "START-05",
        area: Area::Startup,
        severity: Severity::High,
        title: "Signing in starts only what Windows intends",
        problem: "Signing in starts something that Windows didn't intend",
        why: "Two settings say what runs for everyone who signs in. Malware adds itself there.",
        steps: "Look at the program named here. If it belongs to no product you use, scan this computer, and put back what Windows had: explorer.exe as Shell, and C:\\Windows\\system32\\userinit.exe with a comma at the end as Userinit.",
        careful: "Kiosks and some virtual desktop products change these settings on purpose.",
        reference: AUTORUNS,
        run: |facts, _| {
            let text = |name| {
                Ok::<_, NotRead>(
                    facts.setting(name)?.text().unwrap_or_default().trim().to_ascii_lowercase(),
                )
            };
            let (shell, start) = (text("logon_shell")?, text("logon_userinit")?);
            let mut found = vec![];
            if !shell.is_empty() && shell != "explorer.exe" {
                found.push(format!("The desktop is started with: {shell}"));
            }
            let extra = start.split(',').map(str::trim).filter(|part| {
                !part.is_empty()
                    && !part.ends_with(r"\system32\userinit.exe")
                    && *part != "userinit.exe"
            });
            found.extend(extra.map(|part| format!("Also started at every sign-in: {part}")));
            if found.is_empty() {
                pass("Both settings are as Windows made them.").ok()
            } else {
                fail(found).ok()
            }
        },
    },
    Check {
        id: "START-06",
        area: Area::Startup,
        severity: Severity::High,
        title: "No program hides in Windows management",
        problem: "A program hides in Windows management",
        why: "WMI can start a program when something happens, such as five minutes after a restart. It shows up in no list of services or tasks, so attackers like it.",
        steps: "Find out which product made it. If none did, write down the command, treat it as malware, and remove it with Autoruns from Microsoft, on the page WMI.",
        careful: "Some monitoring and management products use it too. Find out which one before you remove anything.",
        reference: "https://learn.microsoft.com/en-us/windows/win32/wmisdk/monitoring-and-responding-to-events-with-standard-consumers",
        run: |facts, _| {
            let runs = facts.wmi_subscriptions()?.iter().filter(|s| {
                ["CommandLineEventConsumer", "ActiveScriptEventConsumer"].contains(&s.kind.as_str())
            });
            let found: Vec<_> = runs
                .map(|s| format!("{} runs {}", s.name, s.command.as_deref().unwrap_or("a script")))
                .collect();
            if found.is_empty() { pass("None does.").ok() } else { fail(found).ok() }
        },
    },
    Check {
        id: "START-07",
        area: Area::Startup,
        severity: Severity::High,
        title: "No program is started in place of another",
        problem: "A program is started in place of another",
        why: "A setting for programmers can start something else whenever a certain program is opened. Used on the on-screen keyboard, it opens a door at the sign-in screen.",
        steps: "If nobody did this on purpose, delete the value Debugger for the program named here, under Image File Execution Options in the registry.",
        careful: "Some tools use it to replace the Task Manager or Notepad.",
        reference: "https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/gflags-overview",
        run: |facts, _| {
            let found: Vec<_> = facts
                .debuggers()?
                .iter()
                .map(|d| format!("Instead of {} it starts {}", d.program, d.runs))
                .collect();
            if found.is_empty() { pass("None is.").ok() } else { fail(found).ok() }
        },
    },
    Check {
        id: "START-08",
        area: Area::Startup,
        severity: Severity::High,
        title: "No library is forced into every program",
        problem: "A library is forced into every program",
        why: "An old setting, AppInit, loads a library into every program with a window. Almost only malware still uses it.",
        steps: "",
        careful: "A very old security or keyboard program may need it.",
        reference: "https://learn.microsoft.com/en-us/windows/win32/dlls/secure-boot-and-appinit-dlls",
        run: |facts, _| {
            let libraries = facts.setting("appinit_dlls")?.text().unwrap_or_default().trim();
            if libraries.is_empty() || facts.number("appinit_on")? != Some(1) {
                return pass("None is.").ok();
            }
            fail([format!("Loaded everywhere: {libraries}")])
                .fix(super::set(facts, "appinit_on", 0)?)
                .ok()
        },
    },
    Check {
        id: "START-09",
        area: Area::Startup,
        severity: Severity::Medium,
        title: "Only known components see passwords at sign-in",
        problem: "Do you know what else sees passwords at sign-in?",
        why: "Windows hands every password to a few components when someone signs in or changes it. An extra one could write them all down.",
        steps: "Find out which product brought the component. Password filters, smart card and VPN programs do. If none did, scan this computer today.",
        careful: "Password filters and some sign-in products belong here.",
        reference: "https://learn.microsoft.com/en-us/windows/win32/secmgmt/installing-and-registering-a-password-filter-dll",
        run: |facts, _| {
            const KNOWN: &[&str] = &[
                "kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "cloudap",
                "livessp", "negoexts", "credssp", "scecli", "rassfm", "kdcsvc", "wowsspi",
            ];
            let mut unknown = vec![];
            for setting in [
                "lsa_security_packages",
                "lsa_authentication_packages",
                "lsa_notification_packages",
            ] {
                let list = facts.setting(setting)?.text().unwrap_or_default();
                let names = list
                    .split(';')
                    .map(|name| name.trim().trim_matches('"'))
                    .filter(|name| !name.is_empty());
                unknown.extend(
                    names
                        .filter(|name| {
                            !KNOWN.contains(&name.to_ascii_lowercase().trim_end_matches(".dll"))
                        })
                        .map(|name| format!("Not from Windows: {name}")),
                );
            }
            unknown.sort();
            unknown.dedup();
            if unknown.is_empty() {
                pass("All of them come with Windows.").ok()
            } else {
                look(unknown).ok()
            }
        },
    },
    Check {
        id: "START-10",
        area: Area::Startup,
        severity: Severity::Medium,
        title: "Nobody can control this computer with a program you don't know of",
        problem: "Do you know who uses this program for remote control?",
        why: "Programs such as AnyDesk or TeamViewer go past the firewall. Support teams use them, and so do fraudsters and ransomware groups.",
        steps: "Ask your support team. If it isn't theirs, uninstall it, and find out who connected with it.",
        careful: "Ask your support team before you remove one.",
        reference: "https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-overview",
        run: |facts, _| {
            facts.services()?;
            facts.software()?;
            let found: Vec<_> = platform::remote_control(facts)
                .into_iter()
                .map(|(tool, place)| format!("{tool}: {place}"))
                .collect();
            if found.is_empty() {
                pass("None of the 22 well-known ones was found.").ok()
            } else {
                look(found).ok()
            }
        },
    },
    Check {
        id: "START-11",
        area: Area::Startup,
        severity: Severity::Medium,
        title: "Ordinary users can't add programs to the search path",
        problem: "Ordinary users can add programs to the search path",
        why: "When a program is called by name only, Windows looks through these folders. A false one in the first open folder runs with the rights of whoever calls it.",
        steps: "Take folders that no longer exist out of the search path: System Properties, Environment Variables, Path.",
        careful: "Programs in that folder may save files beside themselves, and then they need this right.",
        reference: ICACLS,
        run: |facts, _| {
            let (mut found, mut fixes, mut unknown) = (vec![], vec![], vec![]);
            for folder in facts.search_path()? {
                let folder = folder.trim_end_matches('\\');
                match facts.guard(folder)? {
                    Guard::Known(sddl) => {
                        let writers = ordinary_writers(facts, sddl, Kind::Folder);
                        if !writers.is_empty() {
                            found.push(format!("{folder} is open to {}.", writers.join(", ")));
                            fixes.push(read_only(folder, sddl, &writers, Kind::Folder));
                        }
                    }
                    Guard::Missing => {
                        let makers = who_can_make(facts, folder)?;
                        if !makers.is_empty() {
                            found.push(format!(
                                "{folder} doesn't exist, and {} can make it.",
                                makers.join(", ")
                            ));
                        }
                    }
                    Guard::Unknown => unknown.push(folder.to_owned()),
                }
            }
            found.dedup();
            match (found.is_empty(), all(fixes)) {
                (true, _) => none_open(unknown, "They can't."),
                (_, Some(fix)) => fail(some(found, 12)).fix(fix).ok(),
                (_, None) => fail(some(found, 12)).ok(),
            }
        },
    },
    Check {
        id: "START-12",
        area: Area::Startup,
        severity: Severity::Medium,
        title: "The hosts file sends no name to a false address",
        problem: "Do you know these entries in the hosts file?",
        why: "This file beats DNS. Malware uses it to send people to a copy of their bank, or to keep the antivirus from updating.",
        steps: "Delete the lines that nobody needs from C:\\Windows\\System32\\drivers\\etc\\hosts.",
        careful: "Tests and old programs sometimes need an entry here.",
        reference: "https://support.microsoft.com/en-us/windows/experience/how-to-reset-the-hosts-file-back-to-the-default",
        run: |facts, _| {
            let own = facts.machine()?.name.to_ascii_lowercase();
            let foreign = |line: &&String| {
                let names = line.split_whitespace().skip(1).map(str::to_ascii_lowercase);
                names
                    .into_iter()
                    .any(|n| n != "localhost" && n.split('.').next() != Some(own.as_str()))
            };
            let found: Vec<_> = facts.hosts_file()?.iter().filter(foreign).cloned().collect();
            if found.is_empty() {
                pass("It has no entries of its own.").ok()
            } else {
                look(some(found, 12)).ok()
            }
        },
    },
];

/// Passes only if every path was looked at.
fn none_open(unknown: impl IntoIterator<Item = String>, fine: &str) -> super::Outcome {
    let unknown = some(unknown, 3);
    if unknown.is_empty() {
        return pass(fine).ok();
    }
    Err(NotRead(format!("who may change these could not be read: {}", unknown.join(", "))))
}

/// Whether a program is there. If nobody looked, it counts as there.
fn is_there(facts: &Facts, program: &str) -> bool {
    facts.program(program).is_none_or(|program| program.exists)
}

/// Who may make a folder that is missing: whoever may make one in the nearest
/// folder above it that exists.
fn who_can_make(facts: &Facts, missing: &str) -> Result<Vec<String>, NotRead> {
    let mut folder = missing;
    while let Some((above, _)) = folder.rsplit_once('\\') {
        match facts.guard(above)? {
            Guard::Known(sddl) => return Ok(ordinary_writers(facts, sddl, Kind::Parent)),
            Guard::Missing => folder = above,
            Guard::Unknown => break,
        }
    }
    Ok(vec![])
}

/// Every program that starts by itself, and what starts it.
fn starters(facts: &Facts) -> Result<BTreeMap<String, Vec<String>>, NotRead> {
    let mut all: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut add = |program: &Option<String>, by: String| {
        if let Some(program) = program {
            all.entry(program.clone()).or_default().push(by);
        }
    };
    for service in facts
        .services()?
        .iter()
        .filter(|s| s.start.as_deref() == Some("Auto") || s.state.as_deref() == Some("Running"))
    {
        add(
            service.library.as_ref().map_or(&service.program, |_| &service.library),
            format!("the service {}", service.name),
        );
    }
    for task in facts.tasks()?.iter().filter(|t| t.state.as_deref() != Some("Disabled")) {
        task.actions
            .iter()
            .for_each(|action| add(&action.program, format!("the task {}", task.name)));
    }
    for autorun in facts.autoruns()? {
        add(&autorun.program, format!("the sign-in entry {}", autorun.name));
    }
    Ok(all)
}

/// Programs that run as Windows itself or with administrator rights, whoever is signed in.
fn privileged(facts: &Facts) -> Result<BTreeMap<String, Vec<String>>, NotRead> {
    let mut all: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut add = |program: &Option<String>, by: String| {
        if let Some(program) = program {
            all.entry(program.clone()).or_default().push(by);
        }
    };
    for service in facts.services()? {
        let by = format!("the service {}", service.name);
        add(&service.program, by.clone());
        add(&service.library, by);
    }
    let system = ["system", "s-1-5-18", r"nt authority\system", "localsystem"];
    for task in facts.tasks()? {
        let as_system = task
            .account
            .as_deref()
            .is_some_and(|a| system.contains(&a.to_ascii_lowercase().as_str()));
        if as_system || task.highest {
            task.actions
                .iter()
                .for_each(|action| add(&action.program, format!("the task {}", task.name)));
        }
    }
    Ok(all)
}

/// Those who may change a file and aren't administrators.
fn ordinary_writers(facts: &Facts, sddl: &str, kind: Kind) -> Vec<String> {
    let groups = facts.groups.iter().flatten();
    let administrators: Vec<_> = groups
        .filter(|g| g.sid == "S-1-5-32-544")
        .flat_map(|g| &g.members)
        .filter_map(|m| m.sid.as_deref())
        .collect();
    sddl::writers(sddl, kind)
        .into_iter()
        .filter(|writer| !administrators.contains(&writer.as_str()))
        .map(|writer| facts.name_of(&writer).map_or(writer.clone(), str::to_owned))
        .collect()
}

/// Leaves ordinary users the right to read and run, but not to change.
fn read_only(path: &str, sddl: &str, writers: &[String], kind: Kind) -> Fix {
    let (path, scope) = (quoted(path), if kind == Kind::Folder { "(OI)(CI)" } else { "" });
    let who = |writer: &String| {
        sddl::sid(writer).map_or_else(|| quoted(writer), |sid| format!("'*{sid}'"))
    };
    // Rights that come from the folder above must be written down here first.
    let mut run = vec![format!("icacls {path} /inheritance:d")];
    for writer in writers {
        run.push(format!("icacls {path} /remove:g {}", who(writer)));
    }
    run.push(format!("icacls {path} /grant '*S-1-5-32-545:{scope}RX'"));
    let list = sddl.find("D:").map_or("", |start| &sddl[start..]);
    let list = list.split("S:(").next().unwrap_or(list);
    let undo = format!(
        "$acl = Get-Acl -LiteralPath {path}; $acl.SetSecurityDescriptorSddlForm({}, 'Access'); Set-Acl -LiteralPath {path} -AclObject $acl",
        quoted(list)
    );
    Fix { run, undo: vec![undo], restart: false }
}
