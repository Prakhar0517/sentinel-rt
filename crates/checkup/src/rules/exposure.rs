//! What other computers can reach on this one.

use super::{
    Area, Check, NotRead, Severity, all, command, count, fail, look, not_needed, pass, quoted, some,
};
use crate::{
    Facts, FirewallRule, Guard,
    events::is_public,
    firewall::{Open, Reach, from_anywhere, open_ports, profiles_in_use},
    platform,
    sddl::{self, Kind},
    words::readable,
};

const FIREWALL: &str = "https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-with-command-line";

pub const CHECKS: &[Check] = &[
    Check {
        id: "EXP-01",
        area: Area::Exposure,
        severity: Severity::High,
        title: "The firewall is on for every kind of network",
        problem: "The firewall is off",
        why: "Windows treats a network as Domain, Private or Public. Where the firewall is off, everyone on that network can reach every program that listens.",
        steps: "",
        careful: "Programs without a rule can no longer be reached. Check first that the rules you need exist.",
        reference: FIREWALL,
        run: |facts, _| {
            let profiles = facts.firewall_profiles()?;
            let off: Vec<_> =
                profiles.iter().filter(|p| !p.enabled).map(|p| p.name.as_str()).collect();
            if off.is_empty() {
                return pass("It is on for Domain, Private and Public networks.").ok();
            }
            let names = off.join(",");
            let switch = |to| format!("Set-NetFirewallProfile -Profile {names} -Enabled {to}");
            let in_use = profiles_in_use(facts);
            // A laptop meets other networks tomorrow, so the others matter too, only less.
            let severity = if off.iter().any(|profile| in_use.contains(profile)) {
                Severity::High
            } else {
                Severity::Medium
            };
            fail([
                format!("It is off for: {}.", off.join(", ")),
                format!("In use now: {}.", in_use.join(", ")),
            ])
            .severity(severity)
            .fix(command(switch("True"), switch("False")))
            .ok()
        },
    },
    Check {
        id: "EXP-02",
        area: Area::Exposure,
        severity: Severity::High,
        title: "The firewall blocks what no rule allows",
        problem: "The firewall lets in what no rule forbids",
        why: "This is what makes a firewall a firewall. Without it, a new program is open to others from the moment it starts.",
        steps: "",
        careful: "Programs that relied on the open door need a rule of their own.",
        reference: FIREWALL,
        run: |facts, _| {
            let open = facts.firewall_profiles()?.iter().filter(|p| p.inbound == "Allow");
            let open: Vec<_> = open.map(|p| p.name.as_str()).collect();
            if open.is_empty() {
                return pass("Incoming connections are blocked unless a rule allows them.").ok();
            }
            let names = open.join(",");
            let switch =
                |to| format!("Set-NetFirewallProfile -Profile {names} -DefaultInboundAction {to}");
            fail([format!("Everything is allowed in by default for: {}.", open.join(", "))])
                .fix(command(switch("Block"), switch("Allow")))
                .ok()
        },
    },
    Check {
        id: "EXP-03",
        area: Area::Exposure,
        severity: Severity::High,
        title: "No firewall rule lets in everything",
        problem: "A firewall rule lets in everything",
        why: "A rule for any program, any port and any address switches the firewall off without saying so. Such rules are often made for a test and then forgotten.",
        steps: "",
        careful: "Something may depend on the rule. Turn it off at a quiet time and watch for an hour.",
        reference: FIREWALL,
        run: |facts, _| {
            let any = |text: &Option<String>| {
                text.as_deref().is_none_or(|t| t.eq_ignore_ascii_case("any"))
            };
            let everything = |rule: &&FirewallRule| {
                let all_ports = rule.ports.is_empty()
                    || rule.ports.iter().any(|p| p.eq_ignore_ascii_case("any"));
                let protocol = rule.protocol.as_deref().unwrap_or("Any").to_ascii_uppercase();
                rule.allow
                    && matches!(protocol.as_str(), "ANY" | "TCP" | "UDP" | "6" | "17")
                    && all_ports
                    && from_anywhere(rule)
                    && any(&rule.program)
                    && any(&rule.service)
                    && rule.package.is_none()
            };
            let rules: Vec<_> = facts.firewall_rules()?.iter().filter(everything).collect();
            // The collector's mark for a rule whose app it couldn't see.
            let unknown = |rule: &&FirewallRule| rule.package.as_deref() == Some("?");
            let unknown = facts.firewall_rules()?.iter().filter(unknown).count();
            if rules.is_empty() && unknown > 0 {
                return Err(NotRead(format!(
                    "only an administrator can see whether {unknown} rules are for one app or for everything"
                )));
            }
            if rules.is_empty() {
                return pass("Every rule is limited to a program, a port or an address.").ok();
            }
            let fixes = local(&rules).map(|id| {
                command(
                    format!("Disable-NetFirewallRule -Name {id}"),
                    format!("Enable-NetFirewallRule -Name {id}"),
                )
            });
            let verdict = fail(some(rules.iter().map(|rule| describe(rule)), 10));
            match all(fixes) {
                Some(fix) => verdict.fix(fix).ok(),
                None => verdict.ok(),
            }
        },
    },
    Check {
        id: "EXP-04",
        area: Area::Exposure,
        severity: Severity::Medium,
        title: "Remote Desktop can't be reached from everywhere",
        problem: "Remote Desktop can be reached from everywhere",
        why: "Remote Desktop is what attackers try first, because one guessed password gives them the whole screen. Only the computers of administrators need to reach it.",
        steps: "",
        careful: "If you connect from another network, such as a VPN or a jump server, put its address in place of LocalSubnet. Otherwise you lock yourself out. Session hosts must stay reachable for their gateway or broker.",
        reference: "https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-outside-access",
        run: |facts, _| {
            if !remote_desktop_is_on(facts)? {
                return not_needed("Remote Desktop is turned off.").ok();
            }
            let port =
                facts.number("rdp_port")?.and_then(|n| u16::try_from(n).ok()).unwrap_or(3389);
            limited(
                facts,
                &[("tcp", port, "Remote Desktop")],
                "No network address can reach Remote Desktop, or only some can.",
            )
        },
    },
    Check {
        id: "EXP-05",
        area: Area::Exposure,
        severity: Severity::High,
        title: "No old service without encryption can be reached",
        problem: "An old service without encryption can be reached",
        why: "Telnet, FTP and the like send passwords in readable form. Anyone on the way can collect them.",
        steps: "",
        careful: "Ask who uses it, and offer them SSH, SFTP or HTTPS first.",
        reference: "https://learn.microsoft.com/en-us/security/benchmark/azure/mcsb-v2-network-security",
        run: |facts, _| {
            limited(
                facts,
                &[
                    ("tcp", 21, "FTP"),
                    ("tcp", 23, "Telnet"),
                    ("udp", 69, "TFTP"),
                    ("tcp", 512, "rexec"),
                    ("tcp", 513, "rlogin"),
                    ("tcp", 514, "rsh"),
                    ("tcp", 5900, "VNC"),
                ],
                "None of them can be reached from everywhere.",
            )
        },
    },
    Check {
        id: "EXP-06",
        area: Area::Exposure,
        severity: Severity::High,
        title: "No database can be reached from everywhere",
        problem: "A database can be reached from everywhere",
        why: "A database should talk to its application and its administrators only. Open ones are found by scanning, and many have weak or no passwords.",
        steps: "",
        careful: "If the application runs in another network, put its address in place of LocalSubnet.",
        reference: "https://learn.microsoft.com/en-us/sql/sql-server/install/configure-the-windows-firewall-to-allow-sql-server-access",
        run: |facts, _| {
            limited(
                facts,
                &[
                    ("tcp", 1433, "SQL Server"),
                    ("udp", 1434, "SQL Server Browser"),
                    ("tcp", 1521, "Oracle"),
                    ("tcp", 3306, "MySQL"),
                    ("tcp", 5432, "PostgreSQL"),
                    ("tcp", 5984, "CouchDB"),
                    ("tcp", 6379, "Redis"),
                    ("tcp", 9042, "Cassandra"),
                    ("tcp", 9200, "Elasticsearch"),
                    ("tcp", 11211, "Memcached"),
                    ("tcp", 27017, "MongoDB"),
                ],
                "None can be reached from everywhere.",
            )
        },
    },
    Check {
        id: "EXP-07",
        area: Area::Exposure,
        severity: Severity::Low,
        title: "File sharing is open only if something is shared",
        problem: "File sharing is open, but nothing is shared",
        why: "Worms and ransomware spread from computer to computer through the file sharing port (445). A computer that shares nothing doesn't need it.",
        steps: "",
        careful: "Tools that use the hidden C$ and ADMIN$ folders stop working, such as some backup, deployment and inventory tools.",
        reference: "https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-secure-traffic",
        run: |facts, _| {
            if facts.is_domain_controller()? {
                return not_needed("A domain controller must share its policies.").ok();
            }
            let shares = facts.shares()?;
            if !shares.is_empty() {
                return not_needed(format!(
                    "It shares {}.",
                    count(shares.len(), "folder", "folders")
                ))
                .ok();
            }
            let open = reachable(facts, &[("tcp", 445, "File sharing")])?;
            let Some((_, open)) = open.first() else {
                return pass("Nothing is shared, and the port is closed to others.").ok();
            };
            let fixes = local(&open.rules).map(|id| {
                command(
                    format!("Disable-NetFirewallRule -Name {id}"),
                    format!("Enable-NetFirewallRule -Name {id}"),
                )
            });
            let verdict =
                fail([format!("Nothing is shared, but port 445 is open to {}.", who(&open.reach))]);
            match all(fixes) {
                Some(fix) => verdict.fix(fix).ok(),
                None => verdict.ok(),
            }
        },
    },
    Check {
        id: "EXP-08",
        area: Area::Exposure,
        severity: Severity::Medium,
        title: "No shared folder can be changed by everyone",
        problem: "Everyone can change the files in a shared folder",
        why: "Ransomware encrypts every shared folder that its victim may change. A folder that everyone may change is lost with the first infected computer.",
        steps: "",
        careful: "Find out who really needs to write there, and give that group the right before you take it from everyone.",
        reference: "https://learn.microsoft.com/en-us/powershell/module/smbshare/grant-smbshareaccess",
        run: |facts, _| {
            let shares = facts.shares()?;
            if shares.is_empty() {
                return pass("Nothing is shared.").ok();
            }
            facts.permissions()?;
            let (mut found, mut fixes, mut unknown) = (vec![], vec![], vec![]);
            for share in shares {
                let on_share = sddl::writers(share.sddl.as_deref().unwrap_or_default(), Kind::File);
                let on_share: Vec<_> =
                    on_share.into_iter().filter(|w| sddl::is_everyone(w)).collect();
                if on_share.is_empty() {
                    continue;
                }
                // Both the share and the folder itself must allow it.
                let path = share.path.as_deref().unwrap_or_default();
                let folder = match facts.guard(path)? {
                    Guard::Known(folder) => folder,
                    Guard::Missing => continue,
                    Guard::Unknown => {
                        unknown.push(share.name.clone());
                        continue;
                    }
                };
                if !sddl::writers(folder, Kind::Folder).iter().any(|w| sddl::is_everyone(w)) {
                    continue;
                }
                found.push(format!(
                    "{} ({path}) can be changed by: {}.",
                    share.name,
                    on_share.join(", ")
                ));
                fixes.extend(on_share.iter().filter_map(|who| sddl::sid(who)).map(|sid| {
                    let grant = |right| format!(
                        "Grant-SmbShareAccess -Name {} -AccountName (([Security.Principal.SecurityIdentifier]'{sid}').Translate([Security.Principal.NTAccount]).Value) -AccessRight {right} -Force",
                        quoted(&share.name)
                    );
                    command(grant("Read"), grant("Full"))
                }));
            }
            if !unknown.is_empty() && found.is_empty() {
                return Err(NotRead(format!(
                    "the permissions of these folders could not be read: {}",
                    unknown.join(", ")
                )));
            }
            if found.is_empty() {
                return pass(format!(
                    "{} shared, none of them open to everyone for changes.",
                    count(shares.len(), "folder is", "folders are")
                ))
                .ok();
            }
            let verdict = fail(some(found, 10));
            match all(fixes) {
                Some(fix) => verdict.fix(fix).ok(),
                None => verdict.ok(),
            }
        },
    },
    Check {
        id: "EXP-09",
        area: Area::Exposure,
        severity: Severity::Medium,
        title: "Programs that others can reach are signed by their maker",
        problem: "Do you know these programs without a signature that others can reach?",
        why: "A signature shows who made a program and that nobody changed it. In-house programs often have none. Malware that waits for orders doesn't either.",
        steps: "Ask who installed each one. If nobody knows a program, close its port first, and have the file checked before you delete it.",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature",
        run: |facts, _| {
            facts.programs()?;
            let open = open_ports(facts)?;
            let unsigned = open
                .iter()
                .filter(|o| matches!(o.reach, Reach::Everyone | Reach::Some(_)))
                .filter_map(|o| {
                    let path = o.port.program.as_deref()?;
                    let program = facts.program(path)?;
                    let state = program.signature.as_deref().filter(|s| *s != "Valid")?;
                    Some(format!(
                        "{path} on port {}/{} ({state}), open to {}",
                        o.port.port,
                        o.port.protocol,
                        who(&o.reach)
                    ))
                });
            let unsigned = some(unsigned, 15);
            if unsigned.is_empty() { pass("All of them are.").ok() } else { look(unsigned).ok() }
        },
    },
    Check {
        id: "EXP-10",
        area: Area::Exposure,
        severity: Severity::High,
        title: "This computer isn't directly on the internet",
        problem: "Does this computer need a public address?",
        why: "With a public address, every open port is tried by strangers within minutes, all day long.",
        steps: "A VPN, a load balancer or a bastion host can usually stand in front of it. If it must stay, check that every open port is meant for the whole internet.",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/azure/security/fundamentals/network-best-practices",
        run: |facts, _| {
            let addresses = facts.adapters()?.iter().flat_map(|a| &a.addresses);
            let public: Vec<_> = addresses.filter(|a| is_public(a)).cloned().collect();
            if public.is_empty() {
                let note =
                    platform::host(facts).filter(|h| ["Azure", "AWS", "Google Cloud"].contains(h));
                let note = note.map_or(String::new(), |host| format!(" {host} can still connect a public address from outside: look at its settings."));
                return pass(format!("It has only private addresses.{note}")).ok();
            }
            let everyone = open_ports(facts)?.iter().filter(|o| o.reach == Reach::Everyone).count();
            look([
                format!("Public address: {}.", public.join(", ")),
                format!("{} open to everyone.", count(everyone, "port is", "ports are")),
            ])
            .ok()
        },
    },
    Check {
        id: "EXP-11",
        area: Area::Exposure,
        severity: Severity::Low,
        title: "Remote management can't be reached from everywhere",
        problem: "Remote management can be reached from everywhere",
        why: "WinRM lets administrators run commands from afar. With a stolen password, so can others. Only management computers need to reach it.",
        steps: "",
        careful: "If you manage this computer from another network, put its address in place of LocalSubnet.",
        reference: "https://learn.microsoft.com/en-us/windows/win32/winrm/installation-and-configuration-for-windows-remote-management",
        run: |facts, _| {
            limited(
                facts,
                &[("tcp", 5985, "WinRM"), ("tcp", 5986, "WinRM over HTTPS")],
                "It is off, or only some addresses can reach it.",
            )
        },
    },
];

/// Whether someone can sign in with Remote Desktop. A policy beats the setting.
pub(super) fn remote_desktop_is_on(facts: &Facts) -> Result<bool, NotRead> {
    let denied = facts.number("rdp_denied_policy")?.or(facts.number("rdp_denied")?);
    Ok(denied == Some(0))
}

type Known = (&'static str, u16, &'static str);

/// The well-known ports among `wanted` that others can reach.
fn reachable<'a>(
    facts: &'a Facts,
    wanted: &[Known],
) -> Result<Vec<(&'static str, Open<'a>)>, NotRead> {
    let open = open_ports(facts)?
        .into_iter()
        .filter(|o| matches!(o.reach, Reach::Everyone | Reach::Some(_)));
    let named = open.filter_map(|open| {
        let (_, _, name) = wanted.iter().find(|(protocol, port, _)| {
            (open.port.protocol.as_str(), open.port.port) == (*protocol, *port)
        })?;
        Some((*name, open))
    });
    Ok(named.collect())
}

/// Fails if everyone can reach one of these ports. The fix lets in only the
/// network that this computer is in.
fn limited(facts: &Facts, wanted: &[Known], fine: &str) -> super::Outcome {
    let open: Vec<_> =
        reachable(facts, wanted)?.into_iter().filter(|(_, o)| o.reach == Reach::Everyone).collect();
    if open.is_empty() {
        return pass(fine).ok();
    }
    let program =
        |open: &Open| open.port.process.clone().unwrap_or_else(|| "an unknown program".into());
    let found = open.iter().map(|(name, o)| {
        format!(
            "{name} on port {}/{} ({}) is open to everyone.",
            o.port.port,
            o.port.protocol,
            program(o)
        )
    });
    let mut rules: Vec<&FirewallRule> = open
        .iter()
        .flat_map(|(_, o)| o.rules.iter().copied())
        .filter(|r| from_anywhere(r))
        .collect();
    rules.dedup_by_key(|rule| rule.id.as_deref());
    let public = facts.adapters.iter().flatten().flat_map(|a| &a.addresses).any(|a| is_public(a));
    let mut verdict = fail(found);
    if public {
        verdict
            .found
            .push("This computer has a public address, so that means the whole internet.".into());
        verdict = verdict.severity(Severity::High);
    }
    let fix = all(rules.iter().filter_map(|rule| {
        let id = local(&[rule]).next()?;
        let limit = |from: &str| format!("Set-NetFirewallRule -Name {id} -RemoteAddress {from}");
        Some(command(limit("LocalSubnet"), limit("Any")))
    }));
    match fix {
        Some(fix) => verdict.fix(fix).ok(),
        None => verdict.ok(),
    }
}

/// The names, in quotes, of those rules that can be changed on this computer.
fn local<'a>(rules: &'a [&'a FirewallRule]) -> impl Iterator<Item = String> + 'a {
    let here =
        |rule: &&&FirewallRule| rule.source.as_deref().is_none_or(|source| source == "Local");
    rules.iter().filter(here).filter_map(|rule| rule.id.as_deref().map(quoted))
}

fn describe(rule: &FirewallRule) -> String {
    let policy = match rule.source.as_deref() {
        Some("Local") | None => "",
        Some(_) => " It comes from group policy, so it has to be changed there.",
    };
    format!("\"{}\" ({}).{policy}", readable(&rule.name), rule.profiles)
}

/// Who can reach a port, in words.
pub(crate) fn who(reach: &Reach) -> String {
    match reach {
        Reach::Nobody => "programs on this computer only".into(),
        Reach::Blocked => "nobody, because the firewall blocks it".into(),
        Reach::Everyone => "everyone".into(),
        Reach::Some(from) => {
            let names =
                from.iter().map(|f| if f == "LocalSubnet" { "the local network" } else { f });
            names.collect::<Vec<_>>().join(", ")
        }
    }
}
