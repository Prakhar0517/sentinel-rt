//! Who can sign in, and what they may do.

use std::collections::BTreeMap;

use super::{
    Area, Check, NotRead, Severity, ago, all, command, count, days, exposure::remote_desktop_is_on,
    fail, look, not_needed, pass, quoted, set, some,
};
use crate::{Facts, User};

const PASSWORDS: &str = "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/password-policy";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const REMOTE_DESKTOP_USERS: &str = "S-1-5-32-555";

pub const CHECKS: &[Check] = &[
    Check {
        id: "ACC-01",
        area: Area::Access,
        severity: Severity::High,
        title: "Only the right people are administrators",
        problem: "Ordinary users are administrators",
        why: "An administrator can read, change and delete everything here, and switch off every protection. The fewer there are, the fewer passwords are worth stealing.",
        steps: "Take out whoever doesn't need it: Remove-LocalGroupMember -SID S-1-5-32-544 -Member NAME",
        careful: "Keep at least one way in that you have tried, before you remove anyone.",
        reference: "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models",
        run: |facts, _| {
            let members = members(facts, ADMINISTRATORS)?;
            let broad: Vec<_> = members
                .iter()
                .filter(|m| is_broad(m.sid.as_deref(), &m.name))
                .map(|m| m.name.as_str())
                .collect();
            if !broad.is_empty() {
                return fail([format!(
                    "Whole groups of ordinary users are administrators: {}.",
                    broad.join(", ")
                )])
                .ok();
            }
            let names = members.iter().map(|m| m.name.as_str());
            look([format!(
                "{}: {}.",
                count(members.len(), "administrator", "administrators"),
                some(names, 12).join(", ")
            )])
            .titled("Do you know every administrator?")
            .ok()
        },
    },
    Check {
        id: "ACC-02",
        area: Area::Access,
        severity: Severity::Medium,
        title: "Every account needs a password",
        problem: "An account may have an empty password",
        why: "An account without a password is an open door for everyone who can reach the keyboard, and often for the network too.",
        steps: "",
        careful: "The account can't sign in until it has a password. Set one first.",
        reference: PASSWORDS,
        run: |facts, _| {
            let open: Vec<_> =
                facts.users()?.iter().filter(|u| u.enabled && !u.password_required).collect();
            let fixes = open.iter().map(|user| {
                let switch = |to| format!("net user {} /passwordreq:{to}", quoted(&user.name));
                command(switch("yes"), switch("no"))
            });
            match all(fixes) {
                None => pass("Every account that is turned on needs one.").ok(),
                Some(fix) => {
                    fail(open.iter().map(|u| format!("{} may have an empty password.", u.name)))
                        .fix(fix)
                        .ok()
                }
            }
        },
    },
    Check {
        id: "ACC-03",
        area: Area::Access,
        severity: Severity::High,
        title: "An empty password works only at the keyboard",
        problem: "An empty password works over the network",
        why: "If an account without a password ever exists, this limit keeps the network out.",
        steps: "",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/accounts-limit-local-account-use-of-blank-passwords-to-console-logon-only",
        run: |facts, _| {
            if facts.number("blank_password_limit")? != Some(0) {
                return pass("The limit is in place.").ok();
            }
            fail(["The limit is switched off."]).fix(set(facts, "blank_password_limit", 1)?).ok()
        },
    },
    Check {
        id: "ACC-04",
        area: Area::Access,
        severity: Severity::Medium,
        title: "The guest account is off",
        problem: "The guest account is on",
        why: "It lets anyone in without a name or a password.",
        steps: "",
        careful: "",
        reference: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/accounts-guest-account-status",
        run: |facts, _| {
            let guest = facts.users()?.iter().find(|u| u.sid.ends_with("-501"));
            match guest.filter(|g| g.enabled) {
                None => pass("It is off.").ok(),
                Some(guest) => fail(["It is on."]).fix(switch_off(guest)).ok(),
            }
        },
    },
    Check {
        id: "ACC-05",
        area: Area::Access,
        severity: Severity::Medium,
        title: "No forgotten account can still sign in",
        problem: "A forgotten account can still sign in",
        why: "Nobody notices when the account of a former colleague or an old project is misused.",
        steps: "",
        careful: "A service or a scheduled task may use the account. Turn it off for two weeks before you delete it.",
        reference: "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/implementing-least-privilege-administrative-models",
        run: |facts, now| {
            let long_ago = now - days(90);
            let unused = |user: &&User| {
                // An account that never signed in counts from when its password was set.
                user.enabled
                    && user
                        .last_logon_at
                        .or(user.password_set_at)
                        .is_some_and(|last| last < long_ago)
            };
            let forgotten: Vec<_> = facts.users()?.iter().filter(unused).collect();
            match all(forgotten.iter().map(|user| switch_off(user))) {
                None => pass("Every account that is turned on was used in the last 90 days.").ok(),
                Some(fix) => fail(forgotten.iter().map(|u| match u.last_logon_at {
                    Some(last) => format!("{} last signed in {}.", u.name, ago(last, now)),
                    None => format!("{} never signed in.", u.name),
                }))
                .fix(fix)
                .ok(),
            }
        },
    },
    Check {
        id: "ACC-06",
        area: Area::Access,
        severity: Severity::Low,
        title: "No local password is older than a year",
        problem: "A local password is older than a year",
        why: "The older a password is, the more people and old notes know it. This matters most for accounts that several people share.",
        steps: "Change it, or leave it to Windows LAPS, which gives the local administrator a new password every 30 days.",
        careful: "A service or a scheduled task may use the password too.",
        reference: PASSWORDS,
        run: |facts, now| {
            let year_ago = now - days(365);
            let old = facts.users()?.iter().filter(|u| u.enabled).filter_map(|u| {
                let set = u.password_set_at.filter(|set| *set < year_ago)?;
                Some(format!("The password of {} was set {}.", u.name, ago(set, now)))
            });
            let old = some(old, 10);
            if old.is_empty() { pass("None is.").ok() } else { fail(old).ok() }
        },
    },
    Check {
        id: "ACC-07",
        area: Area::Access,
        severity: Severity::Medium,
        title: "Passwords must be long",
        problem: "Short passwords are allowed",
        why: "Every extra character makes guessing many times harder. Microsoft's security baseline asks for 14. This rule is for accounts of this computer. In a domain, the domain has its own.",
        steps: "",
        careful: "It applies when a password is next changed. Nobody is locked out.",
        reference: PASSWORDS,
        run: |facts, _| {
            if facts.is_domain_controller()? {
                return not_needed("A domain controller has no accounts of its own.").ok();
            }
            let length = policy(facts, "MinimumPasswordLength")?;
            let complex = policy(facts, "PasswordComplexity")?;
            let mut found = vec![format!("At least {length} characters.")];
            if complex == 0 {
                found.push("Simple passwords such as \"aaaaaaaa\" are allowed.".into());
            }
            if length >= 14 && complex != 0 {
                return pass(found.join(" ")).ok();
            }
            let severity = if length < 8 { Severity::Medium } else { Severity::Low };
            let minimum = |n| format!("net accounts /minpwlen:{n}");
            let verdict = fail(found).severity(severity);
            if length < 14 {
                verdict.fix(command(minimum(14), minimum(length))).ok()
            } else {
                verdict.ok()
            }
        },
    },
    Check {
        id: "ACC-08",
        area: Area::Access,
        severity: Severity::Medium,
        title: "An account is locked after many wrong passwords",
        problem: "No account is ever locked, however many passwords someone tries",
        why: "Without a limit, a program can try thousands of passwords an hour, day and night.",
        steps: "",
        careful: "Someone could lock accounts on purpose. Ten tries and 15 minutes are a good balance.",
        reference: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/account-lockout-threshold",
        run: |facts, _| {
            if facts.is_domain_controller()? {
                return not_needed("A domain controller has no accounts of its own.").ok();
            }
            let tries = policy(facts, "LockoutBadCount")?;
            if (1..=10).contains(&tries) {
                return pass(format!("It is locked after {tries} wrong passwords.")).ok();
            }
            let found = if tries == 0 {
                "There is no limit.".into()
            } else {
                format!("The limit is high: {tries} tries.")
            };
            let severity = if remote_desktop_is_on(facts).unwrap_or(false) {
                Severity::High
            } else {
                Severity::Medium
            };
            fail([found])
                .severity(severity)
                .fix(command(
                    "net accounts /lockoutthreshold:10",
                    format!("net accounts /lockoutthreshold:{tries}"),
                ))
                .ok()
        },
    },
    Check {
        id: "ACC-09",
        area: Area::Access,
        severity: Severity::High,
        title: "Passwords aren't stored in a readable form",
        problem: "Passwords are stored in a readable form",
        why: "With \"reversible encryption\", whoever gets the list of accounts also gets every password.",
        steps: "Turn off \"Store passwords using reversible encryption\" in the password policy. Then have all passwords changed, because the old ones stay readable.",
        careful: "A few very old sign-in methods (CHAP, Digest) need it.",
        reference: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/store-passwords-using-reversible-encryption",
        run: |facts, _| {
            if policy(facts, "ClearTextPassword")? == 0 {
                pass("They aren't.").ok()
            } else {
                fail(["Reversible encryption is on."]).ok()
            }
        },
    },
    Check {
        id: "ACC-10",
        area: Area::Access,
        severity: Severity::Medium,
        title: "Only the right people can use Remote Desktop",
        problem: "Should all of these use Remote Desktop?",
        why: "Everyone in this group can open a session here, from anywhere that reaches this computer.",
        steps: "Take out whoever doesn't need it: Remove-LocalGroupMember -SID S-1-5-32-555 -Member NAME",
        careful: "On a session host, whole groups of users belong here.",
        reference: "https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/remotepc/remote-desktop-allow-access",
        run: |facts, _| {
            if !remote_desktop_is_on(facts)? {
                return not_needed("Remote Desktop is turned off.").ok();
            }
            let members = members(facts, REMOTE_DESKTOP_USERS)?;
            if members.is_empty() {
                return pass("Only administrators can.").ok();
            }
            let broad = members.iter().any(|m| is_broad(m.sid.as_deref(), &m.name));
            let names = some(members.iter().map(|m| m.name.as_str()), 12).join(", ");
            let note = broad.then(|| "That includes a whole group of ordinary users.".to_owned());
            look([format!("Besides administrators: {names}.")].into_iter().chain(note)).ok()
        },
    },
    Check {
        id: "ACC-11",
        area: Area::Access,
        severity: Severity::Medium,
        title: "Services don't run with the account of a person",
        problem: "Must these services run with the account of a person?",
        why: "Windows must store the password of such an account, and an administrator of this computer can read it. If it belongs to a domain administrator, the whole domain is at risk.",
        steps: "Use a group managed service account (gMSA) instead. Windows then changes its password by itself, and nobody needs to know it.",
        careful: "A service that signs in to other computers needs the same rights there for its new account.",
        reference: "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts",
        run: |facts, _| {
            let mut by_account: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            for service in facts.services()? {
                let Some(account) = service.account.as_deref().filter(|a| is_person(a)) else {
                    continue;
                };
                by_account.entry(account).or_default().push(&service.name);
            }
            if by_account.is_empty() {
                return pass("All of them use accounts that Windows manages.").ok();
            }
            look(by_account.iter().map(|(account, services)| {
                format!("{account} runs {}.", some(services.iter().copied(), 6).join(", "))
            }))
            .ok()
        },
    },
    Check {
        id: "ACC-12",
        area: Area::Access,
        severity: Severity::Medium,
        title: "The local administrator has a password of its own",
        problem: "The local administrator may have the same password everywhere",
        why: "If all computers share one local password, whoever steals it once owns them all. Windows LAPS gives each computer its own and changes it regularly.",
        steps: "Set up Windows LAPS, which is a part of Windows: by group policy (Computer Configuration, Administrative Templates, System, LAPS) for Active Directory, or with Intune for Entra ID.",
        careful: "LAPS saves the password in Active Directory or Entra ID. Check who may read it there.",
        reference: "https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview",
        run: |facts, _| {
            let machine = facts.machine()?;
            if !machine.in_domain && !machine.in_entra {
                return not_needed("LAPS needs a domain or Entra ID.").ok();
            }
            if facts.is_domain_controller()? {
                return not_needed("A domain controller has no local administrator.").ok();
            }
            for setting in ["laps_intune", "laps_policy", "laps_local"] {
                match facts.number(setting)? {
                    Some(1) => return pass("LAPS saves it in Entra ID.").ok(),
                    Some(2) => return pass("LAPS saves it in Active Directory.").ok(),
                    _ => {}
                }
            }
            if facts.number("laps_old")? == Some(1) {
                return pass(
                    "The older LAPS looks after it. Plan to move to the one built into Windows.",
                )
                .ok();
            }
            fail(["LAPS isn't set up."]).ok()
        },
    },
    Check {
        id: "ACC-13",
        area: Area::Access,
        severity: Severity::High,
        title: "No ordinary group has the rights of Windows itself",
        problem: "An ordinary group has rights of Windows itself",
        why: "A few rights are as good as being administrator: reading the memory of other programs, loading drivers, acting as Windows or taking over any file.",
        steps: "Open secpol.msc, Local Policies, User Rights Assignment, and take the group out. If the right comes from group policy, change it there.",
        careful: "A database or backup program may have asked for one of these. Give it to that one account, not to a group.",
        reference: "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/user-rights-assignment",
        run: |facts, _| {
            let rights = facts.security_policy()?;
            let found = [
                ("SeDebugPrivilege", "read the memory of every program"),
                ("SeTcbPrivilege", "act as a part of Windows"),
                ("SeLoadDriverPrivilege", "load drivers"),
                ("SeTakeOwnershipPrivilege", "take over any file"),
                ("SeBackupPrivilege", "read every file, whatever its permissions"),
                ("SeRestorePrivilege", "replace every file, whatever its permissions"),
                ("SeCreateTokenPrivilege", "give themselves any identity"),
                ("SeImpersonatePrivilege", "act as anyone who connects to them"),
            ]
            .into_iter()
            .filter_map(|(right, meaning)| {
                let who =
                    rights.get(right)?.split(',').map(|who| who.trim().trim_start_matches('*'));
                let broad: Vec<_> = who.filter_map(broad_group).collect();
                (!broad.is_empty()).then(|| format!("{} may {meaning}.", broad.join(" and ")))
            });
            let found: Vec<_> = found.collect();
            if found.is_empty() { pass("None has.").ok() } else { fail(found).ok() }
        },
    },
];

fn members<'a>(facts: &'a Facts, sid: &str) -> Result<&'a [crate::Member], NotRead> {
    let group = facts.groups()?.iter().find(|g| g.sid == sid);
    group.map(|g| &g.members[..]).ok_or_else(|| NotRead("this group could not be read".into()))
}

/// A number from the security policy, such as the length of passwords.
fn policy(facts: &Facts, name: &str) -> Result<i64, NotRead> {
    let value = facts.security_policy()?.get(name).and_then(|v| v.parse().ok());
    value.ok_or_else(|| NotRead(format!("Windows didn't say what {name} is")))
}

fn switch_off(user: &User) -> super::Fix {
    let name = quoted(&user.name);
    command(format!("Disable-LocalUser -Name {name}"), format!("Enable-LocalUser -Name {name}"))
}

/// The name of a group that holds every ordinary user.
fn broad_group(sid: &str) -> Option<&'static str> {
    Some(match sid {
        "S-1-1-0" => "Everyone",
        "S-1-5-11" => "All signed-in users",
        "S-1-5-32-545" => "Users",
        "S-1-5-32-546" => "Guests",
        "S-1-5-4" => "Everyone at the keyboard",
        "S-1-5-7" => "Visitors without a name",
        _ if sid.starts_with("S-1-5-21-") && sid.ends_with("-513") => "All users of the domain",
        _ if sid.starts_with("S-1-5-21-") && sid.ends_with("-515") => "All computers of the domain",
        _ => return None,
    })
}

fn is_broad(sid: Option<&str>, name: &str) -> bool {
    let by_name = ["everyone", "authenticated users", "users", "domain users", "guests"];
    let name = name.rsplit('\\').next().unwrap_or(name).to_ascii_lowercase();
    sid.map_or_else(|| by_name.contains(&name.as_str()), |sid| broad_group(sid).is_some())
}

/// Whether an account isn't one that Windows manages by itself.
fn is_person(account: &str) -> bool {
    let account = account.to_ascii_lowercase();
    let windows = [
        "localsystem",
        "nt authority\\",
        "nt service\\",
        "nt-autorit",
        "autorite nt",
        "autorité nt",
        "localservice",
        "networkservice",
    ];
    // The name of a managed service account ends in a dollar sign.
    !account.is_empty()
        && !windows.iter().any(|start| account.starts_with(start))
        && !account.ends_with('$')
}
