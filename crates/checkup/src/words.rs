//! How the report for people and the one for Claude say the same things.

use std::collections::BTreeMap;

use jiff::Timestamp;

use crate::{
    Facts, Share,
    events::{
        Counted, Events, Group, Guessing, Level, Meaning, Moment, Weight, is_public, meaning,
    },
    platform,
};

/// A moment as the computer's own clock showed it.
pub fn local(facts: &Facts, moment: Timestamp) -> String {
    match &facts.events {
        Some(events) => events.local(moment),
        None => moment.strftime("%-d %b %Y, %H:%M UTC").to_string(),
    }
}

/// Only the day of a moment.
pub fn day(facts: &Facts, moment: Option<Timestamp>) -> String {
    let shown = moment.map(|moment| local(facts, moment));
    shown
        .and_then(|shown| shown.split(',').next().map(str::to_owned))
        .unwrap_or_else(|| "never".into())
}

/// `1234567` as `1,234,567`.
pub fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

pub fn gigabytes(megabytes: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let gigabytes = megabytes as f64 / 1024.0;
    if gigabytes < 10.0 { format!("{gigabytes:.1} GB") } else { format!("{gigabytes:.0} GB") }
}

/// What the computer is for, in a few words.
pub fn purpose(facts: &Facts) -> String {
    let mut uses: Vec<&str> = platform::desktops(facts);
    uses.extend(platform::roles(facts));
    if uses.is_empty() {
        uses.push(if facts.is_server().unwrap_or(false) { "a server" } else { "a PC" });
    }
    uses.truncate(3);
    uses.join(", ")
}

/// The name of a firewall rule. Windows writes those of some apps as the place
/// where the name is kept: `@{Microsoft.AAD.BrokerPlugin_1000.1.0.0_neutral…}`.
pub fn readable(name: &str) -> &str {
    let app = name.strip_prefix("@{").and_then(|rest| rest.split_once('_'));
    app.map_or(name, |(app, _)| app)
}

/// Who may do what with a shared folder.
pub fn may(share: &Share) -> String {
    let access = share.access.iter().map(|access| {
        let denied = if access.kind == "Deny" { " (denied)" } else { "" };
        format!("{}: {}{denied}", access.account, access.right)
    });
    access.collect::<Vec<_>>().join(", ")
}

/// Where the computer belongs: a domain, Entra ID, both or neither.
pub fn place(facts: &Facts) -> String {
    let Some(machine) = &facts.machine else { return "unknown".into() };
    let domain = machine.domain.as_deref().unwrap_or("unknown");
    match (machine.in_domain, machine.in_entra) {
        (true, true) => format!("the domain {domain} and Entra ID"),
        (true, false) => format!("the domain {domain}"),
        (false, true) => "Entra ID".into(),
        (false, false) => "no domain".into(),
    }
}

/// The security products that were recognized.
pub fn protected_by(facts: &Facts) -> String {
    let mut products: Vec<&str> = platform::protection(facts);
    if facts.defender.as_ref().is_some_and(|d| d.antivirus && d.real_time) {
        products.insert(0, "Microsoft Defender Antivirus");
    }
    if products.is_empty() { "nothing that was recognized".into() } else { products.join(", ") }
}

/// A program that starts by itself and isn't a part of Windows.
pub struct Starter {
    pub kind: &'static str,
    pub name: String,
    pub program: String,
    pub signed_by: String,
    pub account: String,
}

/// Those programs, and how many parts of Windows start as well. `None` if nobody knows.
pub fn starters(facts: &Facts) -> Option<(Vec<Starter>, usize)> {
    if facts.services.is_none() && facts.tasks.is_none() {
        return None;
    }
    let (mut own, mut windows) = (vec![], 0);
    let mut add = |kind, name: &str, program: &Option<String>, account: &str| {
        let (signed_by, is_windows) = signer(facts, program.as_deref());
        if is_windows {
            windows += 1;
            return;
        }
        let (name, account) = (name.to_owned(), account.to_owned());
        let program = program.clone().unwrap_or_default();
        own.push(Starter { kind, name, program, signed_by, account });
    };
    let running =
        facts.services.iter().flatten().filter(|s| {
            s.start.as_deref() == Some("Auto") || s.state.as_deref() == Some("Running")
        });
    for service in running {
        let program = if service.library.is_some() { &service.library } else { &service.program };
        let name = service.display.as_ref().unwrap_or(&service.name);
        add("Service", name, program, service.account.as_deref().unwrap_or_default());
    }
    for task in facts.tasks.iter().flatten().filter(|t| t.state.as_deref() != Some("Disabled")) {
        for action in &task.actions {
            add("Task", &task.name, &action.program, task.account.as_deref().unwrap_or_default());
        }
    }
    for autorun in facts.autoruns.iter().flatten() {
        add("At sign-in", &autorun.name, &autorun.program, "the user");
    }
    Some((own, windows))
}

/// Who signed a program, and whether it is a part of Windows.
fn signer(facts: &Facts, path: Option<&str>) -> (String, bool) {
    let Some(program) = path.and_then(|path| facts.program(path)) else {
        return ("unknown".into(), false);
    };
    if !program.exists {
        return ("the file is missing".into(), false);
    }
    match program.signature.as_deref() {
        Some("Valid") => {
            let name = program.signer.as_deref().and_then(organization);
            (name.unwrap_or_else(|| "its maker".into()), program.windows)
        }
        Some("NotSigned") => ("nobody".into(), false),
        Some("HashMismatch") => ("changed after it was signed".into(), false),
        _ => ("not valid".into(), false),
    }
}

/// `Citrix Systems, Inc.` from `CN="Citrix Systems, Inc.", O=…`.
fn organization(signer: &str) -> Option<String> {
    let from = |start: &str| {
        let rest = signer.split_once(start)?.1;
        let name = match rest.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next()?,
            None => rest.split(',').next()?,
        };
        Some(name.trim().to_owned()).filter(|name| !name.is_empty())
    };
    from("O=").or_else(|| from("CN="))
}

pub fn level(level: Level) -> &'static str {
    match level {
        Level::Critical => "critical",
        Level::Error => "error",
        Level::Warning => "warning",
        Level::AuditFailure => "refused",
        Level::AuditSuccess => "allowed",
        Level::Information => "information",
        Level::Verbose => "detail",
    }
}

/// The name of a source or a log as people would say it.
pub fn short(source: &str) -> &str {
    source.strip_prefix("Microsoft-Windows-").unwrap_or(source)
}

/// Kinds of events worth explaining, the most important and the most frequent first.
pub fn standing_out<'a>(
    facts: &Facts,
    events: &'a Events,
) -> Vec<(Weight, &'static Meaning, &'a Group)> {
    let known = events.groups.iter().filter_map(|group| {
        let (weight, meaning) = weight(facts, group)?;
        Some((weight, meaning, group))
    });
    let mut known: Vec<_> = known.collect();
    known.sort_by_key(|(weight, _, group)| (*weight, std::cmp::Reverse(group.count)));
    known
}

/// How much a kind of event matters, if it isn't routine.
pub fn weight(facts: &Facts, group: &Group) -> Option<(Weight, &'static Meaning)> {
    let known = meaning(&group.source, group.id)?;
    if group.is_daily_work() || is_of_no_domain(facts, &group.source, group.id) {
        return None;
    }
    // A recorded script is routine, unless Windows found it suspicious.
    let script = group.source == "Microsoft-Windows-PowerShell" && group.id == 4104;
    let weight =
        if script && group.level == Level::Warning { Weight::Notable } else { known.weight };
    (weight != Weight::Routine).then_some((weight, known))
}

/// Only a domain controller has groups of the whole domain. Elsewhere, Windows
/// writes this event for a group named "None" whenever a local account is made.
fn is_of_no_domain(facts: &Facts, source: &str, id: u32) -> bool {
    source == "Microsoft-Windows-Security-Auditing"
        && id == 4728
        && !facts.is_domain_controller().unwrap_or(true)
}

/// What a value of an event is called, such as "From" for an address.
fn label(source: &str, id: u32, name: &str) -> &'static str {
    let values = meaning(source, id).map(|meaning| &meaning.values);
    values.into_iter().flatten().find(|v| v.names.contains(&name)).map_or("", |v| v.label)
}

/// The values of a kind of event, each with its label:
/// `("Service", "Print Spooler (41), Windows Search (3)")`.
pub fn values(facts: &Facts, group: &Group) -> Vec<(&'static str, String)> {
    let shown = group.values.iter().filter(|values| !values.top.is_empty());
    shown
        .map(|values| {
            let label = label(&group.source, group.id, &values.name);
            (label, counted(facts, values, group.count))
        })
        .collect()
}

/// A value as a person would say it, instead of a number or a SID.
pub fn said(facts: &Facts, name: &str, value: &str) -> String {
    let way_in = match value {
        "2" => "at the keyboard",
        "3" => "over the network",
        "4" => "by a scheduled task",
        "5" => "by a service",
        "7" => "by unlocking the screen",
        "8" => "over the network, with a readable password",
        "9" => "with another account's password",
        "10" => "with Remote Desktop",
        "11" => "with a saved domain password",
        _ => "",
    };
    if name == "LogonType" && !way_in.is_empty() {
        return way_in.into();
    }
    readable(facts.name_of(value).unwrap_or(value)).to_owned()
}

fn counted(facts: &Facts, values: &Counted, total: u64) -> String {
    let say = |value: &str| said(facts, &values.name, value);
    if let [(only, n)] = &values.top[..]
        && *n == total
    {
        return say(only);
    }
    let mut all: Vec<_> =
        values.top.iter().map(|(value, n)| format!("{} ({})", say(value), thousands(*n))).collect();
    if values.others > 0 {
        all.push(format!("others ({})", thousands(values.others)));
    }
    all.join(", ")
}

/// Faults that may come every few minutes. A timeline shows only the latest of each,
/// so that they don't bury a new account or a protection that was switched off.
const FAULTS: &[&str] = &[
    "Application Error",
    "Microsoft-Windows-GroupPolicy",
    "Microsoft-Windows-Ntfs",
    "Microsoft-Windows-Resource-Exhaustion-Detector",
    "Microsoft-Windows-User Profiles Service",
    "Microsoft-Windows-WHEA-Logger",
    "Microsoft-Windows-WindowsUpdateClient",
    "NETLOGON",
    "Ntfs",
    "Tcpip",
    "disk",
];
const SHOWN_OF_A_FAULT: usize = 3;

/// Important moments for a timeline. A wrong password is told with all the
/// others from the same place, and not one by one.
pub fn timeline<'a>(facts: &Facts, events: &'a Events) -> Vec<&'a Moment> {
    let mut faults: BTreeMap<(&str, u32), usize> = BTreeMap::new();
    let shown = |m: &&'a Moment| {
        let refused = matches!(
            (m.source.as_str(), m.id),
            ("Microsoft-Windows-Security-Auditing", 4625)
                | ("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS", 140)
        );
        if refused || m.is_daily_work() || is_of_no_domain(facts, &m.source, m.id) {
            return false;
        }
        let crash = m.source == "Service Control Manager" && matches!(m.id, 7031 | 7034);
        if !crash && !FAULTS.contains(&m.source.as_str()) {
            return true;
        }
        let seen = faults.entry((&m.source, m.id)).or_default();
        *seen += 1;
        *seen <= SHOWN_OF_A_FAULT
    };
    let shown: Vec<_> = events.moments.iter().filter(shown).collect();
    // Two logs tell of a new service, and only one of them says who installed it.
    let told_twice = |m: &&&Moment| {
        m.id == 7045
            && m.source == "Service Control Manager"
            && shown.iter().any(|other| {
                other.id == 4697
                    && (other.value("ServiceName") == m.value("ServiceName")
                        || other.new_program() == m.new_program())
                    && other.at.duration_since(m.at).abs().as_secs() < 600
            })
    };
    shown.iter().filter(|m| !told_twice(m)).copied().collect()
}

/// One line of the timeline: what happened, to whom or what, and how often.
pub fn told(facts: &Facts, events: &Events, moment: &Moment) -> String {
    let title = meaning(&moment.source, moment.id).map_or("Something happened", |m| m.title);
    let named = |(name, value): &(String, String)| {
        let label = label(&moment.source, moment.id, name).to_lowercase();
        format!("{label} {}", said(facts, name, value))
    };
    let values: Vec<_> = moment.values.iter().map(named).collect();
    let values = if values.is_empty() { String::new() } else { format!(": {}", values.join(", ")) };
    let times = match moment.count {
        0 | 1 => String::new(),
        n => format!(" ({} times until {})", thousands(n), events.local(moment.until)),
    };
    format!("{title}{values}{times}")
}

/// Someone who tried many passwords: what they tried, and what worked afterwards.
pub fn tried(facts: &Facts, events: &Events, from: &Guessing) -> (String, Option<String>) {
    let names: Vec<_> =
        from.accounts.iter().map(|(name, n)| format!("{name} ({})", thousands(*n))).collect();
    let others = match from.other_accounts {
        0 => String::new(),
        1 => " and 1 other account".into(),
        n => format!(" and {n} other accounts"),
    };
    let names = match names.is_empty() {
        true => String::new(),
        false => format!(" Tried: {}{others}.", names.join(", ")),
    };
    let here = facts.machine.as_ref().is_some_and(|machine| {
        machine.name.eq_ignore_ascii_case(&from.from)
            || facts.adapters.iter().flatten().any(|a| a.addresses.contains(&from.from))
    });
    let place = match (is_public(&from.from), here) {
        (true, _) => " on the internet",
        (_, true) => ", which is this computer itself",
        _ => "",
    };
    let tries = format!(
        "{} wrong passwords from {}{place}: {}.{names}",
        thousands(from.count),
        from.from,
        events.period(from.first, from.last)
    );
    let worked = from.then_worked.as_ref().map(|worked| {
        let at = events.local(worked.at);
        format!("After that, a sign-in from there as {} worked, on {at}.", worked.account)
    });
    (tries, worked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_readable() {
        assert_eq!([0, 999, 1000, 1_234_567].map(thousands), ["0", "999", "1,000", "1,234,567"]);
        assert_eq!([9420, 122_880].map(gigabytes), ["9.2 GB", "120 GB"]);
    }

    #[test]
    fn a_rule_of_an_app_has_a_short_name() {
        let long = "@{Microsoft.AAD.BrokerPlugin_1000.19580.1000.0_neutral_neutral_cw5n1h2txyewy?ms-resource://Microsoft.AAD.BrokerPlugin/resources/PackageDisplayName}";
        assert_eq!(readable(long), "Microsoft.AAD.BrokerPlugin");
        for name in ["Remote Desktop (TCP-In)", "@{odd", "@FirewallAPI.dll,-25000", ""] {
            assert_eq!(readable(name), name);
        }
    }

    #[test]
    fn a_signature_has_a_name() {
        let name = |signer| organization(signer).unwrap_or_default();
        assert_eq!(
            name("CN=\"Citrix Systems, Inc.\", O=\"Citrix Systems, Inc.\", C=US"),
            "Citrix Systems, Inc."
        );
        assert_eq!(
            name("CN=Microsoft Windows, O=Microsoft Corporation, C=US"),
            "Microsoft Corporation"
        );
        assert_eq!(name("CN=Example Labels"), "Example Labels");
        assert_eq!(name("E=someone"), "");
    }
}
