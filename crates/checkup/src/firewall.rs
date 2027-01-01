//! Which ports other computers can reach: what listens, and what the firewall lets in.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::{Facts, FirewallRule, NotRead, Port};

/// Who can connect to a port, as far as this computer decides.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "who", content = "from")]
pub enum Reach {
    /// It listens only for programs on this computer.
    Nobody,
    /// The firewall lets nobody in.
    Blocked,
    /// Only these addresses. `LocalSubnet` is the network it is connected to.
    Some(Vec<String>),
    Everyone,
}

/// A port, who can reach it and which firewall rules let them in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open<'a> {
    pub port: &'a Port,
    pub reach: Reach,
    pub rules: Vec<&'a FirewallRule>,
}

/// Every listening port with its reach. Ports of one program that differ only
/// in the address they listen on are one.
pub fn open_ports(facts: &Facts) -> Result<Vec<Open<'_>>, NotRead> {
    let (ports, rules, profiles) =
        (facts.ports()?, facts.firewall_rules()?, facts.firewall_profiles()?);
    let in_use = profiles_in_use(facts);
    // Where the firewall is off, or lets in whatever no rule mentions.
    let wide_open = profiles
        .iter()
        .filter(|profile| in_use.iter().any(|name| profile.name.eq_ignore_ascii_case(name)))
        .any(|profile| !profile.enabled || profile.inbound.eq_ignore_ascii_case("allow"));
    let rules: Vec<_> = rules
        .iter()
        .filter(|r| is_any(&r.profiles) || in_use.iter().any(|name| r.profiles.contains(name)))
        .collect();

    let mut found: Vec<Open> = vec![];
    for port in ports {
        let mut open = Open { port, reach: Reach::Nobody, rules: vec![] };
        if !is_loopback(&port.address) {
            let matching = rules.iter().copied().filter(|rule| is_for(rule, port, facts));
            let (allow, block): (Vec<_>, Vec<_>) = matching.partition(|rule| rule.allow);
            let blocked = block.iter().any(|rule| from_anywhere(rule));
            open.reach = match () {
                () if blocked => Reach::Blocked,
                () if wide_open || allow.iter().any(|rule| from_anywhere(rule)) => Reach::Everyone,
                () if allow.is_empty() => Reach::Blocked,
                () => {
                    let mut from: Vec<_> = allow.iter().flat_map(|r| r.from.clone()).collect();
                    from.sort();
                    from.dedup();
                    Reach::Some(from)
                }
            };
            open.rules = if blocked { vec![] } else { allow };
        }
        let same = |other: &&mut Open| {
            (other.port.port, other.port.pid) == (port.port, port.pid)
                && other.port.protocol == port.protocol
        };
        match found.iter_mut().find(same) {
            Some(known) if width(&known.reach) >= width(&open.reach) => {}
            Some(known) => *known = open,
            None => found.push(open),
        }
    }
    found.sort_by(|a, b| (&a.port.protocol, a.port.port).cmp(&(&b.port.protocol, b.port.port)));
    Ok(found)
}

fn width(reach: &Reach) -> u8 {
    match reach {
        Reach::Nobody => 0,
        Reach::Blocked => 1,
        Reach::Some(_) => 2,
        Reach::Everyone => 3,
    }
}

/// Whether a rule is about this port, as far as is known.
fn is_for(rule: &FirewallRule, port: &Port, facts: &Facts) -> bool {
    let protocol = rule.protocol.as_deref().unwrap_or("Any");
    let number = if port.protocol == "tcp" { "6" } else { "17" };
    if !(is_any(protocol) || protocol == number || protocol.eq_ignore_ascii_case(&port.protocol)) {
        return false;
    }
    if !(rule.ports.is_empty() || rule.ports.iter().any(|ports| covers(ports, port.port))) {
        return false;
    }
    if rule.package.as_deref().is_some_and(|package| !is_any(package)) {
        return false;
    }
    let program = rule.program.as_deref().filter(|program| !is_any(program));
    if let Some(program) = program {
        let fits = match &port.program {
            _ if program.eq_ignore_ascii_case("system") => port.pid == 4,
            Some(path) => full(program).eq_ignore_ascii_case(path),
            None => port.pid != 4,
        };
        if !fits {
            return false;
        }
    }
    let service = rule.service.as_deref().filter(|service| !is_any(service));
    service.is_none_or(|name| {
        let Some(services) = &facts.services else { return true };
        services.iter().any(|s| s.name.eq_ignore_ascii_case(name) && s.pid == port.pid)
    })
}

/// Whether `80`, `5000-5100` or a word such as `RPC` includes a port.
fn covers(ports: &str, port: u16) -> bool {
    let ports = ports.trim();
    if let Some((from, to)) = ports.split_once('-') {
        let number = |text: &str| text.trim().parse::<u16>();
        return matches!((number(from), number(to)), (Ok(a), Ok(b)) if (a..=b).contains(&port));
    }
    match ports.to_ascii_lowercase().as_str() {
        text if is_any(text) => true,
        // The ports that Windows hands out for remote procedure calls.
        "rpc" => port >= 49152,
        "rpcepmap" => port == 135,
        "iphttpsin" => port == 443,
        number => number.parse() == Ok(port),
    }
}

/// A path in which the usual variables are filled in.
fn full(path: &str) -> String {
    for (variable, value) in [
        ("%systemroot%", r"C:\Windows"),
        ("%windir%", r"C:\Windows"),
        ("%programfiles%", r"C:\Program Files"),
        ("%programfiles(x86)%", r"C:\Program Files (x86)"),
        ("%programdata%", r"C:\ProgramData"),
        ("%systemdrive%", "C:"),
    ] {
        if let Some(start) = path.get(..variable.len())
            && start.eq_ignore_ascii_case(variable)
        {
            return format!("{value}{}", &path[variable.len()..]);
        }
    }
    path.to_owned()
}

/// The firewall profiles that are in use now.
pub fn profiles_in_use(facts: &Facts) -> Vec<&'static str> {
    let all = ["Domain", "Private", "Public"];
    let Some(networks) = facts.networks.as_ref().filter(|networks| !networks.is_empty()) else {
        // Without a network that Windows knows, any of them could come into use.
        return all.into();
    };
    let used = |name: &&str| networks.iter().any(|n| n.profile.starts_with(*name));
    all.into_iter().filter(used).collect()
}

/// Whether a rule lets in any address on the network.
pub fn from_anywhere(rule: &FirewallRule) -> bool {
    rule.from.is_empty() || rule.from.iter().any(|from| is_any(from))
}

fn is_any(text: &str) -> bool {
    matches!(text.trim(), "" | "*") || text.eq_ignore_ascii_case("any")
}

fn is_loopback(address: &str) -> bool {
    let address = address.split('%').next().unwrap_or(address);
    address.parse::<IpAddr>().is_ok_and(|a| a.to_canonical().is_loopback())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{FirewallProfile, Network, Service};

    fn port(protocol: &str, address: &str, port: u16, pid: u32, program: Option<&str>) -> Port {
        Port {
            protocol: protocol.into(),
            address: address.into(),
            port,
            pid,
            process: program.map(|p| p.rsplit('\\').next().unwrap().into()),
            program: program.map(Into::into),
        }
    }

    fn rule(protocol: &str, ports: &str, from: &str) -> FirewallRule {
        FirewallRule {
            id: Some("rule".into()),
            name: format!("{protocol} {ports} from {from}"),
            allow: true,
            profiles: "Any".into(),
            source: Some("Local".into()),
            protocol: Some(protocol.into()),
            ports: ports.split(',').map(Into::into).collect(),
            from: from.split(',').map(Into::into).collect(),
            program: Some("Any".into()),
            package: None,
            service: Some("Any".into()),
        }
    }

    fn profile(name: &str) -> FirewallProfile {
        FirewallProfile {
            name: name.into(),
            enabled: true,
            inbound: "Block".into(),
            outbound: "Allow".into(),
            log_blocked: false,
        }
    }

    fn computer(ports: Vec<Port>, rules: Vec<FirewallRule>) -> Facts {
        Facts {
            ports: Some(ports),
            firewall_rules: Some(rules),
            firewall_profiles: Some(["Domain", "Private", "Public"].map(profile).into()),
            networks: Some(vec![Network { name: None, profile: "Public".into() }]),
            services: Some(vec![]),
            ..Facts::default()
        }
    }

    fn reach(facts: &Facts) -> Reach {
        let open = open_ports(facts).unwrap();
        let [one] = &open[..] else { unreachable!("{open:?}") };
        one.reach.clone()
    }

    const WEB: &str = r"C:\Web\server.exe";

    fn web() -> Port {
        port("tcp", "0.0.0.0", 8080, 7, Some(WEB))
    }

    #[test]
    fn a_rule_opens_its_ports_to_its_addresses() {
        let to = |rule| reach(&computer(vec![web()], vec![rule]));
        assert_eq!(to(rule("TCP", "8080", "Any")), Reach::Everyone);
        assert_eq!(to(rule("TCP", "80,8000-8100", "Any")), Reach::Everyone);
        assert_eq!(to(rule("Any", "Any", "Any")), Reach::Everyone);
        assert_eq!(to(rule("6", "8080", "Any")), Reach::Everyone, "a protocol by its number");
        assert_eq!(
            to(rule("TCP", "8080", "10.0.0.0/8,LocalSubnet")),
            Reach::Some(vec!["10.0.0.0/8".into(), "LocalSubnet".into()])
        );
        assert_eq!(to(rule("TCP", "8081", "Any")), Reach::Blocked);
        assert_eq!(to(rule("UDP", "8080", "Any")), Reach::Blocked);
    }

    #[test]
    fn loopback_ports_are_for_this_computer_only() {
        for address in ["127.0.0.1", "::1", "127.0.0.53"] {
            let local = port("tcp", address, 8080, 7, Some(WEB));
            assert_eq!(
                reach(&computer(vec![local], vec![rule("Any", "Any", "Any")])),
                Reach::Nobody
            );
        }
    }

    #[test]
    fn a_rule_for_one_program_opens_nothing_else() {
        let to = |program: &str| {
            let rule = FirewallRule { program: Some(program.into()), ..rule("TCP", "Any", "Any") };
            reach(&computer(vec![web()], vec![rule]))
        };
        assert_eq!(to(r"c:\web\SERVER.exe"), Reach::Everyone, "Windows ignores case in paths");
        assert_eq!(to(r"C:\Web\other.exe"), Reach::Blocked);
        assert_eq!(to("System"), Reach::Blocked);
    }

    #[test]
    fn paths_in_rules_can_hold_variables() {
        let program = Some(r"C:\Windows\System32\svchost.exe");
        let rule = FirewallRule {
            program: Some(r"%SystemRoot%\system32\svchost.exe".into()),
            ..rule("TCP", "3389", "Any")
        };
        assert_eq!(
            reach(&computer(vec![port("tcp", "::", 3389, 9, program)], vec![rule])),
            Reach::Everyone
        );
    }

    /// Without administrator rights, Windows doesn't say which program it is.
    #[test]
    fn an_unknown_program_may_be_the_one_in_the_rule() {
        let rule = FirewallRule { program: Some(WEB.into()), ..rule("TCP", "8080", "Any") };
        assert_eq!(
            reach(&computer(vec![port("tcp", "::", 8080, 9, None)], vec![rule])),
            Reach::Everyone
        );
    }

    #[test]
    fn windows_itself_is_called_system() {
        let rule = FirewallRule { program: Some("System".into()), ..rule("TCP", "445", "Any") };
        assert_eq!(
            reach(&computer(vec![port("tcp", "::", 445, 4, None)], vec![rule])),
            Reach::Everyone
        );
    }

    #[test]
    fn a_rule_for_a_service_counts_only_for_its_process() {
        let service = |pid| Service {
            name: "TermService".into(),
            display: None,
            state: None,
            start: None,
            account: None,
            pid,
            command: None,
            program: None,
            library: None,
        };
        let rule =
            FirewallRule { service: Some("termservice".into()), ..rule("TCP", "3389", "Any") };
        let to = |pid| {
            let mut facts = computer(vec![port("tcp", "::", 3389, 9, None)], vec![rule.clone()]);
            facts.services = Some(vec![service(pid)]);
            reach(&facts)
        };
        assert_eq!(to(9), Reach::Everyone);
        assert_eq!(to(10), Reach::Blocked);
    }

    #[test]
    fn a_blocking_rule_wins() {
        let block = FirewallRule { allow: false, ..rule("TCP", "8080", "Any") };
        assert_eq!(
            reach(&computer(vec![web()], vec![rule("TCP", "8080", "Any"), block])),
            Reach::Blocked
        );
    }

    #[test]
    fn rules_count_only_in_their_profiles() {
        let to = |profiles: &str| {
            let rule = FirewallRule { profiles: profiles.into(), ..rule("TCP", "8080", "Any") };
            reach(&computer(vec![web()], vec![rule]))
        };
        assert_eq!(to("Domain, Public"), Reach::Everyone);
        assert_eq!(to("Domain, Private"), Reach::Blocked);
    }

    #[test]
    fn a_firewall_that_is_off_or_open_lets_everyone_in() {
        let mut facts = computer(vec![web()], vec![]);
        facts.firewall_profiles.as_mut().unwrap()[2].enabled = false;
        assert_eq!(reach(&facts), Reach::Everyone);
        let mut facts = computer(vec![web()], vec![]);
        facts.firewall_profiles.as_mut().unwrap()[2].inbound = "Allow".into();
        assert_eq!(reach(&facts), Reach::Everyone);
        // The same in a profile that no network uses changes nothing now.
        let mut facts = computer(vec![web()], vec![]);
        facts.firewall_profiles.as_mut().unwrap()[0].enabled = false;
        assert_eq!(reach(&facts), Reach::Blocked);
    }

    /// Rules of apps from the Store are for the app, not for every program.
    #[test]
    fn a_rule_for_an_app_opens_nothing_for_other_programs() {
        let rule =
            FirewallRule { package: Some("S-1-15-2-1-2-3".into()), ..rule("Any", "Any", "Any") };
        assert_eq!(reach(&computer(vec![web()], vec![rule])), Reach::Blocked);
    }

    #[test]
    fn the_same_port_on_two_addresses_is_one() {
        let facts = computer(
            vec![
                web(),
                port("tcp", "::", 8080, 7, Some(WEB)),
                port("tcp", "127.0.0.1", 8080, 7, Some(WEB)),
            ],
            vec![rule("TCP", "8080", "Any")],
        );
        assert_eq!(reach(&facts), Reach::Everyone, "the widest reach counts");
    }

    #[test]
    fn nothing_is_guessed_when_the_rules_are_unknown() {
        let mut facts = computer(vec![web()], vec![]);
        facts.firewall_rules = None;
        assert!(open_ports(&facts).is_err());
    }
}
