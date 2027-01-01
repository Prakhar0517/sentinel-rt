p='/home/claude/sentinel-rt/crates/checkup/src/firewall.rs'
s=open(p).read()
s=s.replace('''    todo!("{}", facts.ports()?.len())
}
''','''    let (ports, rules, profiles) =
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
        ("%systemroot%", r"C:\\Windows"),
        ("%windir%", r"C:\\Windows"),
        ("%programfiles%", r"C:\\Program Files"),
        ("%programfiles(x86)%", r"C:\\Program Files (x86)"),
        ("%programdata%", r"C:\\ProgramData"),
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
''').replace('''    todo!("{:?}", facts.networks)
}
''','''    let all = ["Domain", "Private", "Public"];
    let Some(networks) = facts.networks.as_ref().filter(|networks| !networks.is_empty()) else {
        // Without a network that Windows knows, any of them could come into use.
        return all.into();
    };
    let used = |name: &&str| networks.iter().any(|n| n.profile.starts_with(*name));
    all.into_iter().filter(used).collect()
}
''')
open(p,'w').write(s)
