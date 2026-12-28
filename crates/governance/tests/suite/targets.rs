use sentinel_governance::Target;

use crate::rig::target;

fn covers(allowed: &str, requested: &str) -> bool {
    target(allowed).covers(&target(requested))
}

#[test]
fn cidr_membership() {
    for (allowed, requested, want) in [
        ("10.20.0.0/24", "10.20.0.0", true),
        ("10.20.0.0/24", "10.20.0.255", true),
        ("10.20.0.0/24", "10.20.1.0", false),
        ("10.20.0.0/24", "10.19.255.255", false),
        ("2001:db8:1::/48", "2001:db8:1::5", true),
        ("2001:db8:1::/48", "2001:db8:2::5", false),
        // A requested subnet must sit wholly inside the allowed one.
        ("10.20.0.0/24", "10.20.0.128/25", true),
        ("10.20.0.0/24", "10.20.0.0/24", true),
        ("10.20.0.0/24", "10.20.0.0/23", false),
        ("10.20.0.5", "10.20.0.0/24", false),
        ("10.20.0.5", "10.20.0.5", true),
        ("10.20.0.5", "10.20.0.6", false),
    ] {
        assert_eq!(covers(allowed, requested), want, "{allowed} covers {requested}");
    }
}

#[test]
fn hosts_match_exactly_and_never_by_suffix() {
    assert!(covers("app.example.com", "APP.Example.com."));
    assert!(!covers("example.com", "app.example.com"));
    assert!(!covers("app.example.com", "example.com"));
    assert!(!covers("app.example.com", "app.example.com.evil.test"));
    assert!(!covers("app.example.com", "203.0.113.10"));
}

#[test]
fn ipv4_mapped_ipv6_is_the_same_target_as_its_ipv4_address() {
    assert_eq!(target("::ffff:10.20.0.7"), target("10.20.0.7"));
    assert!(covers("10.20.0.0/24", "::ffff:10.20.0.7"));
    assert!(!covers("10.20.0.0/24", "::ffff:10.20.1.7"));
}

#[test]
fn single_address_cidr_is_that_address() {
    assert_eq!(target("10.20.0.7/32"), target("10.20.0.7"));
}

/// Each of these is read as an IP address, a wildcard, or a different host by
/// some tool downstream, so none may be accepted as a plain host name.
#[test]
fn ambiguous_or_unsafe_targets_are_rejected() {
    let too_long = format!("{}.com", "a".repeat(64));
    for bad in [
        "",
        " ",
        "*",
        "*.example.com",
        "http://app.example.com",
        "app.example.com/path",
        "app.example.com:443",
        "user@app.example.com",
        "app.example.com 10.0.0.1",
        "-oN/tmp/x",
        "app..example.com",
        "app-.example.com",
        "app.example.com..",
        "2130706433",      // decimal 127.0.0.1
        "0x7f000001",      // hex 127.0.0.1
        "0177.0.0.1",      // octal 127.0.0.1
        "10.1",            // short-form 10.0.0.1
        "example.0x7f",    // numeric last label
        "аpp.example.com", // Cyrillic а
        "0.0.0.0",
        "::",
        "255.255.255.255",
        "224.0.0.1",
        "ff02::1",
        "10.20.0.5/24", // host bits set: which one was meant?
        "0.0.0.0/0",
        "10.0.0.0/8",
        "::/0",
        "2001:db8::/32",
        "224.0.0.0/24",
        "10.20.0.0/33",
        too_long.as_str(),
    ] {
        assert!(bad.parse::<Target>().is_err(), "{bad:?} was accepted");
    }
}

#[test]
fn widest_accepted_networks() {
    assert!(covers("10.20.0.0/16", "10.20.255.1"));
    assert!("10.20.0.0/15".parse::<Target>().is_err());
    assert!("2001:db8::/47".parse::<Target>().is_err());
}

#[test]
fn deserialising_applies_the_same_rules() {
    assert!(serde_json::from_str::<Target>(r#""*.example.com""#).is_err());
    let host: Target = serde_json::from_str(r#""App.Example.com""#).unwrap();
    assert_eq!(serde_json::to_string(&host).unwrap(), r#""app.example.com""#);
}

/// Used to warn a person before they sign for an address on the internet.
#[test]
fn only_addresses_in_private_ranges_are_private() {
    for (address, want) in [
        ("127.0.0.1", true),
        ("::1", true),
        ("10.1.2.3", true),
        ("172.16.0.1", true),
        ("172.31.255.255", true),
        ("172.32.0.1", false),
        ("192.168.1.0/24", true),
        ("192.169.1.0/24", false),
        ("169.254.10.10", true),
        ("fd12:3456:789a::/48", true),
        ("fe80::1", true),
        ("100.64.0.1", false), // shared by an internet provider's customers
        ("8.8.8.8", false),
        ("203.0.113.0/24", false),
        ("2001:db8::1", false),
        ("::/48", false),
        ("localhost", false), // where a name points isn't known here
    ] {
        assert_eq!(target(address).is_private(), want, "{address}");
    }
}

#[test]
fn only_names_are_host_names() {
    assert!(target("app.example.com").is_host_name());
    assert!(!target("10.20.0.7").is_host_name());
    assert!(!target("10.20.0.0/24").is_host_name());
}
