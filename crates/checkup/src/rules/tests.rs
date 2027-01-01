//! Each check is tried on a computer that is sound except for one thing. So
//! every check must notice its own problem, and no other check may cry wolf.
#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::*;
use crate::{
    SCRIPT, Setting,
    events::{Counted, Events, Group, Level, LogRead, Moment, SignIns},
};

const NOW: &str = "2027-01-02T10:00:00Z";

fn at(text: &str) -> Timestamp {
    text.parse().unwrap()
}

/// The registry settings that the script reads, with the values of a sound computer.
fn registry() -> BTreeMap<String, Setting> {
    let values: BTreeMap<&str, Value> = [
        ("lm_compatibility", json!(5)),
        ("lsa_protection", json!(1)),
        ("blank_password_limit", json!(1)),
        ("restrict_anonymous", json!(1)),
        ("restrict_anonymous_sam", json!(1)),
        ("lsa_security_packages", json!("\"\"")),
        ("lsa_authentication_packages", json!("msv1_0")),
        ("lsa_notification_packages", json!("scecli;rassfm")),
        ("uac", json!(1)),
        ("uac_admin_prompt", json!(5)),
        ("uac_secure_desktop", json!(1)),
        ("screen_lock_seconds", json!(900)),
        ("process_command_line", json!(1)),
        ("rdp_denied", json!(0)),
        ("rdp_nla", json!(1)),
        ("rdp_port", json!(3389)),
        ("rdp_disconnected_limit", json!(3_600_000)),
        ("script_block_logging", json!(1)),
        ("llmnr", json!(0)),
        ("driver_blocklist", json!(1)),
        ("secure_boot", json!(1)),
        ("secure_boot_2023", json!("Updated")),
        ("logon_shell", json!("explorer.exe")),
        ("logon_userinit", json!(r"C:\Windows\system32\userinit.exe,")),
        ("appinit_dlls", json!("")),
        ("laps_policy", json!(2)),
    ]
    .into();
    let lines = SCRIPT.lines().filter_map(|line| line.trim().strip_prefix("@('"));
    let all: BTreeMap<_, _> = lines
        .map(|line| {
            let key = line.split('\'').next().unwrap();
            let name = line
                .trim_end_matches([',', ')'])
                .trim_end_matches('\'')
                .rsplit('\'')
                .next()
                .unwrap();
            let path = format!(r"HKLM:\Test\{key}");
            (key.to_owned(), Setting { path, name: name.into(), value: values.get(key).cloned() })
        })
        .collect();
    let unknown: Vec<_> = values.keys().filter(|key| !all.contains_key(**key)).collect();
    assert!(unknown.is_empty(), "the script doesn't read {unknown:?}");
    all
}

fn log(name: &str) -> LogRead {
    LogRead {
        name: name.into(),
        enabled: true,
        records: Some(1000),
        max_bytes: Some(1 << 30),
        stops_when_full: false,
        read: 100,
        oldest: Some(at("2026-11-01T00:00:00Z")),
        problem: None,
    }
}

const SAFE: &str = "O:BAG:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)";
/// Everyone who is signed in may change it.
const OPEN: &str = "O:BAG:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1301bf;;;AU)";

/// A file server with Windows Server 2022, in a domain and well looked after.
pub(crate) fn sound() -> Facts {
    let audit: BTreeMap<String, u8> = [
        "0CCE9215", "0CCE9216", "0CCE921B", "0CCE923F", "0CCE9235", "0CCE9237", "0CCE922B",
        "0CCE922F", "0CCE9230", "0CCE9210", "0CCE9211", "0CCE9227",
    ]
    .iter()
    .map(|id| (format!("{id}-69AE-11D9-BED3-505054503030"), 3))
    .collect();
    let rule = |id: &str, ports: &str, from: &str| {
        json!({
            "id": id, "name": id, "allow": true, "profiles": "Any", "source": "Local", "protocol": "TCP",
            "ports": [ports], "from": [from], "program": "Any", "package": null, "service": "Any"
        })
    };
    let service = |name: &str, pid: u32, program: &str| {
        json!({
            "name": name, "display": name, "state": "Running", "start": "Auto", "account": "LocalSystem",
            "pid": pid, "command": program, "program": program, "library": null
        })
    };
    let signed = |path: &str| {
        json!({
            "path": path, "exists": true, "signature": "Valid", "signer": "CN=Microsoft Windows", "windows": true
        })
    };
    let parts = json!({
        "run": { "at": NOW, "user": r"CORP\asha", "administrator": true, "language_mode": "FullLanguage" },
        "machine": {
            "name": "SRV-FILES-01", "domain": "corp.example", "in_domain": true, "in_entra": false, "product_type": 3,
            "os": "Microsoft Windows Server 2022 Standard", "edition": "ServerStandard", "release": "21H2",
            "build": 20348, "revision": 6019, "architecture": "64-bit", "language": "en-US", "time_zone": "UTC",
            "installed_at": "2024-03-01T08:00:00Z", "started_at": "2026-12-12T02:00:00Z",
            "manufacturer": "VMware, Inc.", "model": "VMware20,1", "cpu": "Xeon", "cores": 4, "memory_mb": 16384, "memory_free_mb": 9000
        },
        "volumes": [{ "letter": "C:", "size_mb": 102_400, "free_mb": 51200, "format": "NTFS" }],
        "encryption": [{ "letter": "C:", "protection": 0 }],
        "adapters": [{ "name": "vmxnet3", "addresses": ["10.20.0.15"], "gateways": ["10.20.0.1"], "dns": ["10.20.0.10"], "dhcp": false, "index": 1, "netbios": 2 }],
        "networks": [{ "name": "corp.example", "profile": "DomainAuthenticated" }],
        "features": ["Windows-Defender", "File-Services"],
        "software": [{ "name": "7-Zip 26.06 (x64)", "version": "26.06", "publisher": "Igor Pavlov", "installed": null }],
        "processes": 120,
        "ports": [
            { "protocol": "tcp", "address": "::", "port": 445, "pid": 4, "process": "System", "program": null },
            { "protocol": "tcp", "address": "0.0.0.0", "port": 3389, "pid": 900, "process": "svchost.exe", "program": r"C:\Windows\System32\svchost.exe" },
            { "protocol": "tcp", "address": "0.0.0.0", "port": 1433, "pid": 1200, "process": "sqlservr.exe", "program": r"C:\SQL\sqlservr.exe" }
        ],
        "firewall_profiles": [
            { "name": "Domain", "enabled": true, "inbound": "Block", "outbound": "Allow", "log_blocked": false },
            { "name": "Private", "enabled": true, "inbound": "Block", "outbound": "Allow", "log_blocked": false },
            { "name": "Public", "enabled": true, "inbound": "Block", "outbound": "Allow", "log_blocked": false }
        ],
        "firewall_rules": [rule("smb", "445", "Any"), rule("rdp", "3389", "10.20.99.0/24"), rule("sql", "1433", "LocalSubnet")],
        "shares": [{ "name": "Data", "path": r"D:\Data", "sddl": "O:BAG:BAD:(A;;FA;;;BA)(A;;0x1200a9;;;WD)", "access": [{ "account": "Everyone", "kind": "Allow", "right": "Read" }] }],
        "smb_server": { "smb1": false, "signing_required": true, "encrypt": false, "smb1_audit": false },
        "smb_client": { "signing_required": true, "guest_allowed": false },
        "hosts_file": ["10.20.0.15 srv-files-01.corp.example srv-files-01"],
        "registry": registry(),
        "tls": [
            { "version": "SSL 3.0", "side": "Server", "enabled": null, "disabled_by_default": null },
            { "version": "TLS 1.0", "side": "Server", "enabled": 0, "disabled_by_default": 1 },
            { "version": "TLS 1.1", "side": "Server", "enabled": 0, "disabled_by_default": 1 }
        ],
        "auto_logon_password": false,
        "setup_files_with_passwords": [],
        "credential_guard": { "virtualization": 2, "services": [1, 2] },
        "defender": {
            "mode": "Normal", "antivirus": true, "real_time": true, "tamper_protection": true, "signatures_at": "2027-01-02T04:00:00Z",
            "cloud": 2, "unwanted_apps": 1, "excluded_paths": [r"D:\SQLData"], "excluded_types": [], "excluded_processes": [], "attack_surface_rules": 3
        },
        "other_antivirus": [],
        "audit_policy": audit,
        "security_policy": {
            "MinimumPasswordLength": "14", "PasswordComplexity": "1", "LockoutBadCount": "10", "ClearTextPassword": "0",
            "SeDebugPrivilege": "*S-1-5-32-544", "SeImpersonatePrivilege": "*S-1-5-19,*S-1-5-20,*S-1-5-32-544,*S-1-5-6"
        },
        "users": [
            { "name": "Administrator", "sid": "S-1-5-21-1-2-3-500", "enabled": true, "password_required": true, "password_set_at": "2026-10-01T00:00:00Z", "password_expires": false, "last_logon_at": "2026-12-30T00:00:00Z" },
            { "name": "Guest", "sid": "S-1-5-21-1-2-3-501", "enabled": false, "password_required": false, "password_set_at": null, "password_expires": false, "last_logon_at": null }
        ],
        "groups": [
            { "sid": "S-1-5-32-544", "name": "Administrators", "members": [{ "name": r"SRV-FILES-01\Administrator", "sid": "S-1-5-21-1-2-3-500", "kind": "User" }, { "name": r"CORP\Domain Admins", "sid": "S-1-5-21-9-9-9-512", "kind": "Group" }] },
            { "sid": "S-1-5-32-555", "name": "Remote Desktop Users", "members": [] }
        ],
        "updates": { "last_search_at": "2027-01-01T03:00:00Z", "last_install_at": "2026-12-12T02:00:00Z" },
        "updates_waiting": [],
        "updates_history": [{ "title": "2026-12 Cumulative Update for Windows Server 2022 (KB5000001)", "at": "2026-12-12T02:00:00Z", "operation": 1, "result": 2 }],
        "hotfixes": [{ "id": "KB5000001", "kind": "Security Update", "installed": "2026-12-12" }],
        "restart_needed": [],
        "certificates": [{ "subject": "CN=srv-files-01.corp.example", "issuer": "CN=Corp CA", "thumbprint": "AB", "starts_at": "2026-06-01T00:00:00Z", "ends_at": "2027-06-01T00:00:00Z", "algorithm": "sha256RSA", "key_bits": 2048, "has_key": true }],
        "services": [
            service("TermService", 900, r"C:\Windows\System32\svchost.exe"),
            service("MSSQLSERVER", 1200, r"C:\SQL\sqlservr.exe"),
            { "name": "wuauserv", "display": "Windows Update", "state": "Stopped", "start": "Manual", "account": "LocalSystem", "pid": 0, "command": null, "program": null, "library": null }
        ],
        "tasks": [{ "name": "Backup", "folder": r"\", "state": "Ready", "author": "CORP\\asha", "account": "SYSTEM", "highest": true, "actions": [{ "command": r"C:\Backup\run.exe", "arguments": "-all", "program": r"C:\Backup\run.exe" }] }],
        "autoruns": [],
        "wmi_subscriptions": [{ "name": "SCM Event Log Consumer", "kind": "NTEventLogEventConsumer", "command": null }],
        "debuggers": [],
        "programs": [signed(r"C:\Windows\System32\svchost.exe"), signed(r"C:\SQL\sqlservr.exe"), signed(r"C:\Backup\run.exe")],
        "search_path": [r"C:\Windows\system32", r"C:\Tools\"],
        "permissions": {
            r"C:\": "O:BAG:BAD:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICIIO;SDGXGWGR;;;AU)(A;;LC;;;AU)",
            r"C:\Windows\System32": SAFE, r"C:\Windows\System32\svchost.exe": SAFE,
            r"C:\SQL": SAFE, r"C:\SQL\sqlservr.exe": SAFE, r"C:\Backup": SAFE, r"C:\Backup\run.exe": SAFE, r"C:\Tools": SAFE, r"D:\Data": SAFE
        },
    });
    let mut facts = Facts::default();
    for (part, value) in parts.as_object().unwrap() {
        facts.set(part, value.clone()).unwrap_or_else(|e| unreachable!("{part}: {e}"));
    }
    facts.events = Some(Events {
        since: at("2026-12-03T10:00:00Z"),
        until: at(NOW),
        first_day: "2026-12-03".parse().unwrap(),
        offset_secs: 0,
        logs: [
            "Security",
            "System",
            "Application",
            "Microsoft-Windows-Windows Defender/Operational",
            "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
        ]
        .map(log)
        .into(),
        groups: vec![],
        moments: vec![],
        sign_ins: SignIns::default(),
    });
    facts
}

/// Adds events of one kind, as the log reader would count them.
fn happened(facts: &mut Facts, source: &str, id: u32, times: u64, values: &[(&str, &str)]) {
    let events = facts.events.as_mut().unwrap();
    let (first, last) = (at("2026-12-20T14:03:00Z"), at("2026-12-20T14:33:00Z"));
    let counted = values.iter().map(|(name, value)| Counted {
        name: (*name).into(),
        top: vec![((*value).into(), times)],
        others: 0,
    });
    events.groups.push(Group {
        log: "System".into(),
        source: source.into(),
        id,
        level: Level::Error,
        count: times,
        first,
        last,
        days: vec![],
        text: None,
        example: None,
        values: counted.collect(),
    });
    events.moments.push(Moment {
        at: first,
        until: last,
        count: times,
        source: source.into(),
        id,
        values: values.iter().map(|(n, v)| ((*n).into(), (*v).into())).collect(),
    });
}

fn setting(facts: &mut Facts, name: &str, value: Value) {
    facts.registry.as_mut().unwrap().get_mut(name).unwrap().value = Some(value);
}

fn guessing(from: &str, worked: bool) -> crate::events::Guessing {
    let (first, last) = (at("2026-12-20T02:00:00Z"), at("2026-12-20T02:30:00Z"));
    crate::events::Guessing {
        from: from.into(),
        count: 324,
        first,
        last,
        accounts: vec![("administrator".into(), 300)],
        other_accounts: 24,
        then_worked: worked
            .then(|| crate::events::Worked { at: last, account: "administrator".into() }),
    }
}

type Change = fn(&mut Facts);

/// One thing that is wrong, and the check that must notice.
const WRONG: &[(&str, Change)] = &[
    ("EXP-01", |f| f.firewall_profiles.as_mut().unwrap()[2].enabled = false),
    ("EXP-02", |f| f.firewall_profiles.as_mut().unwrap()[2].inbound = "Allow".into()),
    ("EXP-03", |f| {
        let rule = &mut f.firewall_rules.as_mut().unwrap()[0];
        (rule.ports, rule.protocol, rule.profiles) =
            (vec!["Any".into()], Some("Any".into()), "Private".into());
    }),
    ("EXP-04", |f| f.firewall_rules.as_mut().unwrap()[1].from = vec!["Any".into()]),
    ("EXP-05", |f| {
        let mut telnet = f.ports.as_ref().unwrap()[1].clone();
        (telnet.port, telnet.pid) = (23, 901);
        f.ports.as_mut().unwrap().push(telnet);
        f.firewall_rules.as_mut().unwrap()[0].ports.push("23".into());
    }),
    ("EXP-06", |f| f.firewall_rules.as_mut().unwrap()[2].from = vec!["Any".into()]),
    ("EXP-07", |f| f.shares = Some(vec![])),
    ("EXP-08", |f| {
        f.shares.as_mut().unwrap()[0].sddl = Some("O:BAG:BAD:(A;;FA;;;WD)".into());
        f.permissions.as_mut().unwrap().insert(r"D:\Data".into(), Some(OPEN.into()));
    }),
    ("EXP-09", |f| {
        f.programs.as_mut().unwrap()[1].signature = Some("NotSigned".into());
        f.services.as_mut().unwrap().remove(1);
    }),
    ("EXP-10", |f| f.adapters.as_mut().unwrap()[0].addresses.push("203.0.113.7".into())),
    ("EXP-11", |f| {
        let mut winrm = f.ports.as_ref().unwrap()[0].clone();
        winrm.port = 5985;
        f.ports.as_mut().unwrap().push(winrm);
        f.firewall_rules.as_mut().unwrap()[0].ports.push("5985".into());
    }),
    ("HARD-01", |f| f.smb_server.as_mut().unwrap().smb1 = true),
    ("HARD-02", |f| f.smb_server.as_mut().unwrap().signing_required = false),
    ("HARD-03", |f| f.smb_client.as_mut().unwrap().signing_required = false),
    ("HARD-04", |f| f.smb_client.as_mut().unwrap().guest_allowed = true),
    ("HARD-05", |f| setting(f, "lm_compatibility", json!(3))),
    ("HARD-06", |f| setting(f, "lsa_protection", json!(0))),
    ("HARD-07", |f| setting(f, "wdigest", json!(1))),
    ("HARD-08", |f| f.credential_guard.as_mut().unwrap().services = vec![2]),
    ("HARD-09", |f| setting(f, "uac", json!(0))),
    ("HARD-10", |f| setting(f, "uac_admin_prompt", json!(0))),
    ("HARD-11", |f| setting(f, "uac_remote_local_accounts", json!(1))),
    ("HARD-12", |f| setting(f, "rdp_nla", json!(0))),
    ("HARD-13", |f| {
        f.registry.as_mut().unwrap().get_mut("rdp_disconnected_limit").unwrap().value = None
    }),
    ("HARD-14", |f| setting(f, "rdp_session_host", json!(1))),
    ("HARD-15", |f| f.defender.as_mut().unwrap().real_time = false),
    ("HARD-16", |f| f.defender.as_mut().unwrap().signatures_at = Some(at("2026-12-20T00:00:00Z"))),
    ("HARD-17", |f| f.defender.as_mut().unwrap().tamper_protection = false),
    ("HARD-18", |f| f.defender.as_mut().unwrap().excluded_paths.push(r"C:\".into())),
    ("HARD-19", |f| f.defender.as_mut().unwrap().cloud = 0),
    ("HARD-20", |f| f.defender.as_mut().unwrap().attack_surface_rules = 0),
    ("HARD-21", |f| {
        f.registry.as_mut().unwrap().get_mut("script_block_logging").unwrap().value = None
    }),
    ("HARD-22", |f| f.features.as_mut().unwrap().push("MicrosoftWindowsPowerShellV2".into())),
    ("HARD-23", |f| f.tls.as_mut().unwrap()[1].enabled = None),
    ("HARD-24", |f| f.registry.as_mut().unwrap().get_mut("llmnr").unwrap().value = None),
    ("HARD-25", |f| f.adapters.as_mut().unwrap()[0].netbios = Some(0)),
    ("HARD-26", |f| setting(f, "restrict_anonymous_sam", json!(0))),
    ("HARD-27", |f| {
        setting(f, "always_elevated_machine", json!(1));
        setting(f, "always_elevated_user", json!(1));
    }),
    ("HARD-28", |f| {
        let mut winrm = f.services.as_ref().unwrap()[2].clone();
        (winrm.name, winrm.state) = ("WinRM".into(), Some("Running".into()));
        f.services.as_mut().unwrap().push(winrm);
        setting(f, "winrm_basic", json!(1));
    }),
    ("HARD-29", |f| {
        let mut spooler = f.services.as_ref().unwrap()[2].clone();
        (spooler.name, spooler.state) = ("Spooler".into(), Some("Running".into()));
        f.services.as_mut().unwrap().push(spooler);
    }),
    ("HARD-30", |f| {
        let machine = f.machine.as_mut().unwrap();
        (machine.product_type, machine.build, machine.edition) =
            (1, 26200, Some("Enterprise".into()));
    }),
    ("HARD-31", |f| {
        setting(f, "driver_blocklist", json!(0));
        f.credential_guard.as_mut().unwrap().services = vec![1];
    }),
    ("HARD-32", |f| setting(f, "secure_boot", json!(0))),
    ("HARD-33", |f| setting(f, "secure_boot_2023", json!("InProgress"))),
    ("HARD-34", |f| f.machine.as_mut().unwrap().manufacturer = Some("Dell Inc.".into())),
    ("HARD-35", |f| {
        f.registry.as_mut().unwrap().get_mut("screen_lock_seconds").unwrap().value = None
    }),
    ("HARD-36", |f| f.auto_logon_password = Some(true)),
    ("HARD-37", |f| {
        f.setup_files_with_passwords = Some(vec![r"C:\Windows\Panther\unattend.xml".into()])
    }),
    ("PATCH-01", |f| f.machine.as_mut().unwrap().build = 14393),
    ("PATCH-02", |f| {
        f.hotfixes.as_mut().unwrap()[0].installed = Some("2026-10-14".parse().unwrap());
        f.updates_history = Some(vec![]);
    }),
    ("PATCH-03", |f| {
        f.updates_waiting = Some(vec![crate::WaitingUpdate { title: "KB1".into(), severity: None }])
    }),
    ("PATCH-04", |f| f.restart_needed = Some(vec!["Windows Update".into()])),
    ("PATCH-05", |f| f.services.as_mut().unwrap()[2].start = Some("Disabled".into())),
    ("PATCH-06", |f| {
        let failed = crate::PastUpdate { title: "KB2".into(), at: None, operation: 1, result: 4 };
        f.updates_history.as_mut().unwrap().insert(0, failed);
    }),
    ("PATCH-07", |f| {
        f.software.as_mut().unwrap()[0].name = "Microsoft SQL Server 2014 (64-bit)".into()
    }),
    ("PATCH-08", |f| {
        f.certificates.as_mut().unwrap()[0].ends_at = Some(at("2027-01-20T00:00:00Z"))
    }),
    ("PATCH-09", |f| f.certificates.as_mut().unwrap()[0].key_bits = Some(1024)),
    ("ACC-01", |f| {
        let everyone =
            crate::Member { name: "Everyone".into(), sid: Some("S-1-1-0".into()), kind: None };
        f.groups.as_mut().unwrap()[0].members.push(everyone);
    }),
    ("ACC-02", |f| f.users.as_mut().unwrap()[0].password_required = false),
    ("ACC-03", |f| setting(f, "blank_password_limit", json!(0))),
    ("ACC-04", |f| {
        let guest = &mut f.users.as_mut().unwrap()[1];
        (guest.enabled, guest.password_required) = (true, true);
    }),
    ("ACC-05", |f| f.users.as_mut().unwrap()[0].last_logon_at = Some(at("2026-03-01T00:00:00Z"))),
    ("ACC-06", |f| f.users.as_mut().unwrap()[0].password_set_at = Some(at("2022-03-01T00:00:00Z"))),
    ("ACC-07", |f| {
        drop(f.security_policy.as_mut().unwrap().insert("MinimumPasswordLength".into(), "7".into()))
    }),
    ("ACC-08", |f| {
        drop(f.security_policy.as_mut().unwrap().insert("LockoutBadCount".into(), "0".into()))
    }),
    ("ACC-09", |f| {
        drop(f.security_policy.as_mut().unwrap().insert("ClearTextPassword".into(), "1".into()))
    }),
    ("ACC-10", |f| {
        let members = crate::Member {
            name: r"CORP\Domain Users".into(),
            sid: Some("S-1-5-21-9-9-9-513".into()),
            kind: None,
        };
        f.groups.as_mut().unwrap()[1].members.push(members);
    }),
    ("ACC-11", |f| f.services.as_mut().unwrap()[1].account = Some(r"CORP\svc-sql".into())),
    ("ACC-12", |f| f.registry.as_mut().unwrap().get_mut("laps_policy").unwrap().value = None),
    ("ACC-13", |f| {
        drop(
            f.security_policy
                .as_mut()
                .unwrap()
                .insert("SeDebugPrivilege".into(), "*S-1-5-32-544,*S-1-1-0".into()),
        )
    }),
    ("START-01", |f| {
        drop(f.permissions.as_mut().unwrap().insert(r"C:\Backup\run.exe".into(), Some(OPEN.into())))
    }),
    ("START-02", |f| {
        drop(f.permissions.as_mut().unwrap().insert(r"C:\Backup".into(), Some(OPEN.into())))
    }),
    ("START-03", |f| {
        let service = &mut f.services.as_mut().unwrap()[1];
        service.program = Some(r"C:\My SQL\bin\sqlservr.exe".into());
        service.command = Some(r"C:\My SQL\bin\sqlservr.exe -s MAIN".into());
        for path in [r"C:\My SQL\bin", r"C:\My SQL\bin\sqlservr.exe"] {
            f.permissions.as_mut().unwrap().insert(path.into(), Some(SAFE.into()));
        }
    }),
    ("START-04", |f| f.programs.as_mut().unwrap()[2].signature = Some("NotSigned".into())),
    ("START-05", |f| {
        setting(
            f,
            "logon_userinit",
            json!(r"C:\Windows\system32\userinit.exe,C:\Users\Public\x.exe"),
        )
    }),
    ("START-06", |f| {
        let hidden = crate::WmiSubscription {
            name: "Updater".into(),
            kind: "CommandLineEventConsumer".into(),
            command: Some("powershell".into()),
        };
        f.wmi_subscriptions.as_mut().unwrap().push(hidden);
    }),
    ("START-07", |f| {
        f.debuggers =
            Some(vec![crate::Debugger { program: "osk.exe".into(), runs: "cmd.exe".into() }])
    }),
    ("START-08", |f| {
        setting(f, "appinit_dlls", json!("evil.dll"));
        setting(f, "appinit_on", json!(1));
    }),
    ("START-09", |f| setting(f, "lsa_security_packages", json!("kerberos;mimilib"))),
    ("START-10", |f| f.software.as_mut().unwrap()[0].name = "AnyDesk".into()),
    ("START-11", |f| {
        drop(f.permissions.as_mut().unwrap().insert(r"C:\Tools".into(), Some(OPEN.into())))
    }),
    ("START-12", |f| f.hosts_file.as_mut().unwrap().push("203.0.113.9 www.bank.example".into())),
    ("LOG-02", |f| {
        happened(f, "Microsoft-Windows-Eventlog", 1102, 1, &[("SubjectUserName", "asha")])
    }),
    ("LOG-03", |f| {
        f.events.as_mut().unwrap().sign_ins.guessing.push(guessing("10.20.0.77", false))
    }),
    ("LOG-04", |f| {
        let (first, last) = (at("2026-12-20T02:00:00Z"), at("2026-12-20T02:00:00Z"));
        let remote = crate::events::Remote {
            user: "asha".into(),
            from: "203.0.113.9".into(),
            count: 3,
            first,
            last,
        };
        f.events.as_mut().unwrap().sign_ins.remote.push(remote);
    }),
    ("LOG-05", |f| {
        happened(
            f,
            "Microsoft-Windows-Windows Defender",
            1116,
            1,
            &[("Threat Name", "Test"), ("Path", "x")],
        )
    }),
    ("LOG-06", |f| happened(f, "Microsoft-Windows-Windows Defender", 5001, 1, &[])),
    ("LOG-07", |f| {
        happened(
            f,
            "Microsoft-Windows-Security-Auditing",
            4720,
            1,
            &[("TargetUserName", "tom"), ("SubjectUserName", "asha")],
        )
    }),
    ("LOG-08", |f| {
        happened(
            f,
            "Service Control Manager",
            7045,
            1,
            &[("ServiceName", "X"), ("ImagePath", r"C:\x.exe")],
        )
    }),
    ("LOG-09", |f| f.events.as_mut().unwrap().logs[0].oldest = Some(at("2026-12-30T10:00:00Z"))),
    ("LOG-10", |f| {
        let programs = "0CCE922B-69AE-11D9-BED3-505054503030";
        *f.audit_policy.as_mut().unwrap().get_mut(programs).unwrap() = 0;
    }),
    ("LOG-11", |f| {
        f.registry.as_mut().unwrap().get_mut("process_command_line").unwrap().value = None
    }),
    ("LOG-12", |f| f.events.as_mut().unwrap().logs[1].stops_when_full = true),
    ("LOG-13", |f| happened(f, "Microsoft-Windows-Kernel-Power", 41, 1, &[])),
    ("LOG-14", |f| happened(f, "Service Control Manager", 7031, 9, &[("param1", "Print Spooler")])),
    ("LOG-15", |f| happened(f, "disk", 7, 3, &[])),
    ("LOG-16", |f| happened(f, "Microsoft-Windows-GroupPolicy", 1058, 12, &[])),
    ("LOG-17", |f| happened(f, "Microsoft-Windows-User Profiles Service", 1511, 2, &[])),
];

fn finding(facts: &Facts, id: &str) -> Finding {
    evaluate(facts).into_iter().find(|f| f.id == id).unwrap()
}

/// What a person would have to act on or look at.
fn noticed(facts: &Facts) -> Vec<String> {
    let bad = |f: &Finding| matches!(f.status, Status::Failed | Status::Look | Status::NotChecked);
    evaluate(facts).into_iter().filter(bad).map(|f| f.id).collect()
}

#[test]
fn a_sound_computer_passes() {
    // Who should be administrator is for a person to say, always.
    assert_eq!(noticed(&sound()), ["ACC-01"]);
}

#[test]
fn every_check_notices_its_own_problem_and_no_other_cries_wolf() {
    let mut failures = vec![];
    for (id, change) in WRONG {
        let mut facts = sound();
        change(&mut facts);
        let expected: BTreeSet<String> = ["ACC-01".to_owned(), (*id).to_owned()].into();
        let noticed: BTreeSet<String> = noticed(&facts).into_iter().collect();
        if noticed != expected {
            failures.push(format!("{id}: {noticed:?}"));
        }
        // A reader who sees only the title must not think that all is well,
        // and nobody should be left without a next step.
        let finding = finding(&facts, id);
        if checks().any(|check| check.title == finding.title) {
            failures.push(format!("{id} says that all is well: {}", finding.title));
        }
        if (finding.status == Status::Look) != finding.title.ends_with('?') {
            failures.push(format!(
                "{id}: what only a person can judge is a question, and nothing else"
            ));
        }
        if finding.fix.is_none() && finding.steps.is_empty() {
            failures.push(format!("{id} says nothing about what to do"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    let untested: Vec<_> =
        checks().map(|c| c.id).filter(|id| WRONG.iter().all(|(w, _)| w != id)).collect();
    assert_eq!(untested, ["LOG-01"], "see a_log_that_could_not_be_read");
}

#[test]
fn what_is_unknown_is_never_passed() {
    let nothing = Facts {
        problems: [("machine".to_owned(), "Access denied".to_owned())].into(),
        ..Facts::default()
    };
    for finding in evaluate(&nothing) {
        assert_eq!(finding.status, Status::NotChecked, "{}: {:?}", finding.id, finding.found);
    }
    assert_eq!(finding(&nothing, "PATCH-01").found, ["Access denied"]);

    // The same one part at a time: nothing may pass because something else is missing.
    for part in Facts::PARTS {
        let mut facts = serde_json::to_value(sound()).unwrap();
        facts.as_object_mut().unwrap().remove(*part);
        let facts: Facts = serde_json::from_value(facts).unwrap();
        let sound: BTreeMap<_, _> =
            evaluate(&sound()).into_iter().map(|f| (f.id, f.status)).collect();
        for finding in evaluate(&facts) {
            let better = finding.status == Status::Passed && sound[&finding.id] != Status::Passed;
            assert!(!better && finding.status != Status::Failed, "without {part}: {finding:?}");
        }
    }
}

/// Defender installs its own driver again and again.
#[test]
fn a_service_that_is_installed_often_is_one_line() {
    let mut facts = sound();
    let driver = [("ServiceName", "KslD"), ("ImagePath", r"system32\drivers\wd\KslD.sys")];
    for _ in 0..3 {
        happened(&mut facts, "Service Control Manager", 7045, 1, &driver);
    }
    let who = [("ServiceName", "KslD"), ("SubjectUserName", "asha")];
    happened(&mut facts, "Microsoft-Windows-Security-Auditing", 4697, 1, &who);
    assert_eq!(
        finding(&facts, "LOG-08").found,
        [
            r"20 Dec 2026, 14:03: the service KslD was installed by asha: system32\drivers\wd\KslD.sys (3 times)"
        ]
    );
}

/// Without administrator rights, Windows doesn't say which app a rule is for.
/// Then it looks like a rule for everything, and is probably none.
#[test]
fn a_rule_that_may_be_for_one_app_is_not_called_open() {
    let mut facts = sound();
    let rule = &mut facts.firewall_rules.as_mut().unwrap()[0];
    (rule.ports, rule.protocol, rule.from) =
        (vec!["Any".into()], Some("Any".into()), vec!["Any".into()]);
    (rule.program, rule.service, rule.package) =
        (Some("Any".into()), Some("Any".into()), Some("?".into()));
    let found = finding(&facts, "EXP-03");
    assert_eq!(found.status, Status::NotChecked);
    assert!(found.found[0].contains("administrator"), "{found:?}");
    facts.firewall_rules.as_mut().unwrap()[0].package = None;
    assert_eq!(finding(&facts, "EXP-03").status, Status::Failed);
}

/// Windows Server 2025 empties a list of its own at every start, and says so
/// in words that sound like an attack.
#[test]
fn only_a_person_or_a_program_deletes_all_firewall_rules() {
    const SOURCE: &str = "Microsoft-Windows-Windows Firewall With Advanced Security";
    let service = "S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052";
    let mut facts = sound();
    let itself =
        [("ModifyingUser", service), ("ModifyingApplication", r"C:\Windows\System32\svchost.exe")];
    happened(&mut facts, SOURCE, 2059, 4, &itself);
    assert_eq!(finding(&facts, "LOG-06").status, Status::Passed);
    let events = facts.events.clone().unwrap();
    assert!(crate::words::timeline(&facts, &events).is_empty());
    assert!(crate::words::standing_out(&facts, &events).is_empty());

    let someone = [
        ("ModifyingUser", "S-1-5-21-1-2-3-500"),
        ("ModifyingApplication", r"C:\Windows\System32\netsh.exe"),
    ];
    happened(&mut facts, SOURCE, 2059, 1, &someone);
    let found = finding(&facts, "LOG-06");
    assert_eq!(found.status, Status::Look);
    assert_eq!(
        found.found,
        [r"20 Dec 2026, 14:03: all firewall rules were deleted with C:\Windows\System32\netsh.exe"]
    );
}

/// The two logs may use different names for a new driver. Its file is the same.
#[test]
fn a_new_driver_is_told_once() {
    let mut facts = sound();
    let (file, driver) = (r"\SystemRoot\System32\drivers\mlx5.sys", "Mellanox Networking Driver");
    let listed = [("ServiceName", driver), ("ImagePath", file)];
    happened(&mut facts, "Service Control Manager", 7045, 1, &listed);
    let who = [("ServiceName", "mlx5"), ("ServiceFileName", file), ("SubjectUserName", "asha")];
    happened(&mut facts, "Microsoft-Windows-Security-Auditing", 4697, 1, &who);
    assert!(finding(&facts, "LOG-08").found[0].contains("installed by asha"));
    let events = facts.events.clone().unwrap();
    assert_eq!(crate::words::timeline(&facts, &events).len(), 1);
}

#[test]
fn a_firewall_that_is_off_where_nobody_is_can_wait() {
    let off = |profile: usize| {
        let mut facts = sound(); // It is in the network of its domain.
        facts.firewall_profiles.as_mut().unwrap()[profile].enabled = false;
        finding(&facts, "EXP-01").severity
    };
    assert_eq!((off(0), off(2)), (Severity::High, Severity::Medium));
}

#[test]
fn a_log_that_could_not_be_read_is_reported_everywhere_it_matters() {
    let mut facts = sound();
    facts.events.as_mut().unwrap().logs[0].problem =
        Some("only an administrator may read it".into());
    let unchecked: Vec<_> = evaluate(&facts)
        .into_iter()
        .filter(|f| f.status == Status::NotChecked)
        .map(|f| f.id)
        .collect();
    assert_eq!(unchecked, ["LOG-01", "LOG-02", "LOG-03", "LOG-06", "LOG-07", "LOG-09"]);
}

#[test]
fn every_check_explains_itself() {
    let mut ids = BTreeSet::new();
    for check in checks() {
        assert!(ids.insert(check.id), "{} twice", check.id);
        assert!(check.why.ends_with('.') && check.why.len() > 30, "{}", check.id);
        assert!(check.careful.is_empty() || check.careful.ends_with('.'), "{}", check.id);
        for title in [check.title, check.problem] {
            assert!(!title.ends_with('.') && (10..80).contains(&title.len()), "{}", check.id);
        }
        assert_ne!(check.title, check.problem);
        let official =
            ["https://learn.microsoft.com/en-us/", "https://support.microsoft.com/en-us/"];
        assert!(official.iter().any(|site| check.reference.starts_with(site)), "{}", check.id);
    }
    assert!(ids.len() > 90);
}

#[test]
fn a_fix_puts_back_exactly_what_was_there() {
    let mut facts = sound();
    facts.registry.as_mut().unwrap().get_mut("llmnr").unwrap().value = None;
    let fix = finding(&facts, "HARD-24").fix.unwrap();
    assert_eq!(
        fix.run,
        [
            r"if (-not (Test-Path 'HKLM:\Test\llmnr')) { New-Item 'HKLM:\Test\llmnr' -Force | Out-Null }",
            r"Set-ItemProperty -Path 'HKLM:\Test\llmnr' -Name 'EnableMulticast' -Value 0 -Type DWord"
        ]
    );
    assert_eq!(fix.undo, [r"Remove-ItemProperty -Path 'HKLM:\Test\llmnr' -Name 'EnableMulticast'"]);

    setting(&mut facts, "llmnr", json!(1));
    let fix = finding(&facts, "HARD-24").fix.unwrap();
    assert_eq!(
        fix.undo,
        [r"Set-ItemProperty -Path 'HKLM:\Test\llmnr' -Name 'EnableMulticast' -Value 1 -Type DWord"]
    );
}

/// Windows itself writes System32 in one place and system32 in another.
#[test]
fn a_path_is_the_same_in_capitals_and_small_letters() {
    let mut facts = sound();
    facts.services.as_mut().unwrap()[1].program = Some(r"c:\sql\SQLSERVR.EXE".into());
    assert_eq!(finding(&facts, "START-01").status, Status::Passed);
    facts.permissions.as_mut().unwrap().insert(r"C:\SQL\sqlservr.exe".into(), Some(OPEN.into()));
    assert_eq!(finding(&facts, "START-01").status, Status::Failed);
    facts.programs.as_mut().unwrap()[1].signature = Some("NotSigned".into());
    assert_eq!(finding(&facts, "START-04").status, Status::Look);
}

/// Windows lets every user make folders in the root of a drive.
#[test]
fn a_folder_that_is_missing_from_the_search_path_can_be_made() {
    let mut facts = sound();
    facts.search_path.as_mut().unwrap().push(r"C:\Python27\Scripts".into());
    let permissions = facts.permissions.as_mut().unwrap();
    permissions.insert(r"C:\Python27\Scripts".into(), Some(String::new()));
    permissions.insert(r"C:\Python27".into(), Some(String::new()));
    let found = finding(&facts, "START-11");
    assert_eq!(found.status, Status::Failed);
    assert_eq!(
        found.found,
        [r"C:\Python27\Scripts doesn't exist, and Authenticated Users can make it."]
    );
    // Where only administrators may make folders, a missing one does no harm.
    let permissions = facts.permissions.as_mut().unwrap();
    permissions.insert(r"C:\".into(), Some(SAFE.into()));
    assert_eq!(finding(&facts, "START-11").status, Status::Passed);
}

/// Some installers write `C:\\ghcup\bin`, and Windows reads it as one backslash.
#[test]
fn a_doubled_backslash_is_the_same_as_one() {
    let mut facts = sound();
    facts.search_path.as_mut().unwrap().push(r"C:\\ghcup\bin".into());
    facts.permissions.as_mut().unwrap().insert(r"C:\ghcup\bin".into(), Some(OPEN.into()));
    assert_eq!(finding(&facts, "START-11").status, Status::Failed);
}

#[test]
fn a_program_that_nobody_looked_at_is_not_fine() {
    for part in [r"C:\SQL\sqlservr.exe", r"C:\SQL", r"C:\Tools"] {
        let mut facts = sound();
        facts.permissions.as_mut().unwrap().remove(part);
        let unchecked: Vec<_> = evaluate(&facts)
            .into_iter()
            .filter(|f| f.status == Status::NotChecked)
            .map(|f| (f.id, f.found.join(" ")))
            .collect();
        assert!(!unchecked.is_empty(), "{part} was passed over");
        assert!(unchecked[0].1.contains(part), "{unchecked:?}");
    }
    // A program that isn't there can't be looked at, and nobody can start it.
    let mut facts = sound();
    facts.permissions.as_mut().unwrap().remove(r"C:\SQL\sqlservr.exe");
    facts.programs.as_mut().unwrap()[1].exists = false;
    assert_eq!(finding(&facts, "START-01").status, Status::Passed);
}

#[test]
fn an_unquoted_service_path_is_quoted_and_can_be_restored() {
    let mut facts = sound();
    let service = &mut facts.services.as_mut().unwrap()[1];
    service.program = Some(r"C:\My SQL\bin\sqlservr.exe".into());
    service.command = Some(r"C:\My SQL\bin\sqlservr.exe -s MAIN".into());
    let first = finding(&facts, "START-03");
    assert_eq!(
        first.severity,
        Severity::Low,
        "ordinary users can't put a file into the root of the drive"
    );
    let fix = first.fix.unwrap();
    assert!(fix.run[0].contains(r#"'"C:\My SQL\bin\sqlservr.exe" -s MAIN'"#), "{fix:?}");
    assert!(fix.undo[0].contains(r"'C:\My SQL\bin\sqlservr.exe -s MAIN'"), "{fix:?}");

    facts.permissions.as_mut().unwrap().insert(r"C:\".into(), Some(OPEN.into()));
    assert_eq!(finding(&facts, "START-03").severity, Severity::High);
}

/// Names come from the computer, and somebody may have chosen them with care.
#[test]
fn a_name_cannot_become_a_command() {
    assert_eq!(quoted("O'Neil"), "'O''Neil'");
    assert_eq!(quoted("a\u{2019}; Remove-Item C:\\ #"), "'a\u{2019}\u{2019}; Remove-Item C:\\ #'");
    assert_eq!(quoted("a\r\nb"), "'ab'");
    let mut facts = sound();
    let user = &mut facts.users.as_mut().unwrap()[0];
    user.name = "x'; Format-Volume C; '".into();
    user.last_logon_at = Some(at("2020-01-01T00:00:00Z"));
    let fix = finding(&facts, "ACC-05").fix.unwrap();
    assert_eq!(fix.run, ["Disable-LocalUser -Name 'x''; Format-Volume C; '''"]);
}

#[test]
fn severity_follows_the_circumstances() {
    let severity = |change: Change, id: &str| {
        let mut facts = sound();
        change(&mut facts);
        finding(&facts, id).severity
    };
    assert_eq!(
        severity(|f| f.firewall_rules.as_mut().unwrap()[1].from = vec!["Any".into()], "EXP-04"),
        Severity::Medium
    );
    let public: Change = |f| {
        f.firewall_rules.as_mut().unwrap()[1].from = vec!["Any".into()];
        f.adapters.as_mut().unwrap()[0].addresses.push("203.0.113.7".into());
    };
    assert_eq!(severity(public, "EXP-04"), Severity::High, "then it is open to the internet");
    let guess = |from: &'static str, worked| {
        let mut facts = sound();
        facts.events.as_mut().unwrap().sign_ins.guessing.push(guessing(from, worked));
        finding(&facts, "LOG-03")
    };
    assert_eq!(guess("10.20.0.77", false).severity, Severity::Medium);
    assert_eq!(guess("10.20.0.77", true).severity, Severity::High);
    assert_eq!(guess("203.0.113.9", false).severity, Severity::High);
    let worked = guess("10.20.0.77", true);
    assert_eq!(worked.title, "Somebody tried many passwords, and one may have worked");
    assert!(
        worked.found[1].starts_with("After that, a sign-in from there as administrator worked")
    );
}

#[test]
fn the_security_log_gets_the_size_it_needs() {
    let mut facts = sound();
    let log = &mut facts.events.as_mut().unwrap().logs[0];
    log.max_bytes = Some(20 * 1024 * 1024);
    log.oldest = Some(at("2026-12-31T10:00:00Z")); // two days
    let fix = finding(&facts, "LOG-09").fix.unwrap();
    // 20 MB for 2 days are 300 MB for 30 days, and a fifth more.
    assert_eq!(fix.run, [format!("wevtutil sl Security /ms:{}", 384 * 1024 * 1024)]);
    assert_eq!(fix.undo, [format!("wevtutil sl Security /ms:{}", 20 * 1024 * 1024)]);
}

#[test]
fn other_antivirus_products_count() {
    let mut facts = sound();
    facts.defender = None;
    facts
        .problems
        .insert("defender".into(), "The term 'Get-MpComputerStatus' is not recognized".into());
    assert_eq!(finding(&facts, "HARD-15").status, Status::NotChecked);
    let mut falcon = facts.services.as_ref().unwrap()[2].clone();
    falcon.name = "CSFalconService".into();
    facts.services.as_mut().unwrap().push(falcon);
    let antivirus = finding(&facts, "HARD-15");
    assert_eq!(
        (antivirus.status, antivirus.found),
        (Status::Passed, vec!["In charge: CrowdStrike Falcon.".to_owned()])
    );
    for id in ["HARD-16", "HARD-17", "HARD-18", "HARD-19", "HARD-20"] {
        assert_eq!(finding(&facts, id).status, Status::NotNeeded, "{id}");
    }
}

#[test]
fn an_ordinary_user_cannot_see_the_exclusions() {
    let mut facts = sound();
    facts.defender.as_mut().unwrap().excluded_paths =
        vec!["N/A: Must be an administrator to view exclusions".into()];
    assert_eq!(finding(&facts, "HARD-18").status, Status::NotChecked);
}
