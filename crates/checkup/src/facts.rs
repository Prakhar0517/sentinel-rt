//! Everything that a check-up read from the computer, before any judgement.
//!
//! Most of it comes from `collect.ps1`, and the event logs from Windows itself.
//! A part that couldn't be read is `None`, with the reason in `problems`.

use std::collections::BTreeMap;

use jiff::{Timestamp, civil::Date};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::events::Events;

/// What is known about who may change a file or folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guard<'a> {
    /// The permissions, in the form Windows writes them (SDDL).
    Known(&'a str),
    /// There is nothing at this path.
    Missing,
    /// Nobody looked, or it could not be read.
    Unknown,
}

/// Why something isn't known. A check that needs it is then "not checked".
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct NotRead(pub String);

macro_rules! facts {
    ($($(#[$doc:meta])* $name:ident: $type:ty,)*) => {
        #[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
        #[serde(default)]
        pub struct Facts {
            /// The parts that couldn't be read, and why.
            pub problems: BTreeMap<String, String>,
            $($(#[$doc])* #[serde(skip_serializing_if = "Option::is_none")] pub $name: Option<$type>,)*
        }

        impl Facts {
            /// The names of all parts.
            pub const PARTS: &[&str] = &[$(stringify!($name)),*];

            $(pub fn $name(&self) -> Result<&$type, NotRead> {
                self.$name.as_ref().ok_or_else(|| self.why_not(stringify!($name)))
            })*

            /// Fills one part from JSON.
            pub fn set(&mut self, part: &str, value: Value) -> serde_json::Result<()> {
                match part {
                    $(stringify!($name) => self.$name = Some(serde_json::from_value(value)?),)*
                    _ => {}
                }
                Ok(())
            }
        }
    };
}

facts! {
    /// When and by whom this was read.
    run: Run,
    machine: Machine,
    volumes: Vec<Volume>,
    encryption: Vec<Encryption>,
    adapters: Vec<Adapter>,
    networks: Vec<Network>,
    features: Vec<String>,
    software: Vec<Software>,
    processes: u32,
    ports: Vec<Port>,
    firewall_profiles: Vec<FirewallProfile>,
    firewall_rules: Vec<FirewallRule>,
    shares: Vec<Share>,
    smb_server: SmbServer,
    smb_client: SmbClient,
    hosts_file: Vec<String>,
    registry: BTreeMap<String, Setting>,
    tls: Vec<Tls>,
    auto_logon_password: bool,
    setup_files_with_passwords: Vec<String>,
    credential_guard: CredentialGuard,
    defender: Defender,
    other_antivirus: Vec<String>,
    /// What goes into the Security log, by the id of each kind: 1 success, 2 failure, 3 both.
    audit_policy: BTreeMap<String, u8>,
    /// Password rules, and who may do what.
    security_policy: BTreeMap<String, String>,
    users: Vec<User>,
    groups: Vec<Group>,
    updates: Updates,
    updates_waiting: Vec<WaitingUpdate>,
    updates_history: Vec<PastUpdate>,
    hotfixes: Vec<Hotfix>,
    restart_needed: Vec<String>,
    certificates: Vec<Certificate>,
    services: Vec<Service>,
    tasks: Vec<Task>,
    autoruns: Vec<Autorun>,
    wmi_subscriptions: Vec<WmiSubscription>,
    debuggers: Vec<Debugger>,
    programs: Vec<Program>,
    search_path: Vec<String>,
    /// Who may change a file or folder, in the form Windows writes it (SDDL).
    /// Empty if there is nothing at that path. Ask with [`Facts::guard`].
    permissions: BTreeMap<String, Option<String>>,
    events: Events,
}

impl Facts {
    fn why_not(&self, part: &str) -> NotRead {
        let why = self.problems.get(part).map_or("it could not be read", String::as_str);
        NotRead(why.to_owned())
    }

    pub fn is_server(&self) -> Result<bool, NotRead> {
        Ok(self.machine()?.product_type != 1)
    }

    pub fn is_domain_controller(&self) -> Result<bool, NotRead> {
        Ok(self.machine()?.product_type == 2)
    }

    /// A program by its path. Windows doesn't tell capitals from small letters.
    pub fn program(&self, path: &str) -> Option<&Program> {
        self.programs.iter().flatten().find(|program| program.path.eq_ignore_ascii_case(path))
    }

    /// What is known about who may change a file or folder.
    pub fn guard(&self, path: &str) -> Result<Guard<'_>, NotRead> {
        // Somebody may have written two backslashes, which Windows reads as one.
        let network = if path.starts_with(r"\\") { r"\\" } else { "" };
        let parts: Vec<_> = path.split('\\').filter(|part| !part.is_empty()).collect();
        let path = format!("{network}{}", parts.join("\\"));
        let same = |known: &str| known.trim_end_matches('\\').eq_ignore_ascii_case(&path);
        let found = self.permissions()?.iter().find(|(known, _)| same(known));
        Ok(match found.map(|(_, sddl)| sddl.as_deref()) {
            Some(Some("")) => Guard::Missing,
            Some(Some(sddl)) => Guard::Known(sddl),
            Some(None) | None => Guard::Unknown,
        })
    }

    /// The name behind a SID, if this computer knows it.
    pub fn name_of(&self, sid: &str) -> Option<&str> {
        let users = self.users.iter().flatten().map(|u| (Some(u.sid.as_str()), u.name.as_str()));
        let members = self.groups.iter().flatten().flat_map(|group| &group.members);
        let members = members.map(|m| (m.sid.as_deref(), m.name.as_str()));
        users.chain(members).find(|(known, _)| *known == Some(sid)).map(|(_, name)| name)
    }

    /// Whether the collector ran as administrator.
    pub fn as_administrator(&self) -> bool {
        self.run.as_ref().is_some_and(|run| run.administrator)
    }

    /// A number in the registry. `None` if it isn't set.
    pub fn number(&self, name: &str) -> Result<Option<i64>, NotRead> {
        Ok(self.setting(name)?.number())
    }

    pub fn setting(&self, name: &str) -> Result<&Setting, NotRead> {
        self.registry()?.get(name).ok_or_else(|| NotRead(format!("{name} was not read")))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    pub at: Timestamp,
    pub user: String,
    pub administrator: bool,
    pub language_mode: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machine {
    pub name: String,
    pub domain: Option<String>,
    pub in_domain: bool,
    pub in_entra: bool,
    /// 1 is a PC, 2 a domain controller, 3 a server.
    pub product_type: u8,
    pub os: String,
    pub edition: Option<String>,
    /// Such as 24H2.
    pub release: Option<String>,
    pub build: u32,
    pub revision: u32,
    pub architecture: Option<String>,
    pub language: Option<String>,
    pub time_zone: Option<String>,
    pub installed_at: Option<Timestamp>,
    pub started_at: Option<Timestamp>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub cpu: Option<String>,
    pub cores: u32,
    pub memory_mb: u64,
    pub memory_free_mb: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Volume {
    pub letter: String,
    pub size_mb: u64,
    pub free_mb: u64,
    pub format: Option<String>,
}

/// BitLocker. Protection is 0 off, 1 on, 2 unknown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Encryption {
    pub letter: String,
    pub protection: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Adapter {
    pub name: String,
    pub addresses: Vec<String>,
    pub gateways: Vec<String>,
    pub dns: Vec<String>,
    pub dhcp: bool,
    pub index: u32,
    /// NetBIOS: 0 as the network says, 1 on, 2 off.
    pub netbios: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub name: Option<String>,
    /// The firewall profile in use: Public, Private or DomainAuthenticated.
    pub profile: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Software {
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub installed: Option<String>,
}

/// A port that a program listens on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Port {
    pub protocol: String,
    pub address: String,
    pub port: u16,
    pub pid: u32,
    pub process: Option<String>,
    pub program: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallProfile {
    /// Domain, Private or Public.
    pub name: String,
    pub enabled: bool,
    /// What happens to a connection that no rule mentions: Block or Allow.
    pub inbound: String,
    pub outbound: String,
    pub log_blocked: bool,
}

/// An inbound rule that is turned on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: Option<String>,
    pub name: String,
    /// Otherwise it blocks.
    pub allow: bool,
    /// Any, or a list such as "Domain, Private".
    pub profiles: String,
    /// Local, or GroupPolicy.
    pub source: Option<String>,
    pub protocol: Option<String>,
    /// Numbers, ranges such as 5000-5100, words such as RPC, or Any.
    pub ports: Vec<String>,
    pub from: Vec<String>,
    pub program: Option<String>,
    /// The app that the rule is for, or `?` if it may be for one that couldn't be seen.
    pub package: Option<String>,
    pub service: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    pub name: String,
    pub path: Option<String>,
    pub access: Vec<ShareAccess>,
    /// The same as `access`, in the form that doesn't depend on the language.
    #[serde(default)]
    pub sddl: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareAccess {
    pub account: String,
    /// Allow or Deny.
    pub kind: String,
    /// Full, Change or Read.
    pub right: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbServer {
    pub smb1: bool,
    pub signing_required: bool,
    pub encrypt: bool,
    pub smb1_audit: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmbClient {
    pub signing_required: bool,
    pub guest_allowed: bool,
}

/// One value in the registry, and where it is, so that a fix can name it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Setting {
    pub path: String,
    pub name: String,
    pub value: Option<Value>,
}

impl Setting {
    pub fn number(&self) -> Option<i64> {
        match self.value.as_ref()? {
            Value::Number(number) => number.as_i64(),
            Value::String(text) => text.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn text(&self) -> Option<&str> {
        self.value.as_ref()?.as_str()
    }
}

/// One side of one version of TLS. Nothing set means the Windows default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tls {
    pub version: String,
    /// Server or Client.
    pub side: String,
    pub enabled: Option<i64>,
    pub disabled_by_default: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialGuard {
    /// 0 off, 1 set up, 2 running.
    pub virtualization: u8,
    /// What runs in it: 1 Credential Guard, 2 memory integrity.
    pub services: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Defender {
    pub mode: Option<String>,
    pub antivirus: bool,
    pub real_time: bool,
    pub tamper_protection: bool,
    pub signatures_at: Option<Timestamp>,
    pub cloud: i64,
    pub unwanted_apps: i64,
    pub excluded_paths: Vec<String>,
    pub excluded_types: Vec<String>,
    pub excluded_processes: Vec<String>,
    /// How many rules against typical attacks are set to block.
    pub attack_surface_rules: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub name: String,
    pub sid: String,
    pub enabled: bool,
    pub password_required: bool,
    pub password_set_at: Option<Timestamp>,
    pub password_expires: bool,
    pub last_logon_at: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub sid: String,
    pub name: String,
    pub members: Vec<Member>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub name: String,
    pub sid: Option<String>,
    pub kind: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Updates {
    pub last_search_at: Option<Timestamp>,
    pub last_install_at: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitingUpdate {
    pub title: String,
    pub severity: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PastUpdate {
    pub title: String,
    pub at: Option<Timestamp>,
    /// 1 installs, 2 removes.
    pub operation: u8,
    /// 2 worked, 3 worked with errors, 4 failed, 5 cancelled.
    pub result: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hotfix {
    pub id: String,
    pub kind: Option<String>,
    pub installed: Option<Date>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    pub thumbprint: String,
    pub starts_at: Option<Timestamp>,
    pub ends_at: Option<Timestamp>,
    pub algorithm: Option<String>,
    pub key_bits: Option<u32>,
    pub has_key: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    pub name: String,
    pub display: Option<String>,
    /// Running, Stopped and so on.
    pub state: Option<String>,
    /// Auto, Manual, Disabled.
    pub start: Option<String>,
    pub account: Option<String>,
    pub pid: u32,
    pub command: Option<String>,
    pub program: Option<String>,
    pub library: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Task {
    pub name: String,
    pub folder: String,
    pub state: Option<String>,
    pub author: Option<String>,
    pub account: Option<String>,
    /// Whether it runs with administrator rights.
    pub highest: bool,
    pub actions: Vec<Action>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Action {
    pub command: Option<String>,
    pub arguments: Option<String>,
    pub program: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Autorun {
    #[serde(rename = "where")]
    pub place: String,
    pub name: String,
    pub command: Option<String>,
    pub program: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WmiSubscription {
    pub name: String,
    pub kind: String,
    pub command: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Debugger {
    pub program: String,
    pub runs: String,
}

/// A program that starts by itself or listens on a port.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Program {
    pub path: String,
    pub exists: bool,
    /// Valid, NotSigned, HashMismatch and so on.
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub signer: Option<String>,
    /// Whether it is a part of Windows itself.
    #[serde(default)]
    pub windows: bool,
}
