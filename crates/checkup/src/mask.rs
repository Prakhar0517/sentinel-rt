//! Hides who and where, so that an AI can explain a check-up without learning
//! the names of people, computers and addresses.
//!
//! Every name gets a number of its own, such as `USER-1`, and keeps it from one
//! check-up to the next. The list that says who is who stays on this computer.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::LazyLock,
};

use regex_lite::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Facts, events::is_public};

/// A pattern that is compiled once. They are all fixed, and tried by the tests.
macro_rules! pattern {
    ($text:expr) => {
        LazyLock::new(|| {
            #[allow(clippy::expect_used)]
            Regex::new($text).expect("a fixed pattern")
        })
    };
}

/// Names shorter than this, and everyday words, are hidden only where they
/// stand alone. Anywhere else they could be a part of a sentence.
const SHORT: usize = 4;
const EVERYDAY: &[&str] = &[
    "admin",
    "backup",
    "computer",
    "default",
    "domain",
    "guest",
    "local",
    "network",
    "office",
    "print",
    "public",
    "scan",
    "server",
    "service",
    "services",
    "support",
    "system",
    "test",
    "user",
    "users",
    "windows",
    "workgroup",
];
/// Accounts that every Windows has. Their names say nothing about anyone.
const WELL_KNOWN: &[&str] = &[
    "administrator",
    "guest",
    "defaultaccount",
    "wdagutilityaccount",
    "system",
    "localsystem",
    "local service",
    "network service",
    "localservice",
    "networkservice",
    "anonymous logon",
    "everyone",
    "users",
    "administrators",
    "domain users",
    "domain admins",
    "domain computers",
    "enterprise admins",
    "authenticated users",
    "remote desktop users",
    "backup operators",
    "nobody",
];

/// Makers of certificates that everybody knows.
const PUBLIC_CAS: &[&str] = &[
    "digicert",
    "let's encrypt",
    "globalsign",
    "sectigo",
    "godaddy",
    "microsoft",
    "entrust",
    "amazon",
    "google trust",
    "comodo",
    "geotrust",
    "thawte",
    "verisign",
    "isrg",
];

/// Which number stands for which name. Kept in a file on this computer.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Names {
    /// By kind, such as USER. The position in the list is the number.
    numbers: BTreeMap<String, Vec<String>>,
    /// Words that a person asked to hide, such as the name of their company.
    #[serde(default)]
    pub hidden_words: BTreeSet<String>,
}

impl Names {
    /// The stand-in for a name, which is new if the name is.
    fn number(&mut self, kind: &str, name: &str) -> String {
        let known = self.numbers.entry(kind.to_owned()).or_default();
        let position =
            known.iter().position(|n| n.eq_ignore_ascii_case(name)).unwrap_or_else(|| {
                known.push(name.to_owned());
                known.len() - 1
            });
        format!("{kind}-{}", position + 1)
    }

    /// Every stand-in with the name behind it.
    pub fn all(&self) -> Vec<(String, &str)> {
        let mut all = vec![];
        for (kind, names) in &self.numbers {
            all.extend(
                names
                    .iter()
                    .enumerate()
                    .map(|(n, name)| (format!("{kind}-{}", n + 1), name.as_str())),
            );
        }
        all
    }
}

/// Hides the names of one check-up.
pub struct Mask<'a> {
    names: &'a mut Names,
    /// What to look for in any text, in lower case, and what to put there. The longest first.
    anywhere: Vec<(String, String)>,
    /// What to replace only where it stands alone.
    alone: BTreeMap<String, String>,
    /// Names that are often ordinary words too, such as those of shared folders.
    /// They are replaced only if they are spelled exactly like the name.
    exact: Vec<(String, String)>,
}

impl<'a> Mask<'a> {
    /// Learns the names from everything that was read.
    pub fn new(facts: &Facts, names: &'a mut Names) -> Self {
        let mut mask = Self { names, anywhere: vec![], alone: BTreeMap::new(), exact: vec![] };
        if let Some(machine) = &facts.machine {
            mask.learn(&machine.name, "THIS-COMPUTER".into());
            if let Some(domain) = machine.domain.as_deref().filter(|_| machine.in_domain) {
                mask.name("DOMAIN", domain);
            }
        }
        if let Some(run) = &facts.run {
            mask.account(&run.user);
        }
        for user in facts.users.iter().flatten() {
            if !is_well_known(&user.name) {
                let number = mask.name("USER", &user.name);
                mask.learn(&user.sid, number);
            }
        }
        for member in facts.groups.iter().flatten().flat_map(|group| &group.members) {
            if member.kind.as_deref() == Some("Group") {
                mask.account_of(&member.name, "GROUP");
            } else {
                mask.account(&member.name);
            }
        }
        for account in facts.services.iter().flatten().filter_map(|s| s.account.as_deref()) {
            mask.account(account);
        }
        for task in facts.tasks.iter().flatten() {
            task.account.iter().for_each(|account| mask.account(account));
            // The author is often a company or a program. A person has a domain or a computer in front.
            task.author
                .iter()
                .filter(|author| author.contains('\\'))
                .for_each(|author| mask.account(author));
        }
        for share in facts.shares.iter().flatten() {
            mask.exact_name("SHARE", share.name.trim_end_matches('$'));
        }
        for network in facts.networks.iter().flatten().filter_map(|n| n.name.as_deref()) {
            if !network.to_ascii_lowercase().contains("network") {
                mask.exact_name("NETWORK", network);
            }
        }
        for line in facts.hosts_file.iter().flatten() {
            line.split_whitespace()
                .skip(1)
                .filter(|n| *n != "localhost")
                .for_each(|name| mask.host(name));
        }
        if let Some(server) = facts.setting("update_server").ok().and_then(|s| s.text()) {
            let host = server.rsplit("//").next().unwrap_or(server).split([':', '/']).next();
            host.into_iter().for_each(|host| mask.host(host));
        }
        for certificate in facts.certificates.iter().flatten() {
            mask.certificate(&certificate.subject, "CERTIFICATE");
            mask.certificate(&certificate.issuer, "CA");
        }
        mask.events(facts);
        mask.anywhere.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
        mask.exact.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));
        mask
    }

    /// The real name, if this word is a stand-in. An AI knows only those, so
    /// it asks with them.
    pub fn reveal(&self, word: &str) -> Option<String> {
        let word = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
        let this = |(_, stand_in): &&(String, String)| stand_in.eq_ignore_ascii_case(word);
        let own = self.anywhere.iter().find(this).map(|(name, _)| name.clone());
        let listed = || {
            let all = self.names.all().into_iter();
            all.into_iter().find(|(s, _)| s.eq_ignore_ascii_case(word)).map(|(_, n)| n.to_owned())
        };
        own.or_else(listed)
    }

    fn events(&mut self, facts: &Facts) {
        let Some(events) = &facts.events else { return };
        for guessing in &events.sign_ins.guessing {
            guessing.accounts.iter().for_each(|(name, _)| self.account(name));
            guessing.then_worked.iter().for_each(|worked| self.account(&worked.account));
            self.host(&guessing.from);
        }
        events.sign_ins.remote.iter().for_each(|remote| self.account(&remote.user));
        let counted = events.groups.iter().flat_map(|g| &g.values);
        let counted =
            counted.flat_map(|v| v.top.iter().map(|(value, _)| (v.name.as_str(), value.as_str())));
        let moments =
            events.moments.iter().flat_map(|m| &m.values).map(|(n, v)| (n.as_str(), v.as_str()));
        for (name, value) in counted.chain(moments) {
            let is = |words: &[&str]| words.iter().any(|word| name.ends_with(word));
            if is(&["GroupName"]) {
                continue;
            } else if is(&[
                "UserName",
                "AccountName",
                "MemberName",
                "User",
                "UserContext",
                "param7",
            ]) {
                self.account(value);
            } else if is(&["Workstation", "WorkstationName", "ClientName", "ServerName"]) {
                self.host(value.trim_start_matches('\\'));
            } else if is(&["DomainName"]) && !is_well_known(value) {
                self.name("DOMAIN", value);
            }
        }
    }

    /// Learns an account such as `CORP\asha`, `asha@corp.example` or `.\asha`.
    fn account(&mut self, account: &str) {
        self.account_of(account, "USER");
    }

    fn account_of(&mut self, account: &str, kind: &str) {
        // The name of a machine account ends in a dollar sign.
        let account = account.trim().trim_end_matches('$');
        let (domain, name) = account.rsplit_once('\\').unwrap_or(("", account));
        let built_in = [
            "nt authority",
            "builtin",
            "nt service",
            "window manager",
            "font driver host",
            "iis apppool",
        ];
        if built_in.contains(&domain.to_ascii_lowercase().as_str())
            || name.starts_with("S-1-")
            || name.contains('@')
        {
            return;
        }
        let known = |mask: &Self, name: &str| {
            let name = name.to_ascii_lowercase();
            mask.anywhere.iter().any(|(n, _)| *n == name) || mask.alone.contains_key(&name)
        };
        if domain.len() > 1 && !known(self, domain) {
            self.name("DOMAIN", domain);
        }
        if !name.is_empty() && name != "-" && !is_well_known(name) && !known(self, name) {
            self.name(kind, name);
        }
    }

    /// Learns a computer, by its short or its full name.
    fn host(&mut self, name: &str) {
        let short = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
        let known =
            self.anywhere.iter().any(|(n, _)| *n == short) || self.alone.contains_key(&short);
        let is_name = name.chars().any(|c| c.is_ascii_alphabetic()) && !name.contains([':', ' ']);
        if !known && is_name && short != "localhost" {
            self.name("COMPUTER", name);
        }
    }

    fn certificate(&mut self, subject: &str, kind: &str) {
        let lower = subject.to_ascii_lowercase();
        if PUBLIC_CAS.iter().any(|ca| lower.contains(ca)) {
            return;
        }
        for part in subject.split(", ") {
            if let Some(name) = part.strip_prefix("CN=").or_else(|| part.strip_prefix("O=")) {
                let own = self
                    .anywhere
                    .iter()
                    .any(|(known, _)| name.to_ascii_lowercase().contains(known));
                if !own {
                    self.name(kind, name.trim_matches('"'));
                }
            }
        }
    }

    /// Gives a name a number, and learns it.
    fn name(&mut self, kind: &str, name: &str) -> String {
        let number = self.names.number(kind, name);
        self.learn(name, number.clone());
        number
    }

    fn exact_name(&mut self, kind: &str, name: &str) {
        let known = self.anywhere.iter().any(|(known, _)| name.eq_ignore_ascii_case(known));
        if !known && !name.trim().is_empty() {
            let number = self.names.number(kind, name);
            self.alone.entry(name.to_ascii_lowercase()).or_insert_with(|| number.clone());
            self.exact.push((name.to_owned(), number));
        }
    }

    fn learn(&mut self, name: &str, stand_in: String) {
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() {
            return;
        }
        let in_sentences = name.chars().count() < SHORT || EVERYDAY.contains(&name.as_str());
        if in_sentences {
            self.alone.entry(name).or_insert(stand_in);
        } else if !self.anywhere.iter().any(|(known, _)| *known == name) {
            self.anywhere.push((name, stand_in));
        }
    }

    /// A text without names.
    pub fn text(&mut self, text: &str) -> String {
        if let Some(stand_in) = self.alone.get(&text.trim().to_ascii_lowercase()) {
            return stand_in.clone();
        }
        let mut found = Found { text, pieces: vec![] };
        for m in EMAIL.find_iter(text) {
            found.add(m.start(), m.end(), || self.names.number("PERSON", m.as_str()));
        }
        self.known(&mut found);
        for m in ACCOUNT_ID.find_iter(text) {
            found.add(m.start(), m.end(), || self.names.number("ACCOUNT", m.as_str()));
        }
        for m in FILE_SERVER.captures_iter(text) {
            if let Some(server) = m.get(1) {
                let name = server.as_str();
                found.add(server.start(), server.end(), || self.names.number("COMPUTER", name));
            }
            if let Some(share) = m.get(2).filter(|share| !is_of_windows(share.as_str())) {
                let name = share.as_str().trim_end_matches('$');
                found.add(share.start(), share.start() + name.len(), || {
                    self.names.number("SHARE", name)
                });
            }
        }
        for m in PROFILE.captures_iter(text).filter_map(|c| c.get(1)) {
            let shared = ["public", "default", "all users", "default user"];
            if !shared.contains(&m.as_str().to_ascii_lowercase().as_str()) {
                found.add(m.start(), m.end(), || self.names.number("USER", m.as_str()));
            }
        }
        for m in ADDRESS.find_iter(text) {
            let (start, mut address) = (m.start(), m.as_str());
            // A full stop or a colon after an address isn't a part of it, and neither is a port.
            if address.parse::<IpAddr>().is_err() {
                address = address.trim_end_matches(['.', ':']);
            }
            if address.parse::<IpAddr>().is_err() && address.contains('.') {
                address = address.split(':').next().unwrap_or(address);
            }
            if let Some(kind) = kind_of(address) {
                found.add(start, start + address.len(), || self.names.number(kind, address));
            }
        }
        for m in DOMAIN_ACCOUNT.captures_iter(text) {
            let (Some(domain), Some(name)) = (m.get(1), m.get(2)) else { continue };
            let windows = [
                "NT",
                "HKLM",
                "HKCU",
                "HKCR",
                "HKU",
                "HKCC",
                "SOFTWARE",
                "SYSTEM",
                "AUTHORITY",
                "BUILTIN",
                "SERVICE",
                "MANAGER",
                "HOST",
                "MACHINE",
                "PROTOCOLS",
                "SCHANNEL",
                "WSMAN",
                "APPPOOL",
                "SECURITY",
                "HARDWARE",
            ];
            if windows.contains(&domain.as_str()) {
                continue;
            }
            found
                .add(domain.start(), domain.end(), || self.names.number("DOMAIN", domain.as_str()));
            // The pattern stops at a space, but "Domain Admins" is one name.
            let rest = text[name.start()..].to_ascii_lowercase();
            if !WELL_KNOWN.iter().any(|known| rest.starts_with(known)) {
                found.add(name.start(), name.end(), || self.names.number("USER", name.as_str()));
            }
        }
        found.assemble()
    }

    /// Finds the learned names, and the words that a person asked to hide.
    fn known(&mut self, found: &mut Found) {
        let lower = found.text.to_ascii_lowercase();
        for word in self.names.hidden_words.clone() {
            for (start, _) in lower.match_indices(&word.to_ascii_lowercase()) {
                found.add(start, start + word.len(), || self.names.number("HIDDEN", &word));
            }
        }
        let in_word = |c: char| c.is_alphanumeric() || c == '_';
        for (name, stand_in) in &self.anywhere {
            for (start, _) in lower.match_indices(name.as_str()) {
                let end = start + name.len();
                let inside = lower[..start].chars().next_back().is_some_and(in_word)
                    || lower[end..].chars().next().is_some_and(in_word);
                if !inside {
                    found.add(start, end, || stand_in.clone());
                }
            }
        }
        for (name, stand_in) in &self.exact {
            for (start, _) in found.text.match_indices(name.as_str()) {
                let end = start + name.len();
                let inside = found.text[..start].chars().next_back().is_some_and(in_word)
                    || found.text[end..].chars().next().is_some_and(in_word);
                if !inside {
                    found.add(start, end, || stand_in.clone());
                }
            }
        }
        // After a domain or a computer, even an everyday word is a name.
        for m in AFTER_DOMAIN.captures_iter(found.text).filter_map(|c| c.get(1)) {
            if let Some(stand_in) = self.alone.get(&m.as_str().to_ascii_lowercase()) {
                found.add(m.start(), m.end(), || stand_in.clone());
            }
        }
    }

    /// The same for every text in a piece of JSON, except versions, which can
    /// look like addresses.
    pub fn json(&mut self, value: Value) -> Value {
        match value {
            Value::String(text) => Value::String(self.text(&text)),
            Value::Array(list) => list.into_iter().map(|v| self.json(v)).collect(),
            Value::Object(fields) => {
                let mut hidden = serde_json::Map::new();
                for (name, value) in fields {
                    let value = if name.contains("version") { value } else { self.json(value) };
                    hidden.insert(self.text(&name), value);
                }
                Value::Object(hidden)
            }
            other => other,
        }
    }
}

static EMAIL: LazyLock<Regex> = pattern!(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+");
/// Accounts of one computer, one domain or Entra ID. Shorter ids are the same everywhere.
static ACCOUNT_ID: LazyLock<Regex> = pattern!(r"S-1-(5-21|12-1)(-[0-9]+)+");
/// `\\\\server\\share`
static FILE_SERVER: LazyLock<Regex> =
    pattern!(r#"(?:^|[^\\])\\\\([A-Za-z0-9][A-Za-z0-9._-]*)\\([^\\/:*?"<>|\s]+)?"#);
static PROFILE: LazyLock<Regex> = pattern!(r"(?i)\\Users\\([^\\/:*?<>|]+)");
static ADDRESS: LazyLock<Regex> = pattern!(r"[0-9A-Fa-f:]*[0-9A-Fa-f]*[.:][0-9A-Fa-f:.]+");
static DOMAIN_ACCOUNT: LazyLock<Regex> =
    pattern!(r"(?:^|[\s'(,;])([A-Z][A-Z0-9-]{1,14})\\([A-Za-z0-9._-]+)(?:$|[\s').,;])");
static AFTER_DOMAIN: LazyLock<Regex> = pattern!(r"[A-Za-z0-9-]\\([A-Za-z0-9._ -]+)$");

/// What kind of stand-in an address gets. `None` for those that are the same everywhere.
fn kind_of(address: &str) -> Option<&'static str> {
    let ip = address.parse::<IpAddr>().ok()?.to_canonical();
    // The address at which Azure answers its own virtual machines.
    let same_everywhere =
        ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || address == "168.63.129.16";
    let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast() || v4.octets()[0] == 0);
    if same_everywhere || broadcast {
        return None;
    }
    Some(if is_public(address) { "PUBLIC-IP" } else { "PRIVATE-IP" })
}

/// A shared folder that Windows itself makes.
fn is_of_windows(share: &str) -> bool {
    let share = share.to_ascii_lowercase();
    ["admin$", "ipc$", "print$", "sysvol", "netlogon"].contains(&share.as_str())
        || (share.len() == 2 && share.ends_with('$'))
}

fn is_well_known(name: &str) -> bool {
    WELL_KNOWN.contains(&name.trim().to_ascii_lowercase().as_str())
}

/// The parts of a text that get a stand-in. Whatever is found first counts.
struct Found<'t> {
    text: &'t str,
    pieces: Vec<(usize, usize, String)>,
}

impl Found<'_> {
    fn add(&mut self, start: usize, end: usize, stand_in: impl FnOnce() -> String) {
        if self.pieces.iter().all(|(s, e, _)| end <= *s || *e <= start) {
            self.pieces.push((start, end, stand_in()));
        }
    }

    fn assemble(mut self) -> String {
        self.pieces.sort();
        let (mut done, mut from) = (String::new(), 0);
        for (start, end, stand_in) in &self.pieces {
            done += &self.text[from..*start];
            done += stand_in;
            from = *end;
        }
        done + &self.text[from..]
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{Member, Port, rules::tests::sound};

    fn hide(facts: &Facts, text: &str) -> String {
        Mask::new(facts, &mut Names::default()).text(text)
    }

    #[test]
    fn known_names_are_hidden_wherever_they_appear() {
        let facts = sound();
        for (text, hidden) in [
            ("SRV-FILES-01", "THIS-COMPUTER"),
            ("The computer srv-files-01 restarted", "The computer THIS-COMPUTER restarted"),
            ("srv-files-01.corp.example", "THIS-COMPUTER.DOMAIN-1"),
            (r"CORP\asha", r"DOMAIN-2\USER-1"),
            ("Signed in: asha.", "Signed in: USER-1."),
            (r"C:\Users\asha\AppData\x.exe", r"C:\Users\USER-1\AppData\x.exe"),
            (r"C:\Users\somebody.else\x.exe", r"C:\Users\USER-2\x.exe"),
            ("fasha and ashamed", "fasha and ashamed"),
        ] {
            assert_eq!(hide(&facts, text), hidden);
        }
    }

    #[test]
    fn addresses_keep_only_their_kind() {
        let facts = sound();
        assert_eq!(
            hide(&facts, "from 10.20.0.77 to 10.20.0.77"),
            "from PRIVATE-IP-1 to PRIVATE-IP-1"
        );
        assert_eq!(hide(&facts, "203.0.113.9:3389"), "PUBLIC-IP-1:3389");
        assert_eq!(hide(&facts, "10.20.99.0/24"), "PRIVATE-IP-1/24");
        assert_eq!(hide(&facts, "fe80::fe6b:5eae:b9d3:3d47%4"), "PRIVATE-IP-1%4");
        assert_eq!(hide(&facts, "2001:4860:4860::8888"), "PUBLIC-IP-1");
        for kept in [
            "127.0.0.1",
            "0.0.0.0",
            "::",
            "::1",
            "10:30:15",
            "build 10.0.20348.6019",
            "version 2.3",
        ] {
            assert_eq!(hide(&facts, kept), kept);
        }
    }

    #[test]
    fn unknown_people_and_places_are_recognized_by_their_form() {
        let facts = sound();
        assert_eq!(hide(&facts, "mail to tom.smith@other.example now"), "mail to PERSON-1 now");
        assert_eq!(hide(&facts, r"\\nas07\profiles\x"), r"\\COMPUTER-1\SHARE-2\x");
        assert_eq!(hide(&facts, "S-1-5-21-7-8-9-1105"), "ACCOUNT-1");
        assert_eq!(
            hide(&facts, "S-1-5-18 and S-1-5-32-544"),
            "S-1-5-18 and S-1-5-32-544",
            "the same on every Windows"
        );
        assert_eq!(
            hide(&facts, r"OTHERCORP\tom"),
            r"DOMAIN-3\USER-2",
            "someone from another domain"
        );
        assert_eq!(hide(&facts, r"NT AUTHORITY\SYSTEM"), r"NT AUTHORITY\SYSTEM");
        assert_eq!(hide(&facts, r"HKLM\SOFTWARE and C:\Windows"), r"HKLM\SOFTWARE and C:\Windows");
    }

    #[test]
    fn what_belongs_to_windows_stays() {
        let mut facts = sound();
        let key = r"HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
        assert_eq!(hide(&facts, key), key);
        assert_eq!(
            hide(&facts, r"CORP\Domain Admins, CORP\asha"),
            r"DOMAIN-2\Domain Admins, DOMAIN-2\USER-1"
        );
        facts.events.as_mut().unwrap().moments.push(crate::events::Moment {
            at: "2026-12-20T00:00:00Z".parse().unwrap(),
            until: "2026-12-20T00:00:00Z".parse().unwrap(),
            count: 1,
            source: "x".into(),
            id: 1,
            values: vec![
                ("TargetServerName".into(), "localhost".into()),
                ("TargetUserName".into(), "SRV-FILES-01$".into()),
                ("SubjectUserName".into(), "OTHER-PC$".into()),
            ],
        });
        assert_eq!(hide(&facts, "localhost"), "localhost");
        assert_eq!(hide(&facts, "SRV-FILES-01$"), "THIS-COMPUTER$");
        assert_eq!(hide(&facts, "OTHER-PC$ signed in"), "USER-2$ signed in");
    }

    #[test]
    fn a_shared_folder_named_like_a_word_leaves_sentences_alone() {
        let facts = sound(); // It shares a folder named "Data".
        assert_eq!(hide(&facts, "You would lose all data."), "You would lose all data.");
        assert_eq!(hide(&facts, r"Data (D:\x) is open"), r"SHARE-1 (D:\x) is open");
        assert_eq!(hide(&facts, r"\\nas07\data\x"), r"\\COMPUTER-1\SHARE-1\x");
        assert_eq!(hide(&facts, r"\\nas07\finance\x"), r"\\COMPUTER-1\SHARE-2\x");
    }

    #[test]
    fn everyday_words_stay_in_sentences() {
        let mut facts = sound();
        let user = facts.users.as_mut().unwrap();
        user[0].name = "Backup".into();
        assert_eq!(hide(&facts, "Backup"), "USER-2");
        assert_eq!(hide(&facts, "The last backup worked"), "The last backup worked");
        assert_eq!(hide(&facts, r"SRV-FILES-01\Backup"), r"THIS-COMPUTER\USER-2");
    }

    #[test]
    fn a_renamed_administrator_is_a_person() {
        let mut facts = sound();
        facts.users.as_mut().unwrap()[0].name = "thebigboss".into();
        assert_eq!(hide(&facts, "thebigboss is here"), "USER-2 is here");
        assert_eq!(hide(&sound(), "Administrator is here"), "Administrator is here");
    }

    #[test]
    fn numbers_stay_the_same_next_time() {
        let mut names = Names::default();
        let first = Mask::new(&sound(), &mut names).text("10.9.9.9 and 10.8.8.8");
        let saved = serde_json::to_string(&names).unwrap();
        let mut names: Names = serde_json::from_str(&saved).unwrap();
        let mut changed = sound();
        changed.users.as_mut().unwrap().clear();
        assert_eq!(Mask::new(&changed, &mut names).text("10.9.9.9 and 10.8.8.8"), first);
        let who: BTreeMap<_, _> = names.all().into_iter().collect();
        assert!(who.values().any(|name| *name == "10.9.9.9"), "{who:?}");
    }

    #[test]
    fn words_of_your_own_are_hidden_everywhere() {
        let mut names = Names::default();
        names.hidden_words.insert("Contoso".into());
        let mut mask = Mask::new(&sound(), &mut names);
        assert_eq!(
            mask.text("The CONTOSO Payroll service, C:\\ContosoApps"),
            "The HIDDEN-1 Payroll service, C:\\HIDDEN-1Apps"
        );
    }

    /// The promise of the whole module.
    #[test]
    fn nothing_that_identifies_anyone_is_left() {
        let mut facts = sound();
        facts.groups.as_mut().unwrap()[1].members.push(Member {
            name: r"CORP\maria.lopez".into(),
            sid: Some("S-1-5-21-9-9-9-1234".into()),
            kind: Some("User".into()),
        });
        facts.ports.as_mut().unwrap().push(Port {
            protocol: "tcp".into(),
            address: "10.20.0.15".into(),
            port: 80,
            pid: 1,
            process: None,
            program: Some(r"C:\Users\maria.lopez\app.exe".into()),
        });
        facts.events.as_mut().unwrap().sign_ins.remote.push(crate::events::Remote {
            user: r"CORP\tom.becker".into(),
            from: "198.51.100.4".into(),
            count: 1,
            first: "2026-12-20T00:00:00Z".parse().unwrap(),
            last: "2026-12-20T00:00:00Z".parse().unwrap(),
        });
        let mut names = Names::default();
        let mut mask = Mask::new(&facts, &mut names);
        let findings = crate::evaluate(&facts);
        let hidden = format!(
            "{}{}",
            mask.json(serde_json::to_value(&facts).unwrap()),
            mask.json(serde_json::to_value(&findings).unwrap())
        );
        let hidden = hidden.to_lowercase();
        for secret in [
            "srv-files-01",
            "corp",
            "asha",
            "maria",
            "lopez",
            "tom.becker",
            "10.20.0",
            "198.51.100",
            "s-1-5-21-",
        ] {
            assert!(
                !hidden.contains(secret),
                "{secret} is still in there: {}",
                &hidden[hidden.find(secret).unwrap().saturating_sub(80)..][..160]
            );
        }
        assert!(hidden.contains("version\":\"26.06"), "versions are kept");
    }
}
