p='/home/claude/sentinel-rt/crates/checkup/src/mask.rs'
s=open(p).read()
a=s.index("/// Which number stands for which name."); b=s.index("#[cfg(test)]")
s=s[:a]+r'''/// Makers of certificates that everybody knows.
const PUBLIC_CAS: &[&str] = &[
    "digicert", "let's encrypt", "globalsign", "sectigo", "godaddy", "microsoft", "entrust",
    "amazon", "google trust", "comodo", "geotrust", "thawte", "verisign", "isrg",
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
        let position = known.iter().position(|n| n.eq_ignore_ascii_case(name)).unwrap_or_else(|| {
            known.push(name.to_owned());
            known.len() - 1
        });
        format!("{kind}-{}", position + 1)
    }

    /// Every stand-in with the name behind it.
    pub fn all(&self) -> Vec<(String, &str)> {
        let mut all = vec![];
        for (kind, names) in &self.numbers {
            all.extend(names.iter().enumerate().map(|(n, name)| (format!("{kind}-{}", n + 1), name.as_str())));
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
}

impl<'a> Mask<'a> {
    /// Learns the names from everything that was read.
    pub fn new(facts: &Facts, names: &'a mut Names) -> Self {
        let mut mask = Self { names, anywhere: vec![], alone: BTreeMap::new() };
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
            task.author.iter().filter(|author| author.contains('\\')).for_each(|author| mask.account(author));
        }
        for share in facts.shares.iter().flatten() {
            mask.name("SHARE", share.name.trim_end_matches('$'));
        }
        for network in facts.networks.iter().flatten().filter_map(|n| n.name.as_deref()) {
            if !network.to_ascii_lowercase().contains("network") {
                mask.name("NETWORK", network);
            }
        }
        for line in facts.hosts_file.iter().flatten() {
            line.split_whitespace().skip(1).filter(|n| *n != "localhost").for_each(|name| mask.host(name));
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
        mask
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
        let counted = counted.flat_map(|v| v.top.iter().map(|(value, _)| (v.name.as_str(), value.as_str())));
        let moments = events.moments.iter().flat_map(|m| &m.values).map(|(n, v)| (n.as_str(), v.as_str()));
        for (name, value) in counted.chain(moments) {
            let is = |words: &[&str]| words.iter().any(|word| name.ends_with(word));
            if is(&["GroupName"]) {
                continue;
            } else if is(&["UserName", "AccountName", "MemberName", "User", "UserContext", "param7"]) {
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
        let (domain, name) = account.trim().trim_end_matches('$').rsplit_once('\\').unwrap_or(("", account.trim()));
        let built_in = ["nt authority", "builtin", "nt service", "window manager", "font driver host", "iis apppool"];
        if built_in.contains(&domain.to_ascii_lowercase().as_str()) || name.starts_with("S-1-") || name.contains('@') {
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
        let known = self.anywhere.iter().any(|(n, _)| *n == short) || self.alone.contains_key(&short);
        let is_name = name.chars().any(|c| c.is_ascii_alphabetic()) && !name.contains([':', ' ']);
        if !known && is_name {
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
                let own = self.anywhere.iter().any(|(known, _)| name.to_ascii_lowercase().contains(known));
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
        for m in FILE_SERVER.captures_iter(text).filter_map(|c| c.get(1)) {
            found.add(m.start(), m.end(), || self.names.number("COMPUTER", m.as_str()));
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
            let windows = ["HKLM", "HKCU", "HKCR", "HKU", "HKCC", "SOFTWARE", "SYSTEM", "AUTHORITY", "BUILTIN", "SERVICE", "MANAGER", "HOST", "MACHINE", "PROTOCOLS", "SCHANNEL", "WSMAN", "APPPOOL", "SECURITY", "HARDWARE"];
            if !windows.contains(&domain.as_str()) && !is_well_known(name.as_str()) {
                found.add(domain.start(), domain.end(), || self.names.number("DOMAIN", domain.as_str()));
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
                let inside = lower[..start].chars().next_back().is_some_and(in_word) || lower[end..].chars().next().is_some_and(in_word);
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
static FILE_SERVER: LazyLock<Regex> = pattern!(r"(?:^|[^\\])\\\\([A-Za-z0-9][A-Za-z0-9._-]*)\\");
static PROFILE: LazyLock<Regex> = pattern!(r"(?i)\\Users\\([^\\/:*?<>|]+)");
static ADDRESS: LazyLock<Regex> = pattern!(r"[0-9A-Fa-f:]*[0-9A-Fa-f]*[.:][0-9A-Fa-f:.]+");
static DOMAIN_ACCOUNT: LazyLock<Regex> = pattern!(r"(?:^|[\s'(,;])([A-Z][A-Z0-9-]{1,14})\\([A-Za-z0-9._-]+)(?:$|[\s').,;])");
static AFTER_DOMAIN: LazyLock<Regex> = pattern!(r"[A-Za-z0-9-]\\([A-Za-z0-9._ -]+)$");

/// What kind of stand-in an address gets. `None` for those that are the same everywhere.
fn kind_of(address: &str) -> Option<&'static str> {
    let ip = address.parse::<IpAddr>().ok()?.to_canonical();
    // The address at which Azure answers its own virtual machines.
    let same_everywhere = ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || address == "168.63.129.16";
    let broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast() || v4.octets()[0] == 0);
    if same_everywhere || broadcast {
        return None;
    }
    Some(if is_public(address) { "PUBLIC-IP" } else { "PRIVATE-IP" })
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

'''+s[b:]
s=s.replace('''use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};''','''use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    sync::LazyLock,
};

use regex_lite::Regex;
use serde::{Deserialize, Serialize};''')
s=s.replace('''/// Names shorter than this, and everyday words,''','''/// A pattern that is compiled once. They are all fixed, and tried by the tests.
macro_rules! pattern {
    ($text:expr) => {
        LazyLock::new(|| {
            #[allow(clippy::expect_used)]
            Regex::new($text).expect("a fixed pattern")
        })
    };
}

/// Names shorter than this, and everyday words,''')
s=s.replace("let who: BTreeMap<_, _> = names.all().collect();","let who: BTreeMap<_, _> = names.all().into_iter().collect();")
open(p,'w').write(s)
