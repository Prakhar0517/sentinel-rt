//! What well-known events mean, in plain words. The text is in `meanings.txt`.

use std::{collections::HashMap, sync::LazyLock};

use serde::{Deserialize, Serialize};

/// How much an event deserves a person's attention.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Weight {
    Important,
    Notable,
    Routine,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meaning {
    pub weight: Weight,
    pub title: &'static str,
    /// Empty if the title says it all.
    pub means: String,
    /// What to do about it. Empty if nothing is needed.
    pub advice: String,
    /// The values worth counting.
    pub values: Vec<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    /// What a person would call it, such as "From".
    pub label: &'static str,
    /// The names it goes by in the event. Older events have a number instead.
    pub names: Vec<&'static str>,
}

impl Value {
    /// `Name|4` or `Label=Name|4`.
    fn parse(text: &'static str) -> Self {
        let (label, names) = text.split_once('=').unwrap_or(("", text));
        let names: Vec<_> = names.split('|').collect();
        Self { label: if label.is_empty() { usual_label(names[0]) } else { label }, names }
    }
}

/// What a value is called in most events.
fn usual_label(name: &str) -> &'static str {
    match name {
        "TargetUserName" => "Account",
        "SubjectUserName" | "ModifyingUser" => "By",
        "IpAddress" | "IPString" | "Address" | "ClientAddress" | "SourceAddress"
        | "Workstation" | "TargetDomainName" => "From",
        "LogonType" => "How",
        "TargetServerName" => "To",
        "ProcessName" | "Process Name" | "NewProcessName" | "ImagePath" | "ServiceFileName"
        | "AppName" => "Program",
        "ModuleName" => "Failed in",
        "ServiceName" => "Service",
        "TaskName" => "Task",
        "MemberName" | "MemberSid" => "Member",
        "User" | "UserName" | "TargetUser" | "AccountName" => "User",
        "UserContext" => "Runs as",
        "RuleName" => "Rule",
        "ModifyingApplication" => "With",
        "updateTitle" => "Update",
        "errorCode" => "Error",
        "Threat Name" => "Malware",
        "Action Name" => "Done",
        "Path" | "FilePath" | "File Name" => "File",
        "New Value" => "Now",
        "ShareName" => "Folder",
        "ServerName" | "Server" => "Server",
        "ClientName" => "Computer",
        "DriverName" | "DeviceName" => "Driver",
        "DeviceInstanceID" | "DeviceDescription" => "Device",
        "DestPort" => "Port",
        "Name" => "Network",
        "Channel" => "Log",
        "CSEExtensionName" => "Part",
        "BugcheckCode" => "Code",
        "QueryName" => "Name",
        "ObjectName" | "SettingType" => "Setting",
        "OldTargetUserName" => "Old name",
        "NewTargetUserName" => "New name",
        _ => "",
    }
}

/// The meaning of an event, if it is one of the well-known ones.
pub fn meaning(source: &str, id: u32) -> Option<&'static Meaning> {
    static ALL: LazyLock<Meanings> = LazyLock::new(|| parse(include_str!("meanings.txt")));
    ALL.get(source)?.get(&id)
}

/// By source, then by number.
type Meanings = HashMap<&'static str, HashMap<u32, Meaning>>;

fn parse(text: &'static str) -> Meanings {
    let mut all = Meanings::new();
    let mut sources: Vec<&str> = vec![];
    // The entry being read, and the numbers it is for.
    let mut entry: Option<(Vec<u32>, Meaning)> = None;
    for line in text.lines().chain(["# "]) {
        let details = line.strip_prefix("  ").map(str::trim);
        if let (Some(details), Some((_, meaning))) = (details, &mut entry) {
            if let Some(values) = details.strip_prefix("values:") {
                meaning.values = values.split(',').map(|v| Value::parse(v.trim())).collect();
            } else if let Some(advice) = details.strip_prefix('>') {
                add(&mut meaning.advice, advice.trim());
            } else {
                add(&mut meaning.means, details);
            }
            continue;
        }
        if let Some((numbers, meaning)) = entry.take() {
            for source in &sources {
                let known = all.entry(source).or_default();
                known.extend(numbers.iter().map(|id| (*id, meaning.clone())));
            }
        }
        if let Some(names) = line.strip_prefix("# ") {
            sources = names.split('|').map(str::trim).collect();
        } else if !sources.is_empty() {
            entry = heading(line);
        }
    }
    all
}

/// `1, 2 ! Something happened`
fn heading(line: &'static str) -> Option<(Vec<u32>, Meaning)> {
    let (numbers, title) = line.split_at(line.find(['!', '~', '-'])?);
    let weight = match title.as_bytes()[0] {
        b'!' => Weight::Important,
        b'~' => Weight::Notable,
        _ => Weight::Routine,
    };
    let numbers = numbers.split(',').map(|n| n.trim().parse().ok()).collect::<Option<_>>()?;
    let (means, advice) = (String::new(), String::new());
    Some((numbers, Meaning { weight, title: title[1..].trim(), means, advice, values: vec![] }))
}

fn add(text: &mut String, more: &str) {
    if !text.is_empty() {
        text.push(' ');
    }
    text.push_str(more);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    const EXAMPLE: &str = "\
Notes before the first source are left out.
  12 ! Not an event

# Some Service | Microsoft-Windows-Some Service

7031 ! A service crashed
  values: Service=param1, AppName|1
  It stopped
  by itself.
  > Look for an update.
  > Then look again.
1, 2 - Nothing special
5 ~ Maybe

# Another
7031 - Something else
";

    #[test]
    fn reads_the_list() {
        let all = parse(EXAMPLE);
        let crashed = Meaning {
            weight: Weight::Important,
            title: "A service crashed",
            means: "It stopped by itself.".into(),
            advice: "Look for an update. Then look again.".into(),
            values: vec![
                Value { label: "Service", names: vec!["param1"] },
                Value { label: "Program", names: vec!["AppName", "1"] },
            ],
        };
        assert_eq!(all["Some Service"][&7031], crashed);
        assert_eq!(all["Microsoft-Windows-Some Service"][&7031], crashed);
        assert_eq!(all["Some Service"][&1], all["Some Service"][&2]);
        assert_eq!(all["Some Service"][&2].weight, Weight::Routine);
        assert_eq!(all["Some Service"][&5].weight, Weight::Notable);
        assert_eq!(all["Another"][&7031].title, "Something else");
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn finds_an_event_by_its_source_and_number() {
        assert_eq!(meaning("Service Control Manager", 7031).unwrap().weight, Weight::Important);
        assert_eq!(meaning("Service Control Manager", 1), None);
        assert_eq!(meaning("Someone Else", 7031), None);
    }

    /// The list is written by hand, so a slip in it must not go unnoticed.
    #[test]
    fn every_entry_is_well_formed() {
        let text = include_str!("meanings.txt");
        let entries = &text[text.find("\n# ").unwrap()..];
        let numbers = entries.lines().filter(|l| l.starts_with(|c: char| c.is_ascii_digit()));
        let (mut seen, mut count, mut source) = (std::collections::HashSet::new(), 0, "");
        for line in entries.lines() {
            if let Some(name) = line.strip_prefix("# ") {
                source = name;
            } else if line.starts_with(|c: char| c.is_ascii_digit()) {
                let (ids, title) = line
                    .split_once([' ', ','])
                    .map(|_| {
                        line.split_at(
                            line.find(['!', '~', '-']).unwrap_or_else(|| panic!("no mark: {line}")),
                        )
                    })
                    .unwrap();
                assert!(title.chars().count() < 110, "too long: {line}");
                assert!(!title.ends_with('.'), "a title has no full stop: {line}");
                for id in ids.trim().split(", ") {
                    let id: u32 = id.parse().unwrap_or_else(|_| panic!("not a number: {line}"));
                    assert!(seen.insert((source, id)), "twice: {source} {id}");
                    count += 1;
                }
            } else if !line.is_empty() {
                assert!(line.starts_with("  "), "not indented: {line}");
                let sentence = !line.trim_start().starts_with("values:");
                assert!(!sentence || line.ends_with(['.', ')']) || line.contains(": "), "{line}");
            }
        }
        assert!(numbers.count() > 250 && count > 350, "{count}");
        for (source, known) in parse(text) {
            for (id, value) in
                known.iter().flat_map(|(id, m)| m.values.iter().map(move |v| (id, v)))
            {
                assert!(!value.label.is_empty(), "{source} {id}: {value:?} has no label");
            }
        }
        let all: usize = parse(text).values().map(HashMap::len).sum();
        assert!(all >= count, "{all} read of {count}");
    }
}
