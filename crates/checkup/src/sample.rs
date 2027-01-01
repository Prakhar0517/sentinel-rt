//! A made-up check-up, for showing what a report looks like without showing
//! anyone's computer. It goes through the same counting and the same rules.

use std::collections::HashMap;

use jiff::{SignedDuration, Timestamp, civil::Weekday, tz::TimeZone};
use serde_json::Value;

use crate::{
    Facts, SCRIPT, Setting,
    events::{Attempts, Event, Events, Level, LogRead, Tally},
};

const FACTS: &str = include_str!("../assets/sample.json");
const EVENTS: &str = include_str!("../assets/sample-events.txt");

/// A session host five days after someone got in, and how it was a month earlier.
pub fn sample() -> Option<(Facts, Facts)> {
    let now = facts()?;
    let mut before = now.clone();
    let at = now.run.as_ref()?.at - SignedDuration::from_hours(24 * 37);
    before.run.as_mut()?.at = at;
    before.events = Some(events(at)?);
    before.services.as_mut()?.retain(|s| s.name != "UpdHelper");
    before.ports.as_mut()?.retain(|p| p.port != 8443);
    before.firewall_rules.as_mut()?.retain(|r| r.name != "Update Helper");
    before.users.as_mut()?.retain(|u| u.name != "helpdesk2");
    before.groups.as_mut()?.iter_mut().for_each(|group| {
        group.members.retain(|member| !member.name.ends_with("helpdesk2"));
    });
    before.hotfixes.as_mut()?.remove(0);
    before.updates_waiting = Some(vec![]);
    before.updates_history.as_mut()?.retain(|u| u.at.is_some_and(|then| then < at));
    before.software.as_mut()?.retain(|s| !s.name.starts_with("7-Zip"));
    let defender = before.defender.as_mut()?;
    (defender.real_time, defender.tamper_protection) = (true, true);
    defender.excluded_paths.pop();
    defender.signatures_at = Some(at);
    before.smb_server.as_mut()?.smb1 = true;
    let nla = before.registry.as_mut()?.get_mut("rdp_nla")?;
    nla.value = Some(0.into());
    Some((before, now))
}

fn facts() -> Option<Facts> {
    let mut parts: HashMap<String, Value> = serde_json::from_str(FACTS).ok()?;
    let registry = parts.remove("registry")?;
    let mut facts = Facts::default();
    for (part, value) in parts {
        facts.set(&part, value).ok()?;
    }
    // The script knows where each setting is.
    let settings = SCRIPT.lines().filter_map(|line| line.trim().strip_prefix("@('"));
    facts.registry = Some(
        settings
            .filter_map(|line| {
                let (key, place) = line.split_once("',")?;
                let (path, name) = place.trim_end_matches([',', ')']).rsplit_once(',')?;
                let text = |part: &str| part.trim().trim_matches(['\'', '"']).to_owned();
                let setting = Setting {
                    path: known_folder(&text(path)),
                    name: text(name),
                    value: registry.get(key).cloned(),
                };
                Some((key.to_owned(), setting))
            })
            .collect(),
    );
    // Whatever the list doesn't mention is as Windows sets it up: users may read and run it.
    let usual = "O:BAG:BAD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)";
    let programs = facts.programs.iter().flatten().map(|program| program.path.as_str());
    let folders = programs.clone().filter_map(|path| Some(path.rsplit_once('\\')?.0));
    let search = facts.search_path.iter().flatten().map(|path| path.trim_end_matches('\\'));
    let paths: Vec<_> = programs.chain(folders).chain(search).map(str::to_owned).collect();
    let permissions = facts.permissions.as_mut()?;
    for path in paths {
        if !permissions.keys().any(|known| known.eq_ignore_ascii_case(&path)) {
            permissions.insert(path, Some(usual.into()));
        }
    }
    facts.events = Some(events(facts.run.as_ref()?.at)?);
    Some(facts)
}

/// The folders to which the script gives a short name.
fn known_folder(path: &str) -> String {
    SCRIPT
        .lines()
        .filter_map(|line| line.trim().strip_prefix('$')?.split_once(" = '"))
        .filter(|(_, folder)| folder.starts_with("HKLM:"))
        .find_map(|(name, folder)| {
            let rest = path.strip_prefix('$')?.strip_prefix(name)?;
            (rest.is_empty() || rest.starts_with('\\'))
                .then(|| format!("{}{rest}", folder.trim_end_matches('\'')))
        })
        .unwrap_or_else(|| path.to_owned())
}

/// The events of the 30 days before `until`.
fn events(until: Timestamp) -> Option<Events> {
    let since = until - SignedDuration::from_hours(24 * 30);
    let (mut tally, mut attempts) = (Tally::new(since, until, TimeZone::UTC), Attempts::default());
    let (mut logs, mut chance): (Vec<LogRead>, _) = (vec![], Chance(0x5eed));
    for line in EVENTS.lines().skip_while(|line| !line.starts_with("LOG Security")) {
        if let Some(log) = line.strip_prefix("LOG ") {
            let fields: Vec<_> = log.split(" | ").collect();
            let [name, oldest, megabytes] = fields[..] else { return None };
            // A log that reached back to one day now had room for as many days before.
            let oldest: Option<Timestamp> = oldest.parse().ok();
            let held = oldest.map(|o| {
                "2027-01-02T09:30:00Z".parse::<Timestamp>().ok().map(|now| now.duration_since(o))
            });
            logs.push(LogRead {
                name: name.into(),
                enabled: true,
                records: Some(0),
                max_bytes: megabytes.parse::<u64>().ok().map(|mb| mb << 20),
                stops_when_full: false,
                read: 0,
                oldest: held.flatten().map(|held| until - held),
                problem: None,
            });
            continue;
        }
        let fields: Vec<_> = line.split('|').map(str::trim).collect();
        let [often, source, id, level, values, text] = fields[..] else { continue };
        let log = logs.last_mut()?;
        let from = log.oldest.map_or(until, |oldest| oldest.max(since));
        for (n, at) in moments(often, from, until, &mut chance).into_iter().enumerate() {
            let event = Event {
                log: log.name.clone(),
                source: source.into(),
                id: id.parse().ok()?,
                level: serde_json::from_value::<Level>(level.into()).ok()?,
                at,
                data: chosen(values, n, &mut chance),
            };
            tally.add(&event, || Some(text.into()));
            attempts.add(&event);
            log.read += 1;
        }
        log.records = Some(log.read);
    }
    logs.sort_by(|a, b| a.name.cmp(&b.name));
    let (groups, moments) = tally.finish();
    Some(Events {
        since,
        until,
        first_day: TimeZone::UTC.to_datetime(since).date(),
        offset_secs: 0,
        logs,
        groups,
        moments,
        sign_ins: attempts.finish(),
    })
}

/// When a kind of event happened, by the first column of the list.
fn moments(often: &str, from: Timestamp, until: Timestamp, chance: &mut Chance) -> Vec<Timestamp> {
    let words: Vec<_> = often.split(' ').collect();
    let mut all: Vec<Timestamp> = match words[..] {
        ["at", ..] => words[1..].iter().filter_map(|moment| moment.parse().ok()).collect(),
        ["burst", start, count, minutes] => {
            let number = |text: &str| text.parse::<i64>().unwrap_or(1);
            let (count, seconds) = (number(count), number(minutes) * 60);
            let start: Option<Timestamp> = start.parse().ok();
            start.map_or(vec![], |start| {
                (0..count).map(|n| start + SignedDuration::from_secs(n * seconds / count)).collect()
            })
        }
        _ => {
            let daily: u64 = often.parse().unwrap_or(0);
            let mut all = vec![];
            let mut day = TimeZone::UTC.to_datetime(from).date();
            while let Ok(start) = day.to_zoned_datetime(TimeZone::UTC) {
                if start.timestamp() > until {
                    break;
                }
                let weekend = matches!(day.weekday(), Weekday::Saturday | Weekday::Sunday);
                let usual = if weekend { daily / 4 } else { daily };
                // A day is never quite like the other: up to a fifth more or less.
                let count = usual * 4 / 5 + chance.below(usual * 2 / 5 + 1);
                for _ in 0..count {
                    // Two draws make the middle of the day busier than the night.
                    let second = (chance.below(86_400) + chance.below(86_400)) / 2;
                    all.push(
                        start.timestamp()
                            + SignedDuration::from_secs(i64::try_from(second).unwrap_or(0)),
                    );
                }
                let Ok(next) = day.tomorrow() else { break };
                day = next;
            }
            all
        }
    };
    all.retain(|at| (from..=until).contains(at));
    all
}

/// `NAME=CHOICE, CHOICE; NAME=CHOICE` with one choice each.
fn chosen(values: &str, n: usize, chance: &mut Chance) -> Vec<(String, String)> {
    let one = |value: &str| {
        let (name, choices) = value.trim().split_once('=')?;
        let (choices, in_turn) = match choices.strip_prefix("each ") {
            Some(choices) => (choices, true),
            None => (choices, false),
        };
        let choices: Vec<_> = choices.split(", ").collect();
        let count = choices.len();
        let pick = if in_turn {
            n % count
        } else {
            usize::try_from(chance.below(u64::try_from(count).ok()?)).ok()?
        };
        Some((name.to_owned(), choices[pick].to_owned()))
    };
    values.split(';').filter_map(one).collect()
}

/// The same numbers every time, so that the sample never changes.
struct Chance(u64);

impl Chance {
    fn below(&mut self, limit: u64) -> u64 {
        self.0 =
            self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % limit.max(1)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{Checkup, Pile, compare};

    #[test]
    fn the_sample_is_complete_and_tells_its_story() {
        let (before, now) = sample().unwrap();
        for part in Facts::PARTS {
            assert!(serde_json::to_value(&now).unwrap().get(part).is_some(), "{part} is missing");
        }
        let checkup = Checkup::new(now.clone());
        let ids = |pile| checkup.pile(pile).map(|f| f.id.as_str()).collect::<Vec<_>>();
        assert_eq!(
            ids(Pile::FixNow),
            ["LOG-03", "HARD-15", "HARD-18", "PATCH-08", "ACC-08", "START-01"]
        );
        assert_eq!(ids(Pile::NotChecked), [""; 0]);
        let changes = compare(&before, &now);
        let ids = |list: &[crate::Changed]| list.iter().map(|c| c.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(&changes.fixed), ["HARD-01", "HARD-12"]);
        assert!(ids(&changes.broken).contains(&"HARD-15".to_owned()), "{:?}", ids(&changes.broken));
        assert_eq!(sample().unwrap().1, now, "the same every time");
    }

    #[test]
    fn its_settings_are_where_windows_keeps_them() {
        let facts = facts().unwrap();
        let place = |key| {
            let setting = facts.setting(key).unwrap();
            format!(r"{}\{}", setting.path, setting.name)
        };
        assert_eq!(
            place("uac"),
            r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA"
        );
        assert_eq!(
            place("process_command_line"),
            r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled"
        );
        assert_eq!(
            place("wdigest"),
            r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential"
        );
        assert!(
            facts
                .registry
                .iter()
                .flatten()
                .all(|(_, s)| s.path.starts_with("HK") && !s.path.contains('$'))
        );
        assert_eq!(facts.registry.unwrap().len(), SCRIPT.matches("@('").count());
    }
}
