//! Counting: millions of events become one line for each kind of event.

use std::collections::HashMap;

use jiff::{Timestamp, civil::Date, tz::TimeZone};
use serde::{Deserialize, Serialize};

use super::{Event, Level, Weight, meaning};

/// Different values counted for one kind of event. The rest are added up.
const MOST_VALUES: usize = 2000;
/// Values shown for one kind of event.
const TOP: usize = 5;
/// Moments kept for one kind of event, the latest ones.
const MOST_MOMENTS: usize = 40;
/// The same thing again within this time is one moment, not two.
const SAME_MOMENT_SECS: i64 = 3600;
/// Longest text kept of one event.
const MOST_TEXT: usize = 500;

/// All events of one kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub log: String,
    pub source: String,
    pub id: u32,
    pub level: Level,
    pub count: u64,
    pub first: Timestamp,
    pub last: Timestamp,
    /// How many on each day of the period, oldest day first.
    pub days: Vec<u32>,
    /// What Event Viewer shows, with the name of each value in place of the
    /// value itself: "The <param1> service was stopped."
    pub text: Option<String>,
    /// The same text of the first such event, as it was.
    pub example: Option<String>,
    /// The values that matter for this kind of event, and how often each came up.
    pub values: Vec<Counted>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counted {
    pub name: String,
    /// The most frequent first.
    pub top: Vec<(String, u64)>,
    /// How many events had some other value.
    pub others: u64,
}

/// Something important that happened, for the timeline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Moment {
    pub at: Timestamp,
    /// The last of them, if it happened several times in a row.
    pub until: Timestamp,
    pub count: u64,
    pub source: String,
    pub id: u32,
    pub values: Vec<(String, String)>,
}

/// The account of the firewall service itself. At every start, Windows Server
/// 2025 empties a list of its own and says that all rules were deleted.
const FIREWALL_SERVICE: &str = "S-1-5-80-3088073201-1464728630-1879813800-1107566885-823218052";

/// Whether an event is Windows at its daily work, although its text sounds bad.
fn is_daily_work(source: &str, id: u32, by: impl FnOnce() -> bool) -> bool {
    source == "Microsoft-Windows-Windows Firewall With Advanced Security"
        && matches!(id, 2033 | 2059)
        && by()
}

impl Moment {
    /// One of its values, by the name that the event gives it.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.values.iter().find(|(n, _)| n == name).map(|(_, value)| value.as_str())
    }

    pub fn is_daily_work(&self) -> bool {
        is_daily_work(&self.source, self.id, || {
            self.value("ModifyingUser") == Some(FIREWALL_SERVICE)
        })
    }

    /// The program of a new service or driver. Two logs tell of it, and may use
    /// different names for it.
    pub fn new_program(&self) -> Option<&str> {
        self.value("ServiceFileName").or_else(|| self.value("ImagePath"))
    }
}

impl Group {
    pub fn is_daily_work(&self) -> bool {
        is_daily_work(&self.source, self.id, || {
            let by = self.values.iter().find(|values| values.name == "ModifyingUser");
            by.is_some_and(|by| {
                by.others == 0 && matches!(&by.top[..], [(only, _)] if only == FIREWALL_SERVICE)
            })
        })
    }
}

/// Counts the events of one log, or of several.
pub struct Tally {
    first_day: Date,
    days: usize,
    zone: TimeZone,
    groups: HashMap<(String, String, u32, Level), Counting>,
}

struct Counting {
    group: Group,
    values: Vec<(Vec<&'static str>, HashMap<String, u64>, u64)>,
    moments: Option<Vec<Moment>>,
}

impl Tally {
    /// For the days from `since` to `until`, as the clock on this computer counts days.
    pub fn new(since: Timestamp, until: Timestamp, zone: TimeZone) -> Self {
        let day = |t: Timestamp| zone.to_datetime(t).date();
        let (first_day, last_day) = (day(since), day(until));
        let days = (last_day - first_day).get_days().max(0);
        let days = usize::try_from(days).unwrap_or(0) + 1;
        Self { first_day, days, zone, groups: HashMap::new() }
    }

    /// `message` is asked only for the first event of each kind, because it is slow.
    pub fn add(&mut self, event: &Event, message: impl FnOnce() -> Option<String>) {
        let day = self.zone.to_datetime(event.at).date() - self.first_day;
        let day = usize::try_from(day.get_days()).ok().filter(|day| *day < self.days);
        let key = (event.log.clone(), event.source.clone(), event.id, event.level);
        let counting = self.groups.entry(key).or_insert_with(|| {
            let known = meaning(&event.source, event.id);
            let example = message().map(|text| shorten(&text));
            Counting {
                values: known
                    .map(|m| {
                        m.values.iter().map(|v| (v.names.clone(), HashMap::new(), 0)).collect()
                    })
                    .unwrap_or_default(),
                moments: known.filter(|m| m.weight == Weight::Important).map(|_| vec![]),
                group: Group {
                    log: event.log.clone(),
                    source: event.source.clone(),
                    id: event.id,
                    level: event.level,
                    count: 0,
                    first: event.at,
                    last: event.at,
                    days: vec![0; self.days],
                    text: example.as_deref().map(|text| without_values(text, &event.data)),
                    example,
                    values: vec![],
                },
            }
        });
        counting.add(event, day);
    }

    pub fn merge(&mut self, other: Self) {
        self.groups.extend(other.groups);
    }

    /// The groups, the largest first, and the important moments, the latest first.
    pub fn finish(self) -> (Vec<Group>, Vec<Moment>) {
        let (mut groups, mut moments) = (vec![], vec![]);
        for mut counting in self.groups.into_values() {
            moments.append(&mut counting.moments.take().unwrap_or_default());
            groups.push(counting.finish());
        }
        groups.sort_by(|a, b| {
            let name = |g: &Group| (g.log.clone(), g.source.clone(), g.id, g.level);
            b.count.cmp(&a.count).then_with(|| name(a).cmp(&name(b)))
        });
        moments.sort_by(|a, b| b.at.cmp(&a.at).then(a.id.cmp(&b.id)));
        (groups, moments)
    }
}

impl Counting {
    fn add(&mut self, event: &Event, day: Option<usize>) {
        let group = &mut self.group;
        group.count += 1;
        group.first = group.first.min(event.at);
        group.last = group.last.max(event.at);
        if let Some(day) = day {
            group.days[day] += 1;
        }
        let mut matter = vec![];
        let for_a_session = session_service(event);
        for (names, counts, others) in &mut self.values {
            let Some(value) = names.iter().find_map(|name| event.value(name)) else { continue };
            let value = match &for_a_session {
                Some(service) if names[0] == "ServiceName" => service,
                _ => value,
            };
            if !is_something(value) {
                continue;
            }
            matter.push((names[0].to_owned(), shorten(value)));
            if let Some(count) = counts.get_mut(value) {
                *count += 1;
            } else if counts.len() < MOST_VALUES {
                counts.insert(value.to_owned(), 1);
            } else {
                *others += 1;
            }
        }
        let Some(moments) = self.moments.as_mut().filter(|_| for_a_session.is_none()) else {
            return;
        };
        let again = moments.iter_mut().rev().find(|m| {
            m.values == matter
                && event.at.duration_since(m.until).as_secs().abs() <= SAME_MOMENT_SECS
        });
        match again {
            Some(moment) => {
                moment.count += 1;
                moment.until = moment.until.max(event.at);
            }
            None => {
                if moments.len() == MOST_MOMENTS {
                    moments.remove(0);
                }
                moments.push(Moment {
                    at: event.at,
                    until: event.at,
                    count: 1,
                    source: event.source.clone(),
                    id: event.id,
                    values: matter,
                });
            }
        }
    }

    fn finish(self) -> Group {
        let values = self.values.into_iter().filter(|(_, counts, _)| !counts.is_empty());
        let values = values.map(|(names, counts, others)| {
            let mut top: Vec<_> = counts.into_iter().collect();
            top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let rest: u64 = top.iter().skip(TOP).map(|(_, count)| count).sum();
            top.truncate(TOP);
            let top = top.into_iter().map(|(value, count)| (shorten(&value), count)).collect();
            Counted { name: names[0].to_owned(), top, others: others + rest }
        });
        Group { values: values.collect(), ..self.group }
    }
}

/// Windows writes a dash, or nothing, where it has no value.
fn is_something(value: &str) -> bool {
    !matches!(value.trim(), "" | "-")
}

/// One line, and not too long.
fn shorten(text: &str) -> String {
    let words = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match words.char_indices().nth(MOST_TEXT) {
        Some((end, _)) => format!("{}…", &words[..end]),
        None => words,
    }
}

/// The name of a service that Windows starts for each person who signs in,
/// without the number of the session, if this event is about one.
fn session_service(event: &Event) -> Option<String> {
    let service = event.value("ServiceName")?;
    let program = event.value("ServiceFileName").or_else(|| event.value("ImagePath"))?;
    let name = is_for_one_session(service, program).then(|| service.rsplit_once('_'))??.0;
    Some(format!("{name} (one for each session)"))
}

/// Whether this is a copy of a service of Windows for one session, such as
/// `CDPUserSvc_4a1b2`. Anyone can choose such a name, so the program counts too.
pub fn is_for_one_session(service: &str, program: &str) -> bool {
    let program = program.trim_start_matches('"').to_ascii_lowercase();
    let known = [r"c:\windows\system32\", r"%systemroot%\system32\"].iter().any(|folder| {
        let file = program.strip_prefix(folder).unwrap_or_default();
        file.starts_with("svchost.exe") || file == "credentialenrollmentmanager.exe"
    });
    known
        && service
            .rsplit_once('_')
            .is_some_and(|(_, end)| end.len() >= 4 && end.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Replaces each value in a text with its name, so that the text says what
/// happened but not to whom.
fn without_values(text: &str, data: &[(String, String)]) -> String {
    let telling = |value: &str| value.chars().count() > 2 || value.contains(['\\', '.']);
    let mut values: Vec<(&str, String)> = data
        .iter()
        .map(|(name, value)| {
            (name.as_str(), value.split_whitespace().collect::<Vec<_>>().join(" "))
        })
        .filter(|(_, value)| telling(value))
        .collect();
    values.sort_by_key(|(_, value)| std::cmp::Reverse(value.len()));
    let mut text = text.to_owned();
    for (name, value) in values {
        text = replace_word(&text, &value, &format!("<{name}>"));
    }
    text
}

/// Replaces a word or phrase, but not where it is only a part of a longer word.
fn replace_word(text: &str, word: &str, with: &str) -> String {
    let in_word = |c: char| c.is_alphanumeric() || c == '_';
    let (mut done, mut rest) = (String::new(), text);
    while let Some(start) = rest.find(word) {
        let end = start + word.len();
        let before = rest[..start].chars().next_back();
        let mut after = rest[end..].chars();
        let goes_on = match after.next() {
            // "asha." ends a sentence, and "asha.k" is somebody else.
            Some('.') => after.next().is_some_and(in_word),
            next => next.is_some_and(in_word),
        };
        let whole = !goes_on && !before.is_some_and(in_word);
        done += &rest[..start];
        done += if whole { with } else { word };
        rest = &rest[end..];
    }
    done + rest
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn at(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    fn event(source: &str, id: u32, when: &str, data: &[(&str, &str)]) -> Event {
        Event {
            log: "System".into(),
            source: source.into(),
            id,
            level: Level::Error,
            at: at(when),
            data: data.iter().map(|(n, v)| ((*n).into(), (*v).into())).collect(),
        }
    }

    fn tally() -> Tally {
        // Three days in India, where the day begins at 18:30 UTC.
        let zone = TimeZone::fixed(jiff::tz::Offset::from_seconds(19_800).unwrap());
        Tally::new(at("2026-12-29T20:00:00Z"), at("2027-01-01T10:00:00Z"), zone)
    }

    const CRASH: (&str, u32) = ("Service Control Manager", 7031);

    #[test]
    fn counts_each_kind_of_event_by_day() {
        let mut tally = tally();
        for when in [
            "2026-12-29T20:00:00Z",
            "2026-12-30T18:29:59Z",
            "2026-12-30T18:30:00Z",
            "2027-01-01T09:00:00Z",
        ] {
            tally.add(&event("Other", 9, when, &[]), || None);
        }
        tally.add(&event("Other", 10, "2026-12-31T00:00:00Z", &[]), || None);
        let (groups, moments) = tally.finish();
        assert_eq!(groups.iter().map(|g| (g.id, g.count)).collect::<Vec<_>>(), [(9, 4), (10, 1)]);
        assert_eq!(groups[0].days, [2, 1, 1], "a day is a day on this computer's clock");
        assert_eq!(
            (groups[0].first, groups[0].last),
            (at("2026-12-29T20:00:00Z"), at("2027-01-01T09:00:00Z"))
        );
        assert!(moments.is_empty(), "nobody said that these matter");
    }

    #[test]
    fn asks_for_the_text_once() {
        let (mut tally, mut asked) = (tally(), 0);
        for _ in 0..3 {
            let crash = event(
                CRASH.0,
                CRASH.1,
                "2026-12-30T10:00:00Z",
                &[("param1", "Print Spooler"), ("param2", "1")],
            );
            tally.add(&crash, || {
                asked += 1;
                Some(
                    "The Print Spooler service\r\n  terminated. It has done this 1 time(s).".into(),
                )
            });
        }
        assert_eq!(asked, 1);
        let (groups, _) = tally.finish();
        assert_eq!(
            groups[0].text.as_deref(),
            Some("The <param1> service terminated. It has done this 1 time(s).")
        );
        assert_eq!(
            groups[0].example.as_deref(),
            Some("The Print Spooler service terminated. It has done this 1 time(s).")
        );
    }

    #[test]
    fn counts_the_values_that_matter() {
        let mut tally = tally();
        for (service, times) in
            [("A", 1), ("Spooler", 5), ("C", 2), ("D", 3), ("E", 1), ("F", 1), ("G", 1)]
        {
            for _ in 0..times {
                tally.add(
                    &event(
                        CRASH.0,
                        CRASH.1,
                        "2026-12-30T10:00:00Z",
                        &[("param1", service), ("param2", "9")],
                    ),
                    || None,
                );
            }
        }
        let (groups, _) = tally.finish();
        let [counted] = &groups[0].values[..] else { unreachable!("only param1 matters") };
        assert_eq!(counted.name, "param1");
        assert_eq!(counted.top[..3], [("Spooler".into(), 5), ("D".into(), 3), ("C".into(), 2)]);
        assert_eq!((counted.top.len(), counted.others), (5, 2));
    }

    /// Newer versions of Windows name values that older ones only number.
    #[test]
    fn a_value_can_go_by_another_name() {
        let mut tally = tally();
        tally.add(
            &event("Application Error", 1000, "2026-12-30T10:00:00Z", &[("1", "word.exe")]),
            || None,
        );
        tally.add(
            &event("Application Error", 1000, "2026-12-30T10:00:00Z", &[("AppName", "word.exe")]),
            || None,
        );
        let (groups, _) = tally.finish();
        assert_eq!(groups[0].values[0].top, [("word.exe".into(), 2)]);
    }

    #[test]
    fn keeps_important_moments_and_joins_repeats() {
        let mut tally = tally();
        for (when, service) in [
            ("2026-12-30T10:00:00Z", "Spooler"),
            ("2026-12-30T10:50:00Z", "Spooler"),
            ("2026-12-30T11:40:00Z", "Spooler"), // within an hour of the one before
            ("2026-12-30T11:41:00Z", "Other"),
            ("2026-12-30T20:00:00Z", "Spooler"),
        ] {
            tally.add(&event(CRASH.0, CRASH.1, when, &[("param1", service)]), || None);
        }
        let (_, moments) = tally.finish();
        let seen: Vec<_> =
            moments.iter().map(|m| (m.at, m.count, m.values[0].1.as_str())).collect();
        assert_eq!(
            seen,
            [
                (at("2026-12-30T20:00:00Z"), 1, "Spooler"),
                (at("2026-12-30T11:41:00Z"), 1, "Other"),
                (at("2026-12-30T10:00:00Z"), 3, "Spooler"),
            ]
        );
        assert_eq!(moments[2].until, at("2026-12-30T11:40:00Z"));
    }

    #[test]
    fn a_flood_keeps_the_latest_moments() {
        let mut tally = tally();
        for n in 0..100 {
            let name = format!("service {n}");
            tally.add(
                &event(CRASH.0, CRASH.1, "2026-12-30T10:00:00Z", &[("param1", &name)]),
                || None,
            );
        }
        let (_, moments) = tally.finish();
        assert_eq!(moments.len(), MOST_MOMENTS);
        assert!(moments.iter().any(|m| m.values[0].1 == "service 99"));
    }

    /// Windows starts a copy of some services for each person who signs in. On a
    /// server with many sessions, thousands of them would bury a real one.
    #[test]
    fn a_service_for_one_session_is_counted_but_is_no_moment() {
        let installed = |name: &str, program: &str, minute: u32| Event {
            log: "Security".into(),
            source: "Microsoft-Windows-Security-Auditing".into(),
            id: 4697,
            level: Level::AuditSuccess,
            at: format!("2026-12-20T14:{minute:02}:00Z").parse().unwrap(),
            data: vec![
                ("ServiceName".into(), name.into()),
                ("ServiceFileName".into(), program.into()),
            ],
        };
        let mut tally = Tally::new(
            "2026-12-01T00:00:00Z".parse().unwrap(),
            "2026-12-31T00:00:00Z".parse().unwrap(),
            TimeZone::UTC,
        );
        let windows = r"C:\Windows\system32\svchost.exe -k UnistackSvcGroup";
        // The form of the name alone is no proof: anyone can choose one like it.
        tally.add(&installed("Helper_1a2b3", r"C:\ProgramData\x.exe", 1), || None);
        for n in 2..60 {
            tally.add(&installed(&format!("WpnUserService_c01b{n:02}"), windows, n), || None);
        }
        let other = r"C:\Windows\system32\CredentialEnrollmentManager.exe";
        tally.add(&installed("CredentialEnrollmentManagerUserSvc_c01be", other, 3), || None);
        let (groups, moments) = tally.finish();
        assert_eq!(groups[0].count, 60);
        let services: Vec<_> = moments.iter().map(|m| m.values[0].1.as_str()).collect();
        assert_eq!(services, ["Helper_1a2b3"]);
        assert_eq!(
            groups[0].values[0].top[0],
            ("WpnUserService (one for each session)".into(), 58)
        );
    }

    #[test]
    fn values_give_way_to_their_names() {
        let data = |list: &[(&str, &str)]| {
            list.iter().map(|(n, v)| ((*n).into(), (*v).into())).collect::<Vec<(String, String)>>()
        };
        assert_eq!(
            without_values(
                "User asha on ASHA-PC, asha.k not asha",
                &data(&[("User", "asha"), ("Name", "ASHA-PC")])
            ),
            "User <User> on <Name>, asha.k not <User>"
        );
        // The longest first, or the folder would be replaced inside the file.
        assert_eq!(
            without_values(
                r"Opened C:\Data\a.txt",
                &data(&[("Folder", r"C:\Data"), ("File", r"C:\Data\a.txt")])
            ),
            "Opened <File>"
        );
        // Short numbers and empty values say nothing about anyone.
        assert_eq!(
            without_values("Waited 30 s", &data(&[("1", "30"), ("2", ""), ("3", "s")])),
            "Waited 30 s"
        );
    }
}
