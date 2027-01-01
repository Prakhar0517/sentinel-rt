//! Reads every event log of this computer, several at a time.

use std::{
    io, mem,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

use jiff::{SignedDuration, Timestamp, civil::Date, tz::TimeZone};
use sentinel_eventlog::{Log, Record};
use serde::{Deserialize, Serialize};

use super::{Attempts, Event, Group, Moment, SignIns, Tally};

/// Logs read at once. More would slow down a busy server.
const AT_ONCE: usize = 4;
/// A log with more events than this takes a noticeable time.
const WORTH_A_WORD: u64 = 2000;

/// What the event logs hold for a period.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Events {
    pub since: Timestamp,
    pub until: Timestamp,
    /// The first day of the counts by day.
    pub first_day: Date,
    /// How far this computer's clock was from UTC, so that times can be shown
    /// as they were there, wherever the result is read.
    pub offset_secs: i32,
    /// Every log on the computer, also those that are empty or couldn't be read.
    pub logs: Vec<LogRead>,
    pub groups: Vec<Group>,
    pub moments: Vec<Moment>,
    pub sign_ins: SignIns,
}

/// One log, and how much of it was read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogRead {
    pub name: String,
    pub enabled: bool,
    /// How many events it holds now, of any age. `None` if Windows didn't say.
    pub records: Option<u64>,
    pub max_bytes: Option<u64>,
    pub stops_when_full: bool,
    /// How many events of the period were read.
    pub read: u64,
    /// The oldest event it still holds.
    pub oldest: Option<Timestamp>,
    /// Why some or all of it couldn't be read.
    pub problem: Option<String>,
}

impl Events {
    pub fn log(&self, name: &str) -> Option<&LogRead> {
        self.logs.iter().find(|log| log.name == name)
    }

    /// A moment as the clock on that computer showed it: `20 Dec 2026, 14:03`.
    pub fn local(&self, moment: Timestamp) -> String {
        let offset =
            jiff::tz::Offset::from_seconds(self.offset_secs).unwrap_or(jiff::tz::Offset::UTC);
        offset.to_datetime(moment).strftime("%-d %b %Y, %H:%M").to_string()
    }

    /// From one moment to another: `27 Dec 2026, 02:12 to 02:49`.
    pub fn period(&self, first: Timestamp, last: Timestamp) -> String {
        let (start, end) = (self.local(first), self.local(last));
        match end.split_once(", ") {
            _ if start == end => start,
            Some((day, time)) if start.starts_with(day) => format!("{start} to {time}"),
            _ => format!("{start} to {end}"),
        }
    }

    /// The day of a moment, as that clock counts days.
    pub fn day(&self, moment: Timestamp) -> Date {
        let offset =
            jiff::tz::Offset::from_seconds(self.offset_secs).unwrap_or(jiff::tz::Offset::UTC);
        offset.to_datetime(moment).date()
    }

    pub fn total(&self) -> u64 {
        self.logs.iter().map(|log| log.read).sum()
    }

    pub fn groups_of(&self, source: &str, ids: &[u32]) -> impl Iterator<Item = &Group> {
        self.groups.iter().filter(move |g| g.source == source && ids.contains(&g.id))
    }

    /// How many events of some kinds there were.
    pub fn count(&self, source: &str, ids: &[u32]) -> u64 {
        self.groups_of(source, ids).map(|group| group.count).sum()
    }
}

/// Reads all logs for the last `days` days. `progress` hears how far it is.
pub fn read(days: u32, progress: &(dyn Fn(String) + Sync)) -> io::Result<Events> {
    let until = Timestamp::now();
    let since = until - SignedDuration::from_hours(i64::from(days) * 24);
    read_from(&Windows, since, until, TimeZone::system(), progress)
}

/// Where logs come from. In tests, from a list.
trait Source: Sync {
    fn logs(&self) -> io::Result<Vec<Log>>;
    fn oldest(&self, log: &str) -> io::Result<Option<String>>;
    fn read(&self, log: &str, since: &str, each: &mut dyn FnMut(Record)) -> io::Result<u64>;
}

struct Windows;

impl Source for Windows {
    fn logs(&self) -> io::Result<Vec<Log>> {
        sentinel_eventlog::logs()
    }

    fn oldest(&self, log: &str) -> io::Result<Option<String>> {
        sentinel_eventlog::oldest(log)
    }

    fn read(&self, log: &str, since: &str, each: &mut dyn FnMut(Record)) -> io::Result<u64> {
        sentinel_eventlog::read(log, since, each)
    }
}

fn read_from(
    source: &impl Source,
    since: Timestamp,
    until: Timestamp,
    zone: TimeZone,
    progress: &(dyn Fn(String) + Sync),
) -> io::Result<Events> {
    let mut logs = source.logs()?;
    // The biggest first, so that the last one to end isn't the longest.
    logs.sort_by_key(|log| std::cmp::Reverse(log.records.unwrap_or(0)));
    let (next, done) = (AtomicUsize::new(0), Mutex::new(vec![]));
    let start = since.strftime("%Y-%m-%dT%H:%M:%S.000Z").to_string();
    let worker = || {
        let (mut tally, mut attempts) =
            (Tally::new(since, until, zone.clone()), Attempts::default());
        let mut read = vec![];
        while let Some(log) = logs.get(next.fetch_add(1, Ordering::SeqCst)) {
            // There are more than a thousand logs, and most are empty.
            if let Some(records) = log.records.filter(|n| *n > WORTH_A_WORD) {
                progress(format!("reading the log {} ({records} events)", log.name));
            }
            read.push(read_one(source, log, &start, &mut tally, &mut attempts));
        }
        done.lock().unwrap_or_else(PoisonError::into_inner).push((read, tally, attempts));
    };
    thread::scope(|threads| {
        for _ in 0..AT_ONCE {
            threads.spawn(worker);
        }
    });

    let (mut all, mut tally, mut attempts) =
        (vec![], Tally::new(since, until, zone.clone()), Attempts::default());
    let done = mem::take(&mut *done.lock().unwrap_or_else(PoisonError::into_inner));
    for (mut read, counted, tried) in done {
        all.append(&mut read);
        tally.merge(counted);
        attempts.merge(tried);
    }
    all.sort_by(|a: &LogRead, b| a.name.cmp(&b.name));
    let (groups, moments) = tally.finish();
    Ok(Events {
        since,
        until,
        first_day: zone.to_datetime(since).date(),
        offset_secs: zone.to_offset(until).seconds(),
        logs: all,
        groups,
        moments,
        sign_ins: attempts.finish(),
    })
}

fn read_one(
    source: &impl Source,
    log: &Log,
    since: &str,
    tally: &mut Tally,
    attempts: &mut Attempts,
) -> LogRead {
    let (mut read, mut oldest, mut problem) = (0, None, None);
    if log.records != Some(0) {
        let result = source.read(&log.name, since, &mut |mut record| {
            read += 1;
            // An event that makes no sense is still counted as read.
            if let Some(event) = Event::parse(record.xml()) {
                tally.add(&event, || record.message());
                attempts.add(&event);
            }
        });
        // Most computers have logs that are only for developers. Those can't be read while they
        // are off, and hold nothing.
        problem =
            result.err().filter(|_| log.enabled || log.records.is_some()).map(|e| match e.kind() {
                io::ErrorKind::PermissionDenied => "only an administrator may read it".to_owned(),
                _ => e.to_string(),
            });
        oldest = source.oldest(&log.name).ok().flatten().and_then(|when| when.parse().ok());
    }
    LogRead {
        name: log.name.clone(),
        enabled: log.enabled,
        records: log.records,
        max_bytes: log.max_bytes,
        stops_when_full: log.stops_when_full,
        read,
        oldest,
        problem,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A log, its events by time, and the error that reading it ends with.
    type Fake = (&'static str, Option<u64>, Vec<&'static str>, Option<&'static str>);

    struct Fakes(Vec<Fake>);

    impl Fakes {
        fn find(&self, log: &str) -> &Fake {
            self.0.iter().find(|fake| fake.0 == log).unwrap()
        }
    }

    impl Source for Fakes {
        fn logs(&self) -> io::Result<Vec<Log>> {
            let log = |(name, records, ..): &Fake| Log {
                name: (*name).into(),
                enabled: true,
                records: *records,
                max_bytes: Some(20_971_520),
                stops_when_full: false,
            };
            Ok(self.0.iter().map(log).collect())
        }

        fn oldest(&self, log: &str) -> io::Result<Option<String>> {
            Ok(self.find(log).2.first().map(|when| (*when).to_owned()))
        }

        fn read(&self, log: &str, since: &str, each: &mut dyn FnMut(Record)) -> io::Result<u64> {
            let (_, _, events, error) = self.find(log);
            let mut count = 0;
            for when in events.iter().filter(|when| **when >= since) {
                let xml = format!(
                    "<Event><System><Provider Name='Service Control Manager'/><EventID>7036</EventID>\
                     <Level>4</Level><TimeCreated SystemTime='{when}'/><Channel>{log}</Channel></System></Event>"
                );
                each(Record::new(&xml, &mut || Some("It started.".into())));
                count += 1;
            }
            match error {
                None => Ok(count),
                Some("denied") => Err(io::ErrorKind::PermissionDenied.into()),
                Some(other) => Err(io::Error::other(*other)),
            }
        }
    }

    fn read_fakes(fakes: Vec<Fake>) -> Events {
        let (since, until) =
            ("2026-12-02T00:00:00Z".parse().unwrap(), "2027-01-01T00:00:00Z".parse().unwrap());
        read_from(&Fakes(fakes), since, until, TimeZone::UTC, &|_| ()).unwrap()
    }

    #[test]
    fn reads_every_log_and_says_how_much_of_it() {
        let found = read_fakes(vec![
            (
                "System",
                Some(3),
                vec![
                    "2026-11-01T00:00:00.000Z",
                    "2026-12-05T00:00:00.000Z",
                    "2026-12-06T00:00:00.000Z",
                ],
                None,
            ),
            ("Application", Some(1), vec!["2026-12-07T00:00:00.000Z"], None),
            ("Empty", Some(0), vec![], None),
        ]);
        assert_eq!(found.total(), 3);
        let system = found.log("System").unwrap();
        assert_eq!(
            (system.read, system.oldest),
            (2, Some("2026-11-01T00:00:00Z".parse().unwrap()))
        );
        assert_eq!(found.groups.len(), 2, "the same event in two logs is two lines");
        assert_eq!(found.first_day, "2026-12-02".parse().unwrap());
        assert_eq!(
            found.logs.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(),
            ["Application", "Empty", "System"]
        );
    }

    #[test]
    fn a_period_says_the_day_once() {
        let events = read_fakes(vec![]);
        let period =
            |first: &str, last: &str| events.period(first.parse().unwrap(), last.parse().unwrap());
        assert_eq!(
            period("2026-12-27T02:12:00Z", "2026-12-27T02:49:00Z"),
            "27 Dec 2026, 02:12 to 02:49"
        );
        assert_eq!(
            period("2026-12-27T02:12:00Z", "2026-12-28T02:49:00Z"),
            "27 Dec 2026, 02:12 to 28 Dec 2026, 02:49"
        );
        assert_eq!(period("2026-12-27T02:12:00Z", "2026-12-27T02:12:30Z"), "27 Dec 2026, 02:12");
    }

    #[test]
    fn a_log_that_cannot_be_read_is_not_passed_over() {
        let found = read_fakes(vec![
            ("Security", None, vec![], Some("denied")),
            ("System", Some(1), vec!["2026-12-05T00:00:00.000Z"], Some("it broke")),
        ]);
        let problem = |name| found.log(name).unwrap().problem.clone();
        assert_eq!(problem("Security").unwrap(), "only an administrator may read it");
        assert_eq!(problem("System").unwrap(), "it broke");
        assert_eq!(found.log("System").unwrap().read, 1, "what was read before the error counts");
    }

    #[test]
    fn many_logs_at_once_give_the_same_answer() {
        let names: Vec<&'static str> = (0..50).map(|n| &*format!("Log {n}").leak()).collect();
        let fakes =
            names.iter().map(|name| (*name, Some(1), vec!["2026-12-05T00:00:00.000Z"], None));
        let found = read_fakes(fakes.collect());
        assert_eq!((found.total(), found.groups.len(), found.logs.len()), (50, 50, 50));
    }
}
