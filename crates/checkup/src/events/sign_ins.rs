//! Who signed in from where, and whether anyone was guessing passwords.

use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::Event;

/// This many failures within ten minutes, from one place, is guessing.
const MANY: usize = 10;
const SHORT_TIME_SECS: i64 = 600;
/// A success this soon after guessing may be the guess that worked.
const SOON_SECS: i64 = 3600;
/// Accounts named for one place.
const TOP: usize = 5;
/// Attempts remembered. A flood beyond this changes no conclusion.
const MOST: usize = 2_000_000;

/// What the logs say about signing in.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignIns {
    /// Places that tried many wrong passwords in a short time, the worst first.
    pub guessing: Vec<Guessing>,
    /// Remote Desktop sessions by user and address, the most frequent first.
    pub remote: Vec<Remote>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Guessing {
    /// An address, or a computer's name if the log has no address.
    pub from: String,
    pub count: u64,
    pub first: Timestamp,
    pub last: Timestamp,
    /// The accounts tried most often, and how often.
    pub accounts: Vec<(String, u64)>,
    /// How many other accounts were tried.
    pub other_accounts: usize,
    /// A sign-in from the same place that worked soon after.
    pub then_worked: Option<Worked>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Worked {
    pub at: Timestamp,
    pub account: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Remote {
    pub user: String,
    pub from: String,
    pub count: u64,
    pub first: Timestamp,
    pub last: Timestamp,
}

/// Collects sign-ins from the events of all logs.
#[derive(Default)]
pub struct Attempts {
    /// By place: when, and for which account.
    failed: HashMap<String, Vec<(Timestamp, String)>>,
    /// The same attempts as Remote Desktop itself saw them, without the account.
    failed_rdp: HashMap<String, Vec<(Timestamp, String)>>,
    worked: HashMap<String, Vec<(Timestamp, String)>>,
    remote: BTreeMap<(String, String), Remote>,
    kept: usize,
}

impl Attempts {
    pub fn add(&mut self, event: &Event) {
        let value = |name| event.value(name).unwrap_or_default().trim();
        match (event.source.as_str(), event.id) {
            ("Microsoft-Windows-Security-Auditing", 4625) => {
                let try_ = (event.at, value("TargetUserName").to_owned());
                let from = place(value("IpAddress"), value("WorkstationName"));
                keep(&mut self.kept, &mut self.failed, from, try_);
            }
            // Only with an address: services sign in all day.
            ("Microsoft-Windows-Security-Auditing", 4624) if is_remote(value("IpAddress")) => {
                let entry = (event.at, value("TargetUserName").to_owned());
                keep(&mut self.kept, &mut self.worked, value("IpAddress").to_owned(), entry);
            }
            ("Microsoft-Windows-RemoteDesktopServices-RdpCoreTS", 140) => {
                let from = place(value("IPString"), "");
                keep(&mut self.kept, &mut self.failed_rdp, from, (event.at, String::new()));
            }
            ("Microsoft-Windows-TerminalServices-LocalSessionManager", 21 | 25)
                if is_remote(value("Address")) =>
            {
                let (user, from) = (value("User").to_owned(), value("Address").to_owned());
                let (count, first, last) = (1, event.at, event.at);
                let session = Remote { user: user.clone(), from: from.clone(), count, first, last };
                join(&mut self.remote, (user, from), session);
            }
            _ => {}
        }
    }

    pub fn merge(&mut self, other: Self) {
        for (into, from) in [
            (&mut self.failed, other.failed),
            (&mut self.failed_rdp, other.failed_rdp),
            (&mut self.worked, other.worked),
        ] {
            for (place, mut tries) in from {
                into.entry(place).or_default().append(&mut tries);
            }
        }
        for (key, session) in other.remote {
            join(&mut self.remote, key, session);
        }
        self.kept += other.kept;
    }

    pub fn finish(self) -> SignIns {
        let Self { mut failed, failed_rdp, mut worked, remote, .. } = self;
        for (place, tries) in failed_rdp {
            failed.entry(place).or_insert(tries);
        }
        let mut guessing: Vec<_> = failed
            .into_iter()
            .filter_map(|(from, tries)| judge(tries, worked.remove(&from), from))
            .collect();
        guessing.sort_by(|a, b| {
            let worst = |g: &Guessing| (g.then_worked.is_some(), g.count);
            worst(b).cmp(&worst(a)).then_with(|| a.from.cmp(&b.from))
        });
        let mut remote: Vec<_> = remote.into_values().collect();
        remote.sort_by_key(|session| std::cmp::Reverse(session.count));
        SignIns { guessing, remote }
    }
}

type Tries = Vec<(Timestamp, String)>;

fn keep(
    kept: &mut usize,
    by_place: &mut HashMap<String, Tries>,
    from: String,
    what: (Timestamp, String),
) {
    if *kept < MOST {
        *kept += 1;
        by_place.entry(from).or_default().push(what);
    }
}

fn join(all: &mut BTreeMap<(String, String), Remote>, key: (String, String), more: Remote) {
    all.entry(key)
        .and_modify(|known| {
            known.count += more.count;
            known.first = known.first.min(more.first);
            known.last = known.last.max(more.last);
        })
        .or_insert(more);
}

/// Decides whether the failures from one place were guessing.
fn judge(mut tries: Tries, worked: Option<Tries>, from: String) -> Option<Guessing> {
    tries.sort();
    let within = |(earlier, later): (&Timestamp, &Timestamp), secs| {
        (0..=secs).contains(&later.duration_since(*earlier).as_secs())
    };
    let bursts =
        tries.windows(MANY).filter(|run| within((&run[0].0, &run[MANY - 1].0), SHORT_TIME_SECS));
    let ends: Vec<_> = bursts.map(|run| run[MANY - 1].0).collect();
    ends.first()?;
    let then_worked = worked
        .into_iter()
        .flatten()
        .filter(|(at, _)| ends.iter().any(|end| within((end, at), SOON_SECS)))
        .min()
        .map(|(at, account)| Worked { at, account });
    let mut accounts: BTreeMap<&str, u64> = BTreeMap::new();
    for (_, account) in tries.iter().filter(|(_, account)| !account.is_empty()) {
        *accounts.entry(account).or_default() += 1;
    }
    let mut accounts: Vec<_> = accounts.into_iter().map(|(name, n)| (name.to_owned(), n)).collect();
    accounts.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    let other_accounts = accounts.len().saturating_sub(TOP);
    accounts.truncate(TOP);
    Some(Guessing {
        from,
        count: tries.len() as u64,
        first: tries.first()?.0,
        last: tries.last()?.0,
        accounts,
        other_accounts,
        then_worked,
    })
}

/// An address, unless it is this computer's own. Then the name of a computer.
fn place(address: &str, computer: &str) -> String {
    match computer {
        _ if is_remote(address) => address.to_owned(),
        "" | "-" => "this computer".to_owned(),
        computer => computer.to_owned(),
    }
}

fn parse(address: &str) -> Option<IpAddr> {
    address.parse::<IpAddr>().ok().map(|address| address.to_canonical())
}

fn is_remote(address: &str) -> bool {
    parse(address).is_some_and(|address| !address.is_loopback() && !address.is_unspecified())
}

/// Whether an address belongs to somebody outside: not a home or company
/// network, and not this computer.
pub fn is_public(address: &str) -> bool {
    parse(address).is_some_and(|address| match address {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            // Providers use 100.64.0.0/10 inside their own networks.
            let shared = a == 100 && (64..128).contains(&b);
            let inside = v4.is_private() || v4.is_loopback() || v4.is_link_local();
            !(inside || shared || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast())
        }
        IpAddr::V6(v6) => {
            let inside = v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local();
            !(inside || v6.is_unspecified() || v6.is_multicast())
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::events::Level;

    fn minute(n: i64) -> Timestamp {
        Timestamp::from_second(1_798_000_000 + n * 60).unwrap()
    }

    fn event(source: &str, id: u32, at: Timestamp, data: &[(&str, &str)]) -> Event {
        Event {
            log: "any".into(),
            source: source.into(),
            id,
            level: Level::AuditFailure,
            at,
            data: data.iter().map(|(n, v)| ((*n).into(), (*v).into())).collect(),
        }
    }

    fn sign_in(id: u32, at: Timestamp, account: &str, from: &str) -> Event {
        let data = [
            ("TargetUserName", account),
            ("IpAddress", from),
            ("WorkstationName", "KIOSK"),
            ("LogonType", "3"),
        ];
        event("Microsoft-Windows-Security-Auditing", id, at, &data)
    }

    fn judge(events: impl IntoIterator<Item = Event>) -> SignIns {
        let mut attempts = Attempts::default();
        events.into_iter().for_each(|e| attempts.add(&e));
        attempts.finish()
    }

    #[test]
    fn many_failures_in_a_short_time_are_guessing() {
        let tries = (0..12).map(|n| {
            sign_in(4625, minute(n / 2), ["admin", "test"][n as usize % 2], "203.0.113.9")
        });
        let found = judge(tries).guessing;
        let [guessing] = &found[..] else { unreachable!("{found:?}") };
        assert_eq!((guessing.from.as_str(), guessing.count), ("203.0.113.9", 12));
        assert_eq!((guessing.first, guessing.last), (minute(0), minute(5)));
        assert_eq!(guessing.accounts, [("admin".into(), 6), ("test".into(), 6)]);
        assert_eq!(guessing.then_worked, None);
    }

    #[test]
    fn a_few_or_slow_failures_are_not() {
        let few = (0..9).map(|_| sign_in(4625, minute(0), "asha", "10.0.0.5"));
        assert!(judge(few).guessing.is_empty());
        let slow = (0..30).map(|n| sign_in(4625, minute(n * 5), "asha", "10.0.0.5"));
        assert!(judge(slow).guessing.is_empty(), "one wrong password every five minutes");
    }

    #[test]
    fn a_success_right_after_guessing_is_pointed_out() {
        let tries = || (0..10).map(|_| sign_in(4625, minute(0), "admin", "10.0.0.5"));
        let then = |at, from| {
            judge(tries().chain([sign_in(4624, at, "admin", from)])).guessing[0].then_worked.clone()
        };
        assert_eq!(
            then(minute(3), "10.0.0.5"),
            Some(Worked { at: minute(3), account: "admin".into() })
        );
        assert_eq!(then(minute(3), "10.0.0.6"), None, "another place");
        assert_eq!(then(minute(70), "10.0.0.5"), None, "much later");
        assert_eq!(then(minute(-1), "10.0.0.5"), None, "before");
    }

    #[test]
    fn a_place_without_an_address_goes_by_its_name() {
        for address in ["-", "", "127.0.0.1", "::1"] {
            let tries = (0..10).map(|_| sign_in(4625, minute(0), "asha", address));
            assert_eq!(judge(tries).guessing[0].from, "KIOSK", "{address}");
        }
    }

    #[test]
    fn many_accounts_are_summed_up() {
        let tries = (0..20).map(|n| sign_in(4625, minute(0), &format!("user{n:02}"), "10.0.0.5"));
        let guessing = &judge(tries).guessing[0];
        assert_eq!((guessing.accounts.len(), guessing.other_accounts), (5, 15));
    }

    /// Reading the Security log takes an administrator. Remote Desktop's own log may not.
    #[test]
    fn remote_desktop_failures_count_only_once() {
        let rdp = || {
            (0..10).map(|_| {
                event(
                    "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS",
                    140,
                    minute(0),
                    &[("IPString", "10.0.0.5")],
                )
            })
        };
        assert_eq!(judge(rdp()).guessing[0].count, 10);
        let both = rdp().chain((0..10).map(|_| sign_in(4625, minute(0), "asha", "10.0.0.5")));
        assert_eq!(judge(both).guessing[0].count, 10);
    }

    #[test]
    fn remote_desktop_sessions_are_listed_by_user_and_address() {
        let session = |id, n, address: &str| {
            event(
                "Microsoft-Windows-TerminalServices-LocalSessionManager",
                id,
                minute(n),
                &[("User", r"CORP\asha"), ("SessionID", "2"), ("Address", address)],
            )
        };
        let found = judge([
            session(21, 0, "10.0.0.5"),
            session(25, 9, "10.0.0.5"),
            session(24, 9, "10.0.0.5"),
            session(21, 3, "LOCAL"),
        ])
        .remote;
        let asha = Remote {
            user: r"CORP\asha".into(),
            from: "10.0.0.5".into(),
            count: 2,
            first: minute(0),
            last: minute(9),
        };
        assert_eq!(found, [asha], "leaving isn't signing in, and LOCAL is the console");
    }

    #[test]
    fn logs_read_apart_add_up() {
        let (mut one, mut other) = (Attempts::default(), Attempts::default());
        (0..5).for_each(|_| one.add(&sign_in(4625, minute(0), "a", "10.0.0.5")));
        (0..5).for_each(|_| other.add(&sign_in(4625, minute(0), "a", "10.0.0.5")));
        other.add(&sign_in(4624, minute(1), "a", "10.0.0.5"));
        one.merge(other);
        let found = one.finish().guessing;
        assert_eq!((found[0].count, found[0].then_worked.is_some()), (10, true));
    }

    #[test]
    fn tells_outside_addresses_from_inside_ones() {
        for inside in [
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
            "KIOSK",
            "",
        ] {
            assert!(!is_public(inside), "{inside}");
        }
        for outside in
            ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2001:4860:4860::8888", "::ffff:8.8.8.8"]
        {
            assert!(is_public(outside), "{outside}");
        }
    }
}
