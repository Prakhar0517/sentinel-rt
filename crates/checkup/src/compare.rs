//! What changed on a computer between two check-ups.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::{
    Facts, Finding, Severity, Status, evaluate,
    events::is_for_one_session,
    firewall::{Reach, open_ports},
};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changes {
    /// When the earlier check-up was made.
    pub since: Option<Timestamp>,
    /// Checks that failed before and pass now.
    pub fixed: Vec<Changed>,
    /// Checks that passed before and fail now.
    pub broken: Vec<Changed>,
    /// How many failed both times.
    pub still_failing: usize,
    /// What came, went or changed on the computer, by kind.
    pub kinds: Vec<Kind>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changed {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    /// The evidence, as it is now.
    pub found: Vec<String>,
}

/// One kind of thing, such as open ports.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kind {
    pub name: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
    /// Things that were there both times, with what is different about them.
    pub changed: Vec<String>,
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        self.fixed.is_empty() && self.broken.is_empty() && self.kinds.is_empty()
    }
}

/// Judges both with the same rules, so that a difference comes from the
/// computer and not from a newer version of this program.
pub fn compare(before: &Facts, after: &Facts) -> Changes {
    let (then, now) = (evaluate(before), evaluate(after));
    let mut changes =
        Changes { since: before.run.as_ref().map(|run| run.at), ..Changes::default() };
    for new in now {
        let Some(old) = then.iter().find(|old| old.id == new.id) else { continue };
        let good = |f: &Finding| matches!(f.status, Status::Passed | Status::NotNeeded);
        match (old.status, new.status) {
            (Status::Failed, Status::Failed) => changes.still_failing += 1,
            (Status::Failed, _) if good(&new) => changes.fixed.push(new.into()),
            (_, Status::Failed) if good(old) => changes.broken.push(new.into()),
            _ => {}
        }
    }
    // What has happened comes first, as in the report.
    changes.broken.sort_by_key(|c| (c.severity, !c.id.starts_with("LOG-")));
    let kinds = [
        ("Administrators", things(before, after, administrators)),
        ("Accounts", things(before, after, accounts)),
        ("Open ports", things(before, after, ports)),
        ("Shared folders", things(before, after, shares)),
        ("Services", things(before, after, services)),
        ("Scheduled tasks", things(before, after, tasks)),
        ("Programs at sign-in", things(before, after, autoruns)),
        ("Software", things(before, after, software)),
        ("Updates", things(before, after, updates)),
        ("Settings", things(before, after, settings)),
    ];
    for (name, change) in kinds {
        let Some(change) = change else { continue };
        let (mut added, mut removed, mut changed) = (vec![], vec![], vec![]);
        for (thing, (was, is)) in change {
            match (was, is) {
                (None, Some(_)) => added.push(thing),
                (Some(_), None) => removed.push(thing),
                (Some(was), Some(is)) if was != is => {
                    changed.push(format!("{thing}: was {was}, now {is}"))
                }
                _ => {}
            }
        }
        if !(added.is_empty() && removed.is_empty() && changed.is_empty()) {
            changes.kinds.push(Kind { name: name.into(), added, removed, changed });
        }
    }
    changes
}

impl From<Finding> for Changed {
    fn from(finding: Finding) -> Self {
        let Finding { id, title, severity, found, .. } = finding;
        Self { id, title, severity, found }
    }
}

/// Things by their name, each with what may change about it.
type Things = BTreeMap<String, String>;

/// What a thing was and what it is. `None` is a thing that wasn't there.
type Change = (Option<String>, Option<String>);

/// Each thing with its change. `None` if one side is unknown.
fn things(
    before: &Facts,
    after: &Facts,
    list: fn(&Facts) -> Option<Things>,
) -> Option<BTreeMap<String, Change>> {
    let (before, after) = (list(before)?, list(after)?);
    let mut all: BTreeMap<String, Change> = BTreeMap::new();
    before.into_iter().for_each(|(name, state)| all.entry(name).or_default().0 = Some(state));
    after.into_iter().for_each(|(name, state)| all.entry(name).or_default().1 = Some(state));
    Some(all)
}

fn administrators(facts: &Facts) -> Option<Things> {
    let group = facts.groups.as_ref()?.iter().find(|group| group.sid == "S-1-5-32-544")?;
    Some(group.members.iter().map(|m| (m.name.clone(), String::new())).collect())
}

fn accounts(facts: &Facts) -> Option<Things> {
    let state = |on| if on { "on" } else { "off" };
    Some(facts.users.as_ref()?.iter().map(|u| (u.name.clone(), state(u.enabled).into())).collect())
}

fn ports(facts: &Facts) -> Option<Things> {
    let open = open_ports(facts).ok()?;
    // Above this, Windows hands out ports as they come, different ones each time.
    let lasting = open.into_iter().filter(|o| o.port.port < 49152 && o.reach != Reach::Nobody);
    let named = lasting.map(|o| {
        let program = o.port.process.as_deref().unwrap_or("unknown program");
        let name = format!("{} {} ({program})", o.port.protocol, o.port.port);
        (
            name,
            format!("open to {}", crate::rules::who(&o.reach))
                .replace("open to nobody, because the firewall blocks it", "blocked"),
        )
    });
    Some(named.collect())
}

fn shares(facts: &Facts) -> Option<Things> {
    Some(facts.shares.as_ref()?.iter().map(|s| (s.name.clone(), String::new())).collect())
}

fn services(facts: &Facts) -> Option<Things> {
    // Services for one user get a new name at every sign-in.
    let lasting = facts
        .services
        .as_ref()?
        .iter()
        .filter(|s| !is_for_one_session(&s.name, s.program.as_deref().unwrap_or_default()));
    let state = |s: &crate::Service| {
        let start = s.start.as_deref().unwrap_or("unknown");
        format!("{start}, {}", s.program.as_deref().unwrap_or("no program"))
    };
    Some(lasting.map(|s| (s.name.clone(), state(s))).collect())
}

fn tasks(facts: &Facts) -> Option<Things> {
    let what = |t: &crate::Task| {
        t.actions.iter().filter_map(|a| a.command.clone()).collect::<Vec<_>>().join("; ")
    };
    Some(
        facts
            .tasks
            .as_ref()?
            .iter()
            .map(|t| (format!("{}{}", t.folder, t.name), what(t)))
            .collect(),
    )
}

fn autoruns(facts: &Facts) -> Option<Things> {
    let autoruns = facts.autoruns.as_ref()?.iter();
    Some(autoruns.map(|a| (a.name.clone(), a.command.clone().unwrap_or_default())).collect())
}

fn software(facts: &Facts) -> Option<Things> {
    let software = facts.software.as_ref()?.iter();
    Some(software.map(|s| (s.name.clone(), s.version.clone().unwrap_or_default())).collect())
}

fn updates(facts: &Facts) -> Option<Things> {
    Some(facts.hotfixes.as_ref()?.iter().map(|h| (h.id.clone(), String::new())).collect())
}

fn settings(facts: &Facts) -> Option<Things> {
    let value = |setting: &crate::Setting| match &setting.value {
        None => "not set".to_owned(),
        Some(serde_json::Value::String(text)) => format!("{text:?}"),
        Some(value) => value.to_string(),
    };
    let registry = facts.registry.as_ref()?.values();
    Some(registry.map(|setting| (setting.name.clone(), value(setting))).collect())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::{Member, rules::tests::sound};

    fn kind<'a>(changes: &'a Changes, name: &str) -> &'a Kind {
        let found = changes.kinds.iter().find(|k| k.name == name);
        found.unwrap_or_else(|| unreachable!("no {name} in {:?}", changes.kinds))
    }

    #[test]
    fn nothing_changed() {
        let changes = compare(&sound(), &sound());
        assert!(changes.is_empty(), "{changes:?}");
        assert_eq!(changes.since, Some("2027-01-02T10:00:00Z".parse().unwrap()));
    }

    #[test]
    fn tells_what_was_fixed_and_what_broke() {
        let (mut before, mut after) = (sound(), sound());
        before.smb_server.as_mut().unwrap().smb1 = true;
        before.smb_client.as_mut().unwrap().guest_allowed = true;
        after.smb_client.as_mut().unwrap().guest_allowed = true;
        after.defender.as_mut().unwrap().real_time = false;
        let changes = compare(&before, &after);
        let ids = |list: &[Changed]| list.iter().map(|c| c.id.clone()).collect::<Vec<_>>();
        assert_eq!(
            (ids(&changes.fixed), ids(&changes.broken)),
            (vec!["HARD-01".into()], vec!["HARD-15".into()])
        );
        assert_eq!(changes.still_failing, 1);
    }

    /// Without administrator rights, many checks can't be made. That isn't a repair.
    #[test]
    fn a_check_that_was_not_made_is_neither() {
        let (mut before, mut after) = (sound(), sound());
        before.smb_server.as_mut().unwrap().smb1 = true;
        after.smb_server = None;
        let changes = compare(&before, &after);
        assert!(changes.fixed.is_empty() && changes.broken.is_empty(), "{changes:?}");
    }

    #[test]
    fn lists_what_came_and_went() {
        let (before, mut after) = (sound(), sound());
        after.groups.as_mut().unwrap()[0].members.push(Member {
            name: r"CORP\tom".into(),
            sid: None,
            kind: None,
        });
        after.firewall_rules.as_mut().unwrap()[1].from = vec!["Any".into()];
        after.software.as_mut().unwrap()[0].version = Some("27.00".into());
        after.services.as_mut().unwrap().remove(1);
        after.registry.as_mut().unwrap().get_mut("llmnr").unwrap().value = None;
        let changes = compare(&before, &after);
        assert_eq!(kind(&changes, "Administrators").added, [r"CORP\tom"]);
        assert_eq!(
            kind(&changes, "Open ports").changed,
            ["tcp 3389 (svchost.exe): was open to 10.20.99.0/24, now open to everyone"]
        );
        assert_eq!(kind(&changes, "Software").changed, ["7-Zip 26.06 (x64): was 26.06, now 27.00"]);
        assert_eq!(kind(&changes, "Services").removed, ["MSSQLSERVER"]);
        assert_eq!(kind(&changes, "Settings").changed, ["EnableMulticast: was 0, now not set"]);
    }

    #[test]
    fn a_part_that_is_missing_once_is_not_compared() {
        let (before, mut after) = (sound(), sound());
        after.software = None;
        assert!(compare(&before, &after).kinds.is_empty());
    }
}
