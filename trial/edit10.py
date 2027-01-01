p='/home/claude/sentinel-rt/crates/checkup/src/compare.rs'
s=open(p).read()
s=s.replace('''    todo!("{:?} {:?}", before.run, after.run)
}
''','''    let (then, now) = (evaluate(before), evaluate(after));
    let mut changes = Changes { since: before.run.as_ref().map(|run| run.at), ..Changes::default() };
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
    changes.broken.sort_by_key(|changed| changed.severity);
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
                (Some(was), Some(is)) if was != is => changed.push(format!("{thing}: was {was}, now {is}")),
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

/// Each thing with what it was and what it is. `None` if one side is unknown.
fn things(
    before: &Facts,
    after: &Facts,
    list: fn(&Facts) -> Option<Things>,
) -> Option<BTreeMap<String, (Option<String>, Option<String>)>> {
    let (before, after) = (list(before)?, list(after)?);
    let mut all: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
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
        (name, format!("open to {}", crate::rules::who(&o.reach)).replace("open to nobody, because the firewall blocks it", "blocked"))
    });
    Some(named.collect())
}

fn shares(facts: &Facts) -> Option<Things> {
    Some(facts.shares.as_ref()?.iter().map(|s| (s.name.clone(), String::new())).collect())
}

fn services(facts: &Facts) -> Option<Things> {
    // Services for one user get a new name at every sign-in.
    let lasting = facts.services.as_ref()?.iter().filter(|s| !is_for_one_session(&s.name));
    let state = |s: &crate::Service| {
        let start = s.start.as_deref().unwrap_or("unknown");
        format!("{start}, {}", s.program.as_deref().unwrap_or("no program"))
    };
    Some(lasting.map(|s| (s.name.clone(), state(s))).collect())
}

/// Such as `CDPUserSvc_4a1b2`.
fn is_for_one_session(service: &str) -> bool {
    service.rsplit_once('_').is_some_and(|(_, end)| end.len() >= 4 && end.chars().all(|c| c.is_ascii_hexdigit()))
}

fn tasks(facts: &Facts) -> Option<Things> {
    let what = |t: &crate::Task| t.actions.iter().filter_map(|a| a.command.clone()).collect::<Vec<_>>().join("; ");
    Some(facts.tasks.as_ref()?.iter().map(|t| (format!("{}{}", t.folder, t.name), what(t))).collect())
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
''')
open(p,'w').write(s)
p='/home/claude/sentinel-rt/crates/checkup/src/rules/mod.rs'
s=open(p).read()
s=s.replace("use jiff::{SignedDuration, Timestamp};","pub(crate) use exposure::who;\nuse jiff::{SignedDuration, Timestamp};",1)
open(p,'w').write(s)
