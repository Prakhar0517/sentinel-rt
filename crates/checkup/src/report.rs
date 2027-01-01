//! The report: one HTML file that explains itself, needs no internet and can be
//! printed. Everything that came from the computer is escaped, because a log
//! can hold anything, also a script.

use std::fmt::Write;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use jiff::{ToSpan, civil::Date};
use sha2::{Digest, Sha256};

use crate::{
    Area, Changes, Checkup, Facts, Finding, Pile,
    events::{Events, Group, Level, Meaning, Weight, is_public, meaning},
    firewall::{Reach, open_ports},
    lifecycle, platform,
    rules::who,
    words::{
        day, gigabytes, level, local, may, place, protected_by, purpose, readable, short,
        standing_out, starters, thousands, timeline, told, tried, values, weight,
    },
};

const STYLE: &str = include_str!("../assets/report.css");
const SCRIPT: &str = include_str!("../assets/report.js");
const REGULAR: &[u8] = include_bytes!("../assets/barlow-400.woff2");
const BOLD: &[u8] = include_bytes!("../assets/barlow-600.woff2");

/// Kinds of events explained without unfolding. The table has all of them.
const FIRST_EXPLAINED: usize = 10;
/// Moments in the timeline that are shown without unfolding.
const FIRST_MOMENTS: usize = 14;

/// What a report shows besides the check-up itself.
#[derive(Default)]
pub struct Extras<'a> {
    /// What changed since the check-up before.
    pub changes: Option<&'a Changes>,
    /// Which stand-in Claude sees for which name.
    pub names: Vec<(String, String)>,
    /// What to type to prove that nobody changed the files.
    pub verify: String,
    /// Made-up data, and the report says so.
    pub sample: bool,
}

/// The whole report.
pub fn report(checkup: &Checkup, extras: &Extras) -> String {
    let mut page = String::with_capacity(400_000);
    head(&mut page, checkup);
    page += "<body><main class=\"sheet\">";
    if extras.sample {
        page +=
            "<p class=\"sample\">This is a sample with made-up data. No such computer exists.</p>";
    }
    title(&mut page, checkup);
    strip(&mut page, checkup);
    navigation(&mut page, checkup, extras);
    if let Some(changes) = extras.changes {
        changed(&mut page, changes);
    }
    findings(&mut page, checkup);
    machine(&mut page, &checkup.facts);
    doors(&mut page, &checkup.facts);
    accounts(&mut page, &checkup.facts);
    startup(&mut page, &checkup.facts);
    logs(&mut page, &checkup.facts);
    updates(&mut page, &checkup.facts);
    rest(&mut page, checkup);
    names(&mut page, extras);
    foot(&mut page, checkup, extras);
    let _ = write!(
        page,
        "</main><div id=\"tip\" role=\"status\"></div><script>{SCRIPT}</script></body></html>"
    );
    page
}

/// Text from the computer, made harmless.
fn e(text: impl AsRef<str>) -> String {
    let mut safe = String::new();
    for c in text.as_ref().chars() {
        match c {
            '&' => safe += "&amp;",
            '<' => safe += "&lt;",
            '>' => safe += "&gt;",
            '"' => safe += "&quot;",
            '\'' => safe += "&#39;",
            // Marks that reorder text could make a line read differently.
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {}
            c if c.is_control() && c != '\n' && c != '\t' => safe.push('\u{fffd}'),
            c => safe.push(c),
        }
    }
    safe
}

fn head(page: &mut String, checkup: &Checkup) {
    // Only this one script may run, whatever a log entry says.
    let script = BASE64.encode(Sha256::digest(SCRIPT));
    let font = |weight: u16, data: &[u8]| {
        format!(
            "@font-face{{font-family:\"Barlow Semi Condensed\";font-weight:{weight};src:url(data:font/woff2;base64,{}) format(\"woff2\")}}",
            BASE64.encode(data)
        )
    };
    let _ = write!(
        page,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; font-src data:; script-src 'sha256-{script}'\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><meta name=\"referrer\" content=\"no-referrer\">\
         <title>Security check-up of {}</title><style>{}{}{STYLE}</style></head>",
        e(checkup.computer()),
        font(400, REGULAR),
        font(600, BOLD),
    );
}

fn title(page: &mut String, checkup: &Checkup) {
    let facts = &checkup.facts;
    let now = checkup.count(Pile::FixNow);
    let headline = match now {
        0 => format!("{} has nothing to fix right now", checkup.computer()),
        1 => format!("{} has one thing to fix now", checkup.computer()),
        n => format!("{} has {n} things to fix now", checkup.computer()),
    };
    let _ = write!(
        page,
        "<header><h1>{}</h1><p class=\"lead\">{}</p>",
        e(headline),
        e(checkup.summary())
    );
    let mut fields: Vec<(&str, String)> = vec![];
    if let Some(machine) = &facts.machine {
        let support = lifecycle::windows(machine);
        fields.push((
            "Windows",
            support.as_ref().map_or_else(|| machine.os.clone(), |s| s.product.clone()),
        ));
        fields.push((
            "Supported until",
            support.map_or_else(
                || "not in the table".into(),
                |s| s.ends.strftime("%-d %B %Y").to_string(),
            ),
        ));
        fields.push((
            "Runs on",
            platform::host(facts).map_or_else(|| "its own hardware".into(), Into::into),
        ));
        fields.push(("Used for", purpose(facts)));
    }
    if let Some(run) = &facts.run {
        fields.push(("Checked on", local(facts, run.at)));
        fields.push((
            "With administrator rights",
            if run.administrator { "yes" } else { "no, so some checks are missing" }.into(),
        ));
    }
    if let Some(events) = &facts.events {
        let days = events.until.duration_since(events.since).as_hours() / 24;
        fields.push(("Event logs", format!("{} events of {days} days", thousands(events.total()))));
    }
    fields.push(("Made by", checkup.made_by.clone()));
    page.push_str("<dl class=\"block\">");
    for (name, value) in fields {
        let _ = write!(page, "<div><dt>{name}</dt><dd>{}</dd></div>", e(value));
    }
    page.push_str("</dl></header>");
}

fn sign(pile: Pile) -> (&'static str, &'static str) {
    match pile {
        Pile::FixNow => ("fix_now", "✕"),
        Pile::Plan => ("plan", "!"),
        Pile::Consider => ("consider", "–"),
        Pile::Look => ("look", "?"),
        Pile::NotChecked => ("not_checked", ""),
        Pile::Passed => ("passed", "✓"),
        Pile::NotNeeded => ("not_needed", ""),
    }
}

fn strip(page: &mut String, checkup: &Checkup) {
    page.push_str("<section aria-label=\"All checks at a glance\"><div class=\"strip\">");
    for area in Area::ALL {
        let _ = write!(page, "<b>{}</b><div class=\"cells\">", area.title());
        for finding in checkup.findings.iter().filter(|f| f.area == area) {
            let (class, mark) = sign(finding.pile());
            let label = format!("{}: {}. {}", finding.id, finding.title, finding.pile().title());
            let _ = write!(
                page,
                "<a class=\"cell {class}\" href=\"#{}\" data-tip=\"{label}\" aria-label=\"{label}\">{mark}</a>",
                finding.id,
                label = e(label)
            );
        }
        page.push_str("</div>");
    }
    page.push_str("</div><ul class=\"key\">");
    for pile in Pile::ALL {
        let (class, mark) = sign(pile);
        let (title, count) = (pile.title(), checkup.count(pile));
        let title = match count {
            0 => format!("{title} 0"),
            _ => format!("<a href=\"#{class}\">{title} {count}</a>"),
        };
        let _ = write!(page, "<li><span class=\"cell {class}\">{mark}</span>{title}</li>");
    }
    page.push_str("</ul></section>");
}

fn navigation(page: &mut String, checkup: &Checkup, extras: &Extras) {
    page.push_str("<nav aria-label=\"Parts of this report\">");
    let first =
        Pile::ALL.into_iter().find(|p| checkup.count(*p) > 0).map_or("passed", |p| sign(p).0);
    let mut links = vec![(first, "Findings")];
    if extras.changes.is_some() {
        links.insert(0, ("changes", "Changes"));
    }
    links.extend([
        ("machine", "The machine"),
        ("doors", "Open ports"),
        ("accounts", "Accounts"),
        ("startup", "Starts by itself"),
        ("logs", "Event logs"),
        ("updates", "Updates"),
        ("names", "Names"),
    ]);
    for (id, title) in links {
        let _ = write!(page, "<a href=\"#{id}\">{title}</a>");
    }
    page.push_str("</nav>");
}

fn changed(page: &mut String, changes: &Changes) {
    let since =
        changes.since.map_or(String::new(), |at| format!(" on {}", at.strftime("%-d %B %Y")));
    let _ = write!(page, "<section id=\"changes\"><h2>Since the last check-up{since}</h2>");
    if changes.is_empty() {
        page.push_str("<p>Nothing has changed.</p></section>");
        return;
    }
    let lines = |page: &mut String, title: &str, class: &str, list: &[crate::Changed]| {
        if list.is_empty() {
            return;
        }
        let _ = write!(page, "<h3>{title}</h3><ul class=\"changes {class}\">");
        for changed in list {
            let found = changed.found.first().map_or("", String::as_str);
            let _ = write!(
                page,
                "<li><a href=\"#{id}\">{id}</a><div><b>{}</b><span class=\"soft\">{}</span></div></li>",
                e(&changed.title),
                e(found),
                id = e(&changed.id)
            );
        }
        page.push_str("</ul>");
    };
    lines(page, "Got worse", "hot", &changes.broken);
    lines(page, "Fixed", "", &changes.fixed);
    if !changes.kinds.is_empty() {
        page.push_str("<h3>What is different on the computer</h3><div class=\"wide\"><table><thead><tr><th>What</th><th>New</th><th>Gone</th><th>Changed</th></tr></thead><tbody>");
        for kind in &changes.kinds {
            let list = |items: &[String]| {
                let mut shown: Vec<_> = items.iter().take(12).map(e).collect();
                if items.len() > 12 {
                    shown.push(format!("and {} more", items.len() - 12));
                }
                shown.join("<br>")
            };
            let _ = write!(
                page,
                "<tr><td class=\"keep\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                e(&kind.name),
                list(&kind.added),
                list(&kind.removed),
                list(&kind.changed)
            );
        }
        page.push_str("</tbody></table></div>");
    }
    page.push_str("</section>");
}

fn findings(page: &mut String, checkup: &Checkup) {
    for (pile, says) in [
        (Pile::FixNow, "Someone could use these today, or already has."),
        (Pile::Plan, "These make an attack easier, or harder to notice."),
        (Pile::Consider, "Extra layers that cost little."),
        (Pile::Look, "Only someone who knows this computer can say whether these are right."),
        (Pile::NotChecked, "These could not be made, so nobody knows."),
    ] {
        if checkup.count(pile) == 0 {
            continue;
        }
        let _ = write!(
            page,
            "<section><h2 id=\"{}\">{}</h2><p class=\"soft\">{says}</p>",
            sign(pile).0,
            pile.title()
        );
        for finding in checkup.pile(pile) {
            one(page, finding, pile);
        }
        page.push_str("</section>");
    }
}

/// One finding: open if it is urgent, folded otherwise.
fn one(page: &mut String, finding: &Finding, pile: Pile) {
    let (class, _) = sign(pile);
    let tag = format!(
        "<div><span class=\"tag\">{}</span><div class=\"id\">{}</div></div>",
        pile.title(),
        e(&finding.id)
    );
    if pile == Pile::FixNow {
        let _ = write!(
            page,
            "<article class=\"finding {class}\" id=\"{}\">{tag}<div><h3>{}</h3>",
            e(&finding.id),
            e(&finding.title)
        );
        details(page, finding);
        page.push_str("</div></article>");
        return;
    }
    let first = finding.found.first().map_or(String::new(), e);
    let _ = write!(
        page,
        "<details class=\"finding {class}\" id=\"{}\"><summary>{tag}<div><strong>{}</strong><span class=\"soft\">{first}</span></div></summary><div class=\"more\">",
        e(&finding.id),
        e(&finding.title)
    );
    details(page, finding);
    page.push_str("</div></details>");
}

fn details(page: &mut String, finding: &Finding) {
    page.push_str("<ul class=\"found\">");
    for line in &finding.found {
        let _ = write!(page, "<li>{}</li>", e(line));
    }
    let _ = write!(page, "</ul><p>{}</p>", e(&finding.why));
    for (title, text) in
        [("What to do:", &finding.steps), ("Before you change it:", &finding.careful)]
    {
        if !text.is_empty() {
            let _ = write!(page, "<p><b>{title}</b> {}</p>", e(text));
        }
    }
    if let Some(fix) = &finding.fix {
        let restart = if fix.restart { ", then restart" } else { "" };
        let title = format!("To fix it, run in PowerShell as administrator{restart}");
        command(page, &title, &fix.run);
        if !fix.undo.is_empty() {
            command(page, "To undo it", &fix.undo);
        }
    }
    let _ = write!(
        page,
        "<p class=\"source\"><a href=\"{}\" rel=\"noreferrer\">What Microsoft says about it</a></p>",
        e(&finding.reference)
    );
}

fn command(page: &mut String, title: &str, lines: &[String]) {
    let _ = write!(
        page,
        "<div class=\"cmd\"><div><span>{title}</span><button type=\"button\" data-copy>Copy</button></div><pre>{}</pre></div>",
        e(lines.join("\n"))
    );
}

/// A heading for a part whose facts may be missing.
fn section(page: &mut String, id: &str, title: &str) {
    let _ = write!(page, "<section id=\"{id}\"><h2>{title}</h2>");
}

fn unknown(page: &mut String, what: &str, facts: &Facts, part: &str) {
    let why = facts.problems.get(part).map_or("no reason was given", String::as_str);
    let _ = write!(page, "<p class=\"soft\">{what} could not be read: {}</p>", e(why));
}

fn machine(page: &mut String, facts: &Facts) {
    section(page, "machine", "The machine");
    let Some(machine) = &facts.machine else {
        unknown(page, "The machine", facts, "machine");
        page.push_str("</section>");
        return;
    };
    let text = |part: &Option<String>| part.clone().unwrap_or_else(|| "unknown".into());
    let build = format!("build {}.{}", machine.build, machine.revision);
    let started = machine.started_at.map_or_else(|| "unknown".into(), |at| local(facts, at));
    let memory =
        format!("{}, {} free", gigabytes(machine.memory_mb), gigabytes(machine.memory_free_mb));
    let mut rows = vec![
        ("Name", machine.name.clone()),
        ("Belongs to", place(facts)),
        ("Windows", format!("{}, {} {build}", machine.os, text(&machine.release))),
        ("Installed", day(facts, machine.installed_at)),
        ("Last started", started),
        ("Hardware", format!("{}, {}", text(&machine.manufacturer), text(&machine.model))),
        ("Processor", format!("{}, {} cores", text(&machine.cpu), machine.cores)),
        ("Memory", memory),
        ("Language and time", format!("{}, {}", text(&machine.language), text(&machine.time_zone))),
        ("Protected by", protected_by(facts)),
    ];
    if let Some(processes) = facts.processes {
        rows.push(("Running programs", processes.to_string()));
    }
    page.push_str("<div class=\"two\"><dl class=\"facts\">");
    for (name, value) in rows {
        let _ = write!(page, "<dt>{name}</dt><dd>{}</dd>", e(value));
    }
    page.push_str("</dl><div>");
    for volume in facts.volumes.iter().flatten().filter(|v| v.size_mb > 0) {
        let used = 100 * (volume.size_mb.saturating_sub(volume.free_mb)) / volume.size_mb;
        let full = if used >= 90 { " full" } else { "" };
        let _ = write!(
            page,
            "<div class=\"disk{full}\"><b>{}</b> {} free of {}<div role=\"img\" aria-label=\"{used}% used\"><i style=\"width:{used}%\"></i></div></div>",
            e(&volume.letter),
            gigabytes(volume.free_mb),
            gigabytes(volume.size_mb)
        );
    }
    page.push_str("<dl class=\"facts\">");
    for adapter in facts.adapters.iter().flatten() {
        let given = if adapter.dhcp { "given by the network" } else { "fixed" };
        let list = |items: &[String]| {
            if items.is_empty() { "none".into() } else { e(items.join(", ")) }
        };
        let _ = write!(
            page,
            "<dt>Network card</dt><dd>{}</dd><dt>Address</dt><dd>{} ({given})</dd><dt>Gateway</dt><dd>{}</dd><dt>Name servers</dt><dd>{}</dd>",
            e(&adapter.name),
            list(&adapter.addresses),
            list(&adapter.gateways),
            list(&adapter.dns)
        );
    }
    for network in facts.networks.iter().flatten() {
        let kind = match network.profile.as_str() {
            "DomainAuthenticated" => "the network of the domain",
            "Private" => "a private network",
            "Public" => "a public network",
            other => other,
        };
        let _ = write!(page, "<dt>The firewall sees</dt><dd>{}</dd>", e(kind));
    }
    page.push_str("</dl></div></div>");
    if let Some(software) = &facts.software {
        let rows = software.iter().map(|s| {
            [
                e(&s.name),
                e(s.version.as_deref().unwrap_or_default()),
                e(s.publisher.as_deref().unwrap_or_default()),
            ]
        });
        let title = format!("Installed software ({})", software.len());
        list(page, &title, &["Name", "Version", "Made by"], rows);
    }
    page.push_str("</section>");
}

/// A table that is folded until someone wants it. Cells are already safe.
fn list<const N: usize>(
    page: &mut String,
    title: &str,
    heads: &[&str; N],
    rows: impl Iterator<Item = [String; N]>,
) {
    let _ = write!(page, "<details class=\"list\"><summary>{title}</summary>");
    table(page, heads, rows);
    page.push_str("</details>");
}

fn table<const N: usize>(
    page: &mut String,
    heads: &[&str; N],
    rows: impl Iterator<Item = [String; N]>,
) {
    page.push_str("<div class=\"wide\"><table><thead><tr>");
    for head in heads {
        let _ = write!(page, "<th>{head}</th>");
    }
    page.push_str("</tr></thead><tbody>");
    for row in rows {
        page.push_str("<tr>");
        for cell in row {
            let _ = write!(page, "<td>{cell}</td>");
        }
        page.push_str("</tr>");
    }
    page.push_str("</tbody></table></div>");
}

fn doors(page: &mut String, facts: &Facts) {
    section(page, "doors", "Open ports");
    match open_ports(facts) {
        Err(_) => unknown(
            page,
            "The ports or the firewall rules",
            facts,
            if facts.ports.is_none() { "ports" } else { "firewall_rules" },
        ),
        Ok(open) => {
            let (reachable, closed): (Vec<_>, Vec<_>) =
                open.iter().partition(|o| matches!(o.reach, Reach::Everyone | Reach::Some(_)));
            let _ = write!(
                page,
                "<p>Others can reach {} of the {} ports that programs listen on here. The Windows firewall, or the program itself, keeps them away from the rest. A firewall between this computer and others may keep out more.</p>",
                reachable.len(),
                open.len()
            );
            let program = |o: &crate::firewall::Open| {
                let name = o.port.process.clone().unwrap_or_else(|| "unknown program".into());
                let services: Vec<_> = facts
                    .services
                    .iter()
                    .flatten()
                    .filter(|s| s.pid == o.port.pid && s.pid != 0)
                    .map(|s| s.display.clone().unwrap_or_else(|| s.name.clone()))
                    .collect();
                let services = if services.is_empty() || services.len() > 4 {
                    String::new()
                } else {
                    format!("<br><span class=\"soft\">{}</span>", e(services.join(", ")))
                };
                format!("{}{services}", e(name))
            };
            let row = |o: &&crate::firewall::Open| {
                let mut rules: Vec<_> =
                    o.rules.iter().map(|r| readable(&r.name).to_owned()).collect();
                rules.sort();
                rules.dedup();
                rules.truncate(4);
                [
                    format!("<b>{}</b> {}", o.port.port, e(&o.port.protocol)),
                    program(o),
                    e(who(&o.reach)),
                    e(rules.join("; ")),
                ]
            };
            table(
                page,
                &["Port", "Program", "Open to", "Let in by the rule"],
                reachable.iter().map(row),
            );
            list(
                page,
                &format!("Ports that others can't reach ({})", closed.len()),
                &["Port", "Program", "Open to", "Rule"],
                closed.iter().map(row),
            );
        }
    }
    if let Some(shares) = facts.shares.as_ref().filter(|shares| !shares.is_empty()) {
        page.push_str("<h3>Shared folders</h3>");
        let rows = shares.iter().map(|share| {
            [e(&share.name), e(share.path.as_deref().unwrap_or_default()), e(may(share))]
        });
        table(page, &["Name", "Folder", "Who may do what"], rows);
    }
    page.push_str("</section>");
}

fn accounts(page: &mut String, facts: &Facts) {
    section(page, "accounts", "Accounts");
    for group in facts.groups.iter().flatten().filter(|g| !g.members.is_empty()) {
        let members: Vec<_> = group.members.iter().map(|m| m.name.as_str()).collect();
        let _ = write!(page, "<p><b>{}:</b> {}</p>", e(&group.name), e(members.join(", ")));
    }
    match &facts.users {
        None => unknown(page, "Local accounts", facts, "users"),
        Some(users) => {
            let mut users: Vec<_> = users.iter().collect();
            users.sort_by_key(|user| !user.enabled);
            let rows = users.iter().map(|u| {
                let yes = |on| if on { "yes" } else { "no" }.to_owned();
                [
                    e(&u.name),
                    if u.enabled { "on".into() } else { "off".into() },
                    e(day(facts, u.last_logon_at)),
                    e(day(facts, u.password_set_at)),
                    yes(u.password_expires),
                ]
            });
            page.push_str("<h3>Accounts of this computer</h3>");
            table(
                page,
                &["Name", "State", "Last signed in", "Password set", "Password expires"],
                rows,
            );
        }
    }
    page.push_str("</section>");
}

fn startup(page: &mut String, facts: &Facts) {
    section(page, "startup", "What starts by itself");
    match starters(facts) {
        None => unknown(page, "Services and tasks", facts, "services"),
        Some((own, windows)) => {
            let _ = write!(
                page,
                "<p>Besides {windows} parts of Windows itself, these {} start without anyone asking for them.</p>",
                own.len()
            );
            let rows = own.iter().map(|s| {
                [s.kind.into(), e(&s.name), e(&s.program), e(&s.signed_by), e(&s.account)]
            });
            table(page, &["Kind", "Name", "Program", "Signed by", "Runs as"], rows);
        }
    }
    page.push_str("</section>");
}

fn logs(page: &mut String, facts: &Facts) {
    section(page, "logs", "Event logs");
    let Some(events) = &facts.events else {
        unknown(page, "The event logs", facts, "events");
        page.push_str("</section>");
        return;
    };
    let unread = events.logs.iter().filter(|log| log.problem.is_some()).count();
    let with_events = events.logs.iter().filter(|log| log.read > 0).count();
    let _ = write!(
        page,
        "<p>{} events from {with_events} logs, {} to {}. They are of {} kinds, and every kind is in the table below.{}</p>",
        thousands(events.total()),
        e(events.local(events.since)),
        e(events.local(events.until)),
        events.groups.len(),
        if unread > 0 {
            format!(" <b>{unread} logs could not be read.</b>")
        } else {
            String::new()
        }
    );
    by_day(page, events);
    guessing(page, facts, events);
    moments(page, facts, events);
    explained(page, facts, events);
    remote(page, events);
    everything(page, facts, events);
    reach(page, events);
    page.push_str("</section>");
}

fn by_day(page: &mut String, events: &Events) {
    let count = |wanted: &[Level]| {
        let mut days: Vec<u64> = vec![];
        for group in events.groups.iter().filter(|g| wanted.is_empty() || wanted.contains(&g.level))
        {
            days.resize(days.len().max(group.days.len()), 0);
            group.days.iter().zip(&mut days).for_each(|(n, sum)| *sum += u64::from(*n));
        }
        days
    };
    // A log that has overwritten its older events says nothing about those days.
    let complete = |logs: &[&str]| {
        let oldest = logs.iter().filter_map(|name| events.log(name)?.oldest).max();
        oldest.filter(|oldest| *oldest > events.since).map(|oldest| events.day(oldest))
    };
    let rows = [
        ("Errors", &[Level::Critical, Level::Error][..], &["System", "Application"][..]),
        ("Warnings", &[Level::Warning], &["System", "Application"]),
        ("Refused", &[Level::AuditFailure], &["Security"]),
        ("All events", &[], &["Security", "System", "Application"]),
    ];
    page.push_str("<h3>How many on each day</h3><div class=\"days\">");
    for (n, (name, levels, logs)) in rows.iter().enumerate() {
        let (days, from) = (count(levels), complete(logs));
        let total = thousands(days.iter().sum());
        let chart = bars(events, &days, from, name, n == rows.len() - 1);
        let _ = write!(page, "<b>{name}<span>{total}</span></b>{chart}");
    }
    page.push_str("</div>");
    let short: Vec<_> = ["Security", "System", "Application"]
        .into_iter()
        .filter_map(|log| Some(format!("{log} to {}", complete(&[log])?.strftime("%-d %B"))))
        .collect();
    if !short.is_empty() {
        let _ = write!(
            page,
            "<p class=\"soft\">Striped days are no longer in the logs, at least not all of them. This far back they reach: {}.</p>",
            short.join(", ")
        );
    }
}

/// One column for each day. Each row has its own scale, and its highest day says
/// how high. Days before `from` are striped, because nobody knows about them.
fn bars(events: &Events, days: &[u64], from: Option<Date>, name: &str, with_dates: bool) -> String {
    const STEP: usize = 30;
    const HEIGHT: u64 = 58;
    let (most, top) = (days.iter().copied().max().unwrap_or(0), 18);
    let width = days.len().max(1) * STEP;
    let bottom = top + HEIGHT;
    let height = bottom + if with_dates { 22 } else { 2 };
    let date = |n: usize| events.first_day.saturating_add(i64::try_from(n).unwrap_or(0).days());
    let mut svg = format!(
        "<svg viewBox=\"0 0 {width} {height}\" role=\"img\" aria-label=\"{name} by day, at most {most}\">"
    );
    let unknown = from.map_or(0, |from| (0..days.len()).take_while(|n| date(*n) < from).count());
    if unknown > 0 {
        let _ = write!(
            svg,
            "<defs><pattern id=\"gone-{most}\" width=\"7\" height=\"7\" patternUnits=\"userSpaceOnUse\" patternTransform=\"rotate(45)\"><rect class=\"stripe\" width=\"2.5\" height=\"7\"/></pattern></defs><rect x=\"0\" y=\"{top}\" width=\"{}\" height=\"{HEIGHT}\" fill=\"url(#gone-{most})\"/>",
            unknown * STEP
        );
    }
    let _ = write!(svg, "<line x1=\"0\" y1=\"{bottom}\" x2=\"{width}\" y2=\"{bottom}\"/>");
    let peak = days.iter().position(|n| *n == most).filter(|_| most > 0);
    for (n, count) in days.iter().enumerate() {
        let x = n * STEP;
        // A day with one event among thousands still gets a visible mark.
        let tall = if *count == 0 { 0 } else { (count * HEIGHT / most.max(1)).max(2) };
        let note = if n < unknown { ", as far as the logs reach" } else { "" };
        let _ = write!(
            svg,
            "<g data-tip=\"{}: {}{note}\"><rect class=\"hit\" x=\"{x}\" y=\"0\" width=\"{STEP}\" height=\"{bottom}\"/><rect class=\"bar\" x=\"{}\" y=\"{}\" width=\"{}\" height=\"{tall}\"/></g>",
            date(n).strftime("%-d %b"),
            thousands(*count),
            x + 4,
            bottom - tall,
            STEP - 8
        );
        if peak == Some(n) {
            let (anchor, at) = match n {
                0 => ("start", x + 4),
                n if n + 2 > days.len() => ("end", x + STEP - 4),
                _ => ("middle", x + STEP / 2),
            };
            let _ = write!(
                svg,
                "<text class=\"peak\" x=\"{at}\" y=\"13\" text-anchor=\"{anchor}\">{}</text>",
                thousands(*count)
            );
        }
        if with_dates && n % 7 == 0 {
            let _ = write!(
                svg,
                "<text x=\"{}\" y=\"{}\">{}</text>",
                x + 4,
                bottom + 18,
                date(n).strftime("%-d %b")
            );
        }
    }
    svg + "</svg>"
}

fn explained(page: &mut String, facts: &Facts, events: &Events) {
    page.push_str("<h3>What stands out, in plain words</h3>");
    let all = standing_out(facts, events);
    if all.is_empty() {
        page.push_str("<p>Nothing out of the ordinary.</p>");
        return;
    }
    let (first, more) = all.split_at(all.len().min(FIRST_EXPLAINED));
    first.iter().for_each(|kind| explain(page, facts, events, kind));
    if !more.is_empty() {
        let _ = write!(page, "<details class=\"list\"><summary>{} more</summary>", more.len());
        more.iter().for_each(|kind| explain(page, facts, events, kind));
        page.push_str("</details>");
    }
}

fn explain(
    page: &mut String,
    facts: &Facts,
    events: &Events,
    (weight, known, group): &(Weight, &Meaning, &Group),
) {
    let class = if *weight == Weight::Important { " important" } else { "" };
    let _ = write!(
        page,
        "<div class=\"event{class}\"><b>{}</b><div><h4>{}</h4>",
        thousands(group.count),
        e(known.title)
    );
    let mut values = values(facts, group);
    // Without values, only the text itself can say more.
    if let (true, Some(text)) = (values.is_empty(), &group.example) {
        values.push(("Text", text.chars().take(300).collect()));
    }
    if !values.is_empty() {
        page.push_str("<dl>");
        for (label, text) in values {
            let _ = write!(page, "<dt>{label}</dt><dd>{}</dd>", e(text));
        }
        page.push_str("</dl>");
    }
    let text = [known.means.as_str(), known.advice.as_str()];
    let text = text.into_iter().filter(|t| !t.is_empty()).collect::<Vec<_>>().join(" ");
    if !text.is_empty() {
        let _ = write!(page, "<p>{}</p>", e(text));
    }
    let _ = write!(
        page,
        "<p class=\"soft\">Event {} of {}, {}</p></div></div>",
        group.id,
        e(short(&group.source)),
        e(events.period(group.first, group.last))
    );
}

fn moments(page: &mut String, facts: &Facts, events: &Events) {
    let moments = timeline(facts, events);
    if moments.is_empty() {
        return;
    }
    page.push_str("<h3>Important moments, the latest first</h3>");
    let line = |m: &&crate::events::Moment| {
        let (at, what) = (events.local(m.at), told(facts, events, m));
        format!("<li><span class=\"soft\">{}</span><span>{}</span></li>", e(at), e(what))
    };
    let _ = write!(
        page,
        "<ul class=\"time\">{}</ul>",
        moments.iter().take(FIRST_MOMENTS).map(line).collect::<String>()
    );
    if moments.len() > FIRST_MOMENTS {
        let _ = write!(
            page,
            "<details class=\"list\"><summary>{} earlier moments</summary><ul class=\"time\">{}</ul></details>",
            moments.len() - FIRST_MOMENTS,
            moments.iter().skip(FIRST_MOMENTS).map(line).collect::<String>()
        );
    }
}

fn guessing(page: &mut String, facts: &Facts, events: &Events) {
    let places = &events.sign_ins.guessing;
    if places.is_empty() {
        return;
    }
    page.push_str("<h3>Places that tried many passwords</h3><ul class=\"time\">");
    for place in places.iter().take(12) {
        let (tries, worked) = tried(facts, events, place);
        let worked = worked.map_or(String::new(), |text| format!("<br><b>{}</b>", e(text)));
        let hot = if !worked.is_empty() || is_public(&place.from) { " class=\"hot\"" } else { "" };
        let from = e(&place.from);
        let _ = write!(page, "<li{hot}><b>{from}</b><span>{}{worked}</span></li>", e(tries));
    }
    page.push_str("</ul>");
}

fn remote(page: &mut String, events: &Events) {
    let all = &events.sign_ins.remote;
    if all.is_empty() {
        return;
    }
    let rows = all.iter().take(60).map(|r| {
        let from = if is_public(&r.from) {
            format!("<b>{} (internet)</b>", e(&r.from))
        } else {
            e(&r.from)
        };
        [e(&r.user), from, thousands(r.count), e(events.local(r.last))]
    });
    let total = thousands(all.iter().map(|r| r.count).sum());
    let title = format!("Remote Desktop sign-ins ({total})");
    list(page, &title, &["User", "From", "Times", "Last"], rows);
}

fn everything(page: &mut String, facts: &Facts, events: &Events) {
    // A long table would push everything after it out of sight.
    let open = if events.groups.len() <= 100 { " open" } else { "" };
    let _ = write!(
        page,
        "<details class=\"list\"{open}><summary>Every kind of event ({})</summary><div class=\"filter\"><label for=\"find\">Find</label><input id=\"find\" type=\"search\" placeholder=\"a number, a source or a word\" data-filter=\"events\"><output class=\"soft\"></output></div><div class=\"wide\"><table id=\"events\"><thead><tr><th class=\"n\">Times</th><th>Event</th><th>What it means</th><th>Level</th><th>Last</th></tr></thead><tbody>",
        events.groups.len()
    );
    for group in &events.groups {
        let known = meaning(&group.source, group.id);
        let what = match (known, &group.text) {
            (Some(known), _) => e(known.title),
            (None, Some(text)) => format!("<span class=\"soft\">Windows says:</span> {}", e(text)),
            (None, None) => "<span class=\"soft\">Windows has no text for it</span>".into(),
        };
        let class = match (weight(facts, group).map(|(weight, _)| weight), group.level) {
            (Some(Weight::Important), _) | (None, Level::Critical) => " class=\"hot\"",
            (Some(_), _) => " class=\"warm\"",
            _ => "",
        };
        let _ = write!(
            page,
            "<tr{class}><td class=\"n\">{}</td><td><b>{}</b> {}<br><span class=\"soft\">{}</span></td><td>{what}</td><td class=\"keep\">{}</td><td class=\"keep\">{}</td></tr>",
            thousands(group.count),
            group.id,
            e(short(&group.source)),
            e(short(&group.log)),
            level(group.level),
            e(events.local(group.last))
        );
    }
    page.push_str("</tbody></table></div></details>");
}

fn reach(page: &mut String, events: &Events) {
    let mut logs: Vec<_> =
        events.logs.iter().filter(|log| log.read > 0 || log.problem.is_some()).collect();
    logs.sort_by_key(|log| (log.problem.is_none(), std::cmp::Reverse(log.read)));
    let empty = events.logs.len() - logs.len();
    let rows = logs.iter().map(|log| {
        let size = log.max_bytes.map_or(String::new(), |bytes| {
            format!("{} MB", thousands(bytes.div_ceil(1024 * 1024)))
        });
        let oldest = log.oldest.map_or_else(|| "unknown".into(), |at| events.local(at));
        let note = log.problem.as_ref().map_or(String::new(), |p| format!("<b>{}</b>", e(p)));
        [e(&log.name), thousands(log.read), e(oldest), size, note]
    });
    list(
        page,
        &format!(
            "How far back each log goes ({} logs with events, {empty} empty ones)",
            logs.len()
        ),
        &["Log", "Events read", "Oldest event it still holds", "May grow to", "Problem"],
        rows,
    );
}

fn updates(page: &mut String, facts: &Facts) {
    section(page, "updates", "Updates and certificates");
    if let Some(waiting) = facts.updates_waiting.as_ref().filter(|w| !w.is_empty()) {
        page.push_str("<h3>Waiting</h3>");
        table(
            page,
            &["Update", "Severity"],
            waiting.iter().map(|u| [e(&u.title), e(u.severity.as_deref().unwrap_or("not given"))]),
        );
    }
    match &facts.hotfixes {
        None => unknown(page, "The installed updates", facts, "hotfixes"),
        Some(hotfixes) => {
            let mut hotfixes: Vec<_> = hotfixes.iter().collect();
            hotfixes.sort_by_key(|h| std::cmp::Reverse(h.installed));
            let rows = hotfixes.iter().take(12).map(|h| {
                [
                    e(&h.id),
                    e(h.kind.as_deref().unwrap_or_default()),
                    h.installed
                        .map_or_else(|| "unknown".into(), |d| d.strftime("%-d %b %Y").to_string()),
                ]
            });
            page.push_str("<h3>Updates of Windows, the latest first</h3>");
            table(page, &["Update", "Kind", "Installed"], rows);
        }
    }
    if let Some(history) = facts.updates_history.as_ref().filter(|h| !h.is_empty()) {
        let result = |u: &crate::PastUpdate| match u.result {
            2 => "worked",
            3 => "worked, with errors",
            4 => "<b>failed</b>",
            5 => "cancelled",
            _ => "unknown",
        };
        let rows = history.iter().map(|u| {
            [
                e(&u.title),
                if u.operation == 2 { "removed".into() } else { "installed".into() },
                result(u).into(),
                e(day(facts, u.at)),
            ]
        });
        list(
            page,
            &format!("The last {} attempts of Windows Update", history.len()),
            &["Update", "What", "Result", "When"],
            rows,
        );
    }
    if let Some(certificates) = facts.certificates.as_ref().filter(|c| !c.is_empty()) {
        let rows = certificates.iter().map(|c| {
            [
                e(&c.subject),
                e(if c.issuer == c.subject { "itself" } else { &c.issuer }),
                e(day(facts, c.ends_at)),
                e(c.algorithm.as_deref().unwrap_or_default()),
            ]
        });
        list(
            page,
            &format!("Certificates of this computer ({})", certificates.len()),
            &["For", "Issued by", "Ends", "Method"],
            rows,
        );
    }
    page.push_str("</section>");
}

/// The checks that need no attention.
fn rest(page: &mut String, checkup: &Checkup) {
    for (pile, id) in [(Pile::Passed, "passed"), (Pile::NotNeeded, "not_needed")] {
        let _ = write!(
            page,
            "<section><h2 id=\"{id}\">{} ({})</h2><div class=\"wide\"><table><tbody>",
            pile.title(),
            checkup.count(pile)
        );
        for finding in checkup.pile(pile) {
            let _ = write!(
                page,
                "<tr id=\"{id}\"><td class=\"keep soft\">{id}</td><td>{}</td><td class=\"soft\">{}</td></tr>",
                e(&finding.title),
                e(finding.found.join(" ")),
                id = e(&finding.id)
            );
        }
        page.push_str("</tbody></table></div></section>");
    }
}

fn names(page: &mut String, extras: &Extras) {
    page.push_str("<section id=\"names\"><h2>What Claude sees</h2><p>When Claude explains this check-up, it gets stand-ins such as USER-1 instead of names and addresses. This list says who is who. It stays on this computer, unless you send this report to someone.</p>");
    if !extras.names.is_empty() {
        let rows = extras.names.iter().map(|(stand_in, name)| [e(stand_in), e(name)]);
        list(
            page,
            &format!("Who is who ({})", extras.names.len()),
            &["Claude sees", "It stands for"],
            rows,
        );
    }
    page.push_str("</section>");
}

fn foot(page: &mut String, checkup: &Checkup, extras: &Extras) {
    page.push_str(
        "<footer><h3>What this check-up is not</h3><p>It looks at one computer at one moment, through the settings and logs of Windows. \
         It doesn't know the holes of other software, doesn't look into Active Directory, and can't see what a firewall or a cloud in front of this computer does. \
         A rootkit that deceives Windows would deceive it too. It changed nothing.</p>",
    );
    if !extras.verify.is_empty() {
        let _ = write!(
            page,
            "<p>The fingerprint of this file is in the audit log of the computer that made it. To prove that nobody changed it: <code>{}</code></p>",
            e(&extras.verify)
        );
    }
    let _ = write!(
        page,
        "<p class=\"soft\">{}, free and open: github.com/Prakhar0517/sentinel-rt</p></footer>",
        e(&checkup.made_by)
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::rules::tests::sound;

    fn page(facts: Facts) -> String {
        report(&Checkup::new(facts), &Extras::default())
    }

    #[test]
    fn everything_is_in_it() {
        let page = page(sound());
        for check in crate::checks() {
            assert!(page.contains(&format!("id=\"{}\"", check.id)), "{}", check.id);
        }
        for text in [
            "SRV-FILES-01 has nothing to fix right now",
            "Windows Server 2022",
            "VMware",
            "7-Zip 26.06 (x64)",
            "10.20.0.15",
            "Domain Admins",
            "KB5000001",
        ] {
            assert!(page.contains(text), "{text}");
        }
        assert!(!page.contains("made-up data"));
        // Each target of a link exists.
        for link in page.split("href=\"#").skip(1).map(|rest| rest.split('"').next().unwrap()) {
            assert!(page.contains(&format!("id=\"{link}\"")), "{link}");
        }
    }

    /// Adds something to every text, except where the text is one of a few fixed words.
    fn poison(value: &mut serde_json::Value, evil: &str) {
        match value {
            serde_json::Value::String(text) => {
                let is_time =
                    text.parse::<jiff::Timestamp>().is_ok() || text.parse::<Date>().is_ok();
                if !is_time {
                    text.push_str(evil);
                }
            }
            serde_json::Value::Array(list) => list.iter_mut().for_each(|v| poison(v, evil)),
            serde_json::Value::Object(fields) => {
                let free =
                    fields.iter_mut().filter(|(name, _)| *name != "level" && *name != "source");
                free.for_each(|(_, v)| poison(v, evil));
            }
            _ => {}
        }
    }

    /// Whoever can write into a log must not be able to run a script in the report.
    #[test]
    fn nothing_from_the_computer_becomes_markup() {
        let evil = "<script>alert(1)</script><img src=x onerror=alert(1)>\" onclick='x'</style>";
        let (clean, _) = crate::sample().unwrap();
        let mut facts = serde_json::to_value(&clean).unwrap();
        poison(&mut facts, evil);
        let mut facts: Facts = serde_json::from_value(facts).unwrap();
        facts.updates = None;
        facts.problems.insert("updates".into(), evil.into());
        let changes = crate::compare(&clean, &facts);
        let names = vec![(evil.to_owned(), evil.to_owned())];
        let extras = Extras { changes: Some(&changes), names, verify: evil.into(), sample: false };
        let page = report(&Checkup::new(facts), &extras);
        assert!(
            page.matches("&lt;script&gt;alert(1)").count() > 300,
            "the test poisons too little"
        );
        for markup in ["<script>alert", "<img", "\" onclick", "' onclick", "'x'"] {
            assert!(!page.contains(markup), "{markup}");
        }
        assert_eq!((page.matches("<script").count(), page.matches("</style").count()), (1, 1));
    }

    #[test]
    fn says_what_is_missing() {
        let problems = [("machine", "Access denied"), ("events", "no logs here")]
            .map(|(a, b)| (a.to_owned(), b.to_owned()));
        let page = page(Facts { problems: problems.into(), ..Facts::default() });
        assert!(page.contains("The machine could not be read: Access denied"));
        assert!(page.contains("The event logs could not be read: no logs here"));
        assert!(page.contains("this computer has nothing to fix right now"));
    }

    #[test]
    fn a_sample_says_so() {
        let extras = Extras { sample: true, ..Extras::default() };
        assert!(
            report(&Checkup::new(sound()), &extras).contains("This is a sample with made-up data")
        );
    }
}
