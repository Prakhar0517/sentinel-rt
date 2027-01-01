//! Check-ups of this computer, as an AI app asks for them.
//!
//! Every answer has stand-ins in place of names and addresses, also in the
//! names of the check-ups themselves. Who is who stays on the computer.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use rmcp::schemars::{self, JsonSchema};
use sentinel_checkup::{Area, Checkup, Part, compare, find_events, index, part};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::{Desk, MAX_WAIT_SECS, Outcome, single_types};
use crate::{
    checkup::{Checkups, facts_from},
    elevated,
};

/// The most text in one answer. Some apps cut off or refuse longer ones.
const PAGE: usize = 20_000;
/// Check-ups listed by status, newest first.
const MAX_LISTED: usize = 10;

// ---- What the tools take

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = single_types)]
pub struct StartCheckup {
    /// True reads everything. Windows then asks the user for permission in a window of its own, so tell them before. False reads only what their own account may see: no Security log, and fewer settings.
    as_administrator: bool,
    /// How many days of event logs to read, 1 to 365. Default 30.
    #[serde(default)]
    days: Option<u32>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = single_types)]
pub struct CheckupResult {
    /// Which check-up, by its time such as 2027-01-02-1530. Leave out for the one just started, or the latest.
    #[serde(default)]
    checkup: Option<String>,
    /// Wait up to this many seconds for a running check-up, 0 to 50. Default 45.
    #[serde(default)]
    wait_seconds: Option<u32>,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum PartName {
    Overview,
    Findings,
    Changes,
    Reachable,
    Accounts,
    StartsByItself,
    Software,
    Events,
    OtherEvents,
}

#[derive(Clone, Copy, Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum AreaName {
    Exposure,
    Hardening,
    Updates,
    Access,
    Startup,
    Logs,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = single_types)]
pub struct ReadCheckup {
    /// overview: what the computer is. findings: every check with its evidence, why it matters, the fix and the undo. changes: what is different since the check-up before. reachable: open ports and shared folders. accounts: who can sign in, and administrators. starts_by_itself: services, tasks and programs. software: what is installed, with versions. events: guessed passwords, important moments and what stands out in the logs. other_events: every other kind of event, one line each.
    part: PartName,
    /// Only with findings: one area instead of all. exposure: what others can reach. hardening: security settings. updates: updates and support. access: accounts and rights. startup: what starts by itself. logs: what the logs say.
    #[serde(default)]
    area: Option<AreaName>,
    /// Which check-up, by its time. Leave out for the latest.
    #[serde(default)]
    checkup: Option<String>,
    /// Which page of a long part, from 1. Default 1.
    #[serde(default)]
    page: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = single_types)]
pub struct FindEvents {
    /// An event number such as 4625, words such as print spooler, or a stand-in such as USER-3. Every word must match.
    search: String,
    /// Which check-up, by its time. Leave out for the latest.
    #[serde(default)]
    checkup: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = single_types)]
pub struct CompareCheckups {
    /// The earlier one, by its time. Leave out for the one before the later one.
    #[serde(default)]
    before: Option<String>,
    /// The later one, by its time. Leave out for the latest.
    #[serde(default)]
    after: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(transform = single_types)]
pub struct OpenReport {
    /// Which check-up, by its time. Leave out for the latest.
    #[serde(default)]
    checkup: Option<String>,
}

// ---- What the tools answer

#[derive(Serialize, JsonSchema)]
pub struct StartedCheckup {
    as_administrator: bool,
    next_step: &'static str,
}

#[derive(Serialize, JsonSchema)]
pub struct CheckupReport {
    status: Outcome,
    note: String,
    /// When it was made, which is also its name in these tools.
    #[serde(skip_serializing_if = "Option::is_none")]
    checkup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    summary: Option<String>,
    /// Every finding that needs attention, by its title.
    #[serde(skip_serializing_if = "Option::is_none")]
    findings: Option<String>,
}

/// Text in here was read from the checked computer.
#[derive(Serialize, JsonSchema)]
pub struct Text {
    checkup: String,
    text: String,
    page: usize,
    pages: usize,
}

#[derive(Serialize, JsonSchema)]
pub struct Opened {
    opened: bool,
    note: &'static str,
}

/// Whether a saved check-up is still as it was when it was made.
#[derive(Serialize, JsonSchema)]
pub struct Proof {
    checkup: String,
    state: String,
}

// ---- A check-up while it runs

/// The check-up that this connection started last.
pub struct Looking {
    ending: watch::Receiver<Option<Looked>>,
    /// What it is reading.
    heard: Arc<Mutex<String>>,
}

#[derive(Clone)]
enum Looked {
    /// With the full name of the check-up.
    Finished(String),
    Failed(String),
}

impl Looking {
    fn ended(&self) -> Option<Looked> {
        let gone = self.ending.has_changed().is_err();
        let crashed = || gone.then(|| Looked::Failed("it ended unexpectedly".into()));
        self.ending.borrow().clone().or_else(crashed)
    }
}

enum Source {
    Administrator,
    ThisUser,
    File(PathBuf),
}

impl Desk {
    pub fn start_checkup(self: &Arc<Self>, wanted: &StartCheckup) -> Result<StartedCheckup> {
        let days = wanted.days.unwrap_or(30);
        if !(1..=365).contains(&days) {
            bail!("days can be 1 to 365, not {days}");
        }
        let source = match &self.facts {
            Some(file) => Source::File(file.clone()),
            None if !cfg!(windows) => {
                bail!("a check-up reads a Windows computer, and this one runs something else")
            }
            None if wanted.as_administrator => Source::Administrator,
            None => Source::ThisUser,
        };
        let mut looking = self.looking();
        if looking.as_ref().is_some_and(|looking| looking.ended().is_none()) {
            bail!("a check-up is running already; wait for it with sentinel_rt_checkup_result");
        }
        let (tell, ending) = watch::channel(None);
        let heard = Arc::new(Mutex::new(String::new()));
        *looking = Some(Looking { ending, heard: heard.clone() });
        let desk = self.clone();
        std::thread::spawn(move || {
            let ended = desk
                .look(source, days, &heard)
                .map_or_else(|e| Looked::Failed(format!("{e:#}")), Looked::Finished);
            let _ = tell.send(Some(ended));
        });
        Ok(StartedCheckup {
            as_administrator: wanted.as_administrator,
            next_step: if wanted.as_administrator {
                "Windows is asking the user for permission now. Tell them to answer Yes: the \
                 question speaks of changes, but a check-up only reads. Then call \
                 sentinel_rt_checkup_result. It takes about a minute, and longer on a \
                 computer with full logs."
            } else {
                "Call sentinel_rt_checkup_result to wait for it. It takes about a minute, and longer on a \
                 computer with full logs."
            },
        })
    }

    /// Makes a check-up, and returns its full name.
    fn look(&self, source: Source, days: u32, heard: &Mutex<String>) -> Result<String> {
        let facts = match source {
            Source::File(file) => facts_from(&file)?,
            Source::Administrator => elevated::collect(days, &self.checkups.handover()?)?,
            Source::ThisUser => sentinel_checkup::collect(days, &|what| {
                *heard.lock().unwrap_or_else(PoisonError::into_inner) = what;
            }),
        };
        let (saved, _) = self.checkups.save(&self.state, &Checkup::new(facts), &[])?;
        Ok(saved.name)
    }

    fn looking(&self) -> std::sync::MutexGuard<'_, Option<Looking>> {
        self.looking.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn is_looking(&self) -> bool {
        self.looking().as_ref().is_some_and(|looking| looking.ended().is_none())
    }

    pub fn checkup_result(&self, wanted: &CheckupResult) -> Result<CheckupReport> {
        let without_results = |status, note: String| {
            Ok(CheckupReport { status, note, checkup: None, summary: None, findings: None })
        };
        let name = match &wanted.checkup {
            Some(name) => Some(name.clone()),
            None => match self.looking().as_ref().map(|l| (l.ended(), l.heard.clone())) {
                None => None,
                Some((Some(Looked::Finished(name)), _)) => Some(name),
                Some((Some(Looked::Failed(why)), _)) => {
                    return without_results(
                        Outcome::Failed,
                        format!("There is no check-up, because {why}."),
                    );
                }
                Some((None, heard)) => {
                    let heard = heard.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    let what = match heard.as_str() {
                        "" => "Either Windows still waits for the user to answer, or it is \
                            reading in a window of its own."
                            .to_owned(),
                        what => format!("Now it is {what}."),
                    };
                    return without_results(
                        Outcome::Running,
                        format!("{what} Call this again to keep waiting."),
                    );
                }
            },
        };
        let saved = self.checkups.find(name.as_deref()).context(
            "make one with sentinel_rt_start_checkup, or ask the user which one they mean",
        )?;
        let (checkup, findings) =
            self.checkups.masked(&saved, |now, _, mask| (now.clone(), index(now, mask)))?;
        let mut note = "Read the details with sentinel_rt_read_checkup before you explain or \
            recommend anything. Names and addresses are stand-ins such as USER-1. Who is who is at \
            the end of the report, which stays on the user's computer: sentinel_rt_open_report \
            opens it for them."
            .to_owned();
        if !checkup.facts.as_administrator() {
            note += " It was made without administrator rights, so the Security log and some \
                settings are missing. Say so.";
        }
        Ok(CheckupReport {
            status: Outcome::Finished,
            note,
            checkup: Some(saved.time().to_owned()),
            summary: Some(checkup.summary()),
            findings: Some(findings),
        })
    }

    /// Waits for the check-up that runs, if that is the one asked about.
    pub async fn wait_for_checkup(&self, wanted: &CheckupResult) {
        if wanted.checkup.is_some() {
            return;
        }
        let Some(mut ending) = self.looking().as_ref().map(|l| l.ending.clone()) else { return };
        let wait = Duration::from_secs(wanted.wait_seconds.unwrap_or(45).min(MAX_WAIT_SECS).into());
        let _ = tokio::time::timeout(wait, ending.wait_for(Option::is_some)).await;
    }

    pub fn read_checkup(&self, wanted: &ReadCheckup) -> Result<Text> {
        let one = match (wanted.part, wanted.area) {
            (PartName::Findings, area) => Part::Findings(area.map(Area::from)),
            (_, Some(_)) => bail!("an area can only be chosen with the part findings"),
            (PartName::Overview, None) => Part::Overview,
            (PartName::Changes, None) => Part::Changes,
            (PartName::Reachable, None) => Part::Reachable,
            (PartName::Accounts, None) => Part::Accounts,
            (PartName::StartsByItself, None) => Part::Starters,
            (PartName::Software, None) => Part::Software,
            (PartName::Events, None) => Part::Events,
            (PartName::OtherEvents, None) => Part::OtherEvents,
        };
        let saved = self.checkups.find(wanted.checkup.as_deref())?;
        let text =
            self.checkups.masked(&saved, |now, changes, mask| part(now, changes, mask, one))?;
        let mut all = pages(&text);
        let (page, pages) = (wanted.page.unwrap_or(1), all.len());
        if !(1..=pages).contains(&page) {
            bail!("this part has pages 1 to {pages}, and no page {page}");
        }
        Ok(Text { checkup: saved.time().into(), text: all.swap_remove(page - 1), page, pages })
    }

    pub fn find_events(&self, wanted: &FindEvents) -> Result<Text> {
        let saved = self.checkups.find(wanted.checkup.as_deref())?;
        let text =
            self.checkups.masked(&saved, |now, _, mask| find_events(now, mask, &wanted.search))?;
        Ok(Text { checkup: saved.time().into(), text, page: 1, pages: 1 })
    }

    pub fn compare_checkups(&self, wanted: &CompareCheckups) -> Result<Text> {
        let after = self.checkups.find(wanted.after.as_deref())?;
        let before = match &wanted.before {
            Some(name) => Some(self.checkups.find(Some(name))?.load()?),
            None => self.checkups.before(&after.load()?)?,
        };
        let before = before.context("there is no earlier check-up to compare with")?;
        let text = self.checkups.masked(&after, |now, _, mask| {
            let changes = compare(&before.facts, &now.facts);
            part(now, Some(&changes), mask, Part::Changes)
        })?;
        Ok(Text { checkup: after.time().into(), text, page: 1, pages: 1 })
    }

    pub fn open_report(&self, wanted: &OpenReport) -> Result<Opened> {
        self.checkups.find(wanted.checkup.as_deref())?.open()?;
        Ok(Opened {
            opened: true,
            note: "It is opening in the user's browser. It is a file on their computer with real \
                names in it, and nothing of it was sent anywhere.",
        })
    }

    /// The latest check-ups, by their time.
    pub fn checkups(&self) -> Vec<String> {
        let all = self.checkups.all().into_iter().take(MAX_LISTED);
        all.map(|saved| saved.time().to_owned()).collect()
    }

    /// Whether the saved check-ups are as they were.
    pub fn proofs(&self) -> Result<Vec<Proof>> {
        if self.checkups.all().is_empty() {
            return Ok(vec![]);
        }
        let results = self.checkups.verify(&self.state, None)?.into_iter();
        Ok(results
            .map(|(name, wrong)| Proof {
                checkup: Checkups::time_of(&name).to_owned(),
                state: if wrong.is_empty() { "unchanged".into() } else { wrong },
            })
            .collect())
    }
}

impl From<AreaName> for Area {
    fn from(name: AreaName) -> Self {
        match name {
            AreaName::Exposure => Self::Exposure,
            AreaName::Hardening => Self::Hardening,
            AreaName::Updates => Self::Updates,
            AreaName::Access => Self::Access,
            AreaName::Startup => Self::Startup,
            AreaName::Logs => Self::Logs,
        }
    }
}

/// A text in pages. A finding starts a new page if the old one is nearly full,
/// and a page never ends inside a command.
fn pages(text: &str) -> Vec<String> {
    let mut pages = vec![String::new()];
    let mut in_code = false;
    for line in text.split_inclusive('\n') {
        let full = pages.last().map_or(0, String::len);
        let room_for_all = full + line.len() <= PAGE;
        let good_place = line.starts_with("### ") || line.starts_with("## ");
        if !in_code && full > 0 && (!room_for_all || good_place && full > PAGE * 3 / 4) {
            pages.push(String::new());
        }
        if line.starts_with("```") {
            in_code = !in_code;
        }
        if let Some(page) = pages.last_mut() {
            page.push_str(line);
        }
    }
    pages
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_page_never_ends_inside_a_command() {
        let finding = format!(
            "### X-01: Something\n- {}\nFix:\n```powershell\n{}```\n",
            "a".repeat(900),
            "Get-Item x\n".repeat(200)
        );
        let text = finding.repeat(30);
        let all = pages(&text);
        assert!(all.len() > 3);
        assert_eq!(all.concat(), text, "nothing is lost");
        for page in &all {
            assert_eq!(page.matches("```").count() % 2, 0);
            assert!(page.starts_with("### "), "{}", &page[..40]);
            assert!(page.len() < PAGE + 3000, "{}", page.len());
        }
        assert_eq!(pages("short"), ["short"]);
        assert_eq!(pages(""), [""]);
    }
}
