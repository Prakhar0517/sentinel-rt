//! The checks: fixed rules that turn facts into findings.
//!
//! A check never guesses. If a fact is missing, the result is "not checked",
//! with the reason, and not "passed".

mod access;
mod exposure;
mod hardening;
mod logs;
mod startup;
mod updates;

pub(crate) use exposure::who;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::{Facts, NotRead};

/// What a check is about. Each has a skill of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Area {
    Exposure,
    Hardening,
    Updates,
    Access,
    Startup,
    Logs,
}

impl Area {
    pub const ALL: [Self; 6] =
        [Self::Exposure, Self::Hardening, Self::Updates, Self::Access, Self::Startup, Self::Logs];

    /// A heading for people.
    pub fn title(self) -> &'static str {
        match self {
            Self::Exposure => "What others can reach",
            Self::Hardening => "Security settings",
            Self::Updates => "Updates and support",
            Self::Access => "Accounts and rights",
            Self::Startup => "What starts by itself",
            Self::Logs => "What the logs say",
        }
    }
}

/// How much a failed check matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Fix now: someone could use this today, or already has.
    High,
    /// Plan: it makes an attack easier or its discovery harder.
    Medium,
    /// Consider: an extra layer.
    Low,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Failed,
    /// Only a person who knows this computer can judge it.
    Look,
    NotChecked,
    Passed,
    /// It makes no sense on this computer.
    NotNeeded,
}

/// Commands for a person to run in PowerShell as administrator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fix {
    pub run: Vec<String>,
    /// Puts back exactly what was there before.
    pub undo: Vec<String>,
    /// It takes effect only after a restart.
    pub restart: bool,
}

/// The result of one check on one computer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub area: Area,
    pub severity: Severity,
    pub status: Status,
    /// How it is, in a few words. Where only a person can judge it, a question.
    pub title: String,
    /// The evidence.
    pub found: Vec<String>,
    pub why: String,
    /// What to do about it, where no command can.
    #[serde(default)]
    pub steps: String,
    /// What a fix could break. Empty if nothing is known.
    pub careful: String,
    pub fix: Option<Fix>,
    /// Where Microsoft explains it.
    pub reference: String,
}

/// One check, in a table that also writes the documentation.
pub struct Check {
    pub id: &'static str,
    pub area: Area,
    pub severity: Severity,
    /// How it should be. The title when it is.
    pub title: &'static str,
    /// The title when it isn't.
    pub problem: &'static str,
    pub why: &'static str,
    pub steps: &'static str,
    pub careful: &'static str,
    pub reference: &'static str,
    run: fn(&Facts, Timestamp) -> Outcome,
}

/// A missing fact ends a check with "not checked".
type Outcome = Result<Verdict, NotRead>;

struct Verdict {
    status: Status,
    found: Vec<String>,
    severity: Option<Severity>,
    fix: Option<Fix>,
    title: Option<&'static str>,
}

/// All checks, in the order of a report.
pub fn checks() -> impl Iterator<Item = &'static Check> {
    [
        exposure::CHECKS,
        hardening::CHECKS,
        updates::CHECKS,
        access::CHECKS,
        startup::CHECKS,
        logs::CHECKS,
    ]
    .into_iter()
    .flatten()
}

/// Runs every check. The same facts always give the same findings.
pub fn evaluate(facts: &Facts) -> Vec<Finding> {
    // The moment of the check-up, so that a saved one is judged as it was then.
    let now = facts.run.as_ref().map_or_else(Timestamp::now, |run| run.at);
    checks().map(|check| check.on(facts, now)).collect()
}

impl Check {
    fn on(&self, facts: &Facts, now: Timestamp) -> Finding {
        let verdict = (self.run)(facts, now).unwrap_or_else(|NotRead(why)| Verdict {
            status: Status::NotChecked,
            found: vec![why],
            severity: None,
            fix: None,
            title: None,
        });
        let wrong = matches!(verdict.status, Status::Failed | Status::Look);
        let title = verdict.title.unwrap_or(if wrong { self.problem } else { self.title });
        Finding {
            id: self.id.into(),
            area: self.area,
            severity: verdict.severity.unwrap_or(self.severity),
            status: verdict.status,
            title: title.into(),
            found: verdict.found,
            why: self.why.into(),
            steps: self.steps.into(),
            careful: self.careful.into(),
            fix: verdict.fix,
            reference: self.reference.into(),
        }
    }
}

// ---- Words for writing a check

fn pass(found: impl Into<String>) -> Verdict {
    Verdict {
        status: Status::Passed,
        found: vec![found.into()],
        severity: None,
        fix: None,
        title: None,
    }
}

fn not_needed(why: impl Into<String>) -> Verdict {
    Verdict { status: Status::NotNeeded, ..pass(why) }
}

fn fail<T: Into<String>>(found: impl IntoIterator<Item = T>) -> Verdict {
    let found = found.into_iter().map(Into::into).collect();
    Verdict { status: Status::Failed, found, severity: None, fix: None, title: None }
}

fn look<T: Into<String>>(found: impl IntoIterator<Item = T>) -> Verdict {
    Verdict { status: Status::Look, ..fail(found) }
}

impl Verdict {
    fn severity(self, severity: Severity) -> Self {
        Self { severity: Some(severity), ..self }
    }

    fn fix(self, fix: Fix) -> Self {
        Self { fix: Some(fix), ..self }
    }

    /// Another title than usual, because this is another case.
    fn titled(self, title: &'static str) -> Self {
        Self { title: Some(title), ..self }
    }

    fn ok(self) -> Outcome {
        Ok(self)
    }
}

/// A fix of one command and its opposite.
fn command(run: impl Into<String>, undo: impl Into<String>) -> Fix {
    Fix { run: vec![run.into()], undo: vec![undo.into()], restart: false }
}

impl Fix {
    fn with_restart(self) -> Self {
        Self { restart: true, ..self }
    }

    /// This fix and another one. They are undone in the opposite order.
    fn and(mut self, other: Self) -> Self {
        self.run.extend(other.run);
        self.undo.splice(0..0, other.undo);
        self.restart |= other.restart;
        self
    }
}

/// Joins fixes of the same kind for several things. `None` if there are none.
fn all(fixes: impl IntoIterator<Item = Fix>) -> Option<Fix> {
    fixes.into_iter().reduce(Fix::and)
}

/// Sets a number in the registry. The undo puts back what this computer had.
fn set(facts: &Facts, setting: &str, number: i64) -> Result<Fix, NotRead> {
    let setting = facts.setting(setting)?;
    let (path, name) = (quoted(&setting.path), quoted(&setting.name));
    let write =
        |value: String| format!("Set-ItemProperty -Path {path} -Name {name} -Value {value}");
    let mut run = vec![format!("{} -Type DWord", write(number.to_string()))];
    let undo = match (&setting.value, setting.number()) {
        (None, _) => {
            // The key may be missing too. With -Force, New-Item would empty an existing one.
            run.insert(
                0,
                format!("if (-not (Test-Path {path})) {{ New-Item {path} -Force | Out-Null }}"),
            );
            format!("Remove-ItemProperty -Path {path} -Name {name}")
        }
        (Some(serde_json::Value::String(text)), _) => write(quoted(text)),
        (_, number) => format!("{} -Type DWord", write(number.unwrap_or_default().to_string())),
    };
    Ok(Fix { run, undo: vec![undo], restart: false })
}

/// Text as PowerShell reads it literally. It may come from the computer, such
/// as the name of a service, and must not be able to become a command.
fn quoted(text: &str) -> String {
    // PowerShell also ends a quote at any of these typographic marks.
    let marks = ['\'', '\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}'];
    let mut quoted = String::from("'");
    for c in text.chars().filter(|c| !c.is_control()) {
        quoted.push(c);
        if marks.contains(&c) {
            quoted.push(c);
        }
    }
    quoted + "'"
}

/// `3 days ago`, for evidence.
fn ago(then: Timestamp, now: Timestamp) -> String {
    match now.duration_since(then).as_hours() / 24 {
        days if days < 1 => "today".into(),
        1 => "yesterday".into(),
        days => format!("{days} days ago"),
    }
}

fn days(count: i64) -> SignedDuration {
    SignedDuration::from_hours(count * 24)
}

/// `1 rule` or `3 rules`.
fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The first few, and how many more there are.
fn some<T: Into<String>>(all: impl IntoIterator<Item = T>, most: usize) -> Vec<String> {
    let mut all: Vec<String> = all.into_iter().map(Into::into).collect();
    if all.len() > most {
        let more = all.len() - most;
        all.truncate(most);
        all.push(format!("and {more} more"));
    }
    all
}

#[cfg(test)]
pub(crate) mod tests;
