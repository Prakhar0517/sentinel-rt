//! The firewall test and the website check, from what was asked for to a saved result.

use std::sync::{Arc, atomic::AtomicBool};

use anyhow::{Context, Result};
use sentinel_governance::{
    AssessmentId, Clock, Denial, JobId, JobPermit, JobRequest, PolicyEngine, RunOutcome,
    SignedAuthorization, StopReason, SystemClock, TestType, Timestamp,
};
use sentinel_probe::{
    Running, Slot,
    firewall::{self, FirewallTest, Plan, Verdict},
    website::{self, Status, WebsiteCheck},
};
use serde::{Deserialize, Serialize};

use crate::{
    assessment::Assessment,
    files::write_new_json,
    scan::{self, Interruptible, POLL, Wanted},
};

/// A finished test, as saved.
#[derive(Serialize, Deserialize)]
pub struct Saved<T> {
    /// Such as `firewall-1`.
    #[serde(skip_deserializing)]
    pub name: String,
    pub job_id: JobId,
    pub assessment_id: AssessmentId,
    pub started_at: Timestamp,
    pub finished_at: Timestamp,
    pub result: T,
}

impl<T> Saved<T> {
    /// The same test with its result in another form.
    pub fn map<U>(self, change: impl FnOnce(T) -> U) -> Saved<U> {
        let Self { name, job_id, assessment_id, started_at, finished_at, result } = self;
        Saved { name, job_id, assessment_id, started_at, finished_at, result: change(result) }
    }
}

/// How a test ended.
pub enum Ended<T> {
    Finished(Box<Saved<T>>),
    Denied(Box<JobRequest>, Denial),
    Stopped(StopReason),
}

/// Everything a test needs besides what it does.
pub struct Tester<'a> {
    pub engine: &'a PolicyEngine,
    pub assessment: &'a Assessment,
    pub authorization: &'a SignedAuthorization,
    pub requested_by: &'a str,
    pub interrupted: &'a Arc<AtomicBool>,
}

impl Tester<'_> {
    pub fn firewall(&self, target: Option<String>, plan: &Plan) -> Result<Ended<FirewallTest>> {
        let wanted = Wanted { target, ..Wanted::default() };
        let mut job = self.request(TestType::FirewallTest, &wanted)?;
        // As long as it needs, and not as long as it may.
        let needed = plan.longest(self.authorization.grant.limits).as_secs() + 5;
        job.duration_secs = u32::try_from(needed).unwrap_or(u32::MAX);
        self.run("firewall", job, |permit, slot| firewall::launch(permit, plan, slot))
    }

    /// It may take at most `longest` seconds, and is usually over in two.
    pub fn website(
        &self,
        target: Option<String>,
        port: u16,
        longest: u32,
    ) -> Result<Ended<WebsiteCheck>> {
        let wanted = Wanted { target, ..Wanted::default() };
        let mut job = self.request(TestType::WebsiteCheck, &wanted)?;
        job.duration_secs = job.duration_secs.min(longest);
        self.run("website", job, |permit, slot| website::launch(permit, port, slot))
    }

    fn request(&self, test: TestType, wanted: &Wanted) -> Result<JobRequest> {
        scan::request(self.authorization, test, wanted, self.requested_by)
    }

    fn run<T: Serialize>(
        &self,
        kind: &str,
        job: JobRequest,
        launch: impl FnOnce(&JobPermit, Slot<T>) -> std::io::Result<Running>,
    ) -> Result<Ended<T>> {
        let permit = match self.engine.authorize(self.authorization, &job, None) {
            Ok(permit) => permit,
            Err(denial) => return Ok(Ended::Denied(Box::new(job), denial)),
        };
        let (slot, started_at) = (Slot::default(), SystemClock.now());
        let outcome = self.engine.run(permit, POLL, |permit| {
            let job = launch(permit, slot.clone())?;
            Ok(Interruptible { job, interrupted: self.interrupted.clone() })
        })?;
        if let RunOutcome::Stopped(reason) = outcome {
            return Ok(Ended::Stopped(reason));
        }
        // "Nothing found" and "didn't look" must never be confused.
        let result = slot.take().context("the test ended without a result")?;
        let (name, file) = self.assessment.next_result(kind);
        let saved = Saved {
            name,
            job_id: job.job_id,
            assessment_id: job.assessment_id,
            started_at,
            finished_at: SystemClock.now(),
            result,
        };
        write_new_json(&file, &saved)?;
        Ok(Ended::Finished(Box::new(saved)))
    }
}

/// What to keep in mind about a whole firewall test.
pub fn notes(test: &FirewallTest) -> Vec<&'static str> {
    let mut notes = vec![];
    if test.this_computer {
        notes.push(
            "The target is this computer itself, and its firewall hardly looks at such \
             connections. Run the test from another computer to learn something about it.",
        );
    }
    if !test.answered {
        notes.push(
            "Nothing there answered at all. The computer may be off, or the way to it may be cut.",
        );
    }
    notes
}

pub fn tell_firewall(test: &FirewallTest) {
    let from = test.from.map_or("this computer".to_owned(), |from| from.to_string());
    println!("From {from} to {}", test.target);
    for tried in &test.tried {
        let verdict = match tried.verdict {
            Verdict::AsExpected => "as expected",
            Verdict::NotAsExpected => "NOT AS EXPECTED",
            Verdict::Unclear => "unclear",
        };
        println!("  {:<10} {verdict:<16} {}", tried.port.to_string(), tried.means);
    }
    let count = |verdict| test.count(verdict);
    println!(
        "{} as expected, {} not as expected, {} unclear.",
        count(Verdict::AsExpected),
        count(Verdict::NotAsExpected),
        count(Verdict::Unclear)
    );
    notes(test).iter().for_each(|note| println!("Note: {note}"));
}

pub fn tell_website(check: &WebsiteCheck) {
    println!("{}", check.page.as_deref().unwrap_or(&check.site));
    for finding in &check.findings {
        let status = match finding.status {
            Status::Passed => "ok",
            Status::Failed => "TO DO",
            Status::NotChecked => "not checked",
        };
        println!("  {:<7} {status:<12} {}", finding.id, finding.title);
        println!("  {:<20} {}", "", finding.found);
        if finding.status == Status::Failed {
            println!("  {:<20} {}", "", finding.steps);
        }
    }
    if let Some(elsewhere) = &check.sends_to {
        println!("It sends visitors to {elsewhere} That site wasn't checked.");
    }
}
