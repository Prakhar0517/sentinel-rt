//! A finished check-up: the facts, what they mean, and how many of each.

use serde::{Deserialize, Serialize};

use crate::{Area, Facts, Finding, Severity, Status, evaluate};

/// What is saved as `checkup.json`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Checkup {
    /// The program and its version.
    pub made_by: String,
    pub findings: Vec<Finding>,
    pub facts: Facts,
}

/// Where a finding goes in a report: by what a person has to do about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pile {
    FixNow,
    Plan,
    Consider,
    Look,
    NotChecked,
    Passed,
    NotNeeded,
}

impl Pile {
    pub const ALL: [Self; 7] = [
        Self::FixNow,
        Self::Plan,
        Self::Consider,
        Self::Look,
        Self::NotChecked,
        Self::Passed,
        Self::NotNeeded,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::FixNow => "Fix now",
            Self::Plan => "Plan",
            Self::Consider => "Consider",
            Self::Look => "Look at",
            Self::NotChecked => "Not checked",
            Self::Passed => "Passed",
            Self::NotNeeded => "Not needed here",
        }
    }
}

impl Finding {
    pub fn pile(&self) -> Pile {
        match (self.status, self.severity) {
            (Status::Failed, Severity::High) => Pile::FixNow,
            (Status::Failed, Severity::Medium) => Pile::Plan,
            (Status::Failed, Severity::Low) => Pile::Consider,
            (Status::Look, _) => Pile::Look,
            (Status::NotChecked, _) => Pile::NotChecked,
            (Status::Passed, _) => Pile::Passed,
            (Status::NotNeeded, _) => Pile::NotNeeded,
        }
    }
}

impl Checkup {
    pub fn new(facts: Facts) -> Self {
        let made_by = concat!("Sentinel-RT ", env!("CARGO_PKG_VERSION")).into();
        Self { made_by, findings: evaluate(&facts), facts }
    }

    /// What has happened comes first, and after it what could happen.
    pub fn pile(&self, pile: Pile) -> impl Iterator<Item = &Finding> {
        let of = move |logs| {
            self.findings.iter().filter(move |f| f.pile() == pile && (f.area == Area::Logs) == logs)
        };
        of(true).chain(of(false))
    }

    pub fn count(&self, pile: Pile) -> usize {
        self.pile(pile).count()
    }

    /// `2 to fix now, 5 to plan, 3 to consider and 4 to look at. 71 checks passed.`
    pub fn summary(&self) -> String {
        let to_do = [
            (Pile::FixNow, "to fix now"),
            (Pile::Plan, "to plan"),
            (Pile::Consider, "to consider"),
            (Pile::Look, "to look at"),
        ];
        let mut parts: Vec<_> = to_do
            .iter()
            .map(|(pile, words)| (self.count(*pile), words))
            .filter(|(n, _)| *n > 0)
            .map(|(n, words)| format!("{n} {words}"))
            .collect();
        let last = parts.pop();
        let to_do = match last {
            None => "Nothing to do".to_owned(),
            Some(last) if parts.is_empty() => last,
            Some(last) => format!("{} and {last}", parts.join(", ")),
        };
        let not_checked = match self.count(Pile::NotChecked) {
            0 => String::new(),
            n => format!(", {n} could not be made"),
        };
        format!("{to_do}. {} checks passed{not_checked}.", self.count(Pile::Passed))
    }

    pub fn computer(&self) -> &str {
        self.facts.machine.as_ref().map_or("this computer", |machine| &machine.name)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::rules::tests::sound;

    #[test]
    fn sums_up_in_one_sentence() {
        let checkup = Checkup::new(sound());
        let passed = checkup.count(Pile::Passed);
        assert_eq!(checkup.summary(), format!("1 to look at. {passed} checks passed."));
        let mut facts = sound();
        facts.smb_server.as_mut().unwrap().smb1 = true;
        facts.smb_client.as_mut().unwrap().signing_required = false;
        facts.software = None;
        let checkup = Checkup::new(facts);
        assert_eq!(
            checkup.summary(),
            format!(
                "1 to fix now, 1 to plan and 1 to look at. {} checks passed, 2 could not be made.",
                checkup.count(Pile::Passed)
            )
        );
        assert_eq!(
            Pile::ALL.iter().map(|p| checkup.count(*p)).sum::<usize>(),
            crate::checks().count()
        );
    }
}
