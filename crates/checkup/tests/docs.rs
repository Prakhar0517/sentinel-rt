//! `docs/checks.md` is written from the checks themselves, so it is never out of date.
#![allow(clippy::unwrap_used)]

use std::{fmt::Write, fs, path::Path};

use sentinel_checkup::{Area, Severity, checks};

const INTRODUCTION: &str = "\
What a check-up looks at, and how much it matters when a check fails. A finding in a report also has
the evidence, the steps, the fix and the undo.

- **Fix now:** someone could use this today, or already has.
- **Plan:** it makes an attack easier, or harder to notice.
- **Consider:** an extra layer that costs little.
- **Look at:** a question that only someone who knows the computer can answer. It never counts as a fault.

A check can also say \"not needed here\", such as one about Remote Desktop where that is off. What could
not be read is \"not checked\", and never \"passed\".

This file is written from the code: `UPDATE_DOCS=1 cargo test -p sentinel-checkup --test docs`
";

fn list() -> String {
    let mut text = format!("# All {} checks\n\n{INTRODUCTION}", checks().count());
    for area in Area::ALL {
        let of_area: Vec<_> = checks().filter(|check| check.area == area).collect();
        let _ = write!(
            text,
            "\n## {} ({})\n\n| Check | What it finds | Urgency | Why it matters |\n| --- | --- | --- | --- |\n",
            area.title(),
            of_area.len()
        );
        for check in of_area {
            let urgency = match check.severity {
                _ if check.problem.ends_with('?') => "Look at",
                Severity::High => "Fix now",
                Severity::Medium => "Plan",
                Severity::Low => "Consider",
            };
            let _ = writeln!(
                text,
                "| [{}]({}) | {} | {urgency} | {} |",
                check.id, check.reference, check.problem, check.why
            );
        }
    }
    text
}

#[test]
fn the_list_of_checks_is_up_to_date() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/checks.md");
    if std::env::var_os("UPDATE_DOCS").is_some() {
        fs::write(&file, list()).unwrap();
    }
    let written = fs::read_to_string(&file).unwrap_or_default().replace("\r\n", "\n");
    assert!(written == list(), "run it once with UPDATE_DOCS=1 to write docs/checks.md again");
}

/// The number is in many texts that people read before they install anything.
#[test]
fn every_text_says_the_same_number_of_checks() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let right = checks().count().to_string();
    for file in [
        "README.md",
        "connector/manifest.json",
        "connector/release-notes.md",
        "plugins/sentinel-rt/.claude-plugin/plugin.json",
        "plugins/sentinel-rt/README.md",
        ".claude-plugin/marketplace.json",
    ] {
        let text = fs::read_to_string(root.join(file)).unwrap();
        let before =
            text.split(" checks").map(|t| t.rsplit([' ', '(', '"', '\n', '*', '[']).next());
        let numbers: Vec<_> = before.flatten().filter(|word| word.parse::<u32>().is_ok()).collect();
        assert!(!numbers.is_empty(), "{file} doesn't say how many checks there are");
        assert!(numbers.iter().all(|number| *number == right), "{file}: {numbers:?}");
    }
}
