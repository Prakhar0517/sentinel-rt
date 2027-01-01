//! The skills tell an AI which tools, commands and files to use. Each of them
//! must exist, or the AI runs into a wall in front of the user.
#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::{collections::BTreeMap, fs, path::PathBuf};

use common::*;
use serde_json::Value;

const SKILLS: [&str; 15] = [
    "access-check",
    "compare-checkups",
    "ddos-readiness",
    "detection-check",
    "event-log-review",
    "exposure-check",
    "firewall-test",
    "fix-plan",
    "full-checkup",
    "hardening-check",
    "network-scan",
    "patch-check",
    "security-report",
    "startup-check",
    "website-check",
];

fn folder() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../plugins/sentinel-rt/skills")
}

/// Every skill by name, with its whole text.
fn skills() -> BTreeMap<String, String> {
    let entries = fs::read_dir(folder()).unwrap().map(|entry| entry.unwrap());
    entries
        .map(|entry| {
            let text = fs::read_to_string(entry.path().join("SKILL.md")).unwrap();
            (entry.file_name().into_string().unwrap(), text.replace("\r\n", "\n"))
        })
        .collect()
}

/// What stands in backticks.
fn quoted(text: &str) -> Vec<&str> {
    text.lines().flat_map(|line| line.split('`').skip(1).step_by(2)).collect()
}

#[test]
fn there_are_these_skills_and_each_says_when_to_use_it() {
    let skills = skills();
    assert_eq!(skills.keys().map(String::as_str).collect::<Vec<_>>(), SKILLS);
    for (name, text) in skills {
        let head = text.strip_prefix("---\n").unwrap().split_once("\n---\n").unwrap().0;
        let lines: Vec<_> = head.lines().collect();
        assert_eq!(lines[0], format!("name: {name}"));
        let description = lines[1].strip_prefix("description: ").unwrap();
        assert!(description.starts_with("Use when "), "{name}");
        assert!(description.len() <= 1024, "{name}");
        // A colon and a space would end the value in YAML.
        assert!(!description.contains(": "), "{name}");
    }
}

#[test]
fn every_tool_part_and_file_that_a_skill_names_exists() {
    let manifest: Value =
        serde_json::from_str(include_str!("../../../connector/manifest.json")).unwrap();
    let tools: Vec<_> =
        manifest["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    for (name, text) in skills() {
        for word in quoted(&text) {
            if word.starts_with("sentinel_rt_") && word != "sentinel_rt_*" {
                assert!(tools.contains(&word), "{name}: there is no tool {word}");
            }
            if word.starts_with("references/") || word.starts_with("assets/") {
                assert!(folder().join(&name).join(word).exists(), "{name}: {word} is missing");
            }
            let like_a_skill = [
                "-check",
                "-checkup",
                "-checkups",
                "-plan",
                "-report",
                "-scan",
                "-test",
                "-review",
                "-readiness",
            ];
            if like_a_skill.iter().any(|end| word.ends_with(end)) && !word.contains(' ') {
                assert!(SKILLS.contains(&word), "{name}: there is no skill {word}");
            }
        }
    }
}

#[test]
fn every_command_that_a_skill_names_exists() {
    let computer = Computer::new();
    let mut seen = 0;
    for (name, text) in skills() {
        for words in quoted(&text) {
            let Some(rest) =
                words.strip_prefix("sentinel ").or(words.strip_prefix(r".\sentinel.exe "))
            else {
                continue;
            };
            let command = rest.split(' ').next().unwrap();
            let help = computer.ok(&[command, "--help"]);
            for option in rest.split(' ').filter(|word| word.starts_with("--")) {
                assert!(help.contains(option), "{name}: {words}");
            }
            seen += 1;
        }
    }
    assert!(seen > 15, "{seen}");
}

/// Each skill must work alone, so some text is in several. It must not drift apart.
#[test]
fn shared_text_is_the_same_everywhere() {
    for (heading, at_least) in [
        ("## Keep to this\n", 11),
        ("## Get the facts\n", 11),
        ("## Before any test from outside\n", 3),
    ] {
        let all: Vec<_> = skills()
            .into_values()
            .filter_map(|text| {
                let (_, rest) = text.split_once(heading)?;
                // The facts end where a skill says which parts it reads.
                let end = rest.find("\nRead ").or(rest.find("\n## ")).unwrap_or(rest.len());
                let end = rest.find("sentinel-rt#set-up>.").unwrap_or(end);
                Some(rest[..end].to_owned())
            })
            .collect();
        assert!(all.len() >= at_least, "{heading}: {}", all.len());
        for other in &all[1..] {
            assert_eq!(&all[0], other, "{heading}");
        }
    }
}
