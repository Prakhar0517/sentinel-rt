//! The version and the names of the released files are written in several
//! places. If they differed, people and the plugin would get dead links.
#![allow(clippy::unwrap_used)]

use serde_json::Value;

#[test]
fn every_file_names_the_same_release() {
    let version = env!("CARGO_PKG_VERSION");
    let plugin: Value = serde_json::from_str(include_str!(
        "../../../plugins/sentinel-rt/.claude-plugin/plugin.json"
    ))
    .unwrap();
    let connector: Value =
        serde_json::from_str(include_str!("../../../connector/manifest.json")).unwrap();
    assert_eq!(plugin["version"], version);
    assert_eq!(connector["version"], version);
    let releases = "https://github.com/Prakhar0517/sentinel-rt/releases/download";
    assert_eq!(plugin["mcpServers"], format!("{releases}/v{version}/sentinel-rt.mcpb"));
    let notes = include_str!("../../../connector/release-notes.md");
    assert!(notes.contains(&format!("## New in {version}\n")), "describe {version} in the notes");
}

#[test]
fn every_download_link_names_a_released_file() {
    let bundle = include_str!("../../../connector/bundle.sh");
    let readme = include_str!("../../../README.md");
    let links: Vec<_> = readme.split("/releases/latest/download/").skip(1).collect();
    assert!(links.len() >= 5, "found only {} links", links.len());
    for link in links {
        let end = link.find([')', '"', ' ', '`', '\n']).unwrap();
        let file = &link[..end];
        assert!(bundle.contains(&format!("$dist/{file}\"")), "the release has no {file}");
    }
}

/// GitHub shows every line break in release notes, unlike in a README.
#[test]
fn a_paragraph_in_the_release_notes_is_one_line() {
    let notes: Vec<_> = include_str!("../../../connector/release-notes.md").lines().collect();
    for pair in notes.windows(2) {
        let starts_something =
            pair[1].is_empty() || pair[1].starts_with("| ") || pair[1].starts_with("- ");
        assert!(pair[0].is_empty() || starts_something, "cut in the middle: {}", pair[1]);
    }
}
