//! The version is written in files that different tools read. If they differed,
//! the plugin would download a connector that doesn't exist.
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
}
