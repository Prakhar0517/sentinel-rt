//! The files and folders people name, and the JSON they pass around.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::{Serialize, de::DeserializeOwned};

/// The full path, without a separator at the end. Windows PowerShell passes on
/// a quoted path that ends in a backslash wrongly.
pub fn full_path(path: impl AsRef<Path>) -> Result<PathBuf> {
    Ok(std::path::absolute(path)?.components().collect())
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = fs::read_to_string(path).with_context(|| path.display().to_string())?;
    // Windows PowerShell and Notepad may put a byte-order mark first.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    serde_json::from_str(text).with_context(|| path.display().to_string())
}

/// Refuses to overwrite, so evidence and signed files are never replaced.
pub fn write_new_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write(fs::OpenOptions::new().create_new(true), path, value)
}

pub fn replace_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write(fs::OpenOptions::new().create(true).truncate(true), path, value)
}

fn write(how: &mut fs::OpenOptions, path: &Path, value: &impl Serialize) -> Result<()> {
    let mut file = how.write(true).open(path).with_context(|| path.display().to_string())?;
    writeln!(file, "{}", serde_json::to_string_pretty(value)?)?;
    Ok(())
}
