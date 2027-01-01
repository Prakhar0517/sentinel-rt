//! Reading this computer with administrator rights, for an app that has none.
//!
//! Only the reading gets those rights. This program is started once more with
//! that single job, after Windows has asked the person. It writes what it read
//! into one new file. Judging it, saving it and talking to the app all stay
//! without those rights.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Stdio,
};

use anyhow::{Result, bail};
use sentinel_checkup::Facts;

use crate::files::read_json;

/// Asks Windows to start a program as administrator, and waits for its end.
/// What to start comes from two variables, so nothing in it can become a
/// command of this script.
const START: &str = "\
$start = New-Object System.Diagnostics.ProcessStartInfo $env:SENTINEL_PROGRAM, $env:SENTINEL_ARGUMENTS
$start.UseShellExecute = $true
$start.Verb = 'RunAs'
try {
    $process = [System.Diagnostics.Process]::Start($start)
    $process.WaitForExit()
    exit $process.ExitCode
} catch {
    $why = $_.Exception
    while ($why.InnerException) { $why = $why.InnerException }
    if ($why.NativeErrorCode -eq 1223) { exit 87 }
    [Console]::Error.WriteLine($why.Message)
    exit 88
}";
/// The person answered no, or closed the question.
const DECLINED: i32 = 87;

/// Reads this computer and its last `days` days of events as administrator.
/// `into` is where a new file may be made for a moment.
pub fn collect(days: u32, into: &Path) -> Result<Facts> {
    let handover = Handover(into.to_owned());
    let program = crate::terminal::this_program()?;
    let out = sentinel_checkup::powershell()
        .args(["-NoProfile", "-NonInteractive", "-Command", START])
        .env("SENTINEL_PROGRAM", program)
        .env("SENTINEL_ARGUMENTS", arguments(days, into)?)
        .stdin(Stdio::null())
        .output()?;
    match out.status.code() {
        Some(0) => read_json(&handover.0),
        Some(DECLINED) => bail!(
            "the user didn't give Windows permission. Ask whether they want to try again, or \
             start it with as_administrator false, which leaves some checks out"
        ),
        _ => {
            let said = String::from_utf8_lossy(&out.stderr);
            let said = said.split_whitespace().collect::<Vec<_>>().join(" ");
            bail!("it could not be started as administrator. {said}")
        }
    }
}

/// The one job, in the form in which Windows takes the words of a command.
fn arguments(days: u32, into: &Path) -> Result<String> {
    let into = into.display().to_string();
    // Windows has no file names with this mark, so nothing can end the quotes.
    if into.contains('"') {
        bail!("{into} isn't a path");
    }
    Ok(format!("collect --days {days} --into \"{into}\""))
}

/// The file between the two. It goes away however this ends.
struct Handover(PathBuf);

impl Drop for Handover {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_job_is_fixed() {
        assert_eq!(
            arguments(30, Path::new("/home/Asha O'Neil/x.json")).unwrap(),
            "collect --days 30 --into \"/home/Asha O'Neil/x.json\""
        );
        assert!(arguments(30, Path::new("x\" --state \"y")).is_err());
    }
}
