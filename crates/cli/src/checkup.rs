//! Check-ups of this computer: where they are kept, and how they are proved.
//!
//! Each has a folder of its own with everything that was read (`checkup.json`),
//! the report for people, and a version for Claude without names. The audit log
//! holds the fingerprint of each file.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use sentinel_checkup::{
    Changes, Checkup, Extras, Facts, Part, brief, compare,
    mask::{Mask, Names},
    part, report,
};
use sentinel_governance::{AuditEvent, Clock, FileLock, JobId, SystemClock, verify_chain};
use sha2::{Digest, Sha256};

use crate::{
    files::{full_path, read_json, replace_json, write_new_json},
    state::{State, home},
    terminal,
};

/// Everything that was read, and every finding.
const RESULT: &str = "checkup.json";
pub const REPORT: &str = "report.html";
pub const BRIEF: &str = "for-claude.md";
/// Which stand-in belongs to which name. The same list for all check-ups.
const NAMES: &str = "names.json";

/// The folder that holds all check-ups.
pub struct Checkups {
    root: PathBuf,
    /// What a command needs so that it uses this same folder.
    arguments: Vec<String>,
}

/// One saved check-up.
pub struct Saved {
    /// Such as `srv-files-01-2027-01-02-1530`.
    pub name: String,
    pub dir: PathBuf,
}

impl Saved {
    pub fn load(&self) -> Result<Checkup> {
        read_json(&self.dir.join(RESULT))
    }

    pub fn report(&self) -> PathBuf {
        self.dir.join(REPORT)
    }

    pub fn brief(&self) -> PathBuf {
        self.dir.join(BRIEF)
    }

    /// The name without that of the computer, such as `2027-01-02-1530`.
    pub fn time(&self) -> &str {
        Checkups::time_of(&self.name)
    }

    /// Opens the report where the person sits. Windows Explorer does it without
    /// administrator rights, even if this program has them.
    pub fn open(&self) -> Result<()> {
        let report = self.report();
        let program = if cfg!(windows) { "explorer.exe" } else { "xdg-open" };
        let started = std::process::Command::new(program)
            .arg(&report)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        started.with_context(|| format!("can't open {}", report.display()))?;
        Ok(())
    }
}

impl Checkups {
    /// In `folder`, or else in `Sentinel-RT` in the home folder.
    pub fn new(folder: Option<PathBuf>) -> Result<Self> {
        let (folder, arguments) = match folder {
            Some(folder) => {
                let folder = full_path(folder)?;
                let arguments = vec!["--folder".into(), folder.display().to_string()];
                (folder, arguments)
            }
            None => (home()?.join("Sentinel-RT"), vec![]),
        };
        Ok(Self { root: folder.join("checkups"), arguments })
    }

    /// A command for a person that uses this same folder.
    pub fn command(&self, state: &State, words: &[&str]) -> Result<String> {
        let folder = self.arguments.iter().map(String::as_str);
        terminal::command(state, &words.iter().copied().chain(folder).collect::<Vec<_>>())
    }

    /// All of them, the one saved last first.
    pub fn all(&self) -> Vec<Saved> {
        let entries = fs::read_dir(&self.root).into_iter().flatten().flatten();
        let mut all: Vec<_> = entries
            .filter_map(|entry| {
                let written = entry.path().join(RESULT).metadata().ok()?.modified().ok()?;
                let name = entry.file_name().into_string().ok()?;
                Some((written, Saved { name, dir: entry.path() }))
            })
            .collect();
        all.sort_by(|a, b| (b.0, &b.1.name).cmp(&(a.0, &a.1.name)));
        all.into_iter().map(|(_, saved)| saved).collect()
    }

    /// By name or by time, or the one saved last.
    pub fn find(&self, name: Option<&str>) -> Result<Saved> {
        let mut all = self.all();
        if all.is_empty() {
            bail!("no check-up has been made yet");
        }
        let Some(name) = name else { return Ok(all.swap_remove(0)) };
        let mut found: Vec<_> =
            all.into_iter().filter(|saved| saved.name == name || saved.time() == name).collect();
        match (found.pop(), found.len()) {
            (Some(saved), 0) => Ok(saved),
            (Some(_), _) => bail!("more than one computer has a check-up of {name}; use its name"),
            (None, _) => bail!("there is no check-up named {name}"),
        }
    }

    /// The time in the name of a check-up. The name of the computer is before it.
    pub fn time_of(name: &str) -> &str {
        let digits = |text: &str, n| text.len() == n && text.bytes().all(|b| b.is_ascii_digit());
        let starts = name.match_indices('-').map(|(at, _)| at + 1).chain([0]);
        let is_time = |from: &usize| {
            let parts: Vec<_> = name[*from..].split('-').collect();
            matches!(parts[..], [year, month, day, time] | [year, month, day, time, _]
                if digits(year, 4) && digits(month, 2) && digits(day, 2) && digits(time, 4))
        };
        starts.filter(is_time).max().map_or(name, |from| &name[from..])
    }

    /// What `write` says about a check-up, with stand-ins in place of names.
    /// The list of them is kept, so that everyone has the same one next time.
    pub fn masked<T>(
        &self,
        saved: &Saved,
        write: impl FnOnce(&Checkup, Option<&Changes>, &mut Mask) -> T,
    ) -> Result<T> {
        let checkup = saved.load()?;
        let changes = self.before(&checkup)?.map(|before| compare(&before.facts, &checkup.facts));
        let _lock = self.lock()?;
        let mut names = self.names()?;
        let known = names.clone();
        let said = write(&checkup, changes.as_ref(), &mut Mask::new(&checkup.facts, &mut names));
        if names != known {
            replace_json(&self.root.join(NAMES), &names)?;
        }
        Ok(said)
    }

    /// Only one program at a time may change the list of names.
    fn lock(&self) -> Result<FileLock> {
        for _ in 0..50 {
            if let Some(lock) = FileLock::try_exclusive(self.root.join("save.lock"))? {
                return Ok(lock);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        bail!("another check-up is being saved; try again in a moment")
    }

    /// Where a program with administrator rights may leave what it read.
    pub fn handover(&self) -> Result<PathBuf> {
        fs::create_dir_all(&self.root).with_context(|| self.root.display().to_string())?;
        Ok(self.root.join(format!("handover-{}.json", JobId::random())))
    }

    /// The one before this one, of the same computer.
    pub fn before(&self, checkup: &Checkup) -> Result<Option<Checkup>> {
        let Some(now) = checkup.facts.run.as_ref().map(|run| run.at) else { return Ok(None) };
        let of_this_computer = format!("{}-20", folder_name(checkup.computer()));
        let mut others: Vec<_> =
            self.all().into_iter().filter(|s| s.name.starts_with(&of_this_computer)).collect();
        others.sort_by(|a, b| b.name.cmp(&a.name));
        for other in others {
            let other = other.load()?;
            if other.facts.run.as_ref().is_some_and(|run| run.at < now) {
                return Ok(Some(other));
            }
        }
        Ok(None)
    }

    /// The stand-ins used so far.
    pub fn names(&self) -> Result<Names> {
        let file = self.root.join(NAMES);
        if file.exists() { read_json(&file) } else { Ok(Names::default()) }
    }

    /// Saves a check-up with its reports, and records it in the audit log.
    /// `hide` are words that Claude must not see, now and later.
    pub fn save(
        &self,
        state: &State,
        checkup: &Checkup,
        hide: &[String],
    ) -> Result<(Saved, Option<Changes>)> {
        fs::create_dir_all(&self.root).with_context(|| self.root.display().to_string())?;
        let _lock = self.lock()?;
        let mut names = self.names()?;
        names.hidden_words.extend(hide.iter().map(|word| word.trim().to_owned()));
        names.hidden_words.remove("");
        let changes = self.before(checkup)?.map(|before| compare(&before.facts, &checkup.facts));

        let saved = self.new_folder(checkup)?;
        let verify = self.command(state, &["verify", &saved.name])?;
        write_new_json(&saved.dir.join(RESULT), checkup)?;
        write_reports(&saved.dir, checkup, changes.as_ref(), &mut names, verify, false)?;
        replace_json(&self.root.join(NAMES), &names)?;

        state.ensure()?;
        let files = fingerprints(&saved.dir)?;
        let event = AuditEvent::CheckupSaved { checkup: saved.name.clone(), files };
        state.audit_log()?.append(SystemClock.now(), &event)?;
        Ok((saved, changes))
    }

    /// A new folder, named after the computer and the time.
    fn new_folder(&self, checkup: &Checkup) -> Result<Saved> {
        let at = checkup.facts.run.as_ref().map_or_else(jiff::Timestamp::now, |run| run.at);
        let at = jiff::tz::TimeZone::system().to_datetime(at).strftime("%Y-%m-%d-%H%M");
        let base = format!("{}-{at}", folder_name(checkup.computer()));
        for n in 1.. {
            let name = if n == 1 { base.clone() } else { format!("{base}-{n}") };
            let dir = self.root.join(&name);
            match fs::create_dir(&dir) {
                Ok(()) => return Ok(Saved { name, dir }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e).with_context(|| dir.display().to_string()),
            }
        }
        unreachable!("there is always another number")
    }

    /// Compares files with the fingerprints in the audit log. Each line says
    /// what is wrong with one check-up. An empty text means nothing is.
    pub fn verify(&self, state: &State, name: Option<&str>) -> Result<Vec<(String, String)>> {
        let mut wanted = match name {
            Some(name) => vec![self.find(Some(name))?],
            None => {
                self.find(None)?; // says so if there is none
                self.all()
            }
        };
        wanted.sort_by(|a, b| a.name.cmp(&b.name));
        state.require()?;
        verify_chain(state.audit_file(), None).context("the audit log itself was changed")?;
        let recorded = recorded(&state.audit_file())?;
        wanted
            .into_iter()
            .map(|saved| {
                let Some(then) = recorded.get(&saved.name) else {
                    return Ok((saved.name, "not in the audit log".into()));
                };
                let now = fingerprints(&saved.dir)?;
                let files: BTreeSet<_> = then.keys().chain(now.keys()).collect();
                let wrong: Vec<_> = files
                    .into_iter()
                    .filter_map(|file| match (then.get(file), now.get(file)) {
                        (Some(then), Some(now)) if then == now => None,
                        (Some(_), Some(_)) => Some(format!("CHANGED: {file}")),
                        (Some(_), None) => Some(format!("MISSING: {file}")),
                        (None, _) => Some(format!("ADDED: {file}")),
                    })
                    .collect();
                Ok((saved.name, wrong.join(", ")))
            })
            .collect()
    }
}

/// Writes the report for people and the version for Claude.
fn write_reports(
    dir: &Path,
    checkup: &Checkup,
    changes: Option<&Changes>,
    names: &mut Names,
    verify: String,
    sample: bool,
) -> Result<()> {
    let mut mask = Mask::new(&checkup.facts, names);
    let brief = brief(checkup, changes, &mut mask);
    // Through the connector, Claude can read more than the file has.
    let more = part(checkup, changes, &mut mask, Part::OtherEvents);
    // Only the stand-ins that Claude can see. The list knows those of earlier ones too.
    let seen = |stand_in: &str| mentions(&brief, stand_in) || mentions(&more, stand_in);
    let used = names.all().into_iter().filter(|(stand_in, _)| seen(stand_in));
    let names = used.map(|(stand_in, name)| (stand_in, name.to_owned())).collect();
    let report = report(checkup, &Extras { changes, names, verify, sample });
    for (name, text) in [(BRIEF, brief), (REPORT, report)] {
        let path = dir.join(name);
        // A sample may be written again. Evidence never is.
        let mut how = fs::OpenOptions::new();
        how.write(true).create_new(!sample).create(true).truncate(sample);
        let file = how.open(&path).with_context(|| path.display().to_string());
        file?.write_all(text.as_bytes())?;
    }
    Ok(())
}

/// Whether a text has `USER-1`, and not only `USER-12`.
fn mentions(text: &str, stand_in: &str) -> bool {
    text.match_indices(stand_in)
        .any(|(start, _)| !text[start + stand_in.len()..].starts_with(|c: char| c.is_ascii_digit()))
}

/// The name of a computer, fit for a folder.
fn folder_name(computer: &str) -> String {
    let plain = |c: char| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' };
    let name: String = computer.chars().take(40).map(plain).collect();
    name.trim_matches('-').to_owned()
}

/// The SHA-256 of every file in a folder.
fn fingerprints(dir: &Path) -> Result<BTreeMap<String, String>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type()?.is_dir() {
            files.insert(name, "a folder".into());
            continue;
        }
        let content = fs::read(entry.path()).with_context(|| entry.path().display().to_string())?;
        let hash: String =
            Sha256::digest(content).iter().map(|byte| format!("{byte:02x}")).collect();
        files.insert(name, hash);
    }
    Ok(files)
}

/// The fingerprints in the audit log, by check-up.
fn recorded(log: &Path) -> Result<BTreeMap<String, BTreeMap<String, String>>> {
    #[derive(serde::Deserialize)]
    struct Line {
        body: Body,
    }
    #[derive(serde::Deserialize)]
    struct Body {
        event: String,
        #[serde(default)]
        checkup: String,
        #[serde(default)]
        files: BTreeMap<String, String>,
    }
    let text = fs::read_to_string(log).with_context(|| log.display().to_string())?;
    let mut all = BTreeMap::new();
    for line in text.lines().filter(|line| !line.is_empty()) {
        let body = serde_json::from_str::<Line>(line)?.body;
        if body.event == "checkup_saved" {
            // The first record counts. A later one of the same name would be a second attempt.
            all.entry(body.checkup).or_insert(body.files);
        }
    }
    Ok(all)
}

/// Facts from a file: a saved check-up, or what `collect.ps1` printed.
pub fn facts_from(path: &Path) -> Result<Facts> {
    let text = fs::read_to_string(path).with_context(|| path.display().to_string())?;
    let text = text.trim_start_matches('\u{feff}');
    if let Ok(checkup) = serde_json::from_str::<Checkup>(text) {
        return Ok(checkup.facts);
    }
    Facts::from_lines(text).with_context(|| {
        format!("{} is neither a check-up nor the output of collect.ps1", path.display())
    })
}

/// Writes the made-up check-up, which shows what a report looks like.
pub fn write_sample(folder: Option<PathBuf>) -> Result<PathBuf> {
    let folder = match folder {
        Some(folder) => full_path(folder)?,
        None => home()?.join("Sentinel-RT"),
    };
    let dir = folder.join("sample");
    fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
    let (before, now) = sentinel_checkup::sample().context("the sample can't be read")?;
    let changes = compare(&before, &now);
    let (before, now) = (Checkup::new(before), Checkup::new(now));
    replace_json(&dir.join("a-month-earlier.json"), &before)?;
    replace_json(&dir.join(RESULT), &now)?;
    write_reports(&dir, &now, Some(&changes), &mut Names::default(), String::new(), true)?;
    Ok(dir.join(REPORT))
}

/// Changes as lines of plain text.
pub fn tell(changes: &Changes) {
    if changes.is_empty() {
        println!("Nothing has changed.");
    }
    for (title, list) in [("Got worse", &changes.broken), ("Fixed", &changes.fixed)] {
        if !list.is_empty() {
            println!("\n{title}");
        }
        for changed in list {
            println!("  {:<9} {}", changed.id, changed.title);
            changed.found.iter().for_each(|line| println!("            {line}"));
        }
    }
    if !changes.kinds.is_empty() {
        println!("\nDifferent on the computer");
    }
    for kind in &changes.kinds {
        println!("  {}", kind.name);
        for (sign, list) in [('+', &kind.added), ('-', &kind.removed), ('~', &kind.changed)] {
            list.iter().for_each(|line| println!("    {sign} {line}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stand_in_is_not_mistaken_for_a_longer_one() {
        assert!(mentions("USER-12 and USER-1.", "USER-1"));
        assert!(!mentions("USER-12", "USER-1"));
    }

    /// An AI knows a check-up by its time, because the name says which computer.
    #[test]
    fn a_checkup_has_a_time_in_its_name() {
        for (name, time) in [
            ("ctx-vda-014-2027-01-02-1530", "2027-01-02-1530"),
            ("srv-2027-01-02-1530-2", "2027-01-02-1530-2"),
            ("pc-2025-2027-01-02-1530", "2027-01-02-1530"),
            ("2027-01-02-1530", "2027-01-02-1530"),
            ("something-else", "something-else"),
        ] {
            assert_eq!(Checkups::time_of(name), time);
        }
    }

    #[test]
    fn a_computer_makes_a_folder_name() {
        assert_eq!(folder_name("SRV-FILES-01"), "srv-files-01");
        assert_eq!(folder_name(r"..\evil/name"), "evil-name");
    }
}
