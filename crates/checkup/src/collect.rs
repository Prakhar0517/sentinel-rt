//! Reads the computer's settings by running `collect.ps1`.

use std::{
    collections::BTreeMap,
    env,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Write},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Deserialize;
use serde_json::Value;

use crate::{Facts, events};

/// The whole script, so that anyone can read what is collected.
pub const SCRIPT: &str = include_str!("collect.ps1");
/// A part that takes longer than this is given up, and the next one begins.
const PART_LIMIT: Duration = Duration::from_secs(180);

/// Reads everything about this computer, and the event logs of the last `days`
/// days. What can't be read is listed in the facts, so this never fails.
/// `progress` hears what is being read.
pub fn collect(days: u32, progress: &(dyn Fn(String) + Sync)) -> Facts {
    let mut facts = match ScriptFile::new() {
        Ok(script) => run(&|skip| reader(script.path(), skip), PART_LIMIT, progress),
        Err(e) => nothing(&format!("the script could not be prepared: {e}")),
    };
    match events::read(days, progress) {
        Ok(read) => facts.events = Some(read),
        Err(e) => {
            facts.problems.insert("events".into(), e.to_string());
        }
    }
    facts
}

/// Facts that only say why there are none.
fn nothing(why: &str) -> Facts {
    let problems = Facts::PARTS.iter().map(|part| ((*part).to_owned(), why.to_owned()));
    Facts { problems: problems.collect(), ..Facts::default() }
}

/// Windows PowerShell, which every Windows has, by its full path. Another
/// program of that name could be found first if only the name were given.
pub fn powershell() -> Command {
    let windows = env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let program = Path::new(&windows).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    #[allow(unused_mut)]
    let mut command = Command::new(program);
    // Otherwise a console window flashes up when a desktop app starts it.
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
    command
}

/// The command that runs the script, without the parts to skip.
fn reader(script: &Path, skip: &str) -> Command {
    let mut command = powershell();
    // RemoteSigned lets a script of this computer run, unless the organization
    // says otherwise. Then its rule wins, and the settings are "not checked".
    command.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-File"]);
    command.arg(script).args(["-Skip", if skip.is_empty() { "none" } else { skip }]);
    command
}

/// A line of the script.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, untagged)]
enum Line {
    Start { start: String },
    Read { part: String, value: Value },
    Problem { part: String, problem: String },
}

/// Runs the script until every part was read or given up. If one part hangs or
/// stops the script, it is started again without the parts that are done.
fn run(
    script: &dyn Fn(&str) -> Command,
    limit: Duration,
    progress: &(dyn Fn(String) + Sync),
) -> Facts {
    let mut facts = Facts::default();
    let mut done: Vec<String> = vec![];
    loop {
        let mut script = match Running::start(script(&done.join(","))) {
            Ok(script) => script,
            Err(e) => {
                let why = format!("PowerShell could not be started: {e}");
                facts.problems.append(&mut nothing(&why).problems);
                break;
            }
        };
        let mut reading: Option<String> = None;
        let why_it_ended = loop {
            match script.lines.recv_timeout(limit) {
                Ok(Line::Start { start }) => {
                    progress(format!("reading {}", start.replace('_', " ")));
                    reading = Some(start);
                }
                Ok(Line::Read { part, value }) => {
                    if let Err(e) = facts.accept(&part, value) {
                        let why = format!("the answer made no sense: {e}");
                        facts.problems.insert(part.clone(), why);
                    }
                    done.push(part);
                    reading = None;
                }
                Ok(Line::Problem { part, problem }) => {
                    facts.problems.insert(part.clone(), problem);
                    done.push(part);
                    reading = None;
                }
                Err(RecvTimeoutError::Timeout) => {
                    break format!("it took longer than {} seconds", limit.as_secs());
                }
                Err(RecvTimeoutError::Disconnected) => {
                    break format!("PowerShell stopped while reading it: {}", script.last_words());
                }
            }
        };
        // Nothing was being read, so this is the end.
        let Some(part) = reading else { break };
        facts.problems.insert(part.clone(), why_it_ended);
        done.push(part);
    }
    facts.problems.remove("events");
    for part in Facts::PARTS.iter().filter(|part| **part != "events") {
        if !done.iter().any(|d| d == part) && !facts.problems.contains_key(*part) {
            facts.problems.insert((*part).into(), "PowerShell did not get to it".into());
        }
    }
    facts
}

impl Facts {
    /// Takes one answer of the script. Two parts come as Windows writes them.
    pub fn accept(&mut self, part: &str, value: Value) -> serde_json::Result<()> {
        let value = match (part, value.as_str()) {
            ("audit_policy", Some(csv)) => serde_json::to_value(audit_policy(csv))?,
            ("security_policy", Some(ini)) => serde_json::to_value(security_policy(ini))?,
            _ => value,
        };
        self.set(part, value)
    }

    /// Facts from everything that the script printed. `None` if it is
    /// something else.
    pub fn from_lines(text: &str) -> Option<Self> {
        let mut facts = Self::default();
        let mut parts = 0;
        for line in text.lines().filter_map(|line| serde_json::from_str(line).ok()) {
            match line {
                Line::Start { .. } => continue,
                Line::Read { part, value } => {
                    if let Err(e) = facts.accept(&part, value) {
                        facts.problems.insert(part, format!("the answer made no sense: {e}"));
                    }
                }
                Line::Problem { part, problem } => drop(facts.problems.insert(part, problem)),
            }
            parts += 1;
        }
        facts
            .problems
            .entry("events".into())
            .or_insert_with(|| "the script doesn't read the logs".into());
        (parts > 0).then_some(facts)
    }
}

/// The script while it runs. It ends with this value.
struct Running {
    child: Child,
    lines: mpsc::Receiver<Line>,
    errors: Option<thread::JoinHandle<String>>,
}

impl Running {
    fn start(mut command: Command) -> io::Result<Self> {
        let pipes = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = pipes.spawn()?;
        let (send, lines) = mpsc::channel();
        let output = child.stdout.take().map(BufReader::new);
        thread::spawn(move || {
            for line in output.into_iter().flat_map(BufRead::lines).map_while(Result::ok) {
                // Anything else is a remark of PowerShell, not an answer.
                if let Ok(line) = serde_json::from_str(&line)
                    && send.send(line).is_err()
                {
                    return;
                }
            }
        });
        let errors = child.stderr.take();
        let errors = thread::spawn(move || {
            let mut said = vec![];
            // Read to the end, or PowerShell would wait for someone to listen.
            let _ = errors.map(|mut e| e.read_to_end(&mut said));
            String::from_utf8_lossy(&said).into_owned()
        });
        Ok(Self { child, lines, errors: Some(errors) })
    }

    /// What PowerShell said before it stopped, in one line.
    fn last_words(&mut self) -> String {
        let said = self.errors.take().and_then(|errors| errors.join().ok()).unwrap_or_default();
        let said = said.split_whitespace().collect::<Vec<_>>().join(" ");
        if said.is_empty() { "it gave no reason".into() } else { said.chars().take(300).collect() }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // It may have ended by itself, and then there is nothing to stop.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What goes into the Security log, by the id of each kind. The names of the
/// kinds and the words for the values depend on the language of Windows.
fn audit_policy(csv: &str) -> BTreeMap<String, u8> {
    let kind = |line: &str| {
        let fields: Vec<_> = line.trim().split(',').collect();
        let id = fields.iter().find_map(|f| f.strip_prefix('{')?.strip_suffix('}'))?;
        let for_one_user = fields.get(1)?.starts_with("S-1-");
        let value = fields.last()?.parse().ok().filter(|_| !for_one_user)?;
        Some((id.to_ascii_uppercase(), value))
    };
    csv.lines().filter_map(kind).collect()
}

/// The password rules and the rights of accounts, from the form of an INI file.
fn security_policy(ini: &str) -> BTreeMap<String, String> {
    let (mut section, mut found) = ("", BTreeMap::new());
    for line in ini.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line;
        } else if let ("[System Access]" | "[Privilege Rights]", Some((name, value))) =
            (section, line.split_once('='))
        {
            found.insert(name.trim().to_owned(), value.trim().trim_matches('"').to_owned());
        }
    }
    found
}

/// The script on disk, for as long as PowerShell needs it.
struct ScriptFile {
    path: PathBuf,
    held: Option<File>,
}

impl ScriptFile {
    /// Windows lets nobody change or delete the file while it is held. That
    /// matters when this runs as administrator: a program without those rights
    /// must not be able to put its own commands into the script.
    fn new() -> io::Result<Self> {
        let moment = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let name = format!("sentinel-{}-{moment}.ps1", std::process::id());
        let path = env::temp_dir().join(name);
        let mut new = OpenOptions::new();
        new.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut new, 0o600);
        new.open(&path)?.write_all(SCRIPT.as_bytes())?;
        let mut file = Self { path, held: None };

        let mut hold = OpenOptions::new();
        hold.read(true);
        #[cfg(windows)]
        std::os::windows::fs::OpenOptionsExt::share_mode(&mut hold, 1); // others may only read
        let (mut held, mut text) = (hold.open(&file.path)?, String::new());
        held.read_to_string(&mut text)?;
        file.held = Some(held);
        if text != SCRIPT {
            return Err(io::Error::other("another program changed it"));
        }
        Ok(file)
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScriptFile {
    fn drop(&mut self) {
        self.held = None;
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::{collections::BTreeSet, sync::Mutex};

    use super::*;

    /// Runs `stand_in` below as a program of its own.
    fn fake(skip: &str) -> Command {
        let mut command = Command::new(env::current_exe().unwrap());
        command.args(["--exact", "collect::tests::stand_in", "--ignored", "--nocapture"]);
        command.env("STAND_IN_SKIP", skip);
        command
    }

    /// Stands in for the script. It reads some parts, is refused one, hangs on
    /// `volumes`, crashes on `adapters`, and then reads the rest.
    #[test]
    #[ignore = "a program for the test below, not a test"]
    fn stand_in() {
        let Ok(skip) = env::var("STAND_IN_SKIP") else { return };
        let skip: Vec<&str> = skip.split(',').collect();
        for (part, answer) in [
            ("features", r#""value":["SMB1Protocol","caf\u00e9"]"#),
            ("encryption", r#""problem":"Access denied""#),
            ("volumes", "hang"),
            ("adapters", "crash"),
            (
                "audit_policy",
                r#""value":"PC,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},,,1""#,
            ),
            ("networks", r#""value":[{"name":"Office","profile":"Private"}]"#),
            ("shares", r#""value":"not a list""#),
        ] {
            if skip.contains(&part) {
                continue;
            }
            println!(r#"{{"start":"{part}"}}"#);
            match answer {
                "hang" => thread::sleep(Duration::from_secs(60)),
                "crash" => {
                    eprintln!("Something broke badly");
                    std::process::exit(7);
                }
                answer => println!(r#"{{"part":"{part}",{answer}}}"#),
            }
        }
    }

    #[test]
    fn a_part_that_hangs_or_crashes_does_not_take_the_rest_with_it() {
        let heard = Mutex::new(vec![]);
        let facts = run(&fake, Duration::from_secs(2), &|what| heard.lock().unwrap().push(what));
        assert_eq!(
            facts.features.as_deref(),
            Some(&["SMB1Protocol".to_owned(), "café".to_owned()][..])
        );
        assert_eq!(facts.networks.as_ref().unwrap()[0].profile, "Private");
        assert_eq!(facts.audit_policy.as_ref().unwrap().len(), 1);
        let problem = |part: &str| facts.problems.get(part).map(String::as_str);
        assert_eq!(problem("encryption"), Some("Access denied"));
        assert_eq!(problem("volumes"), Some("it took longer than 2 seconds"));
        assert_eq!(
            problem("adapters"),
            Some("PowerShell stopped while reading it: Something broke badly")
        );
        assert!(problem("shares").unwrap().starts_with("the answer made no sense"));
        assert_eq!(problem("machine"), Some("PowerShell did not get to it"));
        assert_eq!(problem("features"), None);
        assert!(heard.lock().unwrap().iter().any(|what| what.contains("networks")));
    }

    #[test]
    fn a_missing_powershell_is_a_problem_of_every_part() {
        let facts = run(&|_| Command::new("no-such-program-here"), PART_LIMIT, &|_| ());
        assert!(facts.machine.is_none());
        assert!(facts.problems["machine"].starts_with("PowerShell could not be started"));
        assert!(!facts.problems.contains_key("events"), "logs are read without it");
    }

    #[test]
    fn the_output_of_the_script_can_be_read_later() {
        let text = "{\"start\":\"features\"}\r\n{\"part\":\"features\",\"value\":[\"A\"]}\r\n{\"part\":\"users\",\"problem\":\"no\"}\r\n";
        let facts = Facts::from_lines(text).unwrap();
        assert_eq!(facts.features, Some(vec!["A".to_owned()]));
        assert_eq!(facts.problems["users"], "no");
        assert!(facts.problems.contains_key("events"));
        assert!(Facts::from_lines("{}").is_none());
    }

    #[test]
    fn reads_the_audit_policy_in_any_language() {
        let csv = "Computername,Richtlinienziel,Unterkategorie,GUID,Aufnahme,Ausschluss,Wert\r\n\
            PC,System,Anmelden,{0CCE9215-69AE-11D9-BED3-505054503030},Erfolg und Fehler,,3\r\n\
            PC,System,Abmelden,{0cce9216-69ae-11d9-bed3-505054503030},Keine,,0\r\n\
            PC,S-1-5-21-1-2-3-500,Anmelden,{0CCE9215-69AE-11D9-BED3-505054503030},Erfolg,,1\r\n\
            PC,,Option:CrashOnAuditFail,,Disabled,,0\r\n";
        let read = audit_policy(csv);
        assert_eq!(
            read["0CCE9215-69AE-11D9-BED3-505054503030"], 3,
            "one user's own setting isn't the rule"
        );
        assert_eq!(read["0CCE9216-69AE-11D9-BED3-505054503030"], 0);
        assert_eq!(read.len(), 2);
    }

    #[test]
    fn reads_password_rules_and_rights() {
        let ini = "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = 7\r\n\
            NewAdministratorName = \"boss\"\r\n[Registry Values]\r\nMACHINE\\Software\\X=4,0\r\n\
            [Privilege Rights]\r\nSeDebugPrivilege = *S-1-5-32-544,asha\r\n";
        let read = security_policy(ini);
        assert_eq!(read["MinimumPasswordLength"], "7");
        assert_eq!(read["NewAdministratorName"], "boss");
        assert_eq!(read["SeDebugPrivilege"], "*S-1-5-32-544,asha");
        assert_eq!(read.len(), 3, "the rest is read from the registry itself");
    }

    #[test]
    fn the_script_file_is_exact_and_goes_away() {
        let script = ScriptFile::new().unwrap();
        let path = script.path().to_owned();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), SCRIPT);
        drop(script);
        assert!(!path.exists());
    }

    /// What PowerShell makes of some odd paths, one per line.
    #[cfg(windows)]
    #[test]
    fn walks_up_the_folders_of_any_path() {
        let (functions, _) = SCRIPT.split_once("# ---- The machine").unwrap();
        let (_, functions) = functions.split_once("# In plain ASCII").unwrap();
        let functions = format!("# {functions}");
        for (path, expected) in [
            (r"C:\\ghcup\bin", r"C:\ghcup\bin C:\ghcup C:"),
            (r"C:\My App\app.exe", r"C:\My App\app.exe C:\My App C:"),
            (r"C:\Tools\", r"C:\Tools C:"),
            (r"\\files\apps\x\y.exe", r"\\files\apps\x\y.exe \\files\apps\x \\files\apps"),
            ("app.exe", "app.exe"),
            ("/", ""),
            (r"\", ""),
            (" ", ""),
            ("a|b<c>", "a|b<c>"),
        ] {
            let ask = format!("{functions}\n(Get-Folders '{path}') -join ' '");
            let out = powershell().args(["-NoProfile", "-Command", &ask]).output().unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            let problem = String::from_utf8_lossy(&out.stderr);
            assert_eq!(said.trim(), expected.trim(), "{path}: {problem}");
        }
    }

    fn parts() -> BTreeSet<&'static str> {
        let quoted = |line: &'static str| line.split('\'').nth(1);
        let starts =
            |line: &&str| line.starts_with("Read-One '") || line.starts_with("Read-List '");
        SCRIPT.lines().filter(starts).filter_map(quoted).collect()
    }

    #[test]
    fn the_script_and_the_program_know_the_same_parts() {
        let known: BTreeSet<_> =
            Facts::PARTS.iter().copied().filter(|part| *part != "events").collect();
        assert_eq!(parts(), known);
    }

    /// Windows PowerShell reads a file without a mark as the old character set.
    #[test]
    fn the_script_is_plain_ascii() {
        assert!(SCRIPT.is_ascii());
    }

    /// The promise of this whole program: it looks, and changes nothing.
    #[test]
    fn the_script_changes_nothing() {
        let code: String = SCRIPT
            .lines()
            .map(|line| line.split(" # ").next().unwrap_or(""))
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        // Every command in it, such as Get-Item.
        let is_command = |word: &&str| {
            let named = |part: &str| {
                let mut letters = part.chars();
                letters.next().is_some_and(|c| c.is_ascii_uppercase())
                    && letters.next().is_some_and(|c| c.is_ascii_lowercase())
                    && part.chars().all(|c| c.is_ascii_alphabetic())
            };
            word.split_once('-').is_some_and(|(verb, noun)| {
                named(verb) && (named(noun) || noun.starts_with("SmbS") || noun.starts_with("WMI"))
            })
        };
        let words = code.split(|c: char| !(c.is_ascii_alphanumeric() || "-$'.".contains(c)));
        let commands: BTreeSet<_> = words.filter(is_command).collect();
        assert!(commands.len() > 30, "{commands:?}");
        for command in &commands {
            let verb = command.split('-').next().unwrap();
            let harmless = [
                "Get",
                "Read",
                "Select",
                "Where",
                "Sort",
                "ForEach",
                "Test",
                "Split",
                "Join",
                "ConvertTo",
                "New",
                "Send",
                "Note",
                "Add",
                "Remove",
            ];
            assert!(harmless.contains(&verb), "{command}");
        }
        // These verbs change things in general, but not in the one way used here.
        let exact = |verb: &str| {
            commands.iter().filter(|c| c.starts_with(verb)).copied().collect::<Vec<_>>()
        };
        assert_eq!(exact("New-"), ["New-Object"]);
        assert_eq!(exact("Add-"), Vec::<&str>::new());
        assert_eq!(exact("Remove-"), ["Remove-Item"]);
        let removals: Vec<_> = code.lines().filter(|l| l.contains("Remove-Item")).collect();
        assert!(
            removals.iter().all(|l| l.contains("Remove-Item -LiteralPath $file ")),
            "only its own two files"
        );
        assert_eq!(code.matches("$env:TEMP \"sentinel-").count(), 2);
        for other in [
            "Set-",
            "Invoke-Expression",
            "Invoke-WebRequest",
            "Start-Process",
            "reg add",
            "netsh",
            "sc.exe",
            "/configure",
            "/set",
            "Online = $true",
        ] {
            assert!(!code.contains(other), "{other}");
        }
    }
}
