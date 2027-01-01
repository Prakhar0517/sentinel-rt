import re
p='crates/checkup/src/collect.rs'
s=open(p).read()
new_run='''/// Runs the script until every part was read or given up. If one part hangs or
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
                    if let Err(e) = accept(&mut facts, &part, value) {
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

/// Two parts come as Windows writes them. The rest is ready to use.
fn accept(facts: &mut Facts, part: &str, value: Value) -> serde_json::Result<()> {
    let value = match (part, value.as_str()) {
        ("audit_policy", Some(csv)) => serde_json::to_value(audit_policy(csv))?,
        ("security_policy", Some(ini)) => serde_json::to_value(security_policy(ini))?,
        _ => value,
    };
    facts.set(part, value)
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
'''
a=s.index("fn run(\n"); b=s.index("/// What goes into the Security log, by the id of each kind.")
s=s[:a]+new_run+"\n"+s[b:]
s=s.replace('''    todo!("{csv}")
}
''','''    let kind = |line: &str| {
        let fields: Vec<_> = line.trim().split(',').collect();
        let id = fields.iter().find_map(|f| f.strip_prefix('{')?.strip_suffix('}'))?;
        let for_one_user = fields.get(1)?.starts_with("S-1-");
        let value = fields.last()?.parse().ok().filter(|_| !for_one_user)?;
        Some((id.to_ascii_uppercase(), value))
    };
    csv.lines().filter_map(kind).collect()
}
''').replace('''    todo!("{ini}")
}
''','''    let (mut section, mut found) = ("", BTreeMap::new());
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
''').replace('''    fn new() -> io::Result<Self> {
        todo!()
    }
''','''    /// Windows lets nobody change or delete the file while it is held. That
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
''').replace('''#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::{collections::BTreeSet''','''impl Drop for ScriptFile {
    fn drop(&mut self) {
        self.held = None;
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::{collections::BTreeSet''')
a=s.index("    /// Examples are built beside the tests."); b=s.index("    #[test]\n    fn a_part_that_hangs")
s=s[:a]+'''    /// Examples are built somewhere above the tests.
    fn fake(skip: &str) -> Command {
        let name = format!("examples/fake_script{}", env::consts::EXE_SUFFIX);
        let tests = env::current_exe().unwrap();
        let program = tests.ancestors().map(|folder| folder.join(&name)).find(|p| p.exists());
        let mut command = Command::new(program.unwrap());
        command.arg(skip);
        command
    }

'''+s[b:]
s=s.replace("word.split_once('-').is_some_and(|(verb, noun)| {\n","word.split_once('-').filter(|(verb, _)| verb.len() > 1).is_some_and(|(verb, noun)| {\n")
open(p,'w').write(s)
