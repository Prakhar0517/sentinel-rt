b='/home/claude/sentinel-rt/crates/'
p=b+'checkup/src/collect.rs'; s=open(p).read()
s=s.replace('''        self.set(part, value)
    }
}
''','''        self.set(part, value)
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
        facts.problems.entry("events".into()).or_insert_with(|| "the script doesn't read the logs".into());
        (parts > 0).then_some(facts)
    }
}
''',1)
s=s.replace('''    #[test]
    fn reads_the_audit_policy_in_any_language() {''','''    #[test]
    fn the_output_of_the_script_can_be_read_later() {
        let text = "{\\"start\\":\\"features\\"}\\r\\n{\\"part\\":\\"features\\",\\"value\\":[\\"A\\"]}\\r\\n{\\"part\\":\\"users\\",\\"problem\\":\\"no\\"}\\r\\n";
        let facts = Facts::from_lines(text).unwrap();
        assert_eq!(facts.features, Some(vec!["A".to_owned()]));
        assert_eq!(facts.problems["users"], "no");
        assert!(facts.problems.contains_key("events"));
        assert!(Facts::from_lines("{}").is_none());
    }

    #[test]
    fn reads_the_audit_policy_in_any_language() {''')
open(p,'w').write(s)
p=b+'cli/Cargo.toml'; s=open(p).read()
s=s.replace('sentinel-governance = { path = "../governance" }','sentinel-checkup = { path = "../checkup" }\nsentinel-governance = { path = "../governance" }')
s=s.replace('serde_json = "1.0.157"\n','serde_json = "1.0.157"\nsha2 = "0.10.9"\n')
open(p,'w').write(s)
p=b+'cli/src/main.rs'; s=open(p).read()
s=s.replace("mod assessment;\n","mod assessment;\nmod checkup;\n")
s=s.replace('''#[derive(Subcommand)]
enum Cmd {
''','''#[derive(Subcommand)]
enum Cmd {
    /// Check how secure this Windows computer is. Only reads, changes nothing
    Checkup(CheckupArgs),
''')
s=s.replace('''#[derive(Args)]
struct DraftArgs {''','''#[derive(Args)]
struct CheckupArgs {
    /// How many days of event logs to read
    #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u32).range(1..=365))]
    days: u32,
    /// Where to keep check-ups [default: Sentinel-RT in your home folder]
    #[arg(long, value_name = "FOLDER")]
    folder: Option<PathBuf>,
    /// Judge what was read on another computer: its checkup.json, or what collect.ps1 printed
    #[arg(long, value_name = "FILE")]
    from: Option<PathBuf>,
}

#[derive(Args)]
struct DraftArgs {''')
s=s.replace('''    match command {
        Cmd::Draft(args)''','''    match command {
        Cmd::Checkup(args) => look(&state, args)?,
        Cmd::Draft(args)''')
s=s.replace('''fn draft(state: &State, args: DraftArgs)''','''fn look(state: &State, args: CheckupArgs) -> Result<()> {
    let checkups = Checkups::new(args.folder)?;
    let facts = match args.from {
        Some(file) => checkup::facts_from(&file)?,
        None if !cfg!(windows) => {
            anyhow::bail!("a check-up reads a Windows computer; here you can only judge a saved one, with --from")
        }
        None => {
            eprintln!("Checking this computer. This only reads, and changes nothing.");
            sentinel_checkup::collect(args.days, &|what| eprintln!("  {what}"))
        }
    };
    let result = Checkup::new(facts);
    let saved = checkups.save(state, &result)?;
    println!("{}: {}", result.computer(), result.summary());
    for finding in result.pile(Pile::FixNow) {
        println!("  {:<9} {}", finding.id, finding.title);
        finding.found.iter().for_each(|line| println!("            {line}"));
    }
    println!("Saved: {}", saved.dir.display());
    Ok(())
}

fn draft(state: &State, args: DraftArgs)''')
s=s.replace('''use sentinel_governance::{
    ApprovalToken''','''use sentinel_checkup::{Checkup, Pile};
use sentinel_governance::{
    ApprovalToken''')
s=s.replace("use crate::{\n    assessment::Assessment,\n","use crate::{\n    assessment::Assessment,\n    checkup::Checkups,\n")
open(p,'w').write(s)
