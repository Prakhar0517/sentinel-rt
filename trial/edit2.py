p='/home/claude/sentinel-rt/crates/checkup/src/collect.rs'
s=open(p).read()
a=s.index("    /// Examples are built somewhere above the tests."); b=s.index("    #[test]\n    fn a_part_that_hangs")
s=s[:a]+'''    /// Runs `stand_in` below as a program of its own.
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
            ("features", r#""value":["SMB1Protocol","caf\\u00e9"]"#),
            ("encryption", r#""problem":"Access denied""#),
            ("volumes", "hang"),
            ("adapters", "crash"),
            ("audit_policy", r#""value":"PC,System,Logon,{0CCE9215-69AE-11D9-BED3-505054503030},,,1""#),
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

'''+s[b:]
s=s.replace('''        assert_eq!(facts.networks.as_ref().unwrap()[0].profile, "Private");
''','''        assert_eq!(facts.networks.as_ref().unwrap()[0].profile, "Private");
        assert_eq!(facts.audit_policy.as_ref().unwrap().len(), 1);
''')
open(p,'w').write(s)
