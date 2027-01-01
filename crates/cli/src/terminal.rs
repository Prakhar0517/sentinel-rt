//! Commands for a person to paste into their own terminal.

use std::path::Path;

use anyhow::Result;

use crate::state::State;

/// A command that runs this very program with this very state, from any folder.
pub fn command(state: &State, args: &[&str]) -> Result<String> {
    let state = state.arguments();
    let args: Vec<&str> = args.iter().copied().chain(state.iter().map(String::as_str)).collect();
    // Whoever started it by its bare name has it on their PATH.
    let typed = std::env::args_os().next().unwrap_or_default();
    if Path::new(&typed).components().count() == 1 {
        return Ok(join("sentinel", &args, cfg!(windows)));
    }
    Ok(join(&this_program()?, &args, cfg!(windows)))
}

/// Where this program is, for other programs. Resolved, because an app from the
/// Microsoft Store sees its files at a path that doesn't exist for the others.
pub fn this_program() -> Result<String> {
    let program = std::env::current_exe()?.canonicalize()?.display().to_string();
    // Windows writes a resolved path as \\?\C:\..., which PowerShell can't run.
    Ok(program.strip_prefix(r"\\?\").unwrap_or(&program).to_owned())
}

fn join(program: &str, args: &[&str], powershell: bool) -> String {
    let words: Vec<_> =
        [&[program], args].concat().iter().map(|word| quote(word, powershell)).collect();
    // PowerShell takes a quoted word for text to print, unless told to run it.
    let run = if powershell && words[0].starts_with('\'') { "& " } else { "" };
    format!("{run}{}", words.join(" "))
}

fn quote(word: &str, powershell: bool) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:\\".contains(c);
    // A backslash is an ordinary character only to PowerShell.
    if !word.is_empty() && word.chars().all(plain) && (powershell || !word.contains('\\')) {
        return word.to_owned();
    }
    if !powershell {
        return format!("'{}'", word.replace('\'', r"'\''"));
    }
    // PowerShell also ends a quote at any of these typographic marks.
    let doubled = |c: char| match c {
        '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}' => vec![c, c],
        _ => vec![c],
    };
    format!("'{}'", word.chars().flat_map(doubled).collect::<String>())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::join;

    #[test]
    fn powershell_commands_survive_spaces_and_quotes() {
        let program = r"C:\Users\Asha O'Neil\Claude Extensions\sentinel.exe";
        assert_eq!(
            join(program, &["sign", r"C:\Users\Asha O'Neil\lab"], true),
            r"& 'C:\Users\Asha O''Neil\Claude Extensions\sentinel.exe' sign 'C:\Users\Asha O''Neil\lab'"
        );
        assert_eq!(join(r"C:\s.exe", &["resume"], true), r"C:\s.exe resume");
        assert_eq!(
            join("s", &["a\u{2019}b", "$(calc)", ""], true),
            "s 'a\u{2019}\u{2019}b' '$(calc)' ''"
        );
    }

    /// PowerShell has the last word on how it reads a command.
    #[test]
    #[cfg_attr(not(windows), ignore = "needs PowerShell")]
    fn powershell_reads_back_exactly_what_was_meant() {
        let words = [
            "plain",
            "two words",
            r"C:\Users\Asha O'Neil\my lab",
            "it\u{2019}s \u{201a}odd\u{201b}",
            "$(calc) $env:PATH",
            "a;b",
            "a|b",
            "`n",
            "@home",
            "50%",
            "{x}",
            "a,b",
            "-Name",
            "",
        ];
        let command = join("& $show", &words, true).replacen("'& $show'", "$show", 1);
        // Shown as numbers, so the terminal's character set can't change them.
        let show =
            "$show = { foreach ($word in $args) { \"<$([int[]][char[]]$word -join ',')>\" } }";
        let shell = if cfg!(windows) { "powershell" } else { "pwsh" };
        let out = std::process::Command::new(shell)
            .args(["-NoProfile", "-Command", &format!("{show}; {command}")])
            .output()
            .unwrap();
        let read_back = String::from_utf8_lossy(&out.stdout);
        let meant = words.map(|word| {
            let numbers: Vec<_> = word.encode_utf16().map(|unit| unit.to_string()).collect();
            format!("<{}>", numbers.join(","))
        });
        assert_eq!(read_back.lines().collect::<Vec<_>>(), meant, "{command}");
    }

    #[test]
    fn unix_commands_survive_spaces_and_quotes() {
        assert_eq!(
            join(
                "/Users/asha/Application Support/sentinel",
                &["sign", "/tmp/o'neil", "$(id)"],
                false
            ),
            r"'/Users/asha/Application Support/sentinel' sign '/tmp/o'\''neil' '$(id)'"
        );
        assert_eq!(join("/bin/s", &[r"a\b"], false), r"/bin/s 'a\b'");
    }
}
