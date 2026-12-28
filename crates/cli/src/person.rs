//! Decisions that belong to a person.

use std::io::{self, IsTerminal, Write};

use anyhow::{Result, bail};

/// Asks the person at the terminal to type `expected`. Input from anywhere else
/// is refused, so an AI agent can't pipe in the answer.
pub fn confirm(question: &str, expected: &str) -> Result<()> {
    let stdin = io::stdin();
    if !stdin.is_terminal() {
        bail!("this decision needs a person at a terminal; run the command there yourself");
    }
    print!("{question}: ");
    io::stdout().flush()?;
    let mut typed = String::new();
    stdin.read_line(&mut typed)?;
    if typed.trim() != expected {
        bail!("that didn't match, so nothing was changed");
    }
    Ok(())
}

/// The name this computer knows the person by. For the audit log, not proof.
pub fn user_name() -> String {
    ["USERNAME", "USER", "LOGNAME"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|name| !name.is_empty()))
        .unwrap_or_else(|| "unknown".into())
}
