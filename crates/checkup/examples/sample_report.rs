//! Writes the report of the made-up server to a file. Usage: sample_report FILE
use sentinel_checkup::{Checkup, Extras, compare, report, sample};

fn main() {
    let file = std::env::args().nth(1).unwrap_or_else(|| "sample.html".into());
    let Some((before, now)) = sample() else { return eprintln!("the sample is broken") };
    let changes = compare(&before, &now);
    let extras = Extras { changes: Some(&changes), sample: true, ..Extras::default() };
    if let Err(e) = std::fs::write(&file, report(&Checkup::new(now), &extras)) {
        eprintln!("{file}: {e}");
    }
}
