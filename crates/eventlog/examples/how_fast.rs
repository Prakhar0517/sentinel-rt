//! How long reading every log takes: `cargo run --release --example how_fast -- 2026-12-01T00:00:00.000Z`

use std::time::Instant;

fn main() -> std::io::Result<()> {
    let since = std::env::args().nth(1).unwrap_or_else(|| "2000-01-01T00:00:00.000Z".into());
    let started = Instant::now();
    let logs = sentinel_eventlog::logs()?;
    println!("{} logs listed in {:?}", logs.len(), started.elapsed());
    let (mut events, mut bytes, mut used) = (0, 0, 0);
    for log in &logs {
        if log.records == Some(0) || !log.enabled {
            continue;
        }
        let one = Instant::now();
        let mut shown = 0;
        let count = sentinel_eventlog::read(&log.name, &since, |mut event| {
            bytes += event.xml().len();
            if shown < 1 {
                shown += 1;
                let text = event.message().unwrap_or_default();
                println!("   {:.120}", text.replace(['\r', '\n'], " "));
            }
        });
        println!("{:?} of {:?} in {:?}: {}", count, log.records, one.elapsed(), log.name);
        events += count.unwrap_or(0);
        used += 1;
    }
    println!("{events} events, {bytes} bytes, {used} logs, {:?}", started.elapsed());
    Ok(())
}
