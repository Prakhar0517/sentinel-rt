//! Stands in for Nmap in tests: same options, same output format, no network.
//!
//! - `127.0.0.2` never finishes by itself.
//! - `127.0.0.9` fails at once, as Nmap does when something is wrong.
//! - A `/24` has 120 hosts up. All but the last have a port open.
//! - Any other target is one host with port 8080 open.
//!
//! While `127.0.0.2` runs, the file named by `FAKE_NMAP_HEARTBEAT` grows, so a
//! test can tell whether the process is alive on any operating system.
#![allow(clippy::unwrap_used)]

use std::{fs::OpenOptions, io::Write, thread::sleep, time::Duration};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("Nmap version 0.0-fake ( https://nmap.org )");
        return;
    }
    let target = args.last().unwrap();
    if target == "127.0.0.9" {
        eprintln!("Warning: something odd\u{1b}[8m\nNo network interface found.\nQUITTING!");
        std::process::exit(1);
    }
    println!(r#"<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap">"#);
    if target == "127.0.0.2" {
        let path = std::env::var("FAKE_NMAP_HEARTBEAT").unwrap();
        let mut heartbeat = OpenOptions::new().create(true).append(true).open(path).unwrap();
        for _ in 0..1200 {
            heartbeat.write_all(b".").unwrap();
            sleep(Duration::from_millis(50));
        }
    }
    match target.strip_suffix(".0/24") {
        Some(network) => {
            (1..120).for_each(|n| host(&format!("{network}.{n}"), "open"));
            host(&format!("{network}.120"), "closed");
        }
        None => host(target, "open"),
    }
    println!(r#"<runstats><finished exit="success"/></runstats></nmaprun>"#);
}

fn host(address: &str, state: &str) {
    println!(
        r#"<host><address addr="{address}" addrtype="ipv4"/><ports><port protocol="tcp" portid="8080"><state state="{state}"/><service name="http" product="FakeServer" version="1.0"/></port></ports></host>"#
    );
}
