//! The firewall test against real sockets on this computer.
#![allow(clippy::unwrap_used, clippy::panic)]

mod rig;

use std::{
    net::{TcpListener, UdpSocket},
    thread,
    time::{Duration, Instant},
};

use rig::Rig;
use sentinel_governance::*;
use sentinel_probe::firewall::{self, Expected, Plan, Seen, Verdict};

fn plan(open: &[&str], blocked: &[&str]) -> Plan {
    let own = |list: &[&str]| list.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    Plan::new(&own(open), &own(blocked)).unwrap()
}

/// A port where nothing listens.
fn closed_port() -> String {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port().to_string()
}

fn run(rig: &Rig, target: &str, plan: &Plan) -> firewall::FirewallTest {
    let permit = rig.permit(target, TestType::FirewallTest, 100);
    let slot = firewall::Slot::default();
    let outcome = rig
        .engine
        .run(permit, Duration::from_millis(20), |p| firewall::launch(p, plan, slot.clone()));
    assert_eq!(outcome.unwrap(), RunOutcome::Finished);
    slot.take().unwrap()
}

#[test]
fn sees_an_open_and_a_closed_port() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap().port().to_string();
    let closed = closed_port();
    let test = run(&Rig::new(), "127.0.0.1", &plan(&[&open], &[&closed]));
    let of = |port: &str| {
        let tried = test.tried.iter().find(|t| t.port.number.to_string() == port).unwrap();
        (tried.expected, tried.seen, tried.verdict)
    };
    assert_eq!(of(&open), (Expected::Open, Seen::Open, Verdict::AsExpected));
    // Nobody gets in, but that doesn't show that a firewall is the reason.
    assert_eq!(of(&closed), (Expected::Blocked, Seen::Refused, Verdict::Unclear));
    assert!(test.this_computer, "a test of one's own computer says little about its firewall");
}

#[test]
fn a_port_that_should_be_blocked_but_is_open_stands_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let open = listener.local_addr().unwrap().port().to_string();
    let test = run(&Rig::new(), "127.0.0.1", &plan(&[], &[&open]));
    assert_eq!(test.tried[0].verdict, Verdict::NotAsExpected);
}

#[test]
fn a_packet_says_what_it_is() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = format!("{}/udp", server.local_addr().unwrap().port());
    let answering = thread::spawn(move || {
        let mut packet = [0; 100];
        let (size, from) = server.recv_from(&mut packet).unwrap();
        server.send_to(b"hello", from).unwrap();
        packet[..size].to_vec()
    });
    let test = run(&Rig::new(), "127.0.0.1", &plan(&[&port], &[]));
    assert_eq!(answering.join().unwrap(), firewall::LABEL);
    assert_eq!((test.tried[0].seen, test.tried[0].verdict), (Seen::Open, Verdict::AsExpected));
}

#[test]
fn keeps_to_the_signed_pace() {
    let listeners: Vec<_> = (0..6).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let ports: Vec<_> =
        listeners.iter().map(|l| l.local_addr().unwrap().port().to_string()).collect();
    let plan = Plan::new(&ports, &[]).unwrap();
    let rig = Rig::new();
    let (permit, slot) = (rig.permit("127.0.0.1", TestType::FirewallTest, 10), Default::default());
    let started = Instant::now();
    let run = rig.engine.run(permit, Duration::from_millis(20), |p| {
        firewall::launch(p, &plan, firewall::Slot::clone(&slot))
    });
    assert_eq!(run.unwrap(), RunOutcome::Finished);
    assert!(started.elapsed() >= Duration::from_millis(500), "six at ten a second");
    assert_eq!(slot.take().unwrap().tried.len(), 6);
}

#[test]
fn an_emergency_stop_ends_it_at_once() {
    let rig = Rig::new();
    let ports: Vec<_> = (20000..20050).map(|n: u32| n.to_string()).collect();
    let plan = Plan::new(&ports, &[]).unwrap();
    // One attempt a second would take most of a minute.
    let permit = rig.permit("127.0.0.1", TestType::FirewallTest, 1);
    let (kill, slot) = (rig.kill.clone(), firewall::Slot::default());
    let stopper = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        kill.engage(KillScope::Global).unwrap();
    });
    let started = Instant::now();
    let outcome = rig
        .engine
        .run(permit, Duration::from_millis(20), |p| firewall::launch(p, &plan, slot.clone()));
    assert!(matches!(outcome.unwrap(), RunOutcome::Stopped(StopReason::KillSwitch(_))));
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    assert!(slot.take().is_none(), "half a test is not a result");
    stopper.join().unwrap();
}

#[test]
fn refuses_a_permit_for_something_else_and_more_than_one_address() {
    let rig = Rig::new();
    let plan = plan(&["443"], &[]);
    let refused = |permit: JobPermit| {
        let run = rig.engine.run(permit, Duration::from_millis(20), |p| {
            firewall::launch(p, &plan, firewall::Slot::default())
        });
        assert!(matches!(run, Err(RunError::Launch(_))), "{run:?}");
    };
    refused(rig.permit("127.0.0.1", TestType::Recon, 10));
    refused(rig.permit("10.0.0.0/24", TestType::FirewallTest, 10));
    refused(rig.permit("example.com", TestType::FirewallTest, 10));
}
