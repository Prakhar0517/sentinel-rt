//! The website check behind the policy engine.
#![allow(clippy::unwrap_used, clippy::panic)]

mod rig;

use std::{net::TcpListener, time::Duration};

use rig::Rig;
use sentinel_governance::*;
use sentinel_probe::website::{self, Slot, Status};

fn run(on: &str, test: TestType, port: u16) -> Result<Slot, RunError> {
    let (rig, slot) = (Rig::new(), Slot::default());
    let permit = rig.permit(on, test, 100);
    let outcome = rig
        .engine
        .run(permit, Duration::from_millis(20), |p| website::launch(p, port, slot.clone()))?;
    assert_eq!(outcome, RunOutcome::Finished);
    Ok(slot)
}

#[test]
fn a_site_that_is_down_is_a_finding() {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let check = run("localhost", TestType::WebsiteCheck, port).unwrap().take().unwrap();
    assert_eq!((check.site.as_str(), check.port, check.page), ("localhost", port, None));
    assert_eq!(check.findings[0].status, Status::Failed);
}

#[test]
fn refuses_a_permit_for_something_else_and_a_network() {
    for (on, test) in [("localhost", TestType::Recon), ("10.0.0.0/24", TestType::WebsiteCheck)] {
        assert!(matches!(run(on, test, 443), Err(RunError::Launch(_))), "{on}");
    }
}
