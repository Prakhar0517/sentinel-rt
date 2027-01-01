//! Two small tests from the outside: what a firewall lets through, and how a
//! website is set up. Both take a permit, so neither can reach anything that
//! isn't in a signed scope.
//!
//! Each runs on one thread, from this computer alone, and opens no more
//! connections than a person with a browser would.

pub mod firewall;
mod running;
pub mod website;

pub use running::{Running, Slot};
