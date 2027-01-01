//! A check-up of one Windows computer: what it is, how it is set up, what it
//! has logged, and what that means for its security.
//!
//! Facts come from the computer, judgement from fixed rules, and every finding
//! shows the evidence for it. Nothing here changes a setting or sends anything.

// The sound computer of the tests is one long piece of JSON.
#![cfg_attr(test, recursion_limit = "256")]

mod brief;
mod collect;
mod compare;
pub mod events;
mod facts;
pub mod firewall;
pub mod lifecycle;
pub mod mask;
pub mod platform;
mod report;
mod result;
mod rules;
mod sample;
pub mod sddl;
mod words;

pub use brief::{Part, brief, find_events, index, part};
pub use collect::{SCRIPT, collect, powershell};
pub use compare::{Changed, Changes, Kind, compare};
pub use facts::*;
pub use report::{Extras, report};
pub use result::{Checkup, Pile};
pub use rules::{Area, Check, Finding, Fix, Severity, Status, checks, evaluate};
pub use sample::sample;
