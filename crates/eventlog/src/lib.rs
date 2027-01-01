//! Reads Windows event logs, with the functions that Event Viewer itself uses.
//!
//! It only reads: nothing here can clear, change or write a log. Every other
//! crate in this workspace forbids `unsafe`. Windows offers its logs only
//! through C functions, so the calls to them are all in this small crate.

use std::io;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as system;

/// One of the logs on this computer, whether or not it holds anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Log {
    pub name: String,
    pub enabled: bool,
    /// `None` if Windows wouldn't say, usually because that takes an administrator.
    pub records: Option<u64>,
    /// The size at which Windows starts to overwrite the oldest events.
    pub max_bytes: Option<u64>,
    /// A full log stops recording new events instead of overwriting old ones.
    pub stops_when_full: bool,
}

/// One event, while it is being read.
pub struct Record<'a> {
    xml: &'a str,
    message: &'a mut dyn FnMut() -> Option<String>,
}

impl<'a> Record<'a> {
    pub fn new(xml: &'a str, message: &'a mut dyn FnMut() -> Option<String>) -> Self {
        Self { xml, message }
    }

    pub fn xml(&self) -> &str {
        self.xml
    }

    /// The text that Event Viewer shows, in this computer's language. Slow, so
    /// ask for it only when it will be used.
    pub fn message(&mut self) -> Option<String> {
        (self.message)()
    }
}

/// Every log on this computer, including those that can't be read.
pub fn logs() -> io::Result<Vec<Log>> {
    system::logs()
}

/// Calls `each` with every event of a log since a moment such as
/// `2026-12-31T00:00:00.000Z`, oldest first. Returns how many there were.
///
/// An error means that some events may be missing, and says after how many.
pub fn read(log: &str, since: &str, mut each: impl FnMut(Record)) -> io::Result<u64> {
    system::read(log, since, &mut each)
}

/// When the oldest event that a log still holds was written, such as
/// `2026-12-31T00:00:00.1234567Z`. `None` if the log is empty.
pub fn oldest(log: &str) -> io::Result<Option<String>> {
    system::oldest(log)
}

/// Elsewhere there are no Windows event logs to read.
#[cfg(not(windows))]
mod system {
    use super::{Log, Record, io};

    fn unsupported<T>() -> io::Result<T> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "event logs are a part of Windows"))
    }

    pub fn logs() -> io::Result<Vec<Log>> {
        unsupported()
    }

    pub fn read(_: &str, _: &str, _: &mut dyn FnMut(Record)) -> io::Result<u64> {
        unsupported()
    }

    pub fn oldest(_: &str) -> io::Result<Option<String>> {
        unsupported()
    }
}
