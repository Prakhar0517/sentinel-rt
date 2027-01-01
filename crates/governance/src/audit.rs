//! Append-only, hash-chained audit log.
//!
//! One record per line: `{"hash":"<sha256 of body>","body":{...}}`. The body
//! holds the previous record's hash, and the hash covers the body's exact
//! stored bytes, so any language can verify a log without re-encoding JSON.
//!
//! The chain shows edits, removals and reordering. It cannot show that the end
//! was cut off, or that the whole file was rewritten by someone with write
//! access. For that, keep a [`ChainHead`] or a forwarded copy somewhere else.

use std::{
    collections::BTreeMap,
    fmt,
    fs::{File, OpenOptions},
    io::{self, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    str::FromStr,
    sync::{Mutex, PoisonError},
};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};

use crate::{
    ApprovalId, AuthorizationGrant, DenyReason, FileLock, JobId, JobRequest, KillScope, Limits,
    StopReason, Timestamp,
};

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum AuditEvent {
    AuthorizationSigned {
        grant: AuthorizationGrant,
    },
    ApprovalIssued {
        approval_id: ApprovalId,
        job_id: JobId,
        approver: String,
        expires_at: Timestamp,
    },
    JobPermitted {
        job: JobRequest,
        limits: Limits,
        deadline: Timestamp,
        approval_id: Option<ApprovalId>,
    },
    JobDenied {
        job: JobRequest,
        reasons: Vec<DenyReason>,
    },
    JobStarted {
        job_id: JobId,
    },
    JobFinished {
        job_id: JobId,
    },
    JobStopped {
        job_id: JobId,
        reason: StopReason,
    },
    JobFailed {
        job_id: JobId,
        error: String,
    },
    /// A check-up of this computer was saved. The fingerprints (SHA-256) show
    /// later whether someone changed a file.
    CheckupSaved {
        checkup: String,
        files: BTreeMap<String, String>,
    },
    KillSwitchEngaged {
        scope: KillScope,
        by: String,
        reason: String,
    },
    KillSwitchReleased {
        scope: KillScope,
        by: String,
        reason: String,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("the audit log can't be used: {0}")]
    Io(io::Error),
    #[error("audit log is corrupt at record {record}: {problem}")]
    Corrupt { record: u64, problem: &'static str },
    #[error("audit record was stored but not forwarded: {0}")]
    Forward(String),
}

// Written out because `#[from]` would also report the same cause a second time.
impl From<io::Error> for AuditError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Receives each stored line, for WORM storage or a SIEM. An error denies the
/// job, so a sink that should ride out outages needs its own durable queue.
pub trait AuditSink: Send + Sync {
    fn forward(&self, line: &str) -> Result<(), String>;
}

/// How many records a log had, and the hash of the last one. Written as `12:ab34...`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainHead {
    pub records: u64,
    pub hash: String,
}

impl ChainHead {
    fn genesis() -> Self {
        Self { records: 0, hash: "0".repeat(64) }
    }
}

impl fmt::Display for ChainHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.records, self.hash)
    }
}

impl FromStr for ChainHead {
    type Err = &'static str;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        const EXPECTED: &str = "expected <record count>:<64 hex characters>";
        let (records, hash) = s.trim().split_once(':').ok_or(EXPECTED)?;
        let records = records.parse().map_err(|_| EXPECTED)?;
        if hex::decode(hash).map_err(|_| EXPECTED)?.len() != 32 {
            return Err(EXPECTED);
        }
        Ok(Self { records, hash: hash.to_ascii_lowercase() })
    }
}

#[derive(Serialize)]
struct Body<'a> {
    seq: u64,
    at: Timestamp,
    prev_hash: &'a str,
    #[serde(flatten)]
    event: &'a AuditEvent,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Line<'a> {
    hash: String,
    #[serde(borrow)]
    body: &'a RawValue,
}

/// The parts of a body the chain depends on.
#[derive(Deserialize)]
struct Link {
    seq: u64,
    prev_hash: String,
}

/// Verified position in a log.
struct Cursor {
    head: ChainHead,
    offset: u64,
}

impl Cursor {
    fn start() -> Self {
        Self { head: ChainHead::genesis(), offset: 0 }
    }

    /// Verifies everything stored after this position and moves to the end.
    fn advance(&mut self, path: &Path, anchor: Option<&ChainHead>) -> Result<(), AuditError> {
        let mut file = File::open(path)?;
        if file.metadata()?.len() < self.offset {
            return Err(self.corrupt("the log is shorter than it was"));
        }
        file.seek(SeekFrom::Start(self.offset))?;
        let mut new = String::new();
        file.read_to_string(&mut new)?;
        for line in new.split_inclusive('\n') {
            let text = line
                .strip_suffix('\n')
                .ok_or_else(|| self.corrupt("the last line is incomplete"))?;
            self.head = self.check(text)?;
            self.offset += line.len() as u64;
            if anchor.is_some_and(|a| a.records == self.head.records && a.hash != self.head.hash) {
                return Err(AuditError::Corrupt {
                    record: self.head.records,
                    problem: "it differs from the saved head",
                });
            }
        }
        Ok(())
    }

    fn check(&self, text: &str) -> Result<ChainHead, AuditError> {
        let line: Line = serde_json::from_str(text).map_err(|_| self.corrupt("not a record"))?;
        let link: Link =
            serde_json::from_str(line.body.get()).map_err(|_| self.corrupt("not a record"))?;
        if line.hash != sha256(line.body.get()) {
            return Err(self.corrupt("its contents don't match its hash"));
        }
        if link.prev_hash != self.head.hash || link.seq != self.head.records + 1 {
            return Err(self.corrupt("it doesn't follow the record before it"));
        }
        Ok(ChainHead { records: link.seq, hash: line.hash })
    }

    /// A problem with the record after this position.
    fn corrupt(&self, problem: &'static str) -> AuditError {
        AuditError::Corrupt { record: self.head.records + 1, problem }
    }
}

fn sha256(body: &str) -> String {
    hex::encode(Sha256::digest(body))
}

/// Writers take turns through a side file: on Windows a lock on the log itself
/// would block this process's own second handle to it.
fn lock_path(log: &Path) -> PathBuf {
    log.with_added_extension("lock")
}

/// The writer. Several, in several processes, may share one file.
pub struct AuditLog {
    path: PathBuf,
    cursor: Mutex<Cursor>,
    sinks: Vec<Box<dyn AuditSink>>,
}

impl AuditLog {
    /// Opens or creates a log, verifying all of it first.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref().to_owned();
        let _turn = FileLock::exclusive(&lock_path(&path))?;
        OpenOptions::new().create(true).append(true).open(&path)?;
        let mut cursor = Cursor::start();
        cursor.advance(&path, None)?;
        Ok(Self { path, cursor: Mutex::new(cursor), sinks: Vec::new() })
    }

    pub fn with_sink(mut self, sink: Box<dyn AuditSink>) -> Self {
        self.sinks.push(sink);
        self
    }

    /// Stores a record durably, then forwards it.
    pub fn append(&self, at: Timestamp, event: &AuditEvent) -> Result<ChainHead, AuditError> {
        // A panic elsewhere can't leave the cursor half-updated in a way that
        // matters: `advance` re-verifies from its last good position.
        let mut cursor = self.cursor.lock().unwrap_or_else(PoisonError::into_inner);
        let line = self.store(&mut cursor, at, event)?;
        for sink in &self.sinks {
            sink.forward(&line).map_err(AuditError::Forward)?;
        }
        Ok(cursor.head.clone())
    }

    fn store(
        &self,
        cursor: &mut Cursor,
        at: Timestamp,
        event: &AuditEvent,
    ) -> Result<String, AuditError> {
        let _turn = FileLock::exclusive(&lock_path(&self.path))?;
        cursor.advance(&self.path, None)?; // records other writers added
        let body = serde_json::value::to_raw_value(&Body {
            seq: cursor.head.records + 1,
            at,
            prev_hash: &cursor.head.hash,
            event,
        })
        .map_err(io::Error::from)?;
        let line = serde_json::to_string(&Line { hash: sha256(body.get()), body: &body })
            .map_err(io::Error::from)?;
        let mut file = OpenOptions::new().append(true).open(&self.path)?;
        file.write_all(format!("{line}\n").as_bytes())?;
        file.sync_data()?;
        cursor.advance(&self.path, None)?; // reads back what was just written
        Ok(line)
    }
}

/// Verifies a whole log. With `anchor`, a head saved earlier, it also catches
/// a log that was cut short or rewritten since then.
pub fn verify_chain(
    path: impl AsRef<Path>,
    anchor: Option<&ChainHead>,
) -> Result<ChainHead, AuditError> {
    let path = path.as_ref();
    // Waits for a writer to finish its line. An archived copy has no lock file,
    // or has one on storage that can't be written, and then has no writer.
    let lock = lock_path(path);
    let _turn = match lock.exists().then(|| FileLock::exclusive(&lock)).transpose() {
        Err(e)
            if matches!(e.kind(), ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem) =>
        {
            None
        }
        turn => turn?,
    };
    let mut cursor = Cursor::start();
    cursor.advance(path, anchor)?;
    match anchor {
        Some(a) if a.records > cursor.head.records => Err(AuditError::Corrupt {
            record: a.records,
            problem: "it is in the saved head but missing from the log",
        }),
        _ => Ok(cursor.head),
    }
}
