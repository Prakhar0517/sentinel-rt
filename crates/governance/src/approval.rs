//! One-time human approvals for elevated-risk jobs.

use std::{
    fs::{self, OpenOptions},
    io::{self, ErrorKind, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{
    ApprovalId, JobRequest, SecretKey, Signature, Timestamp,
    crypto::{Domain, digest},
};

/// An approval describes a decision about right now, so it can't outlive a day.
pub const MAX_APPROVAL_TTL_SECS: u32 = 24 * 60 * 60;

/// A person's yes to one exact job.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalToken {
    claims: Claims,
    signature: Signature,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    approval_id: ApprovalId,
    /// Hash of the whole job request, so changing any field voids the approval.
    job_digest: String,
    approver: String,
    issued_at: Timestamp,
    expires_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    #[error("an approval must name the person giving it")]
    NoApprover,
    #[error("an approval must last between 1 second and {MAX_APPROVAL_TTL_SECS} seconds")]
    BadTtl,
}

/// Signs an approval for exactly this job. Call it only when a person has said yes.
pub fn issue_approval(
    key: &SecretKey,
    job: &JobRequest,
    approver: &str,
    now: Timestamp,
    ttl_secs: u32,
) -> Result<ApprovalToken, ApprovalError> {
    if approver.trim().is_empty() {
        return Err(ApprovalError::NoApprover);
    }
    if !(1..=MAX_APPROVAL_TTL_SECS).contains(&ttl_secs) {
        return Err(ApprovalError::BadTtl);
    }
    let claims = Claims {
        approval_id: ApprovalId::random(),
        job_digest: digest(Domain::Job, job),
        approver: approver.trim().to_owned(),
        issued_at: now,
        expires_at: now.plus_secs(ttl_secs),
    };
    let signature = key.sign(Domain::Approval, &claims);
    Ok(ApprovalToken { claims, signature })
}

impl ApprovalToken {
    pub fn id(&self) -> ApprovalId {
        self.claims.approval_id
    }

    pub fn approver(&self) -> &str {
        &self.claims.approver
    }

    pub fn issued_at(&self) -> Timestamp {
        self.claims.issued_at
    }

    pub fn expires_at(&self) -> Timestamp {
        self.claims.expires_at
    }

    pub(crate) fn is_signed_by(&self, key: &SecretKey) -> bool {
        key.verifies(Domain::Approval, &self.claims, &self.signature)
    }

    pub(crate) fn is_for(&self, job: &JobRequest) -> bool {
        self.claims.job_digest == digest(Domain::Job, job)
    }
}

/// Remembers which approvals have been used.
pub trait ApprovalLedger: Send + Sync {
    /// Marks an approval used. `false` means it already was. Must be atomic
    /// across every process sharing the ledger, and durable once it returns.
    fn consume(&self, id: ApprovalId) -> io::Result<bool>;
}

/// One marker file per used approval. Creating a file that must not exist is
/// atomic on every platform, so racing processes can't both succeed.
pub struct FileApprovalLedger {
    dir: PathBuf,
}

impl FileApprovalLedger {
    pub fn create(dir: impl AsRef<Path>) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Self::open(dir)
    }

    /// Fails if the directory is missing: starting with an empty ledger by
    /// accident would make every used approval valid again.
    pub fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        fs::read_dir(&dir)?;
        Ok(Self { dir: dir.as_ref().to_owned() })
    }
}

impl ApprovalLedger for FileApprovalLedger {
    fn consume(&self, id: ApprovalId) -> io::Result<bool> {
        let marker = self.dir.join(format!("{id}.used"));
        let mut file = match OpenOptions::new().write(true).create_new(true).open(marker) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => return Ok(false),
            Err(e) => return Err(e),
        };
        file.write_all(b"used\n")?;
        file.sync_all()?;
        // Without this, a power cut could lose the new file's directory entry.
        #[cfg(unix)]
        fs::File::open(&self.dir)?.sync_all()?;
        Ok(true)
    }
}
