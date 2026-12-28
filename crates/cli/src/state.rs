//! Where Sentinel-RT keeps its keys, used approvals, stop switches and audit log.

use std::{fs, io::Write, path::PathBuf, sync::Arc};

use anyhow::{Context, Result, bail};
use sentinel_governance::{
    AuditLog, FileApprovalLedger, FileKillSwitch, FileLock, JobId, PolicyEngine, SecretKey,
    SystemClock,
};

use crate::files::full_path;

/// One folder per person, so that an emergency stop given in any terminal or
/// app reaches every scan that person started.
pub struct State {
    dir: PathBuf,
    is_default: bool,
}

impl State {
    /// `~/.sentinel-rt`, unless another folder is given.
    pub fn new(dir: Option<PathBuf>) -> Result<Self> {
        Ok(match dir {
            Some(dir) => Self { dir: full_path(dir)?, is_default: false },
            None => Self { dir: home()?.join(".sentinel-rt"), is_default: true },
        })
    }

    /// What a command needs so that it uses this same folder.
    pub fn arguments(&self) -> Vec<String> {
        if self.is_default {
            return vec![];
        }
        vec!["--state".into(), self.dir.display().to_string()]
    }

    pub fn is_set_up(&self) -> bool {
        self.dir.exists()
    }

    /// For commands that make sense only after something was signed.
    pub fn require(&self) -> Result<()> {
        if self.is_set_up() {
            return Ok(());
        }
        if self.is_default {
            bail!("nothing has been signed or scanned on this computer yet");
        }
        bail!("nothing has been set up in {}", self.dir.display());
    }

    /// Creates keys and an empty audit log on first use. Never changes a folder
    /// that already exists.
    pub fn ensure(&self) -> Result<()> {
        if !self.dir.exists() {
            // Prepared beside its final place and then renamed, so that two
            // first uses at the same moment can't mix their keys.
            let name = format!("new-{}", JobId::random());
            let draft = Self { dir: self.dir.with_added_extension(name), ..*self };
            draft.fill()?;
            if let Err(e) = fs::rename(&draft.dir, &self.dir) {
                fs::remove_dir_all(&draft.dir)?;
                if !self.dir.exists() {
                    return Err(e).with_context(|| self.dir.display().to_string());
                }
            }
        }
        if !self.key_file("authorization").exists() {
            bail!(
                "{} exists but has no Sentinel-RT keys; choose another folder",
                self.dir.display()
            );
        }
        Ok(())
    }

    fn fill(&self) -> Result<()> {
        let mut private = fs::DirBuilder::new();
        private.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut private, 0o700);
        private.create(self.dir.join("keys")).with_context(|| self.dir.display().to_string())?;
        for name in ["authorization", "approval"] {
            let mut file = fs::OpenOptions::new();
            file.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
            let key = SecretKey::generate()?.to_hex();
            file.open(self.key_file(name))?.write_all(key.as_bytes())?;
        }
        FileKillSwitch::create(self.dir.join("kill"))?;
        FileApprovalLedger::create(self.dir.join("approvals"))?;
        self.audit_log()?;
        Ok(())
    }

    fn key_file(&self, name: &str) -> PathBuf {
        self.dir.join("keys").join(format!("{name}.key"))
    }

    pub fn key(&self, name: &str) -> Result<SecretKey> {
        let path = self.key_file(name);
        let hex = fs::read_to_string(&path).with_context(|| {
            format!("can't read {}; has anything been signed on this computer?", path.display())
        })?;
        SecretKey::from_hex(&hex).with_context(|| path.display().to_string())
    }

    pub fn kill_switch(&self) -> Result<FileKillSwitch> {
        self.require()?;
        FileKillSwitch::open(self.dir.join("kill")).context("the emergency stop can't be used")
    }

    pub fn audit_file(&self) -> PathBuf {
        self.dir.join("audit.jsonl")
    }

    pub fn audit_log(&self) -> Result<AuditLog> {
        Ok(AuditLog::open(self.audit_file())?)
    }

    pub fn engine(&self) -> Result<PolicyEngine> {
        Ok(PolicyEngine::new(
            self.key("authorization")?,
            self.key("approval")?,
            Box::new(FileApprovalLedger::open(self.dir.join("approvals"))?),
            Arc::new(self.kill_switch()?),
            self.audit_log()?,
            Arc::new(SystemClock),
        )?)
    }

    /// Held while a scan runs. Limits are signed per scan, so running several
    /// at once would add up to more than anyone agreed to.
    pub fn scan_slot(&self) -> Result<FileLock> {
        FileLock::try_exclusive(self.dir.join("scan.lock"))?
            .context("another scan is running; wait for it to end, or stop it")
    }
}

pub fn home() -> Result<PathBuf> {
    std::env::home_dir()
        .filter(|h| !h.as_os_str().is_empty())
        .context("can't tell where your home folder is")
}
