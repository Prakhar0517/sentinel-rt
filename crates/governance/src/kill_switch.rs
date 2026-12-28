//! Emergency stop, global or per assessment.

use std::{
    fs,
    io::{self, ErrorKind},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::AssessmentId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillScope {
    Global,
    Assessment(AssessmentId),
}

/// The engine treats an error from `engaged` as engaged.
pub trait KillSwitch: Send + Sync {
    /// The switch currently blocking this assessment, if any. Global wins.
    fn engaged(&self, assessment: AssessmentId) -> io::Result<Option<KillScope>>;
    fn engage(&self, scope: KillScope) -> io::Result<()>;
    fn release(&self, scope: KillScope) -> io::Result<()>;
}

/// A switch is engaged while its file exists, so every process sees it at once
/// and an operator can stop everything by creating `global.stop` by hand.
pub struct FileKillSwitch {
    dir: PathBuf,
}

impl FileKillSwitch {
    pub fn create(dir: impl AsRef<Path>) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Self::open(dir)
    }

    /// Fails if the directory is missing, so a mistyped path can't look like
    /// a switch that is simply off.
    pub fn open(dir: impl AsRef<Path>) -> io::Result<Self> {
        fs::read_dir(&dir)?;
        Ok(Self { dir: dir.as_ref().to_owned() })
    }

    /// Whether this exact switch is on. Being unable to tell is an error.
    pub fn is_engaged(&self, scope: KillScope) -> io::Result<bool> {
        fs::read_dir(&self.dir)?; // a vanished directory is an error, not "off"
        // `try_exists` reports "can't tell" as an error, unlike `exists`.
        self.file(scope).try_exists()
    }

    fn file(&self, scope: KillScope) -> PathBuf {
        self.dir.join(match scope {
            KillScope::Global => "global.stop".to_owned(),
            KillScope::Assessment(id) => format!("{id}.stop"),
        })
    }
}

impl KillSwitch for FileKillSwitch {
    fn engaged(&self, assessment: AssessmentId) -> io::Result<Option<KillScope>> {
        for scope in [KillScope::Global, KillScope::Assessment(assessment)] {
            if self.is_engaged(scope)? {
                return Ok(Some(scope));
            }
        }
        Ok(None)
    }

    fn engage(&self, scope: KillScope) -> io::Result<()> {
        fs::File::create(self.file(scope))?.sync_all()
    }

    fn release(&self, scope: KillScope) -> io::Result<()> {
        match fs::remove_file(self.file(scope)) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }
}
