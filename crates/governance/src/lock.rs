//! Advisory locks between processes, released when dropped.

use std::{
    fs::{File, OpenOptions, TryLockError},
    io,
    path::Path,
};

/// Holds an exclusive lock on a file, which is created if needed. The file is
/// opened afresh each time, so closing it frees the lock even if unlocking
/// reports a problem, and the system frees it if the process dies.
#[must_use = "the lock is released as soon as this is dropped"]
pub struct FileLock(File);

impl FileLock {
    /// Waits for the lock.
    pub(crate) fn exclusive(path: &Path) -> io::Result<Self> {
        let file = open(path)?;
        file.lock()?;
        Ok(Self(file))
    }

    /// `None` when someone else holds it. Being unable to tell is an error.
    pub fn try_exclusive(path: impl AsRef<Path>) -> io::Result<Option<Self>> {
        let file = open(path.as_ref())?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self(file))),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Closing the file frees the lock too, but not while a program that was
        // just being started still shares it.
        let _ = self.0.unlock();
    }
}

fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).truncate(false).write(true).open(path)
}
