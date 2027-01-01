//! A test under way, which the policy engine can watch and stop.

use std::{
    future::Future,
    io,
    sync::{Arc, Mutex, PoisonError},
    thread::{self, JoinHandle},
};

use sentinel_governance::RunningJob;
use tokio::sync::oneshot;

/// Where a test leaves its result. It stays empty if the test was stopped.
pub struct Slot<T>(Arc<Mutex<Option<T>>>);

impl<T> Slot<T> {
    pub fn take(&self) -> Option<T> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take()
    }

    fn put(&self, result: T) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
    }
}

impl<T> Default for Slot<T> {
    fn default() -> Self {
        Self(Arc::default())
    }
}

impl<T> Clone for Slot<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

pub struct Running {
    thread: Option<JoinHandle<()>>,
    stop: Option<oneshot::Sender<()>>,
}

impl Running {
    /// Runs `test` on a thread of its own. Stopping drops it, which closes its connections.
    pub(crate) fn start<T: Send + 'static>(
        test: impl Future<Output = T> + Send + 'static,
        slot: Slot<T>,
    ) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let (stop, stopped) = oneshot::channel();
        let thread = thread::Builder::new().name("test".into()).spawn(move || {
            runtime.block_on(async {
                tokio::select! {
                    result = test => slot.put(result),
                    _ = stopped => {}
                }
            });
            // Looking up a name can't be interrupted. Nothing is sent after it.
            runtime.shutdown_background();
        })?;
        Ok(Self { thread: Some(thread), stop: Some(stop) })
    }
}

impl RunningJob for Running {
    fn is_finished(&mut self) -> io::Result<bool> {
        Ok(self.thread.as_ref().is_none_or(JoinHandle::is_finished))
    }

    fn stop(&mut self) -> io::Result<()> {
        // Dropping the sender tells it to stop.
        drop(self.stop.take());
        let ended = self.thread.take().map_or(Ok(()), JoinHandle::join);
        ended.map_err(|_| io::Error::other("the test ended with an error of its own"))
    }
}
