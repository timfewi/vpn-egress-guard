//! Single results of a round, kept for display after the round has ended.
use crate::{
    domain::diagnosis::{Check, Checks},
    provider::probe::LOOKUP,
};
use std::sync::{Mutex, MutexGuard, PoisonError};

#[derive(Default)]
pub struct Trace(Mutex<Checks>);
impl Trace {
    fn open(&self) -> MutexGuard<'_, Checks> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
    pub fn checks(&self) -> Checks {
        *self.open()
    }
    pub(super) fn note(&self, check: Check, passed: bool) {
        self.open().note(check, passed);
    }
    /// Report the result unchanged. A name lookup that fails during another
    /// check is a DNS failure.
    pub(super) async fn watch<T>(
        &self,
        check: Check,
        work: impl Future<Output = Result<T, &'static str>>,
    ) -> Result<T, &'static str> {
        let result = work.await;
        match &result {
            Err(reason) if *reason == LOOKUP => self.note(Check::Dns, false),
            _ => self.note(check, result.is_ok()),
        }
        result
    }
}
