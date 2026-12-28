//! Pure time accounting for one serial mutation (optional) and exactly
//! JSON, text, JSON. Times are (boottime, monotonic) in milliseconds.
use crate::{domain::lease, protocol::worker::FAILED};

type Sample = (u64, u64);
const HELPER: u64 = 150;
const READS: u8 = 3;

// The clock pair and previous boundary are both required. Neither accepting
// a retrograde sample nor rebasing on every call is safe across suspend.
fn elapsed(start: Sample, now: Sample) -> Result<u64, &'static str> {
    if !lease::continuous(start, now) {
        return Err(FAILED);
    }
    Ok((now.0 - start.0).max(now.1 - start.1))
}

pub struct Budget {
    start: Sample,
    last: Sample,
    reads: Option<Sample>,
    left: u8,
    running: Option<u64>,
}

impl Budget {
    pub fn new(start: Sample, mutation: bool) -> Self {
        Self {
            start,
            last: start,
            reads: (!mutation).then_some(start),
            left: READS + u8::from(mutation),
            running: None,
        }
    }

    fn window(&self, now: Sample) -> Result<u64, &'static str> {
        elapsed(self.last, now)?;
        let total = elapsed(self.start, now)?;
        let mut left = ((u64::from(READS) + 1) * HELPER).saturating_sub(total);
        if let Some(first) = self.reads {
            left = left.min((u64::from(READS) * HELPER).saturating_sub(elapsed(first, now)?));
        }
        (left > 0).then_some(left).ok_or(FAILED)
    }

    /// Check before spawning, not only after all the effects have happened.
    pub fn begin(&mut self, now: Sample) -> Result<u64, &'static str> {
        if self.running.is_some() || self.left == 0 {
            return Err(FAILED);
        }
        if self.left == READS && self.reads.is_none() {
            self.reads = Some(now)
        }
        let allowance = self.window(now)?.min(HELPER);
        self.last = now;
        self.running = Some(allowance);
        Ok(allowance)
    }

    /// Called only on a successful, reaped helper. A failure abandons this
    /// budget, never the child or its fence.
    pub fn complete(&mut self, now: Sample) -> Result<(), &'static str> {
        self.window(now)?;
        if elapsed(self.last, now)? >= self.running.ok_or(FAILED)? {
            return Err(FAILED);
        }
        self.running = None;
        self.left -= 1;
        self.last = now;
        Ok(())
    }

    /// Include non-helper work (identity, decoding and baseline comparison)
    /// under the original write bound. Return actual boot time for lease math.
    pub fn check(&mut self, now: Sample) -> Result<u64, &'static str> {
        if self.left != 0
            || self.running.is_some()
            || elapsed(self.start, now)? >= lease::WRITE_BUDGET
        {
            return Err(FAILED);
        }
        elapsed(self.last, now)?;
        self.last = now;
        Ok(now.0 - self.start.0)
    }
}
