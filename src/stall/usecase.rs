//! Sleeper port and active-stall concurrency limiter.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use super::domain::StallBudget;

/// Internal port abstracting sleep for deterministic tests without waiting wall-clock time.
pub(crate) trait Sleeper: Send + Sync {
    fn sleep(&self, duration: Duration);
}

/// Production [`Sleeper`] backed by `std::thread::sleep`.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ThreadSleeper;

impl Sleeper for ThreadSleeper {
    fn sleep(&self, duration: Duration) {
        if !duration.is_zero() {
            thread::sleep(duration);
        }
    }
}

/// Limits the number of worker threads sleeping concurrently so stalls cannot starve listeners.
#[derive(Debug)]
pub(crate) struct StallGuard {
    active_stalls: AtomicUsize,
    max_stalls: usize,
}

impl StallGuard {
    #[must_use]
    pub fn new(max_stalls: usize) -> Self {
        Self {
            active_stalls: AtomicUsize::new(0),
            max_stalls: max_stalls.max(1),
        }
    }

    /// Executes `sleeper.sleep(delay)` only if a stall slot is available.
    pub fn stall_if_available(
        &self,
        budget: StallBudget,
        step: Option<u32>,
        sleeper: &dyn Sleeper,
    ) {
        let plan = budget.plan_for_step(step);
        if plan.delay.is_zero() {
            return;
        }
        let mut current = self.active_stalls.load(Ordering::Acquire);
        loop {
            if current >= self.max_stalls {
                return;
            }
            match self.active_stalls.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        let _guard = ActiveStallSlot(&self.active_stalls);
        sleeper.sleep(plan.delay);
    }
}

struct ActiveStallSlot<'a>(&'a AtomicUsize);

impl Drop for ActiveStallSlot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}
