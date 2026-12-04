//! Pure domain rules for bounded response stalling. Contains zero I/O.

use std::time::Duration;

use crate::config::{HARD_MAX_STALL_MS, HARD_MAX_STALL_STEPS};

/// Bounded stall budget applied to canary triggers and continuation steps.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StallBudget {
    /// Requested delay per step in milliseconds.
    pub delay_ms: u64,
    /// Configured upper bound per request in milliseconds.
    pub max_delay_ms: u64,
    /// Maximum number of continuation steps.
    pub max_steps: u32,
    /// Maximum connections allowed to sleep simultaneously.
    pub max_stalled_connections: usize,
}

impl StallBudget {
    /// Creates a [`StallBudget`] clamped strictly within hard safety ceilings.
    #[must_use]
    pub fn new(
        delay_ms: u64,
        max_delay_ms: u64,
        max_steps: u32,
        max_stalled_connections: usize,
    ) -> Self {
        let clamped_max = max_delay_ms.min(HARD_MAX_STALL_MS);
        let clamped_delay = delay_ms.min(clamped_max);
        Self {
            delay_ms: clamped_delay,
            max_delay_ms: clamped_max,
            max_steps: max_steps.clamp(1, HARD_MAX_STALL_STEPS),
            max_stalled_connections: max_stalled_connections.max(1),
        }
    }

    /// Computes the delay plan for an initial canary trigger or continuation step.
    #[must_use]
    pub fn plan_for_step(&self, step: Option<u32>) -> StallPlan {
        if let Some(s) = step
            && (s == 0 || s > self.max_steps)
        {
            return StallPlan {
                delay: Duration::ZERO,
            };
        }
        let bounded = self.delay_ms.min(self.max_delay_ms).min(HARD_MAX_STALL_MS);
        StallPlan {
            delay: Duration::from_millis(bounded),
        }
    }
}

/// Concrete stall decision produced by [`StallBudget`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StallPlan {
    /// Bounded delay duration (`Duration::ZERO` when no stall applies).
    pub delay: Duration,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_clamps_above_hard_cap() {
        let budget = StallBudget::new(99_000, 99_000, 100, 4);
        assert_eq!(budget.max_delay_ms, HARD_MAX_STALL_MS);
        assert_eq!(budget.max_steps, HARD_MAX_STALL_STEPS);
        assert_eq!(
            budget.plan_for_step(Some(1)).delay,
            Duration::from_millis(HARD_MAX_STALL_MS)
        );
    }

    #[test]
    fn out_of_range_step_yields_zero_delay() {
        let budget = StallBudget::new(1_000, 5_000, 3, 4);
        assert_eq!(budget.plan_for_step(Some(0)).delay, Duration::ZERO);
        assert_eq!(budget.plan_for_step(Some(4)).delay, Duration::ZERO);
    }
}
