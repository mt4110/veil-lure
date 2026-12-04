//! Bounded stalling policy and concurrency-capped sleeper control.

pub(crate) mod domain;
pub(crate) mod usecase;

pub use domain::{StallBudget, StallPlan};
pub(crate) use usecase::{Sleeper, StallGuard, ThreadSleeper};
