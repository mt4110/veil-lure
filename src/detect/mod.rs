//! Pure detection module evaluating requests for non-definitive behavioral signals.

pub(crate) mod domain;

pub use domain::{CanaryDetector, DetectContext, Detector, Signal, SignalKind};
