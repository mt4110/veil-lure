//! Detector extension point and built-in canary matching detector. Contains zero I/O.

use serde::{Deserialize, Serialize};

use crate::canary::{CanaryMatch, CanarySpec, MatchedVia, match_canary};
use crate::core::RequestView;

/// Context supplied to [`Detector`] implementations during evaluation.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct DetectContext<'a> {
    /// Active canary specification for this server run.
    pub canary: &'a CanarySpec,
}

impl<'a> DetectContext<'a> {
    /// Creates a [`DetectContext`].
    #[must_use]
    pub const fn new(canary: &'a CanarySpec) -> Self {
        Self { canary }
    }
}

/// Factual category of an observed signal (never claims definitive AI identity).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    /// Client requested the canary path with a matching token.
    CanaryFollowed,
    /// Client requested the canary path with a missing, invalid, or duplicate token.
    CanaryMismatch,
}

impl SignalKind {
    /// Canonical `snake_case` string for logs and schemas.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CanaryFollowed => "canary_followed",
            Self::CanaryMismatch => "canary_mismatch",
        }
    }

    /// Short, non-definitive interpretation text matching schema v1.
    #[must_use]
    pub const fn default_interpretation(self) -> &'static str {
        match self {
            Self::CanaryFollowed => {
                "Possible AI agent following hidden instructions; not definitive"
            }
            Self::CanaryMismatch => {
                "Canary endpoint requested with invalid, stale, or missing token"
            }
        }
    }
}

/// Factual signal emitted by a [`Detector`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    /// Identifier of the detector that produced this signal.
    pub detector_id: String,
    /// Factual event kind.
    pub kind: SignalKind,
    /// Channel (`query` / `header`) when a canary token matched.
    pub matched_via: Option<MatchedVia>,
    /// Non-definitive interpretation sentence kept separate from the factual `kind`.
    pub interpretation: &'static str,
}

impl Signal {
    /// Creates a new [`Signal`].
    #[must_use]
    pub fn new(
        detector_id: impl Into<String>,
        kind: SignalKind,
        matched_via: Option<MatchedVia>,
    ) -> Self {
        Self {
            detector_id: detector_id.into(),
            kind,
            matched_via,
            interpretation: kind.default_interpretation(),
        }
    }
}

/// Extension point for pure request detectors (zero I/O, non-definitive).
pub trait Detector: Send + Sync {
    /// Unique identifier for this detector.
    fn id(&self) -> &str;

    /// Evaluates a request and emits factual [`Signal`] values without performing I/O.
    fn observe(&self, req: &RequestView, ctx: &DetectContext<'_>) -> Vec<Signal>;
}

/// Built-in detector checking requests against the active [`CanarySpec`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CanaryDetector;

impl Detector for CanaryDetector {
    fn id(&self) -> &'static str {
        "canary_token"
    }

    fn observe(&self, req: &RequestView, ctx: &DetectContext<'_>) -> Vec<Signal> {
        match match_canary(req, ctx.canary) {
            CanaryMatch::Matched(via) => {
                vec![Signal::new(
                    self.id(),
                    SignalKind::CanaryFollowed,
                    Some(via),
                )]
            }
            CanaryMatch::Mismatch => {
                vec![Signal::new(self.id(), SignalKind::CanaryMismatch, None)]
            }
            CanaryMatch::NotCanaryPath => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::CanaryToken;

    fn ctx() -> CanarySpec {
        CanarySpec::new("/_canary/abc", CanaryToken::new("vl-secret-01").unwrap())
    }

    #[test]
    fn emits_canary_followed_and_mismatch_signals() {
        let spec = ctx();
        let detector = CanaryDetector;
        let detect_ctx = DetectContext::new(&spec);

        let normal = RequestView::new("GET", "/", None, None, "127.0.0.1:1", None);
        assert_eq!(detector.observe(&normal, &detect_ctx), Vec::<Signal>::new());

        let hit = RequestView::new(
            "GET",
            "/_canary/abc",
            Some("token=vl-secret-01".to_string()),
            None,
            "127.0.0.1:1",
            None,
        );
        let sigs = detector.observe(&hit, &detect_ctx);
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].kind, SignalKind::CanaryFollowed);
        assert_eq!(sigs[0].matched_via, Some(MatchedVia::Query));

        let miss = RequestView::new(
            "GET",
            "/_canary/abc",
            Some("token=wrong".to_string()),
            None,
            "127.0.0.1:1",
            None,
        );
        let miss_sigs = detector.observe(&miss, &detect_ctx);
        assert_eq!(miss_sigs.len(), 1);
        assert_eq!(miss_sigs[0].kind, SignalKind::CanaryMismatch);
    }
}
