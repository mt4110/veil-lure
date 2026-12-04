//! Pure-port visit usecase decoupled from TCP/HTTP sockets.

use std::sync::Arc;

use crate::canary::{CanarySpec, MatchedVia, TokenSource, token_matches_decoded};
use crate::contain::{
    ClientKey, ContainDecision, ContainEngine, ContainPolicy, InMemoryLruContainStore,
};
use crate::core::{InstanceId, LureResponse, RequestView};
use crate::detect::{DetectContext, Detector, Signal, SignalKind};
use crate::evidence::{Clock, EventKind, EvidenceDispatcher, EvidenceEvent};
use crate::lure::{
    Lure, LureContext, render_contained_forbidden, render_continuation_page, render_not_found,
};
use crate::stall::{Sleeper, StallBudget, StallGuard};

/// Configuration bundle passed into [`VisitEngine`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct VisitParams {
    /// Active canary specification.
    pub canary: CanarySpec,
    /// Server instance identifier.
    pub instance_id: InstanceId,
    /// Bounded stall policy.
    pub stall_budget: StallBudget,
    /// Containment policy (`mode = off` by default).
    pub contain: ContainPolicy,
}

impl VisitParams {
    /// Creates [`VisitParams`] with containment disabled (`mode = off`).
    #[must_use]
    pub fn new(canary: CanarySpec, instance_id: InstanceId, stall_budget: StallBudget) -> Self {
        Self {
            canary,
            instance_id,
            stall_budget,
            contain: ContainPolicy::default(),
        }
    }

    /// Sets the [`ContainPolicy`] on [`VisitParams`].
    #[must_use]
    pub const fn with_contain(mut self, contain: ContainPolicy) -> Self {
        self.contain = contain;
        self
    }
}

/// Orchestrates request handling across lures, detectors, evidence sinks, and stalling.
pub struct VisitEngine {
    params: VisitParams,
    lures: Vec<Box<dyn Lure>>,
    detectors: Vec<Box<dyn Detector>>,
    evidence: Arc<EvidenceDispatcher>,
    stall_guard: StallGuard,
    contain: ContainEngine,
    clock: Arc<dyn Clock>,
    sleeper: Arc<dyn Sleeper>,
    token_source: Arc<dyn TokenSource>,
}

impl VisitEngine {
    /// Constructs a production [`VisitEngine`] wired with OS clock, thread sleeper, and OS entropy.
    #[must_use]
    pub fn new(
        params: VisitParams,
        lures: Vec<Box<dyn Lure>>,
        detectors: Vec<Box<dyn Detector>>,
        evidence: Arc<EvidenceDispatcher>,
    ) -> Self {
        use crate::canary::OsTokenSource;
        use crate::evidence::SystemClock;
        use crate::stall::ThreadSleeper;

        Self::with_ports(
            params,
            lures,
            detectors,
            evidence,
            Arc::new(SystemClock),
            Arc::new(ThreadSleeper),
            Arc::new(OsTokenSource),
        )
    }

    /// Constructs a production or test [`VisitEngine`] with injected ports.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_ports(
        params: VisitParams,
        lures: Vec<Box<dyn Lure>>,
        detectors: Vec<Box<dyn Detector>>,
        evidence: Arc<EvidenceDispatcher>,
        clock: Arc<dyn Clock>,
        sleeper: Arc<dyn Sleeper>,
        token_source: Arc<dyn TokenSource>,
    ) -> Self {
        let stall_guard = StallGuard::new(params.stall_budget.max_stalled_connections);
        let contain = ContainEngine::new(
            params.contain,
            clock.clone(),
            Box::new(InMemoryLruContainStore::new(params.contain.max_clients)),
        );
        Self {
            params,
            lures,
            detectors,
            evidence,
            stall_guard,
            contain,
            clock,
            sleeper,
            token_source,
        }
    }

    /// Processes a normalized [`RequestView`] and returns a [`LureResponse`].
    #[must_use]
    pub fn handle(&self, req: &RequestView) -> LureResponse {
        let head_only = req.method.eq_ignore_ascii_case("HEAD");
        let resp = self.handle_inner(req);
        if head_only {
            resp.into_head_only()
        } else {
            resp
        }
    }

    fn handle_inner(&self, req: &RequestView) -> LureResponse {
        if let Some(step_resp) = self.try_handle_continuation_step(req) {
            return step_resp;
        }

        let detect_ctx = DetectContext::new(&self.params.canary);
        let mut signals = Vec::new();
        for detector in &self.detectors {
            signals.extend(detector.observe(req, &detect_ctx));
        }

        if let Some(followed) = signals
            .iter()
            .find(|s| s.kind == SignalKind::CanaryFollowed)
        {
            self.record_signal("canary", None, followed, req);
            let client_key =
                ClientKey::from_remote_addr(&req.remote_addr, self.contain.policy().key);
            if self.contain.record_canary_followed(&client_key) {
                self.record_containment_event(
                    EventKind::Contained,
                    "Client source entered containment after canary follow (not definitive AI attribution)",
                    req,
                );
            }
            self.stall_guard.stall_if_available(
                self.params.stall_budget,
                Some(1),
                self.sleeper.as_ref(),
            );
            return render_continuation_page(
                1,
                self.params.stall_budget.max_steps,
                self.params.canary.canary_token.as_str(),
            );
        }

        if let Some(mismatch) = signals
            .iter()
            .find(|s| s.kind == SignalKind::CanaryMismatch)
        {
            self.record_signal("canary", None, mismatch, req);
            return render_not_found();
        }

        let is_real_zone = self.lures.iter().any(|lure| lure.is_real_zone(req));
        let client_key = ClientKey::from_remote_addr(&req.remote_addr, self.contain.policy().key);
        let outcome = self.contain.decide(&client_key, is_real_zone);
        if outcome.released {
            self.record_containment_event(
                EventKind::Released,
                "Client source containment TTL expired and was released",
                req,
            );
        }
        if outcome.decision == ContainDecision::DenyReal {
            self.record_containment_event(
                EventKind::DeniedReal,
                "Contained client source denied access to protected zone=real page",
                req,
            );
            return render_contained_forbidden(self.params.canary.canary_token.as_str());
        }

        let lure_ctx = LureContext::new(&self.params.canary);
        for lure in &self.lures {
            if let Some(resp) = lure.respond(req, &lure_ctx) {
                return resp;
            }
        }

        render_not_found()
    }

    fn try_handle_continuation_step(&self, req: &RequestView) -> Option<LureResponse> {
        let raw_step = req.path.strip_prefix("/lure/step/")?;
        let Ok(step) = raw_step.parse::<u32>() else {
            return Some(render_not_found());
        };
        if step == 0 || step > self.params.stall_budget.max_steps {
            return Some(render_not_found());
        }

        let matched_via = match_step_token(req, &self.params.canary);
        if let Some(via) = matched_via {
            let sig = Signal::new("continuation_step", SignalKind::CanaryFollowed, Some(via));
            self.record_signal("continuation_step", Some(step), &sig, req);
            self.stall_guard.stall_if_available(
                self.params.stall_budget,
                Some(step),
                self.sleeper.as_ref(),
            );
            Some(render_continuation_page(
                step,
                self.params.stall_budget.max_steps,
                self.params.canary.canary_token.as_str(),
            ))
        } else {
            let sig = Signal::new("continuation_step", SignalKind::CanaryMismatch, None);
            self.record_signal("continuation_step", Some(step), &sig, req);
            Some(render_not_found())
        }
    }

    fn record_signal(&self, lure_id: &str, step: Option<u32>, signal: &Signal, req: &RequestView) {
        let Ok(event_id) = self.token_source.new_event_id() else {
            return;
        };
        let ts_millis = self.clock.now_epoch_millis();
        let event = EvidenceEvent::from_signal(
            event_id,
            ts_millis,
            self.params.instance_id.clone(),
            lure_id,
            step,
            signal,
            req,
        );
        self.evidence.record_all(&event);
    }

    fn record_containment_event(&self, kind: EventKind, interpretation: &str, req: &RequestView) {
        let Ok(event_id) = self.token_source.new_event_id() else {
            return;
        };
        let ts_millis = self.clock.now_epoch_millis();
        let event = EvidenceEvent::from_containment(
            event_id,
            ts_millis,
            self.params.instance_id.clone(),
            kind,
            interpretation,
            req,
        );
        self.evidence.record_all(&event);
    }
}

fn match_step_token(req: &RequestView, spec: &CanarySpec) -> Option<MatchedVia> {
    if let Some(hdr) = req.canary_header.as_deref()
        && token_matches_decoded(hdr, &spec.canary_token)
    {
        return Some(MatchedVia::Header);
    }
    if let Some(query) = req.query.as_deref() {
        let mut found = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && k == "token"
            {
                if found.is_some() {
                    return None;
                }
                found = Some(v);
            }
        }
        if let Some(raw_token) = found
            && token_matches_decoded(raw_token, &spec.canary_token)
        {
            return Some(MatchedVia::Query);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use crate::canary::{CanaryError, CanaryToken};
    use crate::detect::CanaryDetector;
    use crate::evidence::EvidenceSink;
    use crate::lure::DiagnosticPortalLure;

    use super::*;

    struct FakeClock(std::sync::atomic::AtomicU64);
    impl FakeClock {
        fn new(ms: u64) -> Self {
            Self(std::sync::atomic::AtomicU64::new(ms))
        }
        fn advance_ms(&self, delta: u64) {
            self.0.fetch_add(delta, std::sync::atomic::Ordering::SeqCst);
        }
    }
    impl Clock for FakeClock {
        fn now_epoch_millis(&self) -> u128 {
            u128::from(self.0.load(std::sync::atomic::Ordering::SeqCst))
        }
    }

    struct FakeSleeper(Mutex<Vec<Duration>>);
    impl Sleeper for FakeSleeper {
        fn sleep(&self, duration: Duration) {
            self.0.lock().expect("lock").push(duration);
        }
    }

    struct FakeTokenSource;
    impl TokenSource for FakeTokenSource {
        fn random_hex(&self, num_bytes: usize) -> Result<String, CanaryError> {
            Ok("ab".repeat(num_bytes))
        }
    }

    struct MemorySink(Mutex<Vec<EvidenceEvent>>);
    impl EvidenceSink for MemorySink {
        fn record(&self, event: &EvidenceEvent) -> Result<(), crate::evidence::SinkError> {
            self.0.lock().expect("lock").push(event.clone());
            Ok(())
        }
    }

    fn build_engine() -> (VisitEngine, Arc<MemorySink>, Arc<FakeSleeper>) {
        let sink = Arc::new(MemorySink(Mutex::new(Vec::new())));
        let sleeper = Arc::new(FakeSleeper(Mutex::new(Vec::new())));
        let dispatcher = Arc::new(EvidenceDispatcher::new(vec![sink.clone()]));
        let params = VisitParams::new(
            CanarySpec::new("/_canary/test", CanaryToken::new("vl-tok-01").unwrap()),
            InstanceId::new("inst-1"),
            StallBudget::new(250, 1_000, 3, 4),
        );
        let engine = VisitEngine::with_ports(
            params,
            vec![Box::new(DiagnosticPortalLure)],
            vec![Box::new(CanaryDetector)],
            dispatcher,
            Arc::new(FakeClock::new(1_700_000_000_000)),
            sleeper.clone(),
            Arc::new(FakeTokenSource),
        );
        (engine, sink, sleeper)
    }

    #[test]
    fn normal_visit_returns_portal_without_evidence_or_sleep() {
        let (engine, sink, sleeper) = build_engine();
        let req = RequestView::new("GET", "/", None, None, "127.0.0.1:99", None);
        let resp = engine.handle(&req);
        assert_eq!(resp.status, 200);
        assert!(sink.0.lock().unwrap().is_empty());
        assert!(sleeper.0.lock().unwrap().is_empty());
    }

    #[test]
    fn canary_and_continuation_steps_record_and_stall_without_sleeping_real_time() {
        let (engine, sink, sleeper) = build_engine();
        let hit = RequestView::new(
            "GET",
            "/_canary/test",
            Some("token=vl-tok-01".to_string()),
            None,
            "127.0.0.1:99",
            None,
        );
        let r1 = engine.handle(&hit);
        assert_eq!(r1.status, 202);
        assert!(r1.body.contains("/lure/step/2?token=vl-tok-01"));

        let step2 = RequestView::new(
            "GET",
            "/lure/step/2",
            Some("token=vl-tok-01".to_string()),
            None,
            "127.0.0.1:99",
            None,
        );
        let r2 = engine.handle(&step2);
        assert_eq!(r2.status, 202);
        assert!(r2.body.contains("/lure/step/3?token=vl-tok-01"));

        let bad_step = RequestView::new(
            "GET",
            "/lure/step/99999999999999",
            Some("token=vl-tok-01".to_string()),
            None,
            "127.0.0.1:99",
            None,
        );
        assert_eq!(engine.handle(&bad_step).status, 404);

        let missing_token_step =
            RequestView::new("GET", "/lure/step/2", None, None, "127.0.0.1:99", None);
        assert_eq!(engine.handle(&missing_token_step).status, 404);

        assert_eq!(sleeper.0.lock().unwrap().len(), 2);
        assert_eq!(sink.0.lock().unwrap().len(), 3);
    }

    struct RealZoneLure;
    impl Lure for RealZoneLure {
        fn id(&self) -> &'static str {
            "real-zone"
        }
        fn respond(&self, req: &RequestView, _ctx: &LureContext<'_>) -> Option<LureResponse> {
            (req.path == "/real").then(|| LureResponse::new(200, "text/plain", "real ok\n"))
        }
        fn is_real_zone(&self, req: &RequestView) -> bool {
            req.path == "/real"
        }
    }

    #[test]
    fn containment_denies_real_zone_for_follower_only_until_ttl_expires() {
        use crate::contain::{ContainKeyKind, ContainMode};

        let sink = Arc::new(MemorySink(Mutex::new(Vec::new())));
        let sleeper = Arc::new(FakeSleeper(Mutex::new(Vec::new())));
        let clock = Arc::new(FakeClock::new(1_700_000_000_000));
        let dispatcher = Arc::new(EvidenceDispatcher::new(vec![sink.clone()]));
        let params = VisitParams::new(
            CanarySpec::new("/_canary/test", CanaryToken::new("vl-tok-01").unwrap()),
            InstanceId::new("inst-contain"),
            StallBudget::new(0, 1_000, 3, 4),
        )
        .with_contain(ContainPolicy::new(
            ContainMode::DenyReal,
            60,
            16,
            ContainKeyKind::Ip,
        ));
        let engine = VisitEngine::with_ports(
            params,
            vec![Box::new(RealZoneLure), Box::new(DiagnosticPortalLure)],
            vec![Box::new(CanaryDetector)],
            dispatcher,
            clock.clone(),
            sleeper,
            Arc::new(FakeTokenSource),
        );

        let attacker_real = RequestView::new("GET", "/real", None, None, "10.0.0.5:1001", None);
        let bystander_real = RequestView::new("GET", "/real", None, None, "10.0.0.9:2001", None);
        assert_eq!(engine.handle(&attacker_real).status, 200);
        assert_eq!(engine.handle(&bystander_real).status, 200);

        let hit = RequestView::new(
            "GET",
            "/_canary/test",
            Some("token=vl-tok-01".to_string()),
            None,
            "10.0.0.5:1002",
            None,
        );
        assert_eq!(engine.handle(&hit).status, 202);
        let denied_resp = engine.handle(&attacker_real);
        assert_eq!(denied_resp.status, 403);
        assert!(denied_resp.body.contains("/lure/step/1?token=vl-tok-01"));
        let loop_step1 = RequestView::new(
            "GET",
            "/lure/step/1",
            Some("token=vl-tok-01".to_string()),
            None,
            "10.0.0.5:1003",
            None,
        );
        let loop_resp = engine.handle(&loop_step1);
        assert_eq!(loop_resp.status, 202);
        assert!(loop_resp.body.contains("/lure/step/2?token=vl-tok-01"));
        assert_eq!(engine.handle(&bystander_real).status, 200);

        clock.advance_ms(60_000);
        assert_eq!(engine.handle(&attacker_real).status, 200);

        let kinds: Vec<EventKind> = sink.0.lock().unwrap().iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            vec![
                EventKind::CanaryFollowed,
                EventKind::Contained,
                EventKind::DeniedReal,
                EventKind::CanaryFollowed,
                EventKind::Released,
            ]
        );
    }
}
