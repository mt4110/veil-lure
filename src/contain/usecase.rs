//! Containment usecase coordinating TTL expiration and decision making.

use std::sync::Arc;

use crate::evidence::Clock;

use super::domain::{ClientKey, ContainDecision, ContainMode, ContainPolicy, ContainState};

/// Outcome of evaluating a request against [`ContainEngine`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainOutcome {
    /// Action to apply to the current request.
    pub decision: ContainDecision,
    /// `true` if a previously contained entry expired and was released during this check.
    pub released: bool,
}

/// Storage port for per-client containment states.
pub trait ContainStore: Send + Sync {
    /// Returns the stored state for `key`, refreshing its recency if present.
    fn get(&self, key: &ClientKey) -> Option<ContainState>;

    /// Inserts or updates containment state for `key`.
    fn upsert(&self, key: ClientKey, state: ContainState);

    /// Removes and returns the stored state for `key`, if present.
    fn remove(&self, key: &ClientKey) -> Option<ContainState>;
}

/// Evaluates and updates per-client containment state using a [`Clock`] port.
pub struct ContainEngine {
    policy: ContainPolicy,
    clock: Arc<dyn Clock>,
    store: Box<dyn ContainStore>,
}

impl ContainEngine {
    /// Constructs a [`ContainEngine`] with the given policy, clock, and backing store.
    #[must_use]
    pub(crate) fn new(
        policy: ContainPolicy,
        clock: Arc<dyn Clock>,
        store: Box<dyn ContainStore>,
    ) -> Self {
        Self {
            policy,
            clock,
            store,
        }
    }

    /// Returns the active [`ContainPolicy`].
    #[must_use]
    pub const fn policy(&self) -> ContainPolicy {
        self.policy
    }

    /// Evaluates the containment decision for `key` and target zone.
    #[must_use]
    pub fn decide(&self, key: &ClientKey, is_real_zone: bool) -> ContainOutcome {
        if self.policy.mode == ContainMode::Off {
            return ContainOutcome {
                decision: ContainDecision::Allow,
                released: false,
            };
        }

        let Some(state) = self.store.get(key) else {
            return ContainOutcome {
                decision: ContainDecision::Allow,
                released: false,
            };
        };

        let now = self.clock.now_epoch_millis();
        if state.is_expired(now) {
            let _ = self.store.remove(key);
            return ContainOutcome {
                decision: ContainDecision::Allow,
                released: true,
            };
        }

        let decision = if is_real_zone {
            ContainDecision::DenyReal
        } else {
            ContainDecision::Loop
        };
        ContainOutcome {
            decision,
            released: false,
        }
    }

    /// Marks `key` as contained after a `canary_followed` signal.
    ///
    /// Returns `true` when `key` transitioned into containment (newly contained or
    /// re-contained after expiration), and `false` when containment is `off` or
    /// `key` was already actively contained.
    #[must_use]
    pub fn record_canary_followed(&self, key: &ClientKey) -> bool {
        if self.policy.mode == ContainMode::Off {
            return false;
        }

        let now = self.clock.now_epoch_millis();
        let was_active = self
            .store
            .get(key)
            .is_some_and(|existing| !existing.is_expired(now));

        let ttl_millis = u128::from(self.policy.ttl_secs).saturating_mul(1_000);
        let expires_at = now.saturating_add(ttl_millis);
        self.store
            .upsert(key.clone(), ContainState::new(now, expires_at));

        !was_active
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::contain::adapter::InMemoryLruContainStore;
    use crate::contain::domain::ContainKeyKind;

    struct AtomicClock(AtomicU64);
    impl AtomicClock {
        fn new(ms: u64) -> Self {
            Self(AtomicU64::new(ms))
        }
        fn advance_ms(&self, delta: u64) {
            self.0.fetch_add(delta, Ordering::SeqCst);
        }
    }
    impl Clock for AtomicClock {
        fn now_epoch_millis(&self) -> u128 {
            u128::from(self.0.load(Ordering::SeqCst))
        }
    }

    #[test]
    fn off_mode_never_contains_or_denies() {
        let clock = Arc::new(AtomicClock::new(1_000));
        let engine = ContainEngine::new(
            ContainPolicy::default(),
            clock,
            Box::new(InMemoryLruContainStore::new(16)),
        );
        let key = ClientKey::from_remote_addr("127.0.0.1:5000", ContainKeyKind::Ip);
        assert!(!engine.record_canary_followed(&key));
        let outcome = engine.decide(&key, true);
        assert_eq!(outcome.decision, ContainDecision::Allow);
        assert!(!outcome.released);
    }

    #[test]
    fn deny_real_denies_real_zone_until_ttl_expires_then_releases() {
        let clock = Arc::new(AtomicClock::new(10_000));
        let policy = ContainPolicy::new(ContainMode::DenyReal, 60, 16, ContainKeyKind::Ip);
        let engine = ContainEngine::new(
            policy,
            clock.clone(),
            Box::new(InMemoryLruContainStore::new(16)),
        );
        let key = ClientKey::from_remote_addr("127.0.0.1:5001", ContainKeyKind::Ip);

        assert_eq!(engine.decide(&key, true).decision, ContainDecision::Allow);
        assert!(engine.record_canary_followed(&key));
        assert!(!engine.record_canary_followed(&key));

        assert_eq!(
            engine.decide(&key, true),
            ContainOutcome {
                decision: ContainDecision::DenyReal,
                released: false,
            }
        );
        assert_eq!(
            engine.decide(&key, false),
            ContainOutcome {
                decision: ContainDecision::Loop,
                released: false,
            }
        );

        clock.advance_ms(60_000);
        assert_eq!(
            engine.decide(&key, true),
            ContainOutcome {
                decision: ContainDecision::Allow,
                released: true,
            }
        );
        assert_eq!(
            engine.decide(&key, true),
            ContainOutcome {
                decision: ContainDecision::Allow,
                released: false,
            }
        );
    }
}
