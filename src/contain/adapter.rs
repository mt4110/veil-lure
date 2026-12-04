//! Bounded in-memory LRU store for per-client containment state.

use std::collections::HashMap;
use std::sync::Mutex;

use super::domain::{ClientKey, ContainState};
use super::usecase::ContainStore;

#[derive(Debug)]
struct Entry {
    state: ContainState,
    seq: u64,
}

#[derive(Debug, Default)]
struct LruTable {
    entries: HashMap<ClientKey, Entry>,
    next_seq: u64,
}

/// Thread-safe, bounded-capacity in-memory LRU [`ContainStore`].
#[derive(Debug)]
pub struct InMemoryLruContainStore {
    max_clients: usize,
    inner: Mutex<LruTable>,
}

impl InMemoryLruContainStore {
    /// Creates an [`InMemoryLruContainStore`] retaining at most `max_clients` entries.
    #[must_use]
    pub fn new(max_clients: usize) -> Self {
        Self {
            max_clients,
            inner: Mutex::new(LruTable::default()),
        }
    }
}

impl ContainStore for InMemoryLruContainStore {
    fn get(&self, key: &ClientKey) -> Option<ContainState> {
        let mut guard = self.inner.lock().ok()?;
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.wrapping_add(1);
        let entry = guard.entries.get_mut(key)?;
        entry.seq = seq;
        Some(entry.state)
    }

    fn upsert(&self, key: ClientKey, state: ContainState) {
        if self.max_clients == 0 {
            return;
        }
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.wrapping_add(1);

        if let Some(existing) = guard.entries.get_mut(&key) {
            existing.state = state;
            existing.seq = seq;
            return;
        }

        while guard.entries.len() >= self.max_clients {
            let oldest_key = guard
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.seq)
                .map(|(k, _)| k.clone());
            match oldest_key {
                Some(k) => {
                    guard.entries.remove(&k);
                }
                None => break,
            }
        }

        guard.entries.insert(key, Entry { state, seq });
    }

    fn remove(&self, key: &ClientKey) -> Option<ContainState> {
        let mut guard = self.inner.lock().ok()?;
        guard.entries.remove(key).map(|entry| entry.state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contain::domain::ContainKeyKind;

    #[test]
    fn evicts_least_recently_used_entry_when_capacity_exceeded() {
        let store = InMemoryLruContainStore::new(2);
        let k1 = ClientKey::from_remote_addr("10.0.0.1:1", ContainKeyKind::Ip);
        let k2 = ClientKey::from_remote_addr("10.0.0.2:2", ContainKeyKind::Ip);
        let k3 = ClientKey::from_remote_addr("10.0.0.3:3", ContainKeyKind::Ip);

        store.upsert(k1.clone(), ContainState::new(1, 100));
        store.upsert(k2.clone(), ContainState::new(2, 200));
        // Touch k1 so k2 becomes least recently used.
        assert!(store.get(&k1).is_some());

        store.upsert(k3.clone(), ContainState::new(3, 300));
        assert!(store.get(&k1).is_some());
        assert!(store.get(&k2).is_none());
        assert!(store.get(&k3).is_some());
    }
}
