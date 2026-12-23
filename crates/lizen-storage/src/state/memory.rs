//! Single-node in-memory `StateStore` backed by `Moka`, `DashMap`, and
//! `tokio::sync::broadcast`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use lizen_domain::{
    DomainError, DomainResult, OnlineSessionSnapshot, RateLimitDecision, SessionPushEvent,
    StateStore,
};
use moka::future::Cache;
use moka::ops::compute::{CompResult, Op};
use moka::Expiry;
use tokio::sync::broadcast;
use uuid::Uuid;

/// Rate-limit buckets are swept for expired windows every N calls.
const RATE_LIMIT_SWEEP_INTERVAL: u64 = 256;

/// Per-application broadcast channel capacity (events buffered per subscriber).
const BROADCAST_CAPACITY: usize = 256;

/// Expiry record stored for each nonce. The full TTL is retained so `Moka`
/// starts the countdown from the actual insertion timestamp (`created_at`)
/// rather than from before the per-key lock was acquired.
#[derive(Debug, Clone, Copy)]
struct NonceRecord {
    ttl: Duration,
}

/// Custom `Moka` expiry policy giving every nonce the full TTL from its actual
/// insertion time.
#[derive(Debug, Clone, Copy)]
struct NonceExpiry;

impl Expiry<(Uuid, [u8; 16]), NonceRecord> for NonceExpiry {
    fn expire_after_create(
        &self,
        _key: &(Uuid, [u8; 16]),
        value: &NonceRecord,
        _created_at: Instant,
    ) -> Option<Duration> {
        Some(value.ttl)
    }
}

#[derive(Debug, Clone, Copy)]
struct RateLimitBucket {
    window_started: Instant,
    window: Duration,
    count: u64,
}

#[derive(Debug, Clone)]
struct CachedSession {
    snapshot: OnlineSessionSnapshot,
    expires_at: Instant,
    generation: u64,
}

/// In-memory [`StateStore`] with no external dependencies.
///
/// * Nonces are deduplicated with `Moka`'s per-key serialized
///   `and_compute_with` entry computation (never a non-atomic get-then-insert).
///   The nonce cache is intentionally **not** capacity-evicted: a live nonce
///   must never be silently dropped before its TTL expires.
/// * Rate limits use `DashMap` shard-locked entry guards with fixed windows;
///   expired buckets are swept periodically so memory is reclaimed.
/// * Online sessions are indexed by `(app_id, session_id)` with lazy expiry and
///   generation-guarded removal (a concurrent refresh is never deleted).
/// * Real-time commands are broadcast per `app_id` over `tokio::broadcast`
///   using weak sender handles so abandoned channels are reclaimed.
#[derive(Debug, Clone)]
pub struct InMemoryStateStore {
    nonces: Cache<(Uuid, [u8; 16]), NonceRecord>,
    rate_limits: DashMap<String, RateLimitBucket>,
    sessions: DashMap<(Uuid, Uuid), CachedSession>,
    channels: DashMap<Uuid, broadcast::Sender<SessionPushEvent>>,
    rate_limit_ops: Arc<AtomicU64>,
    session_generation: Arc<AtomicU64>,
}

impl Default for InMemoryStateStore {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryStateStore {
    /// Creates an empty in-memory state store.
    #[must_use]
    pub fn new() -> Self {
        let nonces = Cache::builder().expire_after(NonceExpiry).build();
        Self {
            nonces,
            rate_limits: DashMap::new(),
            sessions: DashMap::new(),
            channels: DashMap::new(),
            rate_limit_ops: Arc::new(AtomicU64::new(0)),
            session_generation: Arc::new(AtomicU64::new(0)),
        }
    }

    fn next_session_generation(&self) -> u64 {
        self.session_generation.fetch_add(1, Ordering::Relaxed)
    }

    fn subscribe_channel(&self, app_id: Uuid) -> broadcast::Receiver<SessionPushEvent> {
        // Drop channels whose last receiver has already gone away.
        self.channels
            .retain(|_, sender| sender.receiver_count() > 0);
        match self.channels.entry(app_id) {
            Entry::Occupied(occupied) => occupied.get().subscribe(),
            Entry::Vacant(vacant) => {
                let (sender, receiver) = broadcast::channel(BROADCAST_CAPACITY);
                vacant.insert(sender);
                receiver
            }
        }
    }
}

fn duration_to_ms_ceil(duration: Duration) -> u64 {
    let nanos = duration.as_nanos().saturating_add(999_999);
    u64::try_from(nanos / 1_000_000).unwrap_or(u64::MAX)
}

fn validate_rate_limit(max_requests: u64, window: Duration) -> DomainResult<()> {
    if max_requests == 0 {
        return Err(DomainError::InvalidInput(
            "rate limit max_requests must be greater than zero".to_owned(),
        ));
    }
    if window.is_zero() {
        return Err(DomainError::InvalidInput(
            "rate limit window must be greater than zero".to_owned(),
        ));
    }
    Ok(())
}

fn deadline_after(ttl: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(ttl)
        .or_else(|| now.checked_add(Duration::from_secs(86_400)))
        .unwrap_or(now)
}

#[async_trait]
impl StateStore for InMemoryStateStore {
    async fn check_and_record_nonce(
        &self,
        app_id: Uuid,
        nonce: &[u8; 16],
        ttl: Duration,
    ) -> DomainResult<bool> {
        if ttl.is_zero() {
            return Err(DomainError::InvalidInput(
                "nonce ttl must be greater than zero".to_owned(),
            ));
        }
        let key = (app_id, *nonce);
        let record = NonceRecord { ttl };
        // `and_compute_with` serializes all calls for the same key with a
        // key-level lock. Only the caller that observes a vacant slot returns
        // `Op::Put`; every concurrent or later caller observes the entry and
        // returns `Op::Nop` (which also does not refresh the original TTL).
        // Expiry is computed by Moka from the real insertion time using the
        // full `ttl` stored in `NonceRecord`.
        let computed = self
            .nonces
            .entry(key)
            .and_compute_with(|existing| async move {
                if existing.is_some() {
                    Op::Nop
                } else {
                    Op::Put(record)
                }
            })
            .await;
        Ok(matches!(computed, CompResult::Inserted(_)))
    }

    async fn check_rate_limit(
        &self,
        bucket_key: &str,
        max_requests: u64,
        window: Duration,
    ) -> DomainResult<RateLimitDecision> {
        validate_rate_limit(max_requests, window)?;
        let now = Instant::now();
        let tick = self.rate_limit_ops.fetch_add(1, Ordering::Relaxed);
        if tick.is_multiple_of(RATE_LIMIT_SWEEP_INTERVAL) {
            // Called before taking any entry guard so `retain` cannot contend
            // with a guard held by this task on the same shard.
            self.rate_limits.retain(|_, bucket| {
                now.saturating_duration_since(bucket.window_started) < bucket.window
            });
        }

        let mut entry = self
            .rate_limits
            .entry(bucket_key.to_owned())
            .or_insert_with(|| RateLimitBucket {
                window_started: now,
                window,
                count: 0,
            });

        let elapsed = now.saturating_duration_since(entry.window_started);
        let reset_after_ms = if elapsed >= entry.window || entry.window != window {
            entry.window_started = now;
            entry.window = window;
            entry.count = 0;
            duration_to_ms_ceil(window)
        } else {
            duration_to_ms_ceil(entry.window.saturating_sub(elapsed))
        };

        if entry.count >= max_requests {
            return Ok(RateLimitDecision::deny(reset_after_ms));
        }

        entry.count = entry.count.saturating_add(1);
        let remaining = max_requests.saturating_sub(entry.count);
        Ok(RateLimitDecision::allow(remaining, reset_after_ms))
    }

    async fn peek_rate_limit(
        &self,
        bucket_key: &str,
        max_requests: u64,
        window: Duration,
    ) -> DomainResult<RateLimitDecision> {
        validate_rate_limit(max_requests, window)?;
        let now = Instant::now();
        let window_ms = duration_to_ms_ceil(window);
        let Some(entry) = self.rate_limits.get(bucket_key) else {
            return Ok(RateLimitDecision::allow(max_requests, window_ms));
        };
        let elapsed = now.saturating_duration_since(entry.window_started);
        if elapsed >= entry.window || entry.window != window {
            return Ok(RateLimitDecision::allow(max_requests, window_ms));
        }
        let reset_after_ms = duration_to_ms_ceil(entry.window.saturating_sub(elapsed));
        let remaining = max_requests.saturating_sub(entry.count);
        if entry.count < max_requests {
            Ok(RateLimitDecision::allow(remaining, reset_after_ms))
        } else {
            Ok(RateLimitDecision::deny(reset_after_ms))
        }
    }

    async fn reset_rate_limit(&self, bucket_key: &str) -> DomainResult<()> {
        self.rate_limits.remove(bucket_key);
        Ok(())
    }

    async fn release_rate_limit(&self, bucket_key: &str) -> DomainResult<()> {
        let now = Instant::now();
        if let Entry::Occupied(mut occupied) = self.rate_limits.entry(bucket_key.to_owned()) {
            let bucket = occupied.get();
            let expired = now.saturating_duration_since(bucket.window_started) >= bucket.window;
            if expired || bucket.count <= 1 {
                occupied.remove();
            } else {
                let next_count = occupied.get().count.saturating_sub(1);
                occupied.get_mut().count = next_count;
            }
        }
        Ok(())
    }

    async fn upsert_online_session(
        &self,
        session: OnlineSessionSnapshot,
        ttl: Duration,
    ) -> DomainResult<()> {
        let key = (session.app_id, session.session_id);
        let generation = self.next_session_generation();
        self.sessions.insert(
            key,
            CachedSession {
                snapshot: session,
                expires_at: deadline_after(ttl),
                generation,
            },
        );
        Ok(())
    }

    async fn get_online_session(
        &self,
        app_id: Uuid,
        session_id: Uuid,
    ) -> DomainResult<Option<OnlineSessionSnapshot>> {
        let key = (app_id, session_id);
        let now = Instant::now();
        let Some(entry) = self.sessions.get(&key) else {
            return Ok(None);
        };
        if now < entry.expires_at {
            return Ok(Some(entry.snapshot.clone()));
        }
        let stale_generation = entry.generation;
        drop(entry);
        // Remove only the exact expired generation; a concurrent upsert that
        // refreshed this session carries a newer generation and is preserved.
        let _ = self
            .sessions
            .remove_if(&key, |_, cached| cached.generation == stale_generation);
        Ok(None)
    }

    async fn remove_online_session(&self, app_id: Uuid, session_id: Uuid) -> DomainResult<()> {
        self.sessions.remove(&(app_id, session_id));
        Ok(())
    }

    async fn list_online_sessions(&self, app_id: Uuid) -> DomainResult<Vec<OnlineSessionSnapshot>> {
        let now = Instant::now();
        let mut live = Vec::new();
        let mut expired = Vec::new();
        for entry in &self.sessions {
            let (key, cached) = entry.pair();
            if key.0 != app_id {
                continue;
            }
            if now >= cached.expires_at {
                expired.push((*key, cached.generation));
            } else {
                live.push(cached.snapshot.clone());
            }
        }
        for (key, generation) in expired {
            let _ = self
                .sessions
                .remove_if(&key, |_, cached| cached.generation == generation);
        }
        live.sort_by_key(|snapshot| snapshot.session_id);
        Ok(live)
    }

    async fn publish_session_command(&self, event: SessionPushEvent) -> DomainResult<()> {
        // Never allocate a channel just to publish to nobody. A channel whose
        // receivers have all disconnected is removed while the shard lock is
        // held, so a concurrent subscribe can never lose its fresh channel.
        match self.channels.entry(event.app_id) {
            Entry::Occupied(occupied) => {
                if occupied.get().receiver_count() > 0 {
                    let _ = occupied.get().send(event);
                } else {
                    occupied.remove();
                }
            }
            Entry::Vacant(_) => {}
        }
        Ok(())
    }

    fn subscribe_session_commands(&self, app_id: Uuid) -> broadcast::Receiver<SessionPushEvent> {
        self.subscribe_channel(app_id)
    }
}

#[cfg(test)]
mod tests {
    use super::{InMemoryStateStore, RATE_LIMIT_SWEEP_INTERVAL};
    use lizen_domain::{SessionPushEvent, StateStore};
    use std::time::Duration;
    use uuid::Uuid;

    #[tokio::test]
    async fn nonce_zero_ttl_is_rejected_and_publish_does_not_allocate_channels() {
        let store = InMemoryStateStore::new();
        let app_id = Uuid::now_v7();
        assert!(store
            .check_and_record_nonce(app_id, &[7_u8; 16], Duration::ZERO)
            .await
            .is_err());
        store
            .publish_session_command(SessionPushEvent::announcement(app_id, "nobody", 1))
            .await
            .expect("publish without subscribers");
        assert!(store.channels.is_empty());
    }

    #[tokio::test]
    async fn expired_rate_limit_buckets_are_swept() {
        let store = InMemoryStateStore::new();
        for index in 0..RATE_LIMIT_SWEEP_INTERVAL {
            let _ = store
                .check_rate_limit(&format!("bucket-{index}"), 1, Duration::from_millis(5))
                .await
                .expect("rate limit call");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        // This call lands exactly on the next sweep tick: stale buckets are
        // dropped before the trigger bucket is inserted.
        let _ = store
            .check_rate_limit("trigger", 1, Duration::from_millis(5))
            .await
            .expect("trigger call");
        assert_eq!(store.rate_limits.len(), 1);
    }
}
