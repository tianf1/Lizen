//! Single-node in-memory `StateStore` backed by `Moka`, `DashMap`, and
//! `tokio::sync::broadcast`.

use std::time::{Duration, Instant};

use async_trait::async_trait;
use dashmap::DashMap;
use lizen_domain::{
    DomainResult, OnlineSessionSnapshot, RateLimitDecision, SessionPushEvent, StateStore,
};
use moka::future::Cache;
use moka::ops::compute::{CompResult, Op};
use moka::Expiry;
use tokio::sync::broadcast;
use uuid::Uuid;

/// Upper bound on cached anti-replay nonces held in memory at once.
const NONCE_CACHE_CAPACITY: u64 = 1_000_000;

/// Per-application broadcast channel capacity (events buffered per subscriber).
const BROADCAST_CAPACITY: usize = 256;

/// Expiry record stored for each nonce with its exact absolute deadline.
#[derive(Debug, Clone, Copy)]
struct NonceRecord {
    expires_at: Instant,
}

impl NonceRecord {
    fn after(ttl: Duration) -> Self {
        let now = Instant::now();
        // `Instant` addition only overflows for absurd TTLs; saturate instead
        // of panicking so untrusted durations can never crash the server.
        let expires_at = now
            .checked_add(ttl)
            .or_else(|| now.checked_add(Duration::from_secs(86_400)))
            .unwrap_or(now);
        Self { expires_at }
    }

    fn remaining_from(&self, reference: Instant) -> Duration {
        self.expires_at.saturating_duration_since(reference)
    }
}

/// Custom `Moka` expiry policy giving every nonce its own exact `TTL` derived
/// from the value inserted by `and_compute_with`.
#[derive(Debug, Clone, Copy)]
struct NonceExpiry;

impl Expiry<(Uuid, [u8; 16]), NonceRecord> for NonceExpiry {
    fn expire_after_create(
        &self,
        _key: &(Uuid, [u8; 16]),
        value: &NonceRecord,
        created_at: Instant,
    ) -> Option<Duration> {
        Some(value.remaining_from(created_at))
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
}

/// In-memory [`StateStore`] with no external dependencies.
///
/// * Nonces are deduplicated with `Moka`'s per-key serialized
///   `and_compute_with` entry computation (never a non-atomic get-then-insert).
/// * Rate limits use `DashMap` shard-locked entry guards with fixed windows.
/// * Online sessions are indexed by `(app_id, session_id)` with lazy expiry.
/// * Real-time commands are broadcast per `app_id` over `tokio::broadcast`.
#[derive(Debug, Clone)]
pub struct InMemoryStateStore {
    nonces: Cache<(Uuid, [u8; 16]), NonceRecord>,
    rate_limits: DashMap<String, RateLimitBucket>,
    sessions: DashMap<(Uuid, Uuid), CachedSession>,
    channels: DashMap<Uuid, broadcast::Sender<SessionPushEvent>>,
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
        let nonces = Cache::builder()
            .max_capacity(NONCE_CACHE_CAPACITY)
            .expire_after(NonceExpiry)
            .build();
        Self {
            nonces,
            rate_limits: DashMap::new(),
            sessions: DashMap::new(),
            channels: DashMap::new(),
        }
    }

    fn channel_sender(&self, app_id: Uuid) -> broadcast::Sender<SessionPushEvent> {
        self.channels
            .entry(app_id)
            .or_insert_with(|| broadcast::channel(BROADCAST_CAPACITY).0)
            .clone()
    }
}

fn duration_to_ms_ceil(duration: Duration) -> u64 {
    let nanos = duration.as_nanos().saturating_add(999_999);
    u64::try_from(nanos / 1_000_000).unwrap_or(u64::MAX)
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
        let key = (app_id, *nonce);
        let record = NonceRecord::after(ttl);
        // `and_compute_with` serializes all calls for the same key with a
        // key-level lock. Only the caller that observes a vacant slot returns
        // `Op::Put`; every concurrent or later caller observes the entry and
        // returns `Op::Nop` (which also does not refresh the original TTL).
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
        let now = Instant::now();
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

    async fn upsert_online_session(
        &self,
        session: OnlineSessionSnapshot,
        ttl: Duration,
    ) -> DomainResult<()> {
        let key = (session.app_id, session.session_id);
        self.sessions.insert(
            key,
            CachedSession {
                snapshot: session,
                expires_at: deadline_after(ttl),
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
        let Some(entry) = self.sessions.get(&key) else {
            return Ok(None);
        };
        if Instant::now() >= entry.expires_at {
            drop(entry);
            self.sessions.remove(&key);
            return Ok(None);
        }
        Ok(Some(entry.snapshot.clone()))
    }

    async fn remove_online_session(&self, app_id: Uuid, session_id: Uuid) -> DomainResult<()> {
        self.sessions.remove(&(app_id, session_id));
        Ok(())
    }

    async fn list_online_sessions(&self, app_id: Uuid) -> DomainResult<Vec<OnlineSessionSnapshot>> {
        let now = Instant::now();
        let mut live = Vec::new();
        let mut expired_keys = Vec::new();
        for entry in &self.sessions {
            let (key, cached) = entry.pair();
            if key.0 != app_id {
                continue;
            }
            if now >= cached.expires_at {
                expired_keys.push(*key);
            } else {
                live.push(cached.snapshot.clone());
            }
        }
        for key in expired_keys {
            self.sessions.remove(&key);
        }
        live.sort_by_key(|snapshot| snapshot.session_id);
        Ok(live)
    }

    async fn publish_session_command(&self, event: SessionPushEvent) -> DomainResult<()> {
        let sender = self.channel_sender(event.app_id);
        // No active subscribers is a valid state for a pub/sub channel.
        let _ = sender.send(event);
        Ok(())
    }

    fn subscribe_session_commands(&self, app_id: Uuid) -> broadcast::Receiver<SessionPushEvent> {
        self.channel_sender(app_id).subscribe()
    }
}
