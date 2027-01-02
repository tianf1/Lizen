//! Rule-driven risk engine: Haversine math, bounded in-memory sliding-window
//! trackers, and safe enforcement of `rapid_unbind`, `geo_impossible_travel`,
//! `shared_account`, and `brute_force` rules.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{json, Value};
use uuid::Uuid;

use crate::enums::{AuditActorType, BlacklistTargetType, SubjectStatus};
use crate::error::{DomainError, DomainResult};
use crate::models::{AuditLog, NewBlacklistEntry};
use crate::ports::{LicensingRepo, RiskRepo, SecurityRepo, SessionRepo, StateStore};
use crate::risk::{
    truncate_utf8_bytes, GeoIpPort, NewRiskEvent, NoopGeoIp, RiskAction, RiskRule, RiskRuleType,
    RiskThreshold,
};
use crate::state::SessionPushEvent;

/// Mean Earth radius in kilometers used by the Haversine formula.
pub const EARTH_RADIUS_KM: f64 = 6_371.008_8;

/// Maximum number of keys retained by each in-memory tracker.
pub const MAX_TRACKED_KEYS: usize = 50_000;

/// Maximum number of events retained per tracker key.
pub const MAX_EVENTS_PER_KEY: usize = 1_024;

/// Largest supported rule window (7 days) used when reclaiming stale keys.
const MAX_WINDOW_MS: i64 = 604_800_000;

/// Great-circle distance between two WGS84 coordinates in kilometers.
#[must_use]
pub fn haversine_km(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let phi1 = lat1.to_radians();
    let phi2 = lat2.to_radians();
    let delta_phi = (lat2 - lat1).to_radians();
    let delta_lambda = (lon2 - lon1).to_radians();
    let sin_delta_phi = (delta_phi / 2.0).sin();
    let sin_delta_lambda = (delta_lambda / 2.0).sin();
    let a = (sin_delta_phi * sin_delta_phi
        + phi1.cos() * phi2.cos() * sin_delta_lambda * sin_delta_lambda)
        .clamp(0.0, 1.0);
    let c = 2.0 * a.sqrt().atan2((1.0 - a).sqrt());
    EARTH_RADIUS_KM * c
}

fn lock_or_recover<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Half-open sliding window: `now - window < timestamp <= now`.
fn in_window(timestamp_ms: i64, now_ms: i64, window_ms: i64) -> bool {
    timestamp_ms <= now_ms && now_ms.saturating_sub(timestamp_ms) < window_ms
}

fn window_secs_to_ms(window_sec: u64) -> i64 {
    i64::try_from(window_sec.saturating_mul(1_000)).unwrap_or(i64::MAX)
}

fn ttl_expiry(now_ms: i64, ttl_sec: u64) -> i64 {
    now_ms.saturating_add(window_secs_to_ms(ttl_sec))
}

fn non_empty_ip(client_ip: &str) -> Option<&str> {
    let trimmed = client_ip.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// Bounded timestamp queue per key.
#[derive(Debug)]
struct WindowTracker<K> {
    max_keys: usize,
    max_events_per_key: usize,
    inner: Mutex<HashMap<K, VecDeque<i64>>>,
}

impl<K: Eq + Hash + Clone> WindowTracker<K> {
    fn new(max_keys: usize, max_events_per_key: usize) -> Self {
        Self {
            max_keys,
            max_events_per_key: max_events_per_key.max(1),
            inner: Mutex::new(HashMap::new()),
        }
    }

    fn record(&self, key: K, now_ms: i64) {
        let mut map = lock_or_recover(&self.inner);
        if !map.contains_key(&key) {
            self.ensure_capacity(&mut map, now_ms);
        }
        let queue = map.entry(key).or_default();
        queue.push_back(now_ms);
        while queue.len() > self.max_events_per_key {
            queue.pop_front();
        }
    }

    fn count(&self, key: &K, now_ms: i64, window_ms: i64) -> usize {
        let map = lock_or_recover(&self.inner);
        map.get(key).map_or(0, |queue| {
            queue
                .iter()
                .filter(|timestamp| in_window(**timestamp, now_ms, window_ms))
                .count()
        })
    }

    fn ensure_capacity(&self, map: &mut HashMap<K, VecDeque<i64>>, now_ms: i64) {
        if self.max_keys == 0 || map.len() < self.max_keys {
            return;
        }
        let cutoff = now_ms.saturating_sub(MAX_WINDOW_MS);
        map.retain(|_, queue| queue.back().is_some_and(|latest| *latest > cutoff));
        while map.len() >= self.max_keys {
            let oldest_key = map
                .iter()
                .min_by_key(|(_, queue)| queue.back().copied().unwrap_or(i64::MIN))
                .map(|(key, _)| key.clone());
            match oldest_key {
                Some(key) => {
                    map.remove(&key);
                }
                None => break,
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        lock_or_recover(&self.inner).len()
    }
}

#[derive(Debug, Clone)]
struct ActivityEvent {
    at_ms: i64,
    client_ip: Option<String>,
    device_id: Option<String>,
}

/// Bounded distinct-IP / distinct-device activity tracker per `(app, subject)`.
#[derive(Debug)]
struct ActivityTracker {
    max_keys: usize,
    max_events_per_key: usize,
    inner: Mutex<HashMap<(Uuid, Uuid), VecDeque<ActivityEvent>>>,
}

impl ActivityTracker {
    fn new(max_keys: usize, max_events_per_key: usize) -> Self {
        Self {
            max_keys,
            max_events_per_key: max_events_per_key.max(1),
            inner: Mutex::new(HashMap::new()),
        }
    }

    fn record(
        &self,
        key: (Uuid, Uuid),
        now_ms: i64,
        client_ip: Option<&str>,
        device_id: Option<&str>,
    ) {
        let client_ip = client_ip.map(str::to_owned);
        let device_id = device_id.map(str::to_owned);
        if client_ip.is_none() && device_id.is_none() {
            return;
        }
        let mut map = lock_or_recover(&self.inner);
        if !map.contains_key(&key) {
            self.ensure_capacity(&mut map, now_ms);
        }
        let queue = map.entry(key).or_default();
        queue.push_back(ActivityEvent {
            at_ms: now_ms,
            client_ip,
            device_id,
        });
        while queue.len() > self.max_events_per_key {
            queue.pop_front();
        }
    }

    fn distinct_counts(&self, key: &(Uuid, Uuid), now_ms: i64, window_ms: i64) -> (usize, usize) {
        let map = lock_or_recover(&self.inner);
        let Some(queue) = map.get(key) else {
            return (0, 0);
        };
        let mut ips: HashSet<&str> = HashSet::new();
        let mut devices: HashSet<&str> = HashSet::new();
        for event in queue
            .iter()
            .filter(|event| in_window(event.at_ms, now_ms, window_ms))
        {
            if let Some(ip) = event.client_ip.as_deref() {
                ips.insert(ip);
            }
            if let Some(device) = event.device_id.as_deref() {
                devices.insert(device);
            }
        }
        (ips.len(), devices.len())
    }

    fn ensure_capacity(
        &self,
        map: &mut HashMap<(Uuid, Uuid), VecDeque<ActivityEvent>>,
        now_ms: i64,
    ) {
        if self.max_keys == 0 || map.len() < self.max_keys {
            return;
        }
        let cutoff = now_ms.saturating_sub(MAX_WINDOW_MS);
        map.retain(|_, queue| queue.back().is_some_and(|latest| latest.at_ms > cutoff));
        while map.len() >= self.max_keys {
            let oldest_key = map
                .iter()
                .min_by_key(|(_, queue)| queue.back().map_or(i64::MIN, |latest| latest.at_ms))
                .map(|(key, _)| *key);
            match oldest_key {
                Some(key) => {
                    map.remove(&key);
                }
                None => break,
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        lock_or_recover(&self.inner).len()
    }
}

#[derive(Debug, Clone, Copy)]
struct GeoObservation {
    latitude: f64,
    longitude: f64,
    observed_at_ms: i64,
}

/// Bounded latest valid coordinate snapshot per `(app, subject)`.
#[derive(Debug)]
struct GeoTracker {
    max_keys: usize,
    inner: Mutex<HashMap<(Uuid, Uuid), GeoObservation>>,
}

impl GeoTracker {
    fn new(max_keys: usize) -> Self {
        Self {
            max_keys,
            inner: Mutex::new(HashMap::new()),
        }
    }

    fn last_and_update(
        &self,
        key: (Uuid, Uuid),
        current: GeoObservation,
    ) -> Option<GeoObservation> {
        let mut map = lock_or_recover(&self.inner);
        let previous = map.get(&key).copied();
        if previous.is_none() {
            if self.max_keys == 0 {
                return None;
            }
            if map.len() >= self.max_keys {
                let cutoff = current.observed_at_ms.saturating_sub(MAX_WINDOW_MS);
                map.retain(|_, observation| observation.observed_at_ms > cutoff);
                while map.len() >= self.max_keys {
                    let oldest_key = map
                        .iter()
                        .min_by_key(|(_, observation)| observation.observed_at_ms)
                        .map(|(key, _)| *key);
                    match oldest_key {
                        Some(oldest) => {
                            map.remove(&oldest);
                        }
                        None => break,
                    }
                }
            }
        }
        map.insert(key, current);
        previous
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        lock_or_recover(&self.inner).len()
    }
}

struct RuleHit {
    rule: RiskRule,
    summary: String,
    evidence: Value,
}

fn strongest_hit(hits: &[RuleHit]) -> Option<&RuleHit> {
    let mut strongest: Option<&RuleHit> = None;
    for hit in hits {
        if strongest.is_none_or(|current| hit.rule.action > current.rule.action) {
            strongest = Some(hit);
        }
    }
    strongest
}

/// Shared rule risk engine injected into both `LicensingService` and
/// `SessionService`.
pub struct RiskService {
    risk: Arc<dyn RiskRepo>,
    licensing: Arc<dyn LicensingRepo>,
    sessions: Arc<dyn SessionRepo>,
    security: Arc<dyn SecurityRepo>,
    state: Arc<dyn StateStore>,
    geoip: Arc<dyn GeoIpPort>,
    rebind_tracker: WindowTracker<(Uuid, Uuid)>,
    brute_tracker: WindowTracker<(Uuid, String)>,
    activity_tracker: ActivityTracker,
    geo_tracker: GeoTracker,
}

impl fmt::Debug for RiskService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RiskService")
            .field("geoip_loaded", &self.geoip.is_loaded())
            .finish_non_exhaustive()
    }
}

impl RiskService {
    /// Creates a risk engine with bounded tracker limits and a `NoopGeoIp`.
    #[must_use]
    pub fn new(
        risk: Arc<dyn RiskRepo>,
        licensing: Arc<dyn LicensingRepo>,
        sessions: Arc<dyn SessionRepo>,
        security: Arc<dyn SecurityRepo>,
        state: Arc<dyn StateStore>,
    ) -> Self {
        Self {
            risk,
            licensing,
            sessions,
            security,
            state,
            geoip: Arc::new(NoopGeoIp),
            rebind_tracker: WindowTracker::new(MAX_TRACKED_KEYS, MAX_EVENTS_PER_KEY),
            brute_tracker: WindowTracker::new(MAX_TRACKED_KEYS, MAX_EVENTS_PER_KEY),
            activity_tracker: ActivityTracker::new(MAX_TRACKED_KEYS, MAX_EVENTS_PER_KEY),
            geo_tracker: GeoTracker::new(MAX_TRACKED_KEYS),
        }
    }

    /// Injects the offline `GeoIP` resolver used by geo rules and event labels.
    #[must_use]
    pub fn with_geoip(mut self, geoip: Arc<dyn GeoIpPort>) -> Self {
        self.geoip = geoip;
        self
    }

    /// Records a successful rebind and evaluates `rapid_unbind` rules.
    #[allow(clippy::too_many_arguments)]
    pub async fn on_rebind(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
        subject_id: Uuid,
        client_ip: &str,
        now_ms: i64,
    ) -> DomainResult<()> {
        let key = (app_id, entitlement_id);
        self.rebind_tracker.record(key, now_ms);
        let rules = self
            .risk
            .list_enabled_risk_rules_by_type(workspace_id, app_id, RiskRuleType::RapidUnbind)
            .await?;
        if rules.is_empty() {
            return Ok(());
        }
        let ip = non_empty_ip(client_ip);
        let mut hits = Vec::new();
        for rule in rules {
            let RiskThreshold::RapidUnbind {
                window_sec,
                max_unbinds,
                ban_ttl_sec,
            } = &rule.threshold
            else {
                continue;
            };
            let count = self
                .rebind_tracker
                .count(&key, now_ms, window_secs_to_ms(*window_sec));
            let observed = u64::try_from(count).unwrap_or(u64::MAX);
            if observed > u64::from(*max_unbinds) {
                let summary = truncate_utf8_bytes(
                    &format!(
                        "rapid_unbind '{}': {observed} rebinds in {window_sec}s exceeds max {max_unbinds}",
                        rule.name
                    ),
                    256,
                );
                let evidence = json!({
                    "rule_id": rule.id,
                    "rule_type": RiskRuleType::RapidUnbind.as_str(),
                    "window_sec": window_sec,
                    "max_unbinds": max_unbinds,
                    "ban_ttl_sec": ban_ttl_sec,
                    "observed_unbinds": observed,
                    "entitlement_id": entitlement_id,
                    "subject_id": subject_id,
                    "client_ip": ip,
                });
                hits.push(RuleHit {
                    rule,
                    summary,
                    evidence,
                });
            }
        }
        if hits.is_empty() {
            return Ok(());
        }
        self.record_and_enforce_subject(
            workspace_id,
            app_id,
            subject_id,
            Some(entitlement_id),
            client_ip,
            now_ms,
            &hits,
        )
        .await
    }

    /// Evaluates `geo_impossible_travel` and `shared_account` rules after an
    /// authenticated activity (session issuance or successful heartbeat
    /// rotation).
    #[allow(clippy::too_many_arguments)]
    pub async fn on_authenticated_activity(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
        entitlement_id: Uuid,
        device_id: Option<&str>,
        client_ip: &str,
        now_ms: i64,
    ) -> DomainResult<()> {
        let ip = non_empty_ip(client_ip);
        let device = device_id.map(str::trim).filter(|value| !value.is_empty());
        self.activity_tracker
            .record((app_id, subject_id), now_ms, ip, device);
        self.evaluate_geo_travel(workspace_id, app_id, subject_id, entitlement_id, ip, now_ms)
            .await?;
        self.evaluate_shared_account(
            workspace_id,
            app_id,
            subject_id,
            entitlement_id,
            ip,
            device,
            now_ms,
        )
        .await?;
        Ok(())
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cast_precision_loss
    )]
    async fn evaluate_geo_travel(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
        entitlement_id: Uuid,
        client_ip: Option<&str>,
        now_ms: i64,
    ) -> DomainResult<()> {
        let Some(ip) = client_ip else {
            return Ok(());
        };
        let Some((latitude, longitude)) = self
            .geoip
            .lookup_str(ip)
            .and_then(|location| location.coordinates())
        else {
            return Ok(());
        };
        let current = GeoObservation {
            latitude,
            longitude,
            observed_at_ms: now_ms,
        };
        let previous = self
            .geo_tracker
            .last_and_update((app_id, subject_id), current);
        let rules = self
            .risk
            .list_enabled_risk_rules_by_type(
                workspace_id,
                app_id,
                RiskRuleType::GeoImpossibleTravel,
            )
            .await?;
        if rules.is_empty() {
            return Ok(());
        }
        let Some(previous) = previous else {
            return Ok(());
        };
        let dt_ms = now_ms.saturating_sub(previous.observed_at_ms);
        if dt_ms < 0 {
            return Ok(());
        }
        let distance_km = haversine_km(
            previous.latitude,
            previous.longitude,
            current.latitude,
            current.longitude,
        );
        let effective_secs = (dt_ms as f64 / 1_000.0).max(1.0);
        let speed_kmh = distance_km / effective_secs * 3_600.0;
        if !distance_km.is_finite() || !speed_kmh.is_finite() {
            return Ok(());
        }
        let mut hits = Vec::new();
        for rule in rules {
            let RiskThreshold::GeoImpossibleTravel {
                window_sec,
                max_speed_kmh,
                min_distance_km,
                ban_ttl_sec,
            } = &rule.threshold
            else {
                continue;
            };
            let window_ms = window_secs_to_ms(*window_sec);
            if dt_ms > window_ms {
                continue;
            }
            if distance_km < *min_distance_km || speed_kmh <= *max_speed_kmh {
                continue;
            }
            let summary = truncate_utf8_bytes(
                &format!(
                    "geo_impossible_travel '{}': {distance_km:.1} km in {dt_ms} ms at {speed_kmh:.1} km/h exceeds {max_speed_kmh:.1} km/h",
                    rule.name
                ),
                256,
            );
            let evidence = json!({
                "rule_id": rule.id,
                "rule_type": RiskRuleType::GeoImpossibleTravel.as_str(),
                "window_sec": window_sec,
                "max_speed_kmh": max_speed_kmh,
                "min_distance_km": min_distance_km,
                "ban_ttl_sec": ban_ttl_sec,
                "distance_km": distance_km,
                "speed_kmh": speed_kmh,
                "dt_ms": dt_ms,
                "previous_latitude": previous.latitude,
                "previous_longitude": previous.longitude,
                "previous_observed_at_ms": previous.observed_at_ms,
                "current_latitude": current.latitude,
                "current_longitude": current.longitude,
                "observed_at_ms": now_ms,
                "subject_id": subject_id,
                "entitlement_id": entitlement_id,
                "client_ip": ip,
            });
            hits.push(RuleHit {
                rule,
                summary,
                evidence,
            });
        }
        if hits.is_empty() {
            return Ok(());
        }
        self.record_and_enforce_subject(
            workspace_id,
            app_id,
            subject_id,
            Some(entitlement_id),
            ip,
            now_ms,
            &hits,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn evaluate_shared_account(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
        entitlement_id: Uuid,
        client_ip: Option<&str>,
        device_id: Option<&str>,
        now_ms: i64,
    ) -> DomainResult<()> {
        let rules = self
            .risk
            .list_enabled_risk_rules_by_type(workspace_id, app_id, RiskRuleType::SharedAccount)
            .await?;
        if rules.is_empty() {
            return Ok(());
        }
        let key = (app_id, subject_id);
        let mut hits = Vec::new();
        for rule in rules {
            let RiskThreshold::SharedAccount {
                window_sec,
                max_distinct_ips,
                max_distinct_devices,
                ban_ttl_sec,
            } = &rule.threshold
            else {
                continue;
            };
            let (ips, devices) =
                self.activity_tracker
                    .distinct_counts(&key, now_ms, window_secs_to_ms(*window_sec));
            let ips = u64::try_from(ips).unwrap_or(u64::MAX);
            let devices = u64::try_from(devices).unwrap_or(u64::MAX);
            let triggered_ips = max_distinct_ips.is_some_and(|max| ips > u64::from(max));
            let triggered_devices =
                max_distinct_devices.is_some_and(|max| devices > u64::from(max));
            if !triggered_ips && !triggered_devices {
                continue;
            }
            let summary = truncate_utf8_bytes(
                &format!(
                    "shared_account '{}': {ips} distinct IPs / {devices} distinct devices in {window_sec}s",
                    rule.name
                ),
                256,
            );
            let evidence = json!({
                "rule_id": rule.id,
                "rule_type": RiskRuleType::SharedAccount.as_str(),
                "window_sec": window_sec,
                "max_distinct_ips": max_distinct_ips,
                "max_distinct_devices": max_distinct_devices,
                "ban_ttl_sec": ban_ttl_sec,
                "distinct_ips": ips,
                "distinct_devices": devices,
                "subject_id": subject_id,
                "entitlement_id": entitlement_id,
                "client_ip": client_ip,
                "device_id": device_id,
            });
            hits.push(RuleHit {
                rule,
                summary,
                evidence,
            });
        }
        if hits.is_empty() {
            return Ok(());
        }
        self.record_and_enforce_subject(
            workspace_id,
            app_id,
            subject_id,
            Some(entitlement_id),
            client_ip.unwrap_or_default(),
            now_ms,
            &hits,
        )
        .await
    }

    /// Records one failed credential attempt for `(app_id, client_ip)` and
    /// evaluates `brute_force` rules. When a `Freeze`/`Ban` rule fires only the
    /// attacking IP is blacklisted — the targeted subject is never frozen or
    /// banned.
    #[allow(clippy::too_many_lines)]
    pub async fn on_auth_failure(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        client_ip: &str,
        reason: &str,
        now_ms: i64,
    ) -> DomainResult<()> {
        let ip = client_ip.trim();
        let key = (app_id, ip.to_owned());
        self.brute_tracker.record(key.clone(), now_ms);
        let rules = self
            .risk
            .list_enabled_risk_rules_by_type(workspace_id, app_id, RiskRuleType::BruteForce)
            .await?;
        if rules.is_empty() {
            return Ok(());
        }
        let mut hits = Vec::new();
        for rule in rules {
            let RiskThreshold::BruteForce {
                window_sec,
                max_failures,
                ban_ttl_sec,
            } = &rule.threshold
            else {
                continue;
            };
            let count = self
                .brute_tracker
                .count(&key, now_ms, window_secs_to_ms(*window_sec));
            let observed = u64::try_from(count).unwrap_or(u64::MAX);
            if observed > u64::from(*max_failures) {
                let summary = truncate_utf8_bytes(
                    &format!(
                        "brute_force '{}': {observed} auth failures in {window_sec}s exceeds max {max_failures}",
                        rule.name
                    ),
                    256,
                );
                let evidence = json!({
                    "rule_id": rule.id,
                    "rule_type": RiskRuleType::BruteForce.as_str(),
                    "window_sec": window_sec,
                    "max_failures": max_failures,
                    "ban_ttl_sec": ban_ttl_sec,
                    "observed_failures": observed,
                    "failure_reason": reason,
                    "client_ip": non_empty_ip(ip),
                });
                hits.push(RuleHit {
                    rule,
                    summary,
                    evidence,
                });
            }
        }
        if hits.is_empty() {
            return Ok(());
        }
        let region = if ip.is_empty() {
            None
        } else {
            self.geoip
                .lookup_str(ip)
                .and_then(|location| location.region_label())
        };
        self.record_hit_events(
            workspace_id,
            app_id,
            None,
            None,
            ip,
            region.as_deref(),
            now_ms,
            &hits,
        )
        .await?;
        let Some(strongest) = strongest_hit(&hits) else {
            return Ok(());
        };
        let action = strongest.rule.action;
        match action {
            RiskAction::Alert => Ok(()),
            RiskAction::Freeze => {
                if !ip.is_empty() {
                    let ttl_sec = strongest
                        .rule
                        .threshold
                        .ban_ttl_sec()
                        .unwrap_or_else(|| strongest.rule.threshold.window_sec());
                    let expires_at_ms = Some(ttl_expiry(now_ms, ttl_sec));
                    self.ensure_ip_blacklisted(
                        workspace_id,
                        app_id,
                        ip,
                        strongest.rule.rule_type,
                        expires_at_ms,
                        now_ms,
                    )
                    .await?;
                }
                Err(DomainError::RiskBlocked {
                    rule_type: strongest.rule.rule_type,
                    action,
                })
            }
            RiskAction::Ban => {
                if !ip.is_empty() {
                    let expires_at_ms = strongest
                        .rule
                        .threshold
                        .ban_ttl_sec()
                        .map(|ttl| ttl_expiry(now_ms, ttl));
                    self.ensure_ip_blacklisted(
                        workspace_id,
                        app_id,
                        ip,
                        strongest.rule.rule_type,
                        expires_at_ms,
                        now_ms,
                    )
                    .await?;
                }
                Err(DomainError::RiskBlocked {
                    rule_type: strongest.rule.rule_type,
                    action,
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_and_enforce_subject(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
        entitlement_id: Option<Uuid>,
        client_ip: &str,
        now_ms: i64,
        hits: &[RuleHit],
    ) -> DomainResult<()> {
        let ip = client_ip.trim();
        let region = non_empty_ip(ip).and_then(|address| {
            self.geoip
                .lookup_str(address)
                .and_then(|location| location.region_label())
        });
        self.record_hit_events(
            workspace_id,
            app_id,
            Some(subject_id),
            entitlement_id,
            ip,
            region.as_deref(),
            now_ms,
            hits,
        )
        .await?;
        let Some(strongest) = strongest_hit(hits) else {
            return Ok(());
        };
        let action = strongest.rule.action;
        if action == RiskAction::Alert {
            return Ok(());
        }
        let reason = truncate_utf8_bytes(
            &format!(
                "risk:{}:{}",
                strongest.rule.rule_type.as_str(),
                strongest.rule.id
            ),
            512,
        );
        let new_status = match action {
            RiskAction::Freeze => SubjectStatus::Frozen,
            RiskAction::Ban => SubjectStatus::Banned,
            RiskAction::Alert => return Ok(()),
        };
        self.licensing
            .update_subject_status(
                workspace_id,
                app_id,
                subject_id,
                new_status,
                Some(reason.as_str()),
            )
            .await?;
        self.kick_subject_sessions(workspace_id, app_id, subject_id, now_ms)
            .await?;
        if action == RiskAction::Ban {
            if let Some(ip) = non_empty_ip(ip) {
                let expires_at_ms = strongest
                    .rule
                    .threshold
                    .ban_ttl_sec()
                    .map(|ttl| ttl_expiry(now_ms, ttl));
                self.ensure_ip_blacklisted(
                    workspace_id,
                    app_id,
                    ip,
                    strongest.rule.rule_type,
                    expires_at_ms,
                    now_ms,
                )
                .await?;
            }
        }
        Err(DomainError::RiskBlocked {
            rule_type: strongest.rule.rule_type,
            action,
        })
    }

    async fn kick_subject_sessions(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
        now_ms: i64,
    ) -> DomainResult<()> {
        let entitlements = self
            .licensing
            .list_entitlements_by_subject(workspace_id, app_id, subject_id)
            .await?;
        for entitlement in entitlements {
            let kicked = self
                .sessions
                .kick_sessions_by_entitlement(workspace_id, app_id, entitlement.id)
                .await?;
            for session_id in kicked {
                self.state.remove_online_session(app_id, session_id).await?;
                self.state
                    .publish_session_command(SessionPushEvent::kick(app_id, session_id, now_ms))
                    .await?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_hit_events(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Option<Uuid>,
        entitlement_id: Option<Uuid>,
        client_ip: &str,
        region: Option<&str>,
        now_ms: i64,
        hits: &[RuleHit],
    ) -> DomainResult<()> {
        let ip = non_empty_ip(client_ip);
        for hit in hits {
            let event = NewRiskEvent {
                workspace_id,
                app_id,
                rule_id: Some(hit.rule.id),
                rule_type: hit.rule.rule_type,
                action_taken: hit.rule.action,
                subject_id,
                entitlement_id,
                client_ip: ip.map(str::to_owned),
                region: region.map(str::to_owned),
                summary: hit.summary.clone(),
                evidence_json: hit.evidence.to_string(),
                created_at_ms: now_ms,
            };
            let saved = self.risk.append_risk_event(&event).await?;
            let mut audit = AuditLog::new(
                workspace_id,
                Some(app_id),
                AuditActorType::System,
                Some("risk_engine".to_owned()),
                "risk.triggered",
            );
            audit.ip = ip.map(str::to_owned);
            audit.region = region.map(str::to_owned);
            audit.created_at_ms = now_ms;
            audit.detail_json = Some(
                json!({
                    "risk_event_id": saved.id,
                    "rule_id": hit.rule.id,
                    "rule_type": hit.rule.rule_type.as_str(),
                    "action_taken": hit.rule.action.as_str(),
                    "subject_id": subject_id,
                    "entitlement_id": entitlement_id,
                    "client_ip": ip,
                    "region": region,
                    "summary": hit.summary,
                    "evidence": hit.evidence,
                })
                .to_string(),
            );
            self.security.append_audit_log(&audit).await?;
        }
        Ok(())
    }

    async fn ensure_ip_blacklisted(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        client_ip: &str,
        rule_type: RiskRuleType,
        expires_at_ms: Option<i64>,
        now_ms: i64,
    ) -> DomainResult<()> {
        if self
            .security
            .find_blacklist_match(
                workspace_id,
                Some(app_id),
                BlacklistTargetType::Ip,
                client_ip,
                now_ms,
            )
            .await?
            .is_some()
        {
            return Ok(());
        }
        let mut entry = NewBlacklistEntry::new(
            workspace_id,
            Some(app_id),
            BlacklistTargetType::Ip,
            client_ip,
        );
        entry.reason = Some(format!("auto: risk rule {rule_type}"));
        entry.expires_at_ms = expires_at_ms;
        self.security.add_blacklist_entry(&entry).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::float_cmp)]

    use super::*;

    #[test]
    fn haversine_same_point_beijing_new_york_cross_antimeridian_and_antipode() {
        assert_eq!(haversine_km(39.9, 116.4, 39.9, 116.4), 0.0);

        let beijing_new_york = haversine_km(39.904_2, 116.407_4, 40.712_8, -74.006_0);
        assert!(
            (10_980.0..=11_020.0).contains(&beijing_new_york),
            "unexpected distance: {beijing_new_york}"
        );

        let across_antimeridian = haversine_km(0.0, 179.9, 0.0, -179.9);
        assert!(
            (22.0..=22.5).contains(&across_antimeridian),
            "unexpected antimeridian distance: {across_antimeridian}"
        );

        let antipodes = haversine_km(0.0, 0.0, 0.0, 180.0);
        assert!(
            (20_000.0..=20_030.0).contains(&antipodes),
            "unexpected antipode distance: {antipodes}"
        );
    }

    #[test]
    fn window_tracker_slides_out_events_precisely_by_now_ms() {
        let tracker = WindowTracker::<(Uuid, Uuid)>::new(8, 64);
        let key = (Uuid::now_v7(), Uuid::now_v7());
        tracker.record(key, 1_000);
        tracker.record(key, 2_000);
        tracker.record(key, 3_000);
        assert_eq!(tracker.count(&key, 3_000, 10_000), 3);
        // Half-open window: the event exactly 10s old has slid out.
        assert_eq!(tracker.count(&key, 11_000, 10_000), 2);
        assert_eq!(tracker.count(&key, 12_000, 10_000), 1);
        assert_eq!(tracker.count(&key, 13_000, 10_000), 0);
        // Clock rollback never counts future events.
        assert_eq!(tracker.count(&key, 500, 10_000), 0);
    }

    #[test]
    fn trackers_enforce_key_and_event_bounds_with_oldest_eviction() {
        let tracker = WindowTracker::<u64>::new(3, 4);
        for key in 0..10_u64 {
            tracker.record(key, i64::try_from(key).unwrap_or(0) * 100);
        }
        assert_eq!(tracker.len(), 3);
        // Only the three newest keys survive.
        assert_eq!(tracker.count(&0, 2_000, 60_000), 0);
        assert_eq!(tracker.count(&9, 2_000, 60_000), 1);
        assert_eq!(tracker.count(&8, 2_000, 60_000), 1);
        assert_eq!(tracker.count(&7, 2_000, 60_000), 1);

        // Per-key event queue is capped: oldest timestamps are dropped first.
        for step in 0..10_i64 {
            tracker.record(100, 10_000 + step);
        }
        // Only the newest four timestamps (10_006..=10_009) remain; older
        // retained-before timestamps were evicted and are never counted.
        assert_eq!(tracker.count(&100, 10_100, 60_000), 4);
        assert_eq!(tracker.count(&100, 10_007, 60_000), 2);
        assert_eq!(tracker.count(&100, 10_005, 60_000), 0);
    }

    #[test]
    fn activity_and_geo_trackers_are_bounded_and_windowed() {
        let activity = ActivityTracker::new(2, 8);
        let first = (Uuid::now_v7(), Uuid::now_v7());
        let second = (Uuid::now_v7(), Uuid::now_v7());
        let third = (Uuid::now_v7(), Uuid::now_v7());
        activity.record(first, 1_000, Some("1.1.1.1"), Some("d1"));
        activity.record(first, 2_000, Some("1.1.1.2"), Some("d2"));
        activity.record(first, 3_000, Some("1.1.1.2"), Some("d2"));
        let (ips, devices) = activity.distinct_counts(&first, 3_000, 60_000);
        assert_eq!((ips, devices), (2, 2));
        let (ips, devices) = activity.distinct_counts(&first, 70_000, 60_000);
        assert_eq!((ips, devices), (0, 0));
        activity.record(second, 4_000, Some("2.2.2.2"), None);
        activity.record(third, 5_000, Some("3.3.3.3"), None);
        assert_eq!(activity.len(), 2);
        let (ips, _) = activity.distinct_counts(&first, 5_000, 60_000);
        assert_eq!(ips, 0, "oldest key must be evicted");

        let geo = GeoTracker::new(2);
        let key = (Uuid::now_v7(), Uuid::now_v7());
        let observation = |latitude, observed_at_ms| GeoObservation {
            latitude,
            longitude: 0.0,
            observed_at_ms,
        };
        assert!(geo.last_and_update(key, observation(1.0, 100)).is_none());
        let previous = geo
            .last_and_update(key, observation(2.0, 200))
            .expect("previous observation");
        assert_eq!(previous.latitude, 1.0);
        assert!(geo
            .last_and_update((Uuid::now_v7(), Uuid::now_v7()), observation(3.0, 300))
            .is_none());
        assert!(geo
            .last_and_update((Uuid::now_v7(), Uuid::now_v7()), observation(4.0, 400))
            .is_none());
        assert_eq!(geo.len(), 2);
    }
}
