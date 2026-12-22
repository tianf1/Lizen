//! Multi-factor structured hardware fingerprinting (HWID) with privacy-preserving
//! `HMAC-SHA256` factor digests and weighted strict/fuzzy matching.

use std::collections::BTreeMap;

use hmac::digest::common::Key as HmacKey;
use hmac::{Hmac, Mac as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::Sha256;
use uuid::Uuid;

use crate::keys::{ct_eq_str, encode_base64url};

/// Standard factor key: motherboard / SMBIOS UUID.
pub const FACTOR_BOARD_UUID: &str = "board_uuid";

/// Standard factor key: system boot disk physical serial number.
pub const FACTOR_DISK_SERIAL: &str = "disk_serial";

/// Standard factor key: OS machine unique identifier (`MachineGuid`, `/etc/machine-id`, etc.).
pub const FACTOR_OS_MACHINE_ID: &str = "os_machine_id";

/// Standard factor key: CPU model and instruction-set signature.
pub const FACTOR_CPU_SIG: &str = "cpu_sig";

/// Default weight for [`FACTOR_BOARD_UUID`].
pub const DEFAULT_WEIGHT_BOARD_UUID: u16 = 35;

/// Default weight for [`FACTOR_DISK_SERIAL`].
pub const DEFAULT_WEIGHT_DISK_SERIAL: u16 = 30;

/// Default weight for [`FACTOR_OS_MACHINE_ID`].
pub const DEFAULT_WEIGHT_OS_MACHINE_ID: u16 = 20;

/// Default weight for [`FACTOR_CPU_SIG`].
pub const DEFAULT_WEIGHT_CPU_SIG: u16 = 15;

/// Default weight assigned to unknown custom hardware factors.
pub const DEFAULT_WEIGHT_CUSTOM: u16 = 10;

/// Default minimum weighted match percentage for fuzzy matching (`70%`).
pub const DEFAULT_FUZZY_THRESHOLD_PCT: u8 = 70;

/// Domain separation prefix for HWID factor HMAC computation.
const HWID_HMAC_PREFIX: &[u8] = b"lizen-hwid-v1:";

/// Ordered map of `{ factor_name => base64url(HMAC-SHA256 digest) }`.
///
/// Uses [`BTreeMap`] so serialized JSON keys are deterministic across platforms
/// and offline leases.
pub type HwidFactors = BTreeMap<String, String>;

/// Hardware fingerprint matching policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HwidMatchMode {
    /// Every bound factor must be present and match 100%.
    Strict,
    /// Weighted hit ratio across all bound factors must be `>= threshold_pct`
    /// (`1..=100`, default `70`).
    Fuzzy {
        /// Minimum required weighted hit percentage (`1..=100`).
        threshold_pct: u8,
    },
}

impl HwidMatchMode {
    /// Returns the default fuzzy matching mode (`threshold_pct = 70`).
    pub const fn fuzzy_default() -> Self {
        Self::Fuzzy {
            threshold_pct: DEFAULT_FUZZY_THRESHOLD_PCT,
        }
    }

    /// Returns the minimum required percentage (`100` for [`Self::Strict`]).
    pub const fn required_pct(self) -> u8 {
        match self {
            Self::Strict => 100,
            Self::Fuzzy { threshold_pct } => threshold_pct,
        }
    }
}

impl Default for HwidMatchMode {
    fn default() -> Self {
        Self::fuzzy_default()
    }
}

/// Wire-compatible serde representation for [`HwidMatchMode`]:
/// - `"strict"` <-> `HwidMatchMode::Strict`
/// - `"fuzzy"` <-> `HwidMatchMode::Fuzzy { threshold_pct: 70 }`
/// - `{"mode": "fuzzy", "threshold_pct": 80}` <-> custom fuzzy threshold
impl Serialize for HwidMatchMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct FuzzyObj {
            mode: &'static str,
            threshold_pct: u8,
        }

        match *self {
            Self::Strict => serializer.serialize_str("strict"),
            Self::Fuzzy { threshold_pct } if threshold_pct == DEFAULT_FUZZY_THRESHOLD_PCT => {
                serializer.serialize_str("fuzzy")
            }
            Self::Fuzzy { threshold_pct } => FuzzyObj {
                mode: "fuzzy",
                threshold_pct,
            }
            .serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for HwidMatchMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Tag(String),
            Object {
                mode: String,
                threshold_pct: Option<u8>,
            },
        }

        let helper = Helper::deserialize(deserializer)?;
        match helper {
            Helper::Tag(tag) => match tag.as_str() {
                "strict" => Ok(Self::Strict),
                "fuzzy" => Ok(Self::fuzzy_default()),
                _ => Err(serde::de::Error::custom(
                    "expected \"strict\" or \"fuzzy\" for hwid_mode",
                )),
            },
            Helper::Object {
                mode,
                threshold_pct,
            } => match mode.as_str() {
                "strict" => Ok(Self::Strict),
                "fuzzy" => {
                    let pct = threshold_pct.unwrap_or(DEFAULT_FUZZY_THRESHOLD_PCT);
                    if pct == 0 || pct > 100 {
                        return Err(serde::de::Error::custom(
                            "hwid_mode threshold_pct must be within 1..=100",
                        ));
                    }
                    Ok(Self::Fuzzy { threshold_pct: pct })
                }
                _ => Err(serde::de::Error::custom(
                    "expected mode \"strict\" or \"fuzzy\" for hwid_mode",
                )),
            },
        }
    }
}

/// Configurable per-factor weights for fuzzy hardware fingerprint matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HwidWeights {
    weights: BTreeMap<String, u16>,
    custom_default: u16,
}

impl Default for HwidWeights {
    fn default() -> Self {
        let mut weights = BTreeMap::new();
        weights.insert(FACTOR_BOARD_UUID.to_owned(), DEFAULT_WEIGHT_BOARD_UUID);
        weights.insert(FACTOR_DISK_SERIAL.to_owned(), DEFAULT_WEIGHT_DISK_SERIAL);
        weights.insert(
            FACTOR_OS_MACHINE_ID.to_owned(),
            DEFAULT_WEIGHT_OS_MACHINE_ID,
        );
        weights.insert(FACTOR_CPU_SIG.to_owned(), DEFAULT_WEIGHT_CPU_SIG);
        Self {
            weights,
            custom_default: DEFAULT_WEIGHT_CUSTOM,
        }
    }
}

impl HwidWeights {
    /// Sets or overrides the weight for a specific hardware factor name.
    #[must_use]
    pub fn with_weight(mut self, factor_name: impl Into<String>, weight: u16) -> Self {
        self.weights.insert(factor_name.into(), weight);
        self
    }

    /// Overrides the fallback weight assigned to custom factors not listed in
    /// the weight table (defaults to [`DEFAULT_WEIGHT_CUSTOM`] = `10`).
    #[must_use]
    pub fn with_custom_default(mut self, weight: u16) -> Self {
        self.custom_default = weight;
        self
    }

    /// Returns the effective weight for `factor_name`.
    pub fn weight_for(&self, factor_name: &str) -> u16 {
        self.weights
            .get(factor_name)
            .copied()
            .unwrap_or(self.custom_default)
    }
}

/// Outcome of matching a candidate device's HWID factors against bound factors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwidMatchResult {
    /// Whether the candidate satisfied the configured [`HwidMatchMode`].
    pub matched: bool,
    /// Normalized weighted match score (`0..=100`).
    pub score_pct: u8,
    /// Bound factor names whose digests matched in constant time.
    pub matched_factors: Vec<String>,
    /// Bound factor names present in candidate with a differing digest.
    pub changed_factors: Vec<String>,
    /// Bound factor names absent from the candidate factor set.
    pub missing_factors: Vec<String>,
}

/// Normalizes a raw hardware identifier by trimming leading/trailing whitespace
/// and converting to lowercase.
pub fn normalize_factor_value(raw: &str) -> String {
    raw.trim().to_lowercase()
}

/// Computes the privacy-preserving per-application factor digest:
///
/// `base64url(HMAC-SHA256(key = app_id.as_bytes(), msg = "lizen-hwid-v1:" || factor_name || ":" || normalized_value))`
pub fn compute_factor_digest(app_id: Uuid, factor_name: &str, raw_value: &str) -> String {
    let normalized = normalize_factor_value(raw_value);
    // RFC 2104: an HMAC key shorter than the hash block size (16B <= 64B for
    // SHA-256) is zero-padded to the block size. Constructing the 64-byte key
    // block directly avoids any fallible slice conversion or unwrap.
    let mut key_block = HmacKey::<Hmac<Sha256>>::default();
    key_block[..16].copy_from_slice(app_id.as_bytes());
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new(&key_block);
    mac.update(HWID_HMAC_PREFIX);
    mac.update(factor_name.as_bytes());
    mac.update(b":");
    mac.update(normalized.as_bytes());
    let tag = mac.finalize().into_bytes();
    encode_base64url(&tag)
}

/// Convenience helper that normalizes and hashes a collection of raw hardware
/// `(factor_name, raw_value)` pairs, skipping blank factor names or values.
pub fn build_hwid_factors<'a>(
    app_id: Uuid,
    raw_factors: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> HwidFactors {
    let mut out = BTreeMap::new();
    for (name, raw) in raw_factors {
        let trimmed_name = name.trim();
        let trimmed_val = raw.trim();
        if trimmed_name.is_empty() || trimmed_val.is_empty() {
            continue;
        }
        let digest = compute_factor_digest(app_id, trimmed_name, trimmed_val);
        out.insert(trimmed_name.to_owned(), digest);
    }
    out
}

/// Evaluates whether `candidate_factors` matches `bound_factors` under `mode`
/// and `weights`.
///
/// - All factor digests are compared in constant time via [`ct_eq_str`].
/// - Scores are normalized over the total weight of all bound factors.
/// - An empty `bound_factors` set (or zero total weight) always fails.
pub fn match_hwid(
    bound_factors: &HwidFactors,
    candidate_factors: &HwidFactors,
    mode: HwidMatchMode,
    weights: &HwidWeights,
) -> HwidMatchResult {
    if bound_factors.is_empty() {
        return HwidMatchResult {
            matched: false,
            score_pct: 0,
            matched_factors: Vec::new(),
            changed_factors: Vec::new(),
            missing_factors: Vec::new(),
        };
    }

    let mut total_weight: u64 = 0;
    let mut matched_weight: u64 = 0;
    let mut matched_factors = Vec::new();
    let mut changed_factors = Vec::new();
    let mut missing_factors = Vec::new();

    for (factor_name, bound_digest) in bound_factors {
        let weight = u64::from(weights.weight_for(factor_name));
        total_weight = total_weight.saturating_add(weight);

        match candidate_factors.get(factor_name) {
            None => missing_factors.push(factor_name.clone()),
            Some(candidate_digest) => {
                if !bound_digest.is_empty() && ct_eq_str(bound_digest, candidate_digest) {
                    matched_weight = matched_weight.saturating_add(weight);
                    matched_factors.push(factor_name.clone());
                } else {
                    changed_factors.push(factor_name.clone());
                }
            }
        }
    }

    let score_pct = if total_weight == 0 {
        0
    } else {
        let pct = matched_weight.saturating_mul(100) / total_weight;
        u8::try_from(pct).unwrap_or(100)
    };

    let matched = match mode {
        HwidMatchMode::Strict => {
            !matched_factors.is_empty() && changed_factors.is_empty() && missing_factors.is_empty()
        }
        HwidMatchMode::Fuzzy { threshold_pct } => {
            (1..=100).contains(&threshold_pct)
                && total_weight > 0
                && !matched_factors.is_empty()
                && score_pct >= threshold_pct
        }
    };

    HwidMatchResult {
        matched,
        score_pct,
        matched_factors,
        changed_factors,
        missing_factors,
    }
}
