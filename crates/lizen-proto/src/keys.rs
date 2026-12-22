//! Cryptographic key types, `Base64URL` utilities, salted hashing, and
//! constant-time comparison helpers.

use std::collections::BTreeMap;
use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use rand_core::CryptoRng;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{ProtoError, ProtoResult};

/// Ed25519 public/private key length in bytes.
pub const ED25519_KEY_LEN: usize = 32;

/// Ed25519 signature length in bytes.
pub const ED25519_SIG_LEN: usize = 64;

/// X25519 public/private key length in bytes.
pub const X25519_KEY_LEN: usize = 32;

/// Master symmetric key length in bytes (256-bit).
pub const MASTER_KEY_LEN: usize = 32;

/// Domain separation prefix for license key hashing.
const LICENSE_KEY_HASH_DOMAIN: &[u8] = b"lizen-license-key-v1:";

/// Domain separation prefix for session/API token hashing.
const TOKEN_HASH_DOMAIN: &[u8] = b"lizen-token-v1:";

/// Internal helper that renders `[REDACTED]` in `Debug` output without quotes.
pub(crate) struct Redacted;

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Validates a `MasterKey` identifier so `v1:<key_id>:<payload>` parsing is
/// unambiguous.
pub(crate) fn validate_key_id(key_id: &str) -> ProtoResult<()> {
    if key_id.is_empty() {
        return Err(ProtoError::InvalidKey("master key_id must not be empty"));
    }
    if key_id.contains(':') {
        return Err(ProtoError::InvalidKey("master key_id must not contain ':'"));
    }
    if key_id.chars().any(char::is_whitespace) {
        return Err(ProtoError::InvalidKey(
            "master key_id must not contain whitespace",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Base64URL (unpadded) helpers
// ---------------------------------------------------------------------------

/// Encodes arbitrary bytes using unpadded URL-safe Base64 (RFC 4648 §5).
pub fn encode_base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes unpadded URL-safe Base64 (RFC 4648 §5) into a byte vector.
pub fn decode_base64url(encoded: &str) -> ProtoResult<Vec<u8>> {
    Ok(URL_SAFE_NO_PAD.decode(encoded)?)
}

/// Decodes unpadded URL-safe Base64 into a fixed-size byte array of length `N`.
pub fn decode_base64url_array<const N: usize>(
    encoded: &str,
    field: &'static str,
) -> ProtoResult<[u8; N]> {
    let bytes = decode_base64url(encoded)?;
    let actual = bytes.len();
    bytes.try_into().map_err(|_| ProtoError::InvalidLength {
        field,
        expected: N,
        actual,
    })
}

/// Decodes unpadded URL-safe Base64 secret material into a zeroizing fixed-size
/// array, ensuring intermediate heap allocations are also zeroized on drop.
pub fn decode_base64url_secret_array<const N: usize>(
    encoded: &str,
    field: &'static str,
) -> ProtoResult<Zeroizing<[u8; N]>> {
    let bytes = Zeroizing::new(decode_base64url(encoded)?);
    if bytes.len() != N {
        return Err(ProtoError::InvalidLength {
            field,
            expected: N,
            actual: bytes.len(),
        });
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(&bytes);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Constant-time comparison & domain-separated hashing
// ---------------------------------------------------------------------------

/// Constant-time equality comparison for arbitrary byte slices.
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Constant-time equality comparison for UTF-8 strings.
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    ct_eq_bytes(a.as_bytes(), b.as_bytes())
}

/// Computes the salted, domain-separated `SHA-256` digest of a plaintext license
/// key, bound to `app_id`, encoded as unpadded `Base64URL`.
///
/// Formula: `base64url(SHA-256("lizen-license-key-v1:" || app_id_bytes || ":" || plaintext_key))`.
pub fn hash_license_key(app_id: Uuid, plaintext_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(LICENSE_KEY_HASH_DOMAIN);
    hasher.update(app_id.as_bytes());
    hasher.update(b":");
    hasher.update(plaintext_key.as_bytes());
    let digest = hasher.finalize();
    encode_base64url(&digest)
}

/// Computes the domain-separated `SHA-256` digest of a high-entropy bearer or
/// session token, encoded as unpadded `Base64URL`.
///
/// Formula: `base64url(SHA-256("lizen-token-v1:" || token))`.
pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(TOKEN_HASH_DOMAIN);
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    encode_base64url(&digest)
}

// ---------------------------------------------------------------------------
// Ed25519 Application Signing Keys
// ---------------------------------------------------------------------------

/// Per-application Ed25519 public verifying key embedded in clients.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AppSignPublicKey {
    inner: VerifyingKey,
}

impl AppSignPublicKey {
    /// Constructs a validated Ed25519 public key from 32 compressed Edwards-Y
    /// bytes, rejecting invalid curve points and weak low-order keys.
    pub fn from_bytes(bytes: [u8; ED25519_KEY_LEN]) -> ProtoResult<Self> {
        let inner = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| ProtoError::InvalidKey("invalid Ed25519 public key point"))?;
        if inner.is_weak() {
            return Err(ProtoError::InvalidKey("weak low-order Ed25519 public key"));
        }
        Ok(Self { inner })
    }

    /// Constructs a validated Ed25519 public key from a byte slice.
    pub fn from_slice(bytes: &[u8]) -> ProtoResult<Self> {
        let arr: [u8; ED25519_KEY_LEN] =
            bytes.try_into().map_err(|_| ProtoError::InvalidLength {
                field: "app_sign_pub",
                expected: ED25519_KEY_LEN,
                actual: bytes.len(),
            })?;
        Self::from_bytes(arr)
    }

    /// Decodes a validated Ed25519 public key from an unpadded `Base64URL` string.
    pub fn from_base64url(encoded: &str) -> ProtoResult<Self> {
        let bytes = decode_base64url_array::<ED25519_KEY_LEN>(encoded, "app_sign_pub")?;
        Self::from_bytes(bytes)
    }

    /// Returns a reference to the 32-byte compressed public key.
    pub fn as_bytes(&self) -> &[u8; ED25519_KEY_LEN] {
        self.inner.as_bytes()
    }

    /// Returns the 32-byte compressed public key by value.
    pub fn to_bytes(&self) -> [u8; ED25519_KEY_LEN] {
        self.inner.to_bytes()
    }

    /// Encodes this public key as unpadded `Base64URL`.
    pub fn to_base64url(&self) -> String {
        encode_base64url(self.as_bytes())
    }

    /// Performs malleability-resistant Ed25519 verification (`verify_strict`).
    pub fn verify_strict(
        &self,
        message: &[u8],
        signature: &[u8; ED25519_SIG_LEN],
    ) -> ProtoResult<()> {
        let sig = Signature::from_bytes(signature);
        self.inner
            .verify_strict(message, &sig)
            .map_err(|_| ProtoError::InvalidSignature)
    }

    /// Validates signature length and performs `verify_strict`.
    pub fn verify_strict_slice(&self, message: &[u8], signature: &[u8]) -> ProtoResult<()> {
        let sig: [u8; ED25519_SIG_LEN] =
            signature
                .try_into()
                .map_err(|_| ProtoError::InvalidLength {
                    field: "ed25519_sig",
                    expected: ED25519_SIG_LEN,
                    actual: signature.len(),
                })?;
        self.verify_strict(message, &sig)
    }
}

impl fmt::Debug for AppSignPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AppSignPublicKey")
            .field(&self.to_base64url())
            .finish()
    }
}

/// Per-application Ed25519 signing keypair kept encrypted at rest on the server.
pub struct AppSignKeypair {
    signing_key: SigningKey,
}

impl AppSignKeypair {
    /// Generates a new Ed25519 signing keypair using the default CSPRNG.
    pub fn generate() -> Self {
        let mut rng = rand::rng();
        Self::generate_with_rng(&mut rng)
    }

    /// Generates a new Ed25519 signing keypair using the caller-provided CSPRNG.
    pub fn generate_with_rng<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut secret = Zeroizing::new([0u8; ED25519_KEY_LEN]);
        rng.fill_bytes(&mut *secret);
        Self {
            signing_key: SigningKey::from_bytes(&secret),
        }
    }

    /// Reconstructs an Ed25519 signing keypair from a 32-byte seed.
    pub fn from_bytes(mut secret: [u8; ED25519_KEY_LEN]) -> Self {
        let signing_key = SigningKey::from_bytes(&secret);
        secret.zeroize();
        Self { signing_key }
    }

    /// Reconstructs an Ed25519 signing keypair from a 32-byte slice.
    pub fn from_slice(bytes: &[u8]) -> ProtoResult<Self> {
        let mut secret = Zeroizing::new([0u8; ED25519_KEY_LEN]);
        if bytes.len() != ED25519_KEY_LEN {
            return Err(ProtoError::InvalidLength {
                field: "app_sign_priv",
                expected: ED25519_KEY_LEN,
                actual: bytes.len(),
            });
        }
        secret.copy_from_slice(bytes);
        Ok(Self {
            signing_key: SigningKey::from_bytes(&secret),
        })
    }

    /// Decodes an Ed25519 signing keypair from an unpadded `Base64URL` 32-byte seed.
    pub fn from_base64url(encoded: &str) -> ProtoResult<Self> {
        let secret = decode_base64url_secret_array::<ED25519_KEY_LEN>(encoded, "app_sign_priv")?;
        Ok(Self {
            signing_key: SigningKey::from_bytes(&secret),
        })
    }

    /// Exports the 32-byte Ed25519 secret seed wrapped in [`Zeroizing`].
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; ED25519_KEY_LEN]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    /// Returns the corresponding Ed25519 public verifying key.
    pub fn public_key(&self) -> AppSignPublicKey {
        AppSignPublicKey {
            inner: self.signing_key.verifying_key(),
        }
    }

    /// Produces a deterministic RFC 8032 Ed25519 signature over `message`.
    pub fn sign(&self, message: &[u8]) -> [u8; ED25519_SIG_LEN] {
        self.signing_key.sign(message).to_bytes()
    }
}

impl Zeroize for AppSignKeypair {
    fn zeroize(&mut self) {
        // Assigning a zero seed drops the prior SigningKey, whose Drop impl
        // zeroizes its secret seed in place.
        self.signing_key = SigningKey::from_bytes(&[0u8; ED25519_KEY_LEN]);
    }
}

impl ZeroizeOnDrop for AppSignKeypair {}

impl fmt::Debug for AppSignKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppSignKeypair([REDACTED])")
    }
}

// ---------------------------------------------------------------------------
// X25519 Application Key Exchange Keys
// ---------------------------------------------------------------------------

/// X25519 public key used for Wire Protocol v1 Diffie-Hellman key agreement.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AppKexPublicKey {
    pub(crate) inner: X25519PublicKey,
}

impl AppKexPublicKey {
    /// Constructs an X25519 public key from 32 Montgomery u-coordinate bytes.
    pub fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self {
            inner: X25519PublicKey::from(bytes),
        }
    }

    /// Constructs an X25519 public key from a 32-byte slice.
    pub fn from_slice(bytes: &[u8]) -> ProtoResult<Self> {
        let arr: [u8; X25519_KEY_LEN] =
            bytes.try_into().map_err(|_| ProtoError::InvalidLength {
                field: "app_kex_pub",
                expected: X25519_KEY_LEN,
                actual: bytes.len(),
            })?;
        Ok(Self::from_bytes(arr))
    }

    /// Decodes an X25519 public key from an unpadded `Base64URL` string.
    pub fn from_base64url(encoded: &str) -> ProtoResult<Self> {
        let bytes = decode_base64url_array::<X25519_KEY_LEN>(encoded, "app_kex_pub")?;
        Ok(Self::from_bytes(bytes))
    }

    /// Returns a reference to the 32-byte public key.
    pub fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        self.inner.as_bytes()
    }

    /// Returns the 32-byte public key by value.
    pub fn to_bytes(&self) -> [u8; X25519_KEY_LEN] {
        self.inner.to_bytes()
    }

    /// Encodes this public key as unpadded `Base64URL`.
    pub fn to_base64url(&self) -> String {
        encode_base64url(self.as_bytes())
    }
}

impl fmt::Debug for AppKexPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AppKexPublicKey")
            .field(&self.to_base64url())
            .finish()
    }
}

/// Per-application X25519 static key-exchange keypair held by the server.
pub struct AppKexKeypair {
    secret: StaticSecret,
    public: AppKexPublicKey,
}

impl AppKexKeypair {
    /// Generates a new X25519 keypair using the default CSPRNG.
    pub fn generate() -> Self {
        let mut rng = rand::rng();
        Self::generate_with_rng(&mut rng)
    }

    /// Generates a new X25519 keypair using the caller-provided CSPRNG.
    pub fn generate_with_rng<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let secret = StaticSecret::random_from_rng(rng);
        let public = AppKexPublicKey {
            inner: X25519PublicKey::from(&secret),
        };
        Self { secret, public }
    }

    /// Reconstructs an X25519 keypair from 32 private scalar bytes.
    pub fn from_bytes(mut secret_bytes: [u8; X25519_KEY_LEN]) -> Self {
        let secret = StaticSecret::from(secret_bytes);
        secret_bytes.zeroize();
        let public = AppKexPublicKey {
            inner: X25519PublicKey::from(&secret),
        };
        Self { secret, public }
    }

    /// Reconstructs an X25519 keypair from a 32-byte slice.
    pub fn from_slice(bytes: &[u8]) -> ProtoResult<Self> {
        let mut secret_bytes = Zeroizing::new([0u8; X25519_KEY_LEN]);
        if bytes.len() != X25519_KEY_LEN {
            return Err(ProtoError::InvalidLength {
                field: "app_kex_priv",
                expected: X25519_KEY_LEN,
                actual: bytes.len(),
            });
        }
        secret_bytes.copy_from_slice(bytes);
        let secret = StaticSecret::from(*secret_bytes);
        let public = AppKexPublicKey {
            inner: X25519PublicKey::from(&secret),
        };
        Ok(Self { secret, public })
    }

    /// Decodes an X25519 keypair from an unpadded `Base64URL` 32-byte private key.
    pub fn from_base64url(encoded: &str) -> ProtoResult<Self> {
        let secret_bytes =
            decode_base64url_secret_array::<X25519_KEY_LEN>(encoded, "app_kex_priv")?;
        let secret = StaticSecret::from(*secret_bytes);
        let public = AppKexPublicKey {
            inner: X25519PublicKey::from(&secret),
        };
        Ok(Self { secret, public })
    }

    /// Exports the 32-byte private key wrapped in [`Zeroizing`].
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; X25519_KEY_LEN]> {
        Zeroizing::new(self.secret.to_bytes())
    }

    /// Returns the corresponding X25519 public key.
    pub fn public_key(&self) -> AppKexPublicKey {
        self.public
    }

    /// Computes a contributory X25519 Diffie-Hellman shared secret.
    ///
    /// Rejects low-order / non-contributory peer public keys whose DH output is
    /// the all-zero identity point.
    pub fn diffie_hellman(
        &self,
        peer_public: &AppKexPublicKey,
    ) -> ProtoResult<Zeroizing<[u8; X25519_KEY_LEN]>> {
        let shared = self.secret.diffie_hellman(&peer_public.inner);
        if !shared.was_contributory() {
            return Err(ProtoError::InvalidKey(
                "non-contributory X25519 shared secret",
            ));
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

impl Zeroize for AppKexKeypair {
    fn zeroize(&mut self) {
        // Assigning a zero secret drops the prior StaticSecret, whose Drop impl
        // zeroizes its secret bytes in place.
        self.secret = StaticSecret::from([0u8; X25519_KEY_LEN]);
        self.public.inner.zeroize();
    }
}

impl ZeroizeOnDrop for AppKexKeypair {}

impl fmt::Debug for AppKexKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppKexKeypair([REDACTED])")
    }
}

// ---------------------------------------------------------------------------
// Static Vault Master Key & Key Ring
// ---------------------------------------------------------------------------

/// A 256-bit static envelope encryption master key tagged with a versioned
/// `key_id` for zero-downtime key rotation.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    key_id: String,
    key: [u8; MASTER_KEY_LEN],
}

impl MasterKey {
    /// Creates a new [`MasterKey`] after validating `key_id`.
    pub fn new(key_id: impl Into<String>, mut key: [u8; MASTER_KEY_LEN]) -> ProtoResult<Self> {
        let key_id = key_id.into();
        if let Err(err) = validate_key_id(&key_id) {
            key.zeroize();
            return Err(err);
        }
        Ok(Self { key_id, key })
    }

    /// Generates a random 256-bit [`MasterKey`] using the default CSPRNG.
    pub fn generate(key_id: impl Into<String>) -> ProtoResult<Self> {
        let mut rng = rand::rng();
        Self::generate_with_rng(key_id, &mut rng)
    }

    /// Generates a random 256-bit [`MasterKey`] using the caller-provided CSPRNG.
    pub fn generate_with_rng<R: CryptoRng + ?Sized>(
        key_id: impl Into<String>,
        rng: &mut R,
    ) -> ProtoResult<Self> {
        let key_id = key_id.into();
        validate_key_id(&key_id)?;
        let mut key = [0u8; MASTER_KEY_LEN];
        rng.fill_bytes(&mut key);
        Ok(Self { key_id, key })
    }

    /// Decodes a [`MasterKey`] from an unpadded `Base64URL` 32-byte secret.
    pub fn from_base64url(key_id: impl Into<String>, encoded: &str) -> ProtoResult<Self> {
        let key_id = key_id.into();
        validate_key_id(&key_id)?;
        let secret = decode_base64url_secret_array::<MASTER_KEY_LEN>(encoded, "master_key")?;
        Ok(Self {
            key_id,
            key: *secret,
        })
    }

    /// Returns this master key's public version identifier.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Exports a zeroizing copy of the 32-byte key material.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; MASTER_KEY_LEN]> {
        Zeroizing::new(self.key)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.key
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// Multi-version master key ring supporting smooth online key rotation.
///
/// New encryptions always use `active_key`, while decryptions resolve the key
/// referenced by the ciphertext's `<key_id>` prefix.
pub struct MasterKeyRing {
    active_key_id: String,
    keys: BTreeMap<String, MasterKey>,
}

impl MasterKeyRing {
    /// Creates a new key ring containing a single active master key.
    pub fn new(active_key: MasterKey) -> Self {
        let active_key_id = active_key.key_id().to_owned();
        let mut keys = BTreeMap::new();
        keys.insert(active_key_id.clone(), active_key);
        Self {
            active_key_id,
            keys,
        }
    }

    /// Constructs a key ring from a collection of master keys and designates
    /// `active_key_id` as the active key for new encryptions.
    pub fn from_keys(
        active_key_id: impl Into<String>,
        keys: impl IntoIterator<Item = MasterKey>,
    ) -> ProtoResult<Self> {
        let active_key_id = active_key_id.into();
        validate_key_id(&active_key_id)?;
        let mut map = BTreeMap::new();
        for key in keys {
            let id = key.key_id().to_owned();
            if map.contains_key(&id) {
                return Err(ProtoError::DuplicateKeyId(id));
            }
            map.insert(id, key);
        }
        if map.is_empty() {
            return Err(ProtoError::EmptyKeyRing);
        }
        if !map.contains_key(&active_key_id) {
            return Err(ProtoError::KeyNotFound(active_key_id));
        }
        Ok(Self {
            active_key_id,
            keys: map,
        })
    }

    /// Adds a non-active historical or upcoming key to the ring.
    pub fn add_key(&mut self, key: MasterKey) -> ProtoResult<()> {
        let id = key.key_id().to_owned();
        if self.keys.contains_key(&id) {
            return Err(ProtoError::DuplicateKeyId(id));
        }
        self.keys.insert(id, key);
        Ok(())
    }

    /// Adds `new_active_key` to the ring and promotes it to the active key while
    /// retaining previous keys for decrypting historical records.
    pub fn rotate_to(&mut self, new_active_key: MasterKey) -> ProtoResult<()> {
        let id = new_active_key.key_id().to_owned();
        self.add_key(new_active_key)?;
        self.active_key_id = id;
        Ok(())
    }

    /// Switches the active key to another key already present in the ring.
    pub fn set_active(&mut self, key_id: &str) -> ProtoResult<()> {
        if !self.keys.contains_key(key_id) {
            return Err(ProtoError::KeyNotFound(key_id.to_owned()));
        }
        key_id.clone_into(&mut self.active_key_id);
        Ok(())
    }

    /// Returns the currently active master key used for sealing new records.
    pub fn active_key(&self) -> ProtoResult<&MasterKey> {
        self.keys
            .get(&self.active_key_id)
            .ok_or_else(|| ProtoError::KeyNotFound(self.active_key_id.clone()))
    }

    /// Returns the currently active key identifier.
    pub fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    /// Looks up a master key by its `key_id`.
    pub fn get(&self, key_id: &str) -> ProtoResult<&MasterKey> {
        self.keys
            .get(key_id)
            .ok_or_else(|| ProtoError::KeyNotFound(key_id.to_owned()))
    }

    /// Returns the number of keys currently loaded in the ring.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns `true` if the key ring contains no keys.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

impl Zeroize for MasterKeyRing {
    fn zeroize(&mut self) {
        self.active_key_id.zeroize();
        for key in self.keys.values_mut() {
            key.zeroize();
        }
        self.keys.clear();
    }
}

impl ZeroizeOnDrop for MasterKeyRing {}

impl fmt::Debug for MasterKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_ids: Vec<&str> = self.keys.keys().map(String::as_str).collect();
        f.debug_struct("MasterKeyRing")
            .field("active_key_id", &self.active_key_id)
            .field("key_ids", &key_ids)
            .field("keys", &Redacted)
            .finish()
    }
}
