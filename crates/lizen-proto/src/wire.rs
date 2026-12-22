//! Lizen Wire Protocol v1 encrypted envelope, forward-secret response sealing,
//! strict Ed25519 authentication, and shared RPC frame types.

use std::fmt;

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use rand_core::CryptoRng;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{ProtoError, ProtoResult};
use crate::keys::{
    ct_eq_bytes, decode_base64url, decode_base64url_array, encode_base64url, AppKexKeypair,
    AppKexPublicKey, AppSignKeypair, AppSignPublicKey, ED25519_SIG_LEN, X25519_KEY_LEN,
};

/// Current Lizen Wire Protocol version (`v1`).
pub const PROTOCOL_VERSION: u8 = 1;

/// Maximum permitted clock skew between client and server timestamps (in seconds).
pub const MAX_CLOCK_SKEW_SECS: i64 = 60;

/// Length of the single-use `client_nonce` in bytes (128 bits).
pub const NONCE_LEN: usize = 16;

const AEAD_KEY_LEN: usize = 32;
const AEAD_NONCE_LEN: usize = 12;
const AEAD_TAG_LEN: usize = 16;
const SHA256_LEN: usize = 32;

const INFO_REQ_KEY: &[u8] = b"lizen-v1-req-key";
const INFO_REQ_NONCE: &[u8] = b"lizen-v1-req-nonce";
const INFO_RESP_KEY: &[u8] = b"lizen-v1-resp-key";
const INFO_RESP_NONCE: &[u8] = b"lizen-v1-resp-nonce";

const AAD_REQ_PREFIX: &[u8] = b"lizen-v1-req";
const AAD_RESP_PREFIX: &[u8] = b"lizen-v1-resp";
const SIG_PREFIX: &[u8] = b"lizen-v1-sig";

const SALT_LEN: usize = 16 + NONCE_LEN + 8;
const AAD_REQ_LEN: usize = 12 + 16 + X25519_KEY_LEN + 8 + NONCE_LEN;
const AAD_RESP_LEN: usize = 13 + 16 + X25519_KEY_LEN + X25519_KEY_LEN + 8 + NONCE_LEN;
const SIG_MSG_LEN: usize = 12 + 16 + X25519_KEY_LEN + X25519_KEY_LEN + 8 + NONCE_LEN + SHA256_LEN;

// ---------------------------------------------------------------------------
// Wire Protocol v1 Envelopes
// ---------------------------------------------------------------------------

/// Client-to-server encrypted request envelope (`Wire Protocol v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    /// Wire protocol version (must be [`PROTOCOL_VERSION`]).
    pub v: u8,
    /// Target application UUID.
    pub app_id: Uuid,
    /// Client ephemeral X25519 public key (unpadded `Base64URL`, 32 bytes).
    pub c_pub: String,
    /// Client UTC Unix timestamp in seconds.
    pub ts: i64,
    /// Single-use 128-bit client nonce (unpadded `Base64URL`, 16 bytes).
    pub nonce: String,
    /// `ChaCha20-Poly1305` ciphertext + 16-byte authentication tag (unpadded `Base64URL`).
    pub ct: String,
}

/// Server-to-client forward-secret, Ed25519-signed response envelope (`Wire Protocol v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    /// Wire protocol version (must be [`PROTOCOL_VERSION`]).
    pub v: u8,
    /// Server ephemeral X25519 public key (unpadded `Base64URL`, 32 bytes).
    pub s_pub: String,
    /// Server UTC Unix timestamp in seconds.
    pub ts: i64,
    /// Echoed 128-bit client nonce (unpadded `Base64URL`, 16 bytes).
    pub nonce: String,
    /// `ChaCha20-Poly1305` ciphertext + 16-byte authentication tag (unpadded `Base64URL`).
    pub ct: String,
    /// Ed25519 signature over the canonical response transcript (unpadded `Base64URL`, 64 bytes).
    pub sig: String,
}

/// Decrypted client request returned by [`open_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedRequest {
    /// Application UUID declared and authenticated in the request envelope.
    pub app_id: Uuid,
    /// Client ephemeral X25519 public key used to derive forward-secret responses.
    pub client_pub: AppKexPublicKey,
    /// Single-use 128-bit client nonce (must also be tracked atomically in `StateStore`).
    pub client_nonce: [u8; NONCE_LEN],
    /// Client UTC Unix timestamp authenticated in the request envelope.
    pub client_ts: i64,
    /// Decrypted plaintext request payload bytes.
    pub payload: Vec<u8>,
}

impl OpenedRequest {
    /// Deserializes the decrypted JSON request payload into `T`.
    pub fn parse_json<T: DeserializeOwned>(&self) -> ProtoResult<T> {
        Ok(serde_json::from_slice(&self.payload)?)
    }

    /// Seals and signs a forward-secret response for this request using the
    /// default CSPRNG.
    pub fn seal_response(
        &self,
        app_sign_keypair: &AppSignKeypair,
        server_ts: i64,
        plaintext: &[u8],
    ) -> ProtoResult<ResponseEnvelope> {
        seal_response(self, app_sign_keypair, server_ts, plaintext)
    }

    /// Seals and signs a forward-secret response for this request using a
    /// caller-provided CSPRNG.
    pub fn seal_response_with_rng<R: CryptoRng + ?Sized>(
        &self,
        app_sign_keypair: &AppSignKeypair,
        server_ts: i64,
        plaintext: &[u8],
        rng: &mut R,
    ) -> ProtoResult<ResponseEnvelope> {
        seal_response_with_rng(self, app_sign_keypair, server_ts, plaintext, rng)
    }
}

/// Single-use client session holding ephemeral X25519 private state until the
/// corresponding server [`ResponseEnvelope`] is authenticated and opened.
///
/// Consuming [`Self::open_response`] (or dropping the session) immediately
/// zeroizes the ephemeral private key and nonce in memory.
pub struct ClientRequestSession {
    app_id: Uuid,
    app_sign_pub: AppSignPublicKey,
    client_secret: StaticSecret,
    client_pub: AppKexPublicKey,
    client_nonce: [u8; NONCE_LEN],
}

impl ClientRequestSession {
    /// Returns the application UUID bound to this request session.
    pub fn app_id(&self) -> Uuid {
        self.app_id
    }

    /// Returns the client ephemeral X25519 public key sent in the request envelope.
    pub fn client_pub(&self) -> AppKexPublicKey {
        self.client_pub
    }

    /// Returns the single-use 16-byte client nonce bound to this request session.
    pub fn client_nonce(&self) -> &[u8; NONCE_LEN] {
        &self.client_nonce
    }

    /// Authenticates and decrypts a server [`ResponseEnvelope`], consuming `self`
    /// so ephemeral key material can never be reused and is zeroized on drop.
    ///
    /// Enforces the mandatory verification sequence from `docs/protocol.md` §3.3:
    /// 1. Constant-time check that `response.nonce == self.client_nonce`.
    /// 2. Strict Ed25519 verification (`verify_strict`) against `app_sign_pub`
    ///    **before** any X25519 or AEAD decryption.
    /// 3. Protocol version validation, X25519 DH, HKDF-SHA256 derivation, and
    ///    `ChaCha20-Poly1305` authenticated decryption.
    pub fn open_response(self, response: &ResponseEnvelope) -> ProtoResult<Vec<u8>> {
        // Step 1: Constant-time nonce verification.
        let resp_nonce = decode_base64url_array::<NONCE_LEN>(&response.nonce, "resp.nonce")?;
        if !ct_eq_bytes(&resp_nonce, &self.client_nonce) {
            return Err(ProtoError::NonceMismatch);
        }

        // Step 2: Strict Ed25519 transcript verification BEFORE any decryption.
        let server_pub = AppKexPublicKey::from_base64url(&response.s_pub)?;
        let ct_bytes = decode_base64url(&response.ct)?;
        let sig_bytes = decode_base64url_array::<ED25519_SIG_LEN>(&response.sig, "resp.sig")?;

        let sig_msg = build_sig_msg(
            self.app_id,
            &self.client_pub,
            &server_pub,
            response.ts,
            &self.client_nonce,
            &ct_bytes,
        );
        self.app_sign_pub.verify_strict(&sig_msg, &sig_bytes)?;

        // Step 3: Version check + X25519 + HKDF-SHA256 + ChaCha20-Poly1305 decryption.
        if response.v != PROTOCOL_VERSION {
            return Err(ProtoError::UnsupportedVersion {
                expected: PROTOCOL_VERSION,
                actual: response.v,
            });
        }
        if ct_bytes.len() < AEAD_TAG_LEN {
            return Err(ProtoError::DecryptionFailed);
        }

        let resp_shared = self.client_secret.diffie_hellman(&server_pub.inner);
        if !resp_shared.was_contributory() {
            return Err(ProtoError::InvalidKey(
                "non-contributory X25519 response shared secret",
            ));
        }

        let salt = build_salt(self.app_id, &self.client_nonce, response.ts);
        let derived = derive_aead_material(
            resp_shared.as_bytes(),
            &salt,
            INFO_RESP_KEY,
            INFO_RESP_NONCE,
        )?;
        let aad_resp = build_aad_resp(
            self.app_id,
            &self.client_pub,
            &server_pub,
            response.ts,
            &self.client_nonce,
        );

        let cipher = ChaCha20Poly1305::new(&Key::from(*derived.key));
        let nonce = Nonce::from(*derived.nonce);
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ct_bytes,
                    aad: &aad_resp,
                },
            )
            .map_err(|_| ProtoError::DecryptionFailed)
    }

    /// Authenticates, decrypts, and JSON-deserializes a server response.
    pub fn open_json_response<T: DeserializeOwned>(
        self,
        response: &ResponseEnvelope,
    ) -> ProtoResult<T> {
        let plaintext = self.open_response(response)?;
        Ok(serde_json::from_slice(&plaintext)?)
    }
}

impl Drop for ClientRequestSession {
    fn drop(&mut self) {
        self.client_nonce.zeroize();
        // `self.client_secret` (`StaticSecret`) zeroizes itself in its own Drop impl.
    }
}

impl Zeroize for ClientRequestSession {
    fn zeroize(&mut self) {
        self.client_secret = StaticSecret::from([0u8; X25519_KEY_LEN]);
        self.client_pub.inner.zeroize();
        self.client_nonce.zeroize();
    }
}

impl ZeroizeOnDrop for ClientRequestSession {}

impl fmt::Debug for ClientRequestSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientRequestSession([REDACTED])")
    }
}

// ---------------------------------------------------------------------------
// Protocol operations
// ---------------------------------------------------------------------------

/// Validates that `|server_ts - client_ts| <= max_skew_secs` without integer
/// overflow.
pub fn validate_timestamp(client_ts: i64, server_ts: i64, max_skew_secs: i64) -> ProtoResult<()> {
    let Ok(limit) = u64::try_from(max_skew_secs) else {
        return Err(ProtoError::ClockSkew {
            client_ts,
            server_ts,
            max_skew_secs,
        });
    };
    if server_ts.abs_diff(client_ts) > limit {
        return Err(ProtoError::ClockSkew {
            client_ts,
            server_ts,
            max_skew_secs,
        });
    }
    Ok(())
}

/// Seals a client request payload into a [`RequestEnvelope`] using the default
/// CSPRNG and returns the single-use [`ClientRequestSession`].
pub fn seal_request(
    app_id: Uuid,
    app_kex_pub: &AppKexPublicKey,
    app_sign_pub: AppSignPublicKey,
    client_ts: i64,
    plaintext: &[u8],
) -> ProtoResult<(RequestEnvelope, ClientRequestSession)> {
    let mut rng = rand::rng();
    seal_request_with_rng(
        app_id,
        app_kex_pub,
        app_sign_pub,
        client_ts,
        plaintext,
        &mut rng,
    )
}

/// Seals a client request payload into a [`RequestEnvelope`] using a
/// caller-provided CSPRNG (useful for deterministic test vectors).
pub fn seal_request_with_rng<R: CryptoRng + ?Sized>(
    app_id: Uuid,
    app_kex_pub: &AppKexPublicKey,
    app_sign_pub: AppSignPublicKey,
    client_ts: i64,
    plaintext: &[u8],
    rng: &mut R,
) -> ProtoResult<(RequestEnvelope, ClientRequestSession)> {
    let client_secret = StaticSecret::random_from_rng(rng);
    let client_pub = AppKexPublicKey {
        inner: X25519PublicKey::from(&client_secret),
    };
    let mut client_nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut client_nonce);

    let shared = client_secret.diffie_hellman(&app_kex_pub.inner);
    if !shared.was_contributory() {
        return Err(ProtoError::InvalidKey(
            "non-contributory X25519 request shared secret",
        ));
    }

    let salt = build_salt(app_id, &client_nonce, client_ts);
    let derived = derive_aead_material(shared.as_bytes(), &salt, INFO_REQ_KEY, INFO_REQ_NONCE)?;
    let aad_req = build_aad_req(app_id, &client_pub, client_ts, &client_nonce);

    let cipher = ChaCha20Poly1305::new(&Key::from(*derived.key));
    let nonce = Nonce::from(*derived.nonce);
    let ct_bytes = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad_req,
            },
        )
        .map_err(|_| ProtoError::EncryptionFailed)?;

    let envelope = RequestEnvelope {
        v: PROTOCOL_VERSION,
        app_id,
        c_pub: client_pub.to_base64url(),
        ts: client_ts,
        nonce: encode_base64url(&client_nonce),
        ct: encode_base64url(&ct_bytes),
    };

    let session = ClientRequestSession {
        app_id,
        app_sign_pub,
        client_secret,
        client_pub,
        client_nonce,
    };

    Ok((envelope, session))
}

/// Serializes `payload` as compact JSON and seals it into a [`RequestEnvelope`].
pub fn seal_json_request<T: Serialize>(
    app_id: Uuid,
    app_kex_pub: &AppKexPublicKey,
    app_sign_pub: AppSignPublicKey,
    client_ts: i64,
    payload: &T,
) -> ProtoResult<(RequestEnvelope, ClientRequestSession)> {
    let bytes = serde_json::to_vec(payload)?;
    seal_request(app_id, app_kex_pub, app_sign_pub, client_ts, &bytes)
}

/// Validates and decrypts a [`RequestEnvelope`] on the server using the default
/// [`MAX_CLOCK_SKEW_SECS`] clock skew window.
pub fn open_request(
    envelope: &RequestEnvelope,
    app_kex_keypair: &AppKexKeypair,
    server_ts: i64,
) -> ProtoResult<OpenedRequest> {
    open_request_with_skew(envelope, app_kex_keypair, server_ts, MAX_CLOCK_SKEW_SECS)
}

/// Validates and decrypts a [`RequestEnvelope`] on the server with a custom
/// clock skew bound.
pub fn open_request_with_skew(
    envelope: &RequestEnvelope,
    app_kex_keypair: &AppKexKeypair,
    server_ts: i64,
    max_skew_secs: i64,
) -> ProtoResult<OpenedRequest> {
    if envelope.v != PROTOCOL_VERSION {
        return Err(ProtoError::UnsupportedVersion {
            expected: PROTOCOL_VERSION,
            actual: envelope.v,
        });
    }
    validate_timestamp(envelope.ts, server_ts, max_skew_secs)?;

    let client_pub = AppKexPublicKey::from_base64url(&envelope.c_pub)?;
    let client_nonce = decode_base64url_array::<NONCE_LEN>(&envelope.nonce, "req.nonce")?;
    let ct_bytes = decode_base64url(&envelope.ct)?;
    if ct_bytes.len() < AEAD_TAG_LEN {
        return Err(ProtoError::DecryptionFailed);
    }

    let shared = app_kex_keypair.diffie_hellman(&client_pub)?;
    let salt = build_salt(envelope.app_id, &client_nonce, envelope.ts);
    let derived = derive_aead_material(&shared, &salt, INFO_REQ_KEY, INFO_REQ_NONCE)?;
    let aad_req = build_aad_req(envelope.app_id, &client_pub, envelope.ts, &client_nonce);

    let cipher = ChaCha20Poly1305::new(&Key::from(*derived.key));
    let nonce = Nonce::from(*derived.nonce);
    let payload = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ct_bytes,
                aad: &aad_req,
            },
        )
        .map_err(|_| ProtoError::DecryptionFailed)?;

    Ok(OpenedRequest {
        app_id: envelope.app_id,
        client_pub,
        client_nonce,
        client_ts: envelope.ts,
        payload,
    })
}

/// Encrypts and signs a forward-secret [`ResponseEnvelope`] for an
/// [`OpenedRequest`] using the default CSPRNG.
pub fn seal_response(
    opened: &OpenedRequest,
    app_sign_keypair: &AppSignKeypair,
    server_ts: i64,
    plaintext: &[u8],
) -> ProtoResult<ResponseEnvelope> {
    let mut rng = rand::rng();
    seal_response_with_rng(opened, app_sign_keypair, server_ts, plaintext, &mut rng)
}

/// Encrypts and signs a forward-secret [`ResponseEnvelope`] for an
/// [`OpenedRequest`] using a caller-provided CSPRNG.
pub fn seal_response_with_rng<R: CryptoRng + ?Sized>(
    opened: &OpenedRequest,
    app_sign_keypair: &AppSignKeypair,
    server_ts: i64,
    plaintext: &[u8],
    rng: &mut R,
) -> ProtoResult<ResponseEnvelope> {
    seal_response_parts_with_rng(
        opened.app_id,
        &opened.client_pub,
        &opened.client_nonce,
        app_sign_keypair,
        server_ts,
        plaintext,
        rng,
    )
}

/// Serializes `payload` as compact JSON and seals it into a signed
/// forward-secret [`ResponseEnvelope`].
pub fn seal_json_response<T: Serialize>(
    opened: &OpenedRequest,
    app_sign_keypair: &AppSignKeypair,
    server_ts: i64,
    payload: &T,
) -> ProtoResult<ResponseEnvelope> {
    let bytes = serde_json::to_vec(payload)?;
    seal_response(opened, app_sign_keypair, server_ts, &bytes)
}

/// Encrypts and signs a forward-secret [`ResponseEnvelope`] directly from the
/// unencrypted request header fields `(app_id, client_pub, client_nonce)`.
///
/// This enables the server to return authenticated, signed error responses such
/// as `CLOCK_SKEW` even when request decryption was skipped.
pub fn seal_response_parts(
    app_id: Uuid,
    client_pub: &AppKexPublicKey,
    client_nonce: &[u8; NONCE_LEN],
    app_sign_keypair: &AppSignKeypair,
    server_ts: i64,
    plaintext: &[u8],
) -> ProtoResult<ResponseEnvelope> {
    let mut rng = rand::rng();
    seal_response_parts_with_rng(
        app_id,
        client_pub,
        client_nonce,
        app_sign_keypair,
        server_ts,
        plaintext,
        &mut rng,
    )
}

/// Deterministic variant of [`seal_response_parts`] accepting a caller-provided
/// CSPRNG.
pub fn seal_response_parts_with_rng<R: CryptoRng + ?Sized>(
    app_id: Uuid,
    client_pub: &AppKexPublicKey,
    client_nonce: &[u8; NONCE_LEN],
    app_sign_keypair: &AppSignKeypair,
    server_ts: i64,
    plaintext: &[u8],
    rng: &mut R,
) -> ProtoResult<ResponseEnvelope> {
    let server_secret = EphemeralSecret::random_from_rng(rng);
    let server_pub = AppKexPublicKey {
        inner: X25519PublicKey::from(&server_secret),
    };

    let resp_shared = server_secret.diffie_hellman(&client_pub.inner);
    if !resp_shared.was_contributory() {
        return Err(ProtoError::InvalidKey(
            "non-contributory X25519 response shared secret",
        ));
    }

    let salt = build_salt(app_id, client_nonce, server_ts);
    let derived = derive_aead_material(
        resp_shared.as_bytes(),
        &salt,
        INFO_RESP_KEY,
        INFO_RESP_NONCE,
    )?;
    let aad_resp = build_aad_resp(app_id, client_pub, &server_pub, server_ts, client_nonce);

    let cipher = ChaCha20Poly1305::new(&Key::from(*derived.key));
    let nonce = Nonce::from(*derived.nonce);
    let ct_bytes = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad_resp,
            },
        )
        .map_err(|_| ProtoError::EncryptionFailed)?;

    let sig_msg = build_sig_msg(
        app_id,
        client_pub,
        &server_pub,
        server_ts,
        client_nonce,
        &ct_bytes,
    );
    let sig_bytes = app_sign_keypair.sign(&sig_msg);

    Ok(ResponseEnvelope {
        v: PROTOCOL_VERSION,
        s_pub: server_pub.to_base64url(),
        ts: server_ts,
        nonce: encode_base64url(client_nonce),
        ct: encode_base64url(&ct_bytes),
        sig: encode_base64url(&sig_bytes),
    })
}

// ---------------------------------------------------------------------------
// Internal KDF, AAD, and transcript builders (allocation-free)
// ---------------------------------------------------------------------------

struct DerivedAeadMaterial {
    key: Zeroizing<[u8; AEAD_KEY_LEN]>,
    nonce: Zeroizing<[u8; AEAD_NONCE_LEN]>,
}

fn derive_aead_material(
    shared_secret: &[u8; X25519_KEY_LEN],
    salt: &[u8; SALT_LEN],
    key_info: &[u8],
    nonce_info: &[u8],
) -> ProtoResult<DerivedAeadMaterial> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut key = Zeroizing::new([0u8; AEAD_KEY_LEN]);
    let mut nonce = Zeroizing::new([0u8; AEAD_NONCE_LEN]);
    hkdf.expand(key_info, &mut *key)
        .map_err(|_| ProtoError::KeyDerivationFailed)?;
    hkdf.expand(nonce_info, &mut *nonce)
        .map_err(|_| ProtoError::KeyDerivationFailed)?;
    Ok(DerivedAeadMaterial { key, nonce })
}

fn build_salt(app_id: Uuid, client_nonce: &[u8; NONCE_LEN], ts: i64) -> [u8; SALT_LEN] {
    let mut out = [0u8; SALT_LEN];
    out[..16].copy_from_slice(app_id.as_bytes());
    out[16..32].copy_from_slice(client_nonce);
    out[32..40].copy_from_slice(&ts.to_be_bytes());
    out
}

fn build_aad_req(
    app_id: Uuid,
    c_pub: &AppKexPublicKey,
    ts: i64,
    client_nonce: &[u8; NONCE_LEN],
) -> [u8; AAD_REQ_LEN] {
    let mut out = [0u8; AAD_REQ_LEN];
    out[..12].copy_from_slice(AAD_REQ_PREFIX);
    out[12..28].copy_from_slice(app_id.as_bytes());
    out[28..60].copy_from_slice(c_pub.as_bytes());
    out[60..68].copy_from_slice(&ts.to_be_bytes());
    out[68..84].copy_from_slice(client_nonce);
    out
}

fn build_aad_resp(
    app_id: Uuid,
    c_pub: &AppKexPublicKey,
    s_pub: &AppKexPublicKey,
    server_ts: i64,
    client_nonce: &[u8; NONCE_LEN],
) -> [u8; AAD_RESP_LEN] {
    let mut out = [0u8; AAD_RESP_LEN];
    out[..13].copy_from_slice(AAD_RESP_PREFIX);
    out[13..29].copy_from_slice(app_id.as_bytes());
    out[29..61].copy_from_slice(c_pub.as_bytes());
    out[61..93].copy_from_slice(s_pub.as_bytes());
    out[93..101].copy_from_slice(&server_ts.to_be_bytes());
    out[101..117].copy_from_slice(client_nonce);
    out
}

fn build_sig_msg(
    app_id: Uuid,
    c_pub: &AppKexPublicKey,
    s_pub: &AppKexPublicKey,
    server_ts: i64,
    client_nonce: &[u8; NONCE_LEN],
    ct_bytes: &[u8],
) -> [u8; SIG_MSG_LEN] {
    let ct_hash = Sha256::digest(ct_bytes);
    let mut out = [0u8; SIG_MSG_LEN];
    out[..12].copy_from_slice(SIG_PREFIX);
    out[12..28].copy_from_slice(app_id.as_bytes());
    out[28..60].copy_from_slice(c_pub.as_bytes());
    out[60..92].copy_from_slice(s_pub.as_bytes());
    out[92..100].copy_from_slice(&server_ts.to_be_bytes());
    out[100..116].copy_from_slice(client_nonce);
    out[116..148].copy_from_slice(&ct_hash);
    out
}

// ---------------------------------------------------------------------------
// Shared RPC Business Frames & Protocol Enums
// ---------------------------------------------------------------------------

/// Decrypted RPC request body transmitted inside a [`RequestEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcRequest<T> {
    /// Operation name (e.g. `"activate"`, `"login"`, `"heartbeat"`, `"invoke_fn"`).
    pub op: String,
    /// Client SDK identifier and version string (e.g. `"lizen-sdk-rust/0.1.0"`).
    pub sdk_version: String,
    /// Operation-specific request payload.
    pub payload: T,
}

/// Decrypted RPC response body transmitted inside a [`ResponseEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcResponse<T> {
    /// Whether the RPC operation succeeded.
    pub ok: bool,
    /// Machine-readable status or error code (e.g. `"OK"`, `"CLOCK_SKEW"`, `"REPLAY_DETECTED"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Human-readable diagnostic message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Authoritative server UTC Unix timestamp in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_ts: Option<i64>,
    /// Operation-specific response payload when `ok == true`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
}

impl<T> RpcResponse<T> {
    /// Constructs a successful RPC response.
    pub fn success(server_ts: i64, data: T) -> Self {
        Self {
            ok: true,
            code: Some("OK".to_owned()),
            message: None,
            server_ts: Some(server_ts),
            data: Some(data),
        }
    }

    /// Constructs a failed RPC response with a machine-readable `code`.
    pub fn error(code: impl Into<String>, message: impl Into<String>, server_ts: i64) -> Self {
        Self {
            ok: false,
            code: Some(code.into()),
            message: Some(message.into()),
            server_ts: Some(server_ts),
            data: None,
        }
    }
}

/// Control commands returned to online clients during heartbeats or push frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeartbeatCommand {
    /// Session is healthy; continue normal operation.
    Ok,
    /// Session was revoked or evicted; terminate immediately.
    Kick,
    /// Client must upgrade to a newer version before continuing.
    UpdateRequired,
    /// An operator announcement is available for display.
    Announcement,
}

/// Online control transport mode configured per application.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    /// Periodic encrypted HTTP heartbeat with rolling session tokens (default).
    #[default]
    HttpHeartbeat,
    /// Persistent encrypted WebSocket connection for instant push revocation.
    #[serde(rename = "websocket")]
    WebSocket,
    /// Allow both encrypted HTTP heartbeats and WebSocket upgrades.
    Hybrid,
}

/// Authentication mode configured per application.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// License-key-only activation and verification.
    #[default]
    LicenseKey,
    /// End-user account (username/email + password) authentication.
    Account,
    /// Both license keys and end-user accounts are accepted.
    Hybrid,
    /// Pure offline Ed25519 signed lease verification.
    OfflineLease,
}

/// License entitlement billing / lifecycle model.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementKind {
    /// Time-bounded duration entitlement (e.g. 30 days, 1 year).
    #[default]
    Duration,
    /// Perpetual / lifetime entitlement with no expiration timestamp.
    Permanent,
    /// Metered usage-count entitlement.
    UsageCount,
    /// Recurring subscription entitlement.
    Subscription,
}
