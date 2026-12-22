//! Comprehensive unit, deterministic test-vector, and adversarial attack tests
//! for `lizen-proto` (Wire Protocol v1, HWID, Offline Lease, Vault, and Keys).

use std::collections::BTreeMap;
use std::convert::Infallible;

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use lizen_proto::{
    build_hwid_factors, compute_factor_digest, ct_eq_bytes, ct_eq_str, decode_base64url,
    encode_base64url, hash_license_key, hash_token, inspect_key_id, issue_offline_lease,
    match_hwid, normalize_factor_value, open_request, open_request_with_skew, seal_json_request,
    seal_json_response, seal_request, seal_request_with_rng, seal_response, seal_response_parts,
    seal_response_with_rng, validate_timestamp, vault_open, vault_open_with_key, vault_reencrypt,
    vault_reencrypt_with_rng, vault_seal, vault_seal_with_key, vault_seal_with_key_and_rng,
    vault_seal_with_rng, verify_offline_lease, verify_offline_lease_with_weights, AppKexKeypair,
    AppKexPublicKey, AppSignKeypair, AppSignPublicKey, AuthMode, EntitlementKind, HeartbeatCommand,
    HwidFactors, HwidMatchMode, HwidWeights, MasterKey, MasterKeyRing, OfflineLeasePayload,
    ProtoError, ProtoResult, RequestEnvelope, ResponseEnvelope, RpcRequest, RpcResponse,
    TransportMode, VaultContext, FACTOR_BOARD_UUID, FACTOR_CPU_SIG, FACTOR_DISK_SERIAL,
    FACTOR_OS_MACHINE_ID, MAX_CLOCK_SKEW_SECS, NONCE_LEN, OFFLINE_LEASE_PREFIX,
    OFFLINE_LEASE_VERSION, PROTOCOL_VERSION,
};
use rand_core::{TryCryptoRng, TryRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use zeroize::Zeroize as _;

/// Portable deterministic test CSPRNG backed by SHA-256 in counter mode.
///
/// Used exclusively in tests to produce reproducible cryptographic test vectors
/// across platforms and compiler versions.
struct DeterministicTestRng {
    seed: [u8; 32],
    counter: u64,
}

impl DeterministicTestRng {
    fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }

    fn next_block(&mut self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"lizen-test-drbg-v1:");
        hasher.update(self.seed);
        hasher.update(self.counter.to_be_bytes());
        self.counter = self.counter.wrapping_add(1);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

impl TryRng for DeterministicTestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let block = self.next_block();
        Ok(u32::from_le_bytes([block[0], block[1], block[2], block[3]]))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let block = self.next_block();
        Ok(u64::from_le_bytes([
            block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
        ]))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(32) {
            let block = self.next_block();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for DeterministicTestRng {}

fn fixed_app_id() -> Uuid {
    Uuid::from_bytes([
        0x01, 0x94, 0xf1, 0xa2, 0x10, 0x20, 0x70, 0x30, 0x80, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90,
        0xa0,
    ])
}

fn flip_one_bit_b64(encoded: &str) -> ProtoResult<String> {
    let mut raw = decode_base64url(encoded)?;
    assert!(!raw.is_empty());
    raw[0] ^= 0x01;
    Ok(encode_base64url(&raw))
}

fn sample_hwid_factors(app_id: Uuid) -> HwidFactors {
    build_hwid_factors(
        app_id,
        [
            (FACTOR_BOARD_UUID, "  550E8400-E29B-41D4-A716-446655440000 "),
            (FACTOR_DISK_SERIAL, "NVME-SAMSUNG-990PRO-0001"),
            (FACTOR_OS_MACHINE_ID, "a1b2c3d4e5f60708090a0b0c0d0e0f10"),
            (FACTOR_CPU_SIG, "Apple-M4-Max-ARM64"),
        ],
    )
}

fn sample_lease_payload(app_id: Uuid, hwid_factors: HwidFactors) -> OfflineLeasePayload {
    let mut custom_meta = BTreeMap::new();
    custom_meta.insert("tier".to_owned(), serde_json::json!("enterprise"));
    custom_meta.insert("seats".to_owned(), serde_json::json!(25));

    OfflineLeasePayload {
        lease_v: OFFLINE_LEASE_VERSION,
        app_id,
        entitlement_id: Uuid::from_bytes([0x22; 16]),
        subject_label: "alice@example.com".to_owned(),
        hwid_factors,
        hwid_mode: HwidMatchMode::fuzzy_default(),
        entitlement_kind: EntitlementKind::Duration,
        issued_at: 1_764_720_000,
        not_before: 1_764_720_000,
        expires_at: Some(1_767_312_000),
        features: vec!["pro".to_owned(), "export_4k".to_owned()],
        custom_meta,
    }
}

// ===========================================================================
// 1. Wire Protocol v1 Tests
// ===========================================================================

#[test]
fn wire_v1_full_roundtrip_and_typed_rpc_frames() -> ProtoResult<()> {
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ActivateReq {
        license_key: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ActivateResp {
        session_id: String,
        commands: Vec<HeartbeatCommand>,
        transport: TransportMode,
        auth_mode: AuthMode,
        entitlement_kind: EntitlementKind,
    }

    let app_id = fixed_app_id();
    let sign_kp = AppSignKeypair::generate();
    let kex_kp = AppKexKeypair::generate();
    let client_ts = 1_764_720_000;
    let server_ts = 1_764_720_002;

    let rpc_req = RpcRequest {
        op: "activate".to_owned(),
        sdk_version: "lizen-sdk-rust/0.1.0".to_owned(),
        payload: ActivateReq {
            license_key: "LIZEN-PRO-XXXX-YYYY".to_owned(),
        },
    };

    let (req_env, session) = seal_json_request(
        app_id,
        &kex_kp.public_key(),
        sign_kp.public_key(),
        client_ts,
        &rpc_req,
    )?;

    // Ensure wire JSON representation roundtrips cleanly.
    let req_json = serde_json::to_string(&req_env)?;
    let req_env_decoded: RequestEnvelope = serde_json::from_str(&req_json)?;
    assert_eq!(req_env_decoded, req_env);
    assert_eq!(req_env_decoded.v, PROTOCOL_VERSION);

    let opened = open_request(&req_env_decoded, &kex_kp, server_ts)?;
    assert_eq!(opened.app_id, app_id);
    assert_eq!(opened.client_ts, client_ts);
    assert_eq!(opened.client_pub, session.client_pub());
    assert_eq!(&opened.client_nonce, session.client_nonce());
    let decoded_rpc_req: RpcRequest<ActivateReq> = opened.parse_json()?;
    assert_eq!(decoded_rpc_req, rpc_req);

    let rpc_resp = RpcResponse::success(
        server_ts,
        ActivateResp {
            session_id: "sess_0194f1".to_owned(),
            commands: vec![HeartbeatCommand::Ok, HeartbeatCommand::Announcement],
            transport: TransportMode::HttpHeartbeat,
            auth_mode: AuthMode::LicenseKey,
            entitlement_kind: EntitlementKind::Duration,
        },
    );
    let resp_env = seal_json_response(&opened, &sign_kp, server_ts, &rpc_resp)?;

    let resp_json = serde_json::to_string(&resp_env)?;
    let resp_env_decoded: ResponseEnvelope = serde_json::from_str(&resp_json)?;
    assert_eq!(resp_env_decoded, resp_env);

    let decoded_rpc_resp: RpcResponse<ActivateResp> =
        session.open_json_response(&resp_env_decoded)?;
    assert_eq!(decoded_rpc_resp, rpc_resp);

    // Check enum JSON wire spellings match docs/protocol.md.
    assert_eq!(
        serde_json::to_string(&HeartbeatCommand::UpdateRequired)?,
        "\"update_required\""
    );
    assert_eq!(
        serde_json::to_string(&TransportMode::WebSocket)?,
        "\"websocket\""
    );
    assert_eq!(
        serde_json::to_string(&AuthMode::OfflineLease)?,
        "\"offline_lease\""
    );
    assert_eq!(
        serde_json::to_string(&EntitlementKind::Permanent)?,
        "\"permanent\""
    );
    Ok(())
}

#[test]
fn wire_v1_deterministic_test_vector() -> ProtoResult<()> {
    let app_id = fixed_app_id();
    let sign_kp = AppSignKeypair::from_bytes([0x11; 32]);
    let kex_kp = AppKexKeypair::from_bytes([0x22; 32]);
    let client_ts = 1_764_720_000;
    let server_ts = 1_764_720_001;

    let mut client_rng_a = DeterministicTestRng::from_seed([0xaa; 32]);
    let mut server_rng_a = DeterministicTestRng::from_seed([0xbb; 32]);
    let (req_a, sess_a) = seal_request_with_rng(
        app_id,
        &kex_kp.public_key(),
        sign_kp.public_key(),
        client_ts,
        b"{\"op\":\"heartbeat\",\"seq\":1}",
        &mut client_rng_a,
    )?;
    let opened_a = open_request(&req_a, &kex_kp, server_ts)?;
    let resp_a = seal_response_with_rng(
        &opened_a,
        &sign_kp,
        server_ts,
        b"{\"ok\":true,\"commands\":[\"ok\"]}",
        &mut server_rng_a,
    )?;
    let plain_a = sess_a.open_response(&resp_a)?;
    assert_eq!(plain_a, b"{\"ok\":true,\"commands\":[\"ok\"]}");

    // Repeat with identical seeds and assert byte-for-byte identical envelopes.
    let mut client_rng_b = DeterministicTestRng::from_seed([0xaa; 32]);
    let mut server_rng_b = DeterministicTestRng::from_seed([0xbb; 32]);
    let (req_b, sess_b) = seal_request_with_rng(
        app_id,
        &kex_kp.public_key(),
        sign_kp.public_key(),
        client_ts,
        b"{\"op\":\"heartbeat\",\"seq\":1}",
        &mut client_rng_b,
    )?;
    let opened_b = open_request(&req_b, &kex_kp, server_ts)?;
    let resp_b = seal_response_with_rng(
        &opened_b,
        &sign_kp,
        server_ts,
        b"{\"ok\":true,\"commands\":[\"ok\"]}",
        &mut server_rng_b,
    )?;
    assert_eq!(req_a, req_b);
    assert_eq!(resp_a, resp_b);
    let plain_b = sess_b.open_response(&resp_b)?;
    assert_eq!(plain_b, plain_a);
    Ok(())
}

#[test]
fn wire_v1_rejects_corrupted_ct_and_wrong_version_after_valid_sig() -> ProtoResult<()> {
    let app_id = fixed_app_id();
    let sign_kp = AppSignKeypair::generate();
    let kex_kp = AppKexKeypair::generate();
    let ts = 1_764_720_000;
    let server_ts = ts + 1;

    // Helper to build a response with a valid Ed25519 signature over arbitrary `ct` and `v`.
    let resign = |c_pub: &AppKexPublicKey,
                  c_nonce: &[u8; NONCE_LEN],
                  resp: &mut ResponseEnvelope|
     -> ProtoResult<()> {
        let s_pub = AppKexPublicKey::from_base64url(&resp.s_pub)?;
        let ct_bytes = decode_base64url(&resp.ct)?;
        let ct_hash = Sha256::digest(&ct_bytes);
        let mut sig_msg = [0u8; 148];
        sig_msg[..12].copy_from_slice(b"lizen-v1-sig");
        sig_msg[12..28].copy_from_slice(app_id.as_bytes());
        sig_msg[28..60].copy_from_slice(c_pub.as_bytes());
        sig_msg[60..92].copy_from_slice(s_pub.as_bytes());
        sig_msg[92..100].copy_from_slice(&resp.ts.to_be_bytes());
        sig_msg[100..116].copy_from_slice(c_nonce);
        sig_msg[116..148].copy_from_slice(&ct_hash);
        resp.sig = encode_base64url(&sign_kp.sign(&sig_msg));
        Ok(())
    };

    // Case A: Signed response whose ciphertext has a 1-bit flip -> AEAD rejects.
    let (req1, sess1) = seal_request(
        app_id,
        &kex_kp.public_key(),
        sign_kp.public_key(),
        ts,
        b"hello",
    )?;
    let opened1 = open_request(&req1, &kex_kp, server_ts)?;
    let mut resp1 = seal_response(&opened1, &sign_kp, server_ts, b"world")?;
    resp1.ct = flip_one_bit_b64(&resp1.ct)?;
    resign(&opened1.client_pub, &opened1.client_nonce, &mut resp1)?;
    assert!(matches!(
        sess1.open_response(&resp1),
        Err(ProtoError::DecryptionFailed)
    ));

    // Case B: Signed response with unsupported version `v = 2` -> UnsupportedVersion.
    let (req2, sess2) = seal_request(
        app_id,
        &kex_kp.public_key(),
        sign_kp.public_key(),
        ts,
        b"hello",
    )?;
    let opened2 = open_request(&req2, &kex_kp, server_ts)?;
    let mut resp2 = seal_response(&opened2, &sign_kp, server_ts, b"world")?;
    resp2.v = 2;
    resign(&opened2.client_pub, &opened2.client_nonce, &mut resp2)?;
    assert!(matches!(
        sess2.open_response(&resp2),
        Err(ProtoError::UnsupportedVersion {
            expected: 1,
            actual: 2
        })
    ));
    Ok(())
}

#[test]
fn wire_v1_rejects_bad_signature_before_decryption() -> ProtoResult<()> {
    let app_id = fixed_app_id();
    let sign_kp = AppSignKeypair::generate();
    let wrong_sign_kp = AppSignKeypair::generate();
    let kex_kp = AppKexKeypair::generate();
    let ts = 1_764_720_000;

    // Case A: Signed by wrong server key.
    let (req, session) = seal_request(
        app_id,
        &kex_kp.public_key(),
        sign_kp.public_key(),
        ts,
        b"hello",
    )?;
    let opened = open_request(&req, &kex_kp, ts)?;
    let forged_resp = seal_response(&opened, &wrong_sign_kp, ts + 1, b"forged")?;
    let err = session.open_response(&forged_resp);
    assert!(matches!(err, Err(ProtoError::InvalidSignature)));

    // Case B: Signature invalid AND ciphertext too short / wrong version;
    // must still fail at Step 2 with InvalidSignature (never reaching Step 3).
    let (req2, session2) = seal_request(
        app_id,
        &kex_kp.public_key(),
        sign_kp.public_key(),
        ts,
        b"hello",
    )?;
    let opened2 = open_request(&req2, &kex_kp, ts)?;
    let mut bad_resp = seal_response(&opened2, &sign_kp, ts + 1, b"ok")?;
    bad_resp.v = 99;
    bad_resp.ct = encode_base64url(b"short");
    bad_resp.sig = flip_one_bit_b64(&bad_resp.sig)?;
    let err2 = session2.open_response(&bad_resp);
    assert!(matches!(err2, Err(ProtoError::InvalidSignature)));

    // Case C: Mutated response `ts` breaks signature.
    let (req3, session3) = seal_request(
        app_id,
        &kex_kp.public_key(),
        sign_kp.public_key(),
        ts,
        b"hello",
    )?;
    let opened3 = open_request(&req3, &kex_kp, ts)?;
    let mut bad_ts_resp = seal_response(&opened3, &sign_kp, ts + 1, b"ok")?;
    bad_ts_resp.ts += 1;
    assert!(matches!(
        session3.open_response(&bad_ts_resp),
        Err(ProtoError::InvalidSignature)
    ));
    Ok(())
}

#[test]
fn wire_v1_rejects_ciphertext_bitflip_and_header_tampering() -> ProtoResult<()> {
    let app_id = fixed_app_id();
    let sign_kp = AppSignKeypair::generate();
    let kex_kp = AppKexKeypair::generate();
    let ts = 1_764_720_000;

    let (req, session) = seal_request(
        app_id,
        &kex_kp.public_key(),
        sign_kp.public_key(),
        ts,
        b"sensitive payload",
    )?;

    // 1. Single-bit flip in request ciphertext.
    let mut flipped_req = req.clone();
    flipped_req.ct = flip_one_bit_b64(&flipped_req.ct)?;
    assert!(matches!(
        open_request(&flipped_req, &kex_kp, ts),
        Err(ProtoError::DecryptionFailed)
    ));

    // 2. Tamper request `app_id`.
    let mut bad_app_req = req.clone();
    bad_app_req.app_id = Uuid::from_bytes([0xff; 16]);
    assert!(matches!(
        open_request(&bad_app_req, &kex_kp, ts),
        Err(ProtoError::DecryptionFailed)
    ));

    // 3. Tamper request `ts` (still within skew window).
    let mut bad_ts_req = req.clone();
    bad_ts_req.ts += 1;
    assert!(matches!(
        open_request(&bad_ts_req, &kex_kp, ts),
        Err(ProtoError::DecryptionFailed)
    ));

    // 4. Unsupported version on request.
    let mut bad_ver_req = req.clone();
    bad_ver_req.v = 2;
    assert!(matches!(
        open_request(&bad_ver_req, &kex_kp, ts),
        Err(ProtoError::UnsupportedVersion {
            expected: 1,
            actual: 2
        })
    ));

    // 5. Single-bit flip in response ciphertext (caught by Ed25519 signature).
    let opened = open_request(&req, &kex_kp, ts)?;
    let mut flipped_resp = seal_response(&opened, &sign_kp, ts + 1, b"secret response")?;
    flipped_resp.ct = flip_one_bit_b64(&flipped_resp.ct)?;
    assert!(matches!(
        session.open_response(&flipped_resp),
        Err(ProtoError::InvalidSignature)
    ));
    Ok(())
}

#[test]
fn wire_v1_rejects_nonce_mismatch_before_signature_check() -> ProtoResult<()> {
    let app_id = fixed_app_id();
    let sign_kp = AppSignKeypair::generate();
    let kex_kp = AppKexKeypair::generate();
    let ts = 1_764_720_000;

    let (req, session) = seal_request(
        app_id,
        &kex_kp.public_key(),
        sign_kp.public_key(),
        ts,
        b"ping",
    )?;
    let opened = open_request(&req, &kex_kp, ts)?;
    let mut resp = seal_response(&opened, &sign_kp, ts + 1, b"pong")?;
    resp.nonce = flip_one_bit_b64(&resp.nonce)?;
    // Also corrupt signature to prove Step 1 (NonceMismatch) executes first.
    resp.sig = flip_one_bit_b64(&resp.sig)?;

    assert!(matches!(
        session.open_response(&resp),
        Err(ProtoError::NonceMismatch)
    ));
    Ok(())
}

#[test]
fn wire_v1_clock_skew_boundaries_and_signed_skew_response() -> ProtoResult<()> {
    let app_id = fixed_app_id();
    let sign_kp = AppSignKeypair::generate();
    let kex_kp = AppKexKeypair::generate();
    let server_ts = 1_764_720_000;

    // Exact boundary (+60s and -60s) passes.
    validate_timestamp(
        server_ts + MAX_CLOCK_SKEW_SECS,
        server_ts,
        MAX_CLOCK_SKEW_SECS,
    )?;
    validate_timestamp(
        server_ts - MAX_CLOCK_SKEW_SECS,
        server_ts,
        MAX_CLOCK_SKEW_SECS,
    )?;

    // +61s and -61s fail with ClockSkew.
    assert!(matches!(
        validate_timestamp(
            server_ts + MAX_CLOCK_SKEW_SECS + 1,
            server_ts,
            MAX_CLOCK_SKEW_SECS
        ),
        Err(ProtoError::ClockSkew { .. })
    ));
    assert!(matches!(
        validate_timestamp(
            server_ts - MAX_CLOCK_SKEW_SECS - 1,
            server_ts,
            MAX_CLOCK_SKEW_SECS
        ),
        Err(ProtoError::ClockSkew { .. })
    ));

    // Extreme i64 values must never overflow or panic.
    assert!(matches!(
        validate_timestamp(i64::MIN, i64::MAX, MAX_CLOCK_SKEW_SECS),
        Err(ProtoError::ClockSkew { .. })
    ));

    // Request with skewed timestamp fails open_request, yet server can still
    // send an authenticated signed CLOCK_SKEW response via seal_response_parts.
    let skewed_client_ts = server_ts - 120;
    let (req, session) = seal_request(
        app_id,
        &kex_kp.public_key(),
        sign_kp.public_key(),
        skewed_client_ts,
        b"ping",
    )?;
    assert!(matches!(
        open_request(&req, &kex_kp, server_ts),
        Err(ProtoError::ClockSkew { .. })
    ));

    // Custom skew override works if explicitly allowed.
    let _ = open_request_with_skew(&req, &kex_kp, server_ts, 300)?;

    let c_pub = AppKexPublicKey::from_base64url(&req.c_pub)?;
    let nonce_vec = decode_base64url(&req.nonce)?;
    let c_nonce: [u8; NONCE_LEN] = nonce_vec
        .try_into()
        .map_err(|_| ProtoError::NonceMismatch)?;
    let skew_body = RpcResponse::<()>::error("CLOCK_SKEW", "please sync clock", server_ts);
    let skew_resp = seal_response_parts(
        req.app_id,
        &c_pub,
        &c_nonce,
        &sign_kp,
        server_ts,
        &serde_json::to_vec(&skew_body)?,
    )?;
    let opened_skew: RpcResponse<()> = session.open_json_response(&skew_resp)?;
    assert!(!opened_skew.ok);
    assert_eq!(opened_skew.code.as_deref(), Some("CLOCK_SKEW"));
    assert_eq!(opened_skew.server_ts, Some(server_ts));
    Ok(())
}

#[test]
fn wire_v1_forward_secrecy_holds_even_if_app_kex_priv_leaks() -> ProtoResult<()> {
    let app_id = fixed_app_id();
    let sign_kp = AppSignKeypair::generate();
    let app_kex_kp = AppKexKeypair::generate();
    let ts = 1_764_720_000;
    let server_ts = ts + 1;

    let (req, session) = seal_request(
        app_id,
        &app_kex_kp.public_key(),
        sign_kp.public_key(),
        ts,
        b"secret request",
    )?;
    let opened = open_request(&req, &app_kex_kp, server_ts)?;
    let resp = seal_response(&opened, &sign_kp, server_ts, b"top secret response")?;

    let s_pub = AppKexPublicKey::from_base64url(&resp.s_pub)?;
    assert_ne!(s_pub, app_kex_kp.public_key());

    // Simulate an attacker who recorded the wire traffic (req, resp) AND later
    // compromised the server's static `app_kex_priv`. They can decrypt `req`,
    // obtaining `c_pub` and `client_nonce`, and try deriving response keys
    // using `app_kex_priv` with either `c_pub` or `s_pub`. Both MUST fail!
    let ct_bytes = decode_base64url(&resp.ct)?;
    let mut salt = [0u8; 40];
    salt[..16].copy_from_slice(app_id.as_bytes());
    salt[16..32].copy_from_slice(&opened.client_nonce);
    salt[32..40].copy_from_slice(&server_ts.to_be_bytes());

    let mut aad_resp = [0u8; 117];
    aad_resp[..13].copy_from_slice(b"lizen-v1-resp");
    aad_resp[13..29].copy_from_slice(app_id.as_bytes());
    aad_resp[29..61].copy_from_slice(opened.client_pub.as_bytes());
    aad_resp[61..93].copy_from_slice(s_pub.as_bytes());
    aad_resp[93..101].copy_from_slice(&server_ts.to_be_bytes());
    aad_resp[101..117].copy_from_slice(&opened.client_nonce);

    for candidate_peer in [&opened.client_pub, &s_pub] {
        let wrong_shared = app_kex_kp.diffie_hellman(candidate_peer)?;
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), &*wrong_shared);
        let mut wrong_key = [0u8; 32];
        let mut wrong_nonce = [0u8; 12];
        hkdf.expand(b"lizen-v1-resp-key", &mut wrong_key)
            .map_err(|_| ProtoError::KeyDerivationFailed)?;
        hkdf.expand(b"lizen-v1-resp-nonce", &mut wrong_nonce)
            .map_err(|_| ProtoError::KeyDerivationFailed)?;

        let cipher = ChaCha20Poly1305::new(&Key::from(wrong_key));
        let attempt = cipher.decrypt(
            &Nonce::from(wrong_nonce),
            Payload {
                msg: &ct_bytes,
                aad: &aad_resp,
            },
        );
        assert!(
            attempt.is_err(),
            "static app_kex_priv must never decrypt forward-secret response"
        );
    }

    // Legitimate client holding ephemeral `c_priv` decrypts cleanly.
    let decrypted = session.open_response(&resp)?;
    assert_eq!(decrypted, b"top secret response");
    Ok(())
}

#[test]
fn wire_v1_rejects_low_order_curve_keys() {
    let app_id = fixed_app_id();
    let sign_kp = AppSignKeypair::generate();
    let zero_kex_pub = AppKexPublicKey::from_bytes([0u8; 32]);

    // All-zero X25519 point yields non-contributory identity shared secret.
    let err = seal_request(
        app_id,
        &zero_kex_pub,
        sign_kp.public_key(),
        1_764_720_000,
        b"test",
    );
    assert!(matches!(err, Err(ProtoError::InvalidKey(_))));

    // Identity point `[1, 0, ..., 0]` is a weak low-order Ed25519 public key.
    let mut identity_ed = [0u8; 32];
    identity_ed[0] = 1;
    assert!(matches!(
        AppSignPublicKey::from_bytes(identity_ed),
        Err(ProtoError::InvalidKey(_))
    ));
}

// ===========================================================================
// 2. HWID Multi-Factor Fingerprinting Tests
// ===========================================================================

#[test]
fn hwid_normalization_and_hmac_digest_determinism() -> ProtoResult<()> {
    let app_id = fixed_app_id();
    assert_eq!(normalize_factor_value("  ABC-123-Def \t\n"), "abc-123-def");

    let d1 = compute_factor_digest(app_id, FACTOR_BOARD_UUID, "  550E8400-E29B  ");
    let d2 = compute_factor_digest(app_id, FACTOR_BOARD_UUID, "550e8400-e29b");
    assert_eq!(d1, d2);

    // Cross-check exact RFC 2104 HMAC-SHA256 output against `Hmac::new_from_slice`.
    let mut mac = Hmac::<Sha256>::new_from_slice(app_id.as_bytes())
        .map_err(|_| ProtoError::KeyDerivationFailed)?;
    mac.update(b"lizen-hwid-v1:board_uuid:550e8400-e29b");
    let expected = encode_base64url(&mac.finalize().into_bytes());
    assert_eq!(d1, expected);

    // Different app_id produces an unrelated digest (cross-app unlinkability).
    let other_app = Uuid::from_bytes([0x99; 16]);
    let d_other = compute_factor_digest(other_app, FACTOR_BOARD_UUID, "550e8400-e29b");
    assert_ne!(d1, d_other);
    Ok(())
}

#[test]
fn hwid_strict_fuzzy_and_empty_sets() {
    let app_id = fixed_app_id();
    let bound = sample_hwid_factors(app_id);
    let weights = HwidWeights::default();

    // Strict mode: 4/4 passes.
    let strict_ok = match_hwid(&bound, &bound, HwidMatchMode::Strict, &weights);
    assert!(strict_ok.matched);
    assert_eq!(strict_ok.score_pct, 100);
    assert_eq!(strict_ok.matched_factors.len(), 4);
    assert!(strict_ok.changed_factors.is_empty());
    assert!(strict_ok.missing_factors.is_empty());

    // Strict mode: 3/4 (cpu changed) fails.
    let mut three_of_four_cpu = bound.clone();
    three_of_four_cpu.insert(
        FACTOR_CPU_SIG.to_owned(),
        compute_factor_digest(app_id, FACTOR_CPU_SIG, "Intel-i9-14900K"),
    );
    let strict_fail = match_hwid(&bound, &three_of_four_cpu, HwidMatchMode::Strict, &weights);
    assert!(!strict_fail.matched);
    assert_eq!(strict_fail.score_pct, 85);
    assert_eq!(strict_fail.changed_factors, vec![FACTOR_CPU_SIG]);

    // Fuzzy mode (70%): 3/4 hits -> cpu changed (85%), disk changed (70%) pass.
    let fuzzy_cpu = match_hwid(
        &bound,
        &three_of_four_cpu,
        HwidMatchMode::fuzzy_default(),
        &weights,
    );
    assert!(fuzzy_cpu.matched);
    assert_eq!(fuzzy_cpu.score_pct, 85);

    let mut three_of_four_disk = bound.clone();
    three_of_four_disk.insert(
        FACTOR_DISK_SERIAL.to_owned(),
        compute_factor_digest(app_id, FACTOR_DISK_SERIAL, "WD-BLACK-SN850X"),
    );
    let fuzzy_disk = match_hwid(
        &bound,
        &three_of_four_disk,
        HwidMatchMode::fuzzy_default(),
        &weights,
    );
    assert!(fuzzy_disk.matched);
    assert_eq!(fuzzy_disk.score_pct, 70);

    // Fuzzy mode (70%): 2/4 hits (highest pair board_uuid=35 + disk_serial=30 = 65% < 70%) FAILS.
    let mut two_of_four = bound.clone();
    two_of_four.insert(
        FACTOR_OS_MACHINE_ID.to_owned(),
        compute_factor_digest(app_id, FACTOR_OS_MACHINE_ID, "new-os-id"),
    );
    two_of_four.remove(FACTOR_CPU_SIG);
    let fuzzy_fail = match_hwid(
        &bound,
        &two_of_four,
        HwidMatchMode::fuzzy_default(),
        &weights,
    );
    assert!(!fuzzy_fail.matched);
    assert_eq!(fuzzy_fail.score_pct, 65);
    assert_eq!(fuzzy_fail.changed_factors, vec![FACTOR_OS_MACHINE_ID]);
    assert_eq!(fuzzy_fail.missing_factors, vec![FACTOR_CPU_SIG]);

    // Empty bound set ALWAYS fails.
    let empty = HwidFactors::new();
    let empty_res = match_hwid(&empty, &bound, HwidMatchMode::fuzzy_default(), &weights);
    assert!(!empty_res.matched);
    assert_eq!(empty_res.score_pct, 0);

    // Empty digest string in bound must never match empty digest string in candidate.
    let mut bogus = HwidFactors::new();
    bogus.insert(FACTOR_BOARD_UUID.to_owned(), String::new());
    let bogus_res = match_hwid(&bogus, &bogus, HwidMatchMode::Strict, &weights);
    assert!(!bogus_res.matched);
    assert_eq!(bogus_res.score_pct, 0);
}

#[test]
fn hwid_custom_weights_and_mode_serde() -> ProtoResult<()> {
    let app_id = fixed_app_id();
    let weights = HwidWeights::default();

    // Custom factor weights: default custom=10 and explicit override.
    let mut custom_bound = HwidFactors::new();
    custom_bound.insert(
        "dongle_id".to_owned(),
        compute_factor_digest(app_id, "dongle_id", "YUBI-001"),
    );
    custom_bound.insert(
        "gpu_uuid".to_owned(),
        compute_factor_digest(app_id, "gpu_uuid", "GPU-RTX-5090"),
    );
    let mut custom_cand = custom_bound.clone();
    custom_cand.insert(
        "gpu_uuid".to_owned(),
        compute_factor_digest(app_id, "gpu_uuid", "GPU-OTHER"),
    );
    // With default custom weight 10 each -> 10/20 = 50% (fails 70%).
    let res_default_custom = match_hwid(
        &custom_bound,
        &custom_cand,
        HwidMatchMode::fuzzy_default(),
        &weights,
    );
    assert!(!res_default_custom.matched);
    assert_eq!(res_default_custom.score_pct, 50);

    // Give dongle_id weight 80, gpu_uuid stays default 10 -> 80/90 = 88% (passes 70%).
    let custom_weights = HwidWeights::default().with_weight("dongle_id", 80);
    let res_weighted = match_hwid(
        &custom_bound,
        &custom_cand,
        HwidMatchMode::fuzzy_default(),
        &custom_weights,
    );
    assert!(res_weighted.matched);
    assert_eq!(res_weighted.score_pct, 88);

    // Serde format checks for HwidMatchMode.
    assert_eq!(serde_json::to_string(&HwidMatchMode::Strict)?, "\"strict\"");
    assert_eq!(
        serde_json::to_string(&HwidMatchMode::fuzzy_default())?,
        "\"fuzzy\""
    );
    let custom_mode = HwidMatchMode::Fuzzy { threshold_pct: 85 };
    let custom_json = serde_json::to_string(&custom_mode)?;
    let parsed_mode: HwidMatchMode = serde_json::from_str(&custom_json)?;
    assert_eq!(parsed_mode, custom_mode);
    assert!(
        serde_json::from_str::<HwidMatchMode>(r#"{"mode":"fuzzy","threshold_pct":0}"#).is_err()
    );
    assert!(
        serde_json::from_str::<HwidMatchMode>(r#"{"mode":"fuzzy","threshold_pct":101}"#).is_err()
    );
    Ok(())
}

// ===========================================================================
// 3. Ed25519 Offline Lease Tests
// ===========================================================================

#[test]
fn offline_lease_issue_verify_and_perpetual_drift() -> ProtoResult<()> {
    let app_id = fixed_app_id();
    let sign_kp = AppSignKeypair::generate();
    let hwid = sample_hwid_factors(app_id);
    let payload = sample_lease_payload(app_id, hwid.clone());

    let lease_str = issue_offline_lease(&payload, &sign_kp)?;
    assert!(lease_str.starts_with(&format!("{OFFLINE_LEASE_PREFIX}.")));

    let now = 1_765_000_000;
    let verified = verify_offline_lease(
        &lease_str,
        app_id,
        &sign_kp.public_key(),
        &hwid,
        now,
        Some(now - 10),
        300,
    )?;
    assert_eq!(verified.payload, payload);
    assert!(verified.hwid_match.matched);
    assert_eq!(verified.hwid_match.score_pct, 100);

    // Trailing newline in .lic file is handled cleanly.
    let verified_ws = verify_offline_lease(
        &format!("  {lease_str}\n"),
        app_id,
        &sign_kp.public_key(),
        &hwid,
        now,
        None,
        300,
    )?;
    assert_eq!(verified_ws.payload.entitlement_id, payload.entitlement_id);

    // Perpetual lease (`expires_at: None`) passes far into the future, and
    // fuzzy 3-of-4 HWID drift passes while reporting `changed_factors`.
    let mut drifted_hwid = hwid;
    drifted_hwid.insert(
        FACTOR_CPU_SIG.to_owned(),
        compute_factor_digest(app_id, FACTOR_CPU_SIG, "Upgraded-CPU"),
    );
    let mut perpetual = payload;
    perpetual.entitlement_kind = EntitlementKind::Permanent;
    perpetual.expires_at = None;
    let perpetual_str = issue_offline_lease(&perpetual, &sign_kp)?;
    let verified_perpetual = verify_offline_lease_with_weights(
        &perpetual_str,
        app_id,
        &sign_kp.public_key(),
        &drifted_hwid,
        4_000_000_000,
        None,
        60,
        &HwidWeights::default(),
    )?;
    assert_eq!(verified_perpetual.payload.expires_at, None);
    assert_eq!(verified_perpetual.hwid_match.score_pct, 85);
    assert_eq!(
        verified_perpetual.hwid_match.changed_factors,
        vec![FACTOR_CPU_SIG]
    );
    Ok(())
}

#[test]
fn offline_lease_rejects_tampering_wrong_key_app_and_format() -> ProtoResult<()> {
    let app_id = fixed_app_id();
    let sign_kp = AppSignKeypair::generate();
    let wrong_sign_kp = AppSignKeypair::generate();
    let hwid = sample_hwid_factors(app_id);
    let payload = sample_lease_payload(app_id, hwid.clone());
    let lease_str = issue_offline_lease(&payload, &sign_kp)?;
    let now = 1_765_000_000;

    // 1. Tampered payload (even invalid JSON) rejected BEFORE JSON parsing with InvalidSignature!
    let parts: Vec<&str> = lease_str.split('.').collect();
    assert_eq!(parts.len(), 3);
    let tampered_not_json = format!(
        "{}.{}.{}",
        parts[0],
        encode_base64url(b"{{not valid json!!"),
        parts[2]
    );
    assert!(matches!(
        verify_offline_lease(
            &tampered_not_json,
            app_id,
            &sign_kp.public_key(),
            &hwid,
            now,
            None,
            300,
        ),
        Err(ProtoError::InvalidSignature)
    ));

    // 2. Domain separation: signing raw payload_b64 without `lizen-lease-v1:` prefix MUST fail.
    let raw_sig = sign_kp.sign(parts[1].as_bytes());
    let no_domain_lease = format!("{}.{}.{}", parts[0], parts[1], encode_base64url(&raw_sig));
    assert!(matches!(
        verify_offline_lease(
            &no_domain_lease,
            app_id,
            &sign_kp.public_key(),
            &hwid,
            now,
            None,
            300,
        ),
        Err(ProtoError::InvalidSignature)
    ));

    // 3. Wrong public key rejected.
    assert!(matches!(
        verify_offline_lease(
            &lease_str,
            app_id,
            &wrong_sign_kp.public_key(),
            &hwid,
            now,
            None,
            300,
        ),
        Err(ProtoError::InvalidSignature)
    ));

    // 4. Wrong app_id rejected.
    let other_app = Uuid::from_bytes([0xee; 16]);
    assert!(matches!(
        verify_offline_lease(
            &lease_str,
            other_app,
            &sign_kp.public_key(),
            &hwid,
            now,
            None,
            300,
        ),
        Err(ProtoError::AppIdMismatch { .. })
    ));

    // 5. Malformed prefix/segments rejected.
    assert!(matches!(
        verify_offline_lease(
            "LIZEN-LEASE-V2.abc.def",
            app_id,
            &sign_kp.public_key(),
            &hwid,
            now,
            None,
            60,
        ),
        Err(ProtoError::InvalidFormat(_))
    ));
    assert!(matches!(
        verify_offline_lease(
            "LIZEN-LEASE-V1.only_two_parts",
            app_id,
            &sign_kp.public_key(),
            &hwid,
            now,
            None,
            60,
        ),
        Err(ProtoError::InvalidFormat(_))
    ));
    Ok(())
}

#[test]
fn offline_lease_time_rollback_and_hwid_checks() -> ProtoResult<()> {
    let app_id = fixed_app_id();
    let sign_kp = AppSignKeypair::generate();
    let hwid = sample_hwid_factors(app_id);
    let payload = sample_lease_payload(app_id, hwid.clone());
    let lease_str = issue_offline_lease(&payload, &sign_kp)?;
    let now = 1_765_000_000;

    // Not yet valid rejected.
    assert!(matches!(
        verify_offline_lease(
            &lease_str,
            app_id,
            &sign_kp.public_key(),
            &hwid,
            payload.not_before - 1,
            None,
            300,
        ),
        Err(ProtoError::LeaseNotYetValid { .. })
    ));

    // Expired rejected.
    assert!(matches!(
        verify_offline_lease(
            &lease_str,
            app_id,
            &sign_kp.public_key(),
            &hwid,
            1_767_312_001,
            None,
            300,
        ),
        Err(ProtoError::LeaseExpired { .. })
    ));

    // Clock rollback beyond jitter rejected; within jitter accepted.
    assert!(matches!(
        verify_offline_lease(
            &lease_str,
            app_id,
            &sign_kp.public_key(),
            &hwid,
            now,
            Some(now + 301),
            300,
        ),
        Err(ProtoError::ClockRollback { .. })
    ));
    let jitter_ok = verify_offline_lease(
        &lease_str,
        app_id,
        &sign_kp.public_key(),
        &hwid,
        now,
        Some(now + 300),
        300,
    )?;
    assert_eq!(jitter_ok.payload.app_id, app_id);

    // Cross-device HWID rejected.
    let foreign_hwid = build_hwid_factors(
        app_id,
        [
            (FACTOR_BOARD_UUID, "OTHER-BOARD-UUID"),
            (FACTOR_DISK_SERIAL, "OTHER-DISK"),
            (FACTOR_OS_MACHINE_ID, "other-machine-id"),
            (FACTOR_CPU_SIG, "Other-CPU"),
        ],
    );
    assert!(matches!(
        verify_offline_lease(
            &lease_str,
            app_id,
            &sign_kp.public_key(),
            &foreign_hwid,
            now,
            None,
            300,
        ),
        Err(ProtoError::HwidMismatch {
            score_pct: 0,
            required_pct: 70
        })
    ));

    // Empty HWID factor set in lease is rejected on verify.
    let mut empty_hwid_lease = payload.clone();
    empty_hwid_lease.hwid_factors = HwidFactors::new();
    let empty_hwid_str = issue_offline_lease(&empty_hwid_lease, &sign_kp)?;
    assert!(matches!(
        verify_offline_lease(
            &empty_hwid_str,
            app_id,
            &sign_kp.public_key(),
            &hwid,
            now,
            None,
            60,
        ),
        Err(ProtoError::EmptyHwidFactors)
    ));

    // Invalid time window (`expires_at < not_before`) rejected on issue.
    let mut bad_window = payload;
    bad_window.expires_at = Some(bad_window.not_before - 1);
    assert!(matches!(
        issue_offline_lease(&bad_window, &sign_kp),
        Err(ProtoError::LeaseInvalidTimeWindow { .. })
    ));
    Ok(())
}

// ===========================================================================
// 4. Static Vault Envelope Encryption Tests
// ===========================================================================

#[test]
fn vault_roundtrip_rotation_and_substitution_attacks() -> ProtoResult<()> {
    let k1 = MasterKey::new("k1", [0x31; 32])?;
    let k2 = MasterKey::new("k2", [0x42; 32])?;

    let mut ring = MasterKeyRing::new(k1.clone());
    let ctx = VaultContext::new("applications", "0194f1a2-0001", "ed25519_priv_key_enc");
    let secret_bytes = b"ed25519-private-seed-32-bytes-ok";

    let sealed_v1 = vault_seal(&ring, &ctx, secret_bytes)?;
    assert!(sealed_v1.starts_with("v1:k1:"));
    assert_eq!(inspect_key_id(&sealed_v1)?, "k1");

    let opened_v1 = vault_open(&ring, &ctx, &sealed_v1)?;
    assert_eq!(opened_v1.as_slice(), secret_bytes);

    // Empty plaintext roundtrip works cleanly too.
    let sealed_empty = vault_seal_with_key(&k1, &ctx, b"")?;
    let opened_empty = vault_open_with_key(&k1, &ctx, &sealed_empty)?;
    assert!(opened_empty.is_empty());

    // Smooth key rotation: add k2 as active while keeping k1 for decryption.
    ring.rotate_to(k2.clone())?;
    assert_eq!(ring.active_key_id(), "k2");
    assert_eq!(ring.len(), 2);

    // Old k1 ciphertext still decrypts via ring.
    assert_eq!(
        vault_open(&ring, &ctx, &sealed_v1)?.as_slice(),
        secret_bytes
    );

    // Re-encrypt migrates ciphertext to active key k2.
    let sealed_v2 = vault_reencrypt(&ring, &ctx, &sealed_v1)?;
    assert!(sealed_v2.starts_with("v1:k2:"));
    assert_eq!(inspect_key_id(&sealed_v2)?, "k2");

    // Once k1 is retired (new ring containing only k2), k2 ciphertext opens,
    // while old k1 ciphertext is rejected with KeyNotFound.
    let k2_only_ring = MasterKeyRing::new(k2);
    assert_eq!(
        vault_open(&k2_only_ring, &ctx, &sealed_v2)?.as_slice(),
        secret_bytes
    );
    assert!(matches!(
        vault_open(&k2_only_ring, &ctx, &sealed_v1),
        Err(ProtoError::KeyNotFound(ref id)) if id == "k1"
    ));

    // ATTACK 1: Cross-row substitution (copying row A ciphertext into row B).
    let other_row_ctx = VaultContext::new("applications", "0194f1a2-0002", "ed25519_priv_key_enc");
    assert!(matches!(
        vault_open(&ring, &other_row_ctx, &sealed_v2),
        Err(ProtoError::DecryptionFailed)
    ));

    // ATTACK 2: Cross-column substitution (copying Ed25519 column into X25519 column).
    let other_col_ctx = VaultContext::new("applications", "0194f1a2-0001", "x25519_priv_key_enc");
    assert!(matches!(
        vault_open(&ring, &other_col_ctx, &sealed_v2),
        Err(ProtoError::DecryptionFailed)
    ));

    // ATTACK 3: Cross-table substitution.
    let other_table_ctx =
        VaultContext::new("payment_channels", "0194f1a2-0001", "ed25519_priv_key_enc");
    assert!(matches!(
        vault_open(&ring, &other_table_ctx, &sealed_v2),
        Err(ProtoError::DecryptionFailed)
    ));

    // ATTACK 4: Tampered ciphertext bit flip.
    let mut parts: Vec<&str> = sealed_v2.split(':').collect();
    assert_eq!(parts.len(), 3);
    let flipped_payload = flip_one_bit_b64(parts[2])?;
    parts[2] = &flipped_payload;
    let tampered = parts.join(":");
    assert!(matches!(
        vault_open(&ring, &ctx, &tampered),
        Err(ProtoError::DecryptionFailed)
    ));

    // Invalid formats rejected.
    for bad in [
        "",
        "v2:k2:aaaa",
        "v1:k2",
        "v1:k2:a:b",
        "v1::aaaa",
        "v1:k2:AAAA", // shorter than 24B nonce + 16B tag
    ] {
        assert!(
            vault_open(&ring, &ctx, bad).is_err(),
            "expected failure for {bad:?}"
        );
    }

    // Invalid VaultContext rejected.
    assert!(matches!(
        vault_seal(&ring, &VaultContext::new("bad:table", "1", "f"), b"x"),
        Err(ProtoError::InvalidVaultContext(_))
    ));
    assert!(matches!(
        vault_seal(&ring, &VaultContext::new("t", "1", "bad:field"), b"x"),
        Err(ProtoError::InvalidVaultContext(_))
    ));
    Ok(())
}

#[test]
fn vault_deterministic_seal_and_reencrypt() -> ProtoResult<()> {
    let k1 = MasterKey::new("k1", [0x55; 32])?;
    let k2 = MasterKey::new("k2", [0x66; 32])?;
    let ctx = VaultContext::new("remote_vars", "var-01", "value_enc");

    let mut rng_a = DeterministicTestRng::from_seed([0x77; 32]);
    let mut rng_b = DeterministicTestRng::from_seed([0x77; 32]);
    let c1 = vault_seal_with_key_and_rng(&k1, &ctx, b"secret-value", &mut rng_a)?;
    let c2 = vault_seal_with_key_and_rng(&k1, &ctx, b"secret-value", &mut rng_b)?;
    assert_eq!(c1, c2);

    let ring = MasterKeyRing::from_keys("k2", [k1, k2])?;
    let mut rng_r1 = DeterministicTestRng::from_seed([0x88; 32]);
    let mut rng_r2 = DeterministicTestRng::from_seed([0x88; 32]);
    let r1 = vault_reencrypt_with_rng(&ring, &ctx, &c1, &mut rng_r1)?;
    let r2 = vault_reencrypt_with_rng(&ring, &ctx, &c1, &mut rng_r2)?;
    assert_eq!(r1, r2);
    assert!(r1.starts_with("v1:k2:"));

    let mut rng_s = DeterministicTestRng::from_seed([0x99; 32]);
    let sealed_active = vault_seal_with_rng(&ring, &ctx, b"active", &mut rng_s)?;
    assert_eq!(
        vault_open(&ring, &ctx, &sealed_active)?.as_slice(),
        b"active"
    );
    Ok(())
}

// ===========================================================================
// 5. Secret Hygiene, Redacted Debug, Zeroize, and Hashing Tests
// ===========================================================================

#[test]
fn debug_redaction_and_zeroize_prevent_secret_leaks() -> ProtoResult<()> {
    let sign_seed = [
        0xde, 0xad, 0xbe, 0xef, 0x13, 0x37, 0x42, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x23, 0x45,
        0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x11, 0x22,
        0x33, 0x44,
    ];
    let kex_seed = [0xab; 32];
    let master_bytes = [0xcd; 32];

    let mut sign_kp = AppSignKeypair::from_bytes(sign_seed);
    let mut kex_kp = AppKexKeypair::from_bytes(kex_seed);
    let mut master = MasterKey::new("k-prod-2026", master_bytes)?;
    let mut ring = MasterKeyRing::new(master.clone());

    let (_, mut session) = seal_request(
        fixed_app_id(),
        &kex_kp.public_key(),
        sign_kp.public_key(),
        1_764_720_000,
        b"ping",
    )?;

    let sign_dbg = format!("{sign_kp:?}");
    let kex_dbg = format!("{kex_kp:?}");
    let master_dbg = format!("{master:?}");
    let ring_dbg = format!("{ring:?}");
    let session_dbg = format!("{session:?}");

    assert_eq!(sign_dbg, "AppSignKeypair([REDACTED])");
    assert_eq!(kex_dbg, "AppKexKeypair([REDACTED])");
    assert_eq!(master_dbg, "MasterKey([REDACTED])");
    assert_eq!(session_dbg, "ClientRequestSession([REDACTED])");
    assert!(ring_dbg.contains("[REDACTED]"));

    // Assert none of the Base64URL or hex encodings of real key material appear.
    let sign_b64 = encode_base64url(&sign_seed);
    let kex_b64 = encode_base64url(&kex_seed);
    let master_b64 = encode_base64url(&master_bytes);
    assert!(!sign_dbg.contains(&sign_b64));
    assert!(!kex_dbg.contains(&kex_b64));
    assert!(!master_dbg.contains(&master_b64));
    assert!(!ring_dbg.contains(&master_b64));
    assert!(!ring_dbg.contains("205")); // 0xcd in decimal

    // Verify explicit Zeroize clears secret bytes.
    sign_kp.zeroize();
    assert_eq!(*sign_kp.to_secret_bytes(), [0u8; 32]);

    kex_kp.zeroize();
    assert_eq!(*kex_kp.to_secret_bytes(), [0u8; 32]);

    master.zeroize();
    assert_eq!(*master.to_secret_bytes(), [0u8; 32]);

    ring.zeroize();
    assert!(ring.is_empty());

    session.zeroize();
    assert_eq!(*session.client_nonce(), [0u8; NONCE_LEN]);
    Ok(())
}

#[test]
fn license_key_and_token_hashing_and_ct_eq() {
    let app_a = fixed_app_id();
    let app_b = Uuid::from_bytes([0xfe; 16]);

    let key_hash_a1 = hash_license_key(app_a, "LIZEN-KEY-001");
    let key_hash_a2 = hash_license_key(app_a, "LIZEN-KEY-001");
    let key_hash_b = hash_license_key(app_b, "LIZEN-KEY-001");
    assert!(ct_eq_str(&key_hash_a1, &key_hash_a2));
    assert!(!ct_eq_str(&key_hash_a1, &key_hash_b));

    let tok_hash_1 = hash_token("LIZEN-KEY-001");
    let tok_hash_2 = hash_token("LIZEN-KEY-001");
    assert!(ct_eq_str(&tok_hash_1, &tok_hash_2));
    // Domain separation ensures license key hashes never collide with token hashes.
    assert!(!ct_eq_str(&key_hash_a1, &tok_hash_1));

    assert!(ct_eq_bytes(b"secret", b"secret"));
    assert!(!ct_eq_bytes(b"secret", b"secreT"));
    assert!(!ct_eq_bytes(b"secret", b"secret!"));
}

#[test]
fn key_encoding_roundtrips_and_ring_validation() -> ProtoResult<()> {
    let mut rng = DeterministicTestRng::from_seed([0x44; 32]);
    let sign_kp = AppSignKeypair::generate_with_rng(&mut rng);
    let sign_priv_b64 = encode_base64url(&*sign_kp.to_secret_bytes());
    let sign_kp2 = AppSignKeypair::from_base64url(&sign_priv_b64)?;
    assert_eq!(sign_kp.public_key(), sign_kp2.public_key());

    let sign_pub_b64 = sign_kp.public_key().to_base64url();
    let sign_pub2 = AppSignPublicKey::from_base64url(&sign_pub_b64)?;
    assert_eq!(sign_kp.public_key(), sign_pub2);
    let sig = sign_kp.sign(b"lizen-verify");
    sign_pub2.verify_strict_slice(b"lizen-verify", &sig)?;
    assert!(matches!(
        sign_pub2.verify_strict_slice(b"lizen-verify", &[0u8; 63]),
        Err(ProtoError::InvalidLength {
            field: "ed25519_sig",
            expected: 64,
            actual: 63
        })
    ));

    let kex_kp = AppKexKeypair::generate_with_rng(&mut rng);
    let kex_priv_b64 = encode_base64url(&*kex_kp.to_secret_bytes());
    let kex_kp2 = AppKexKeypair::from_base64url(&kex_priv_b64)?;
    assert_eq!(kex_kp.public_key(), kex_kp2.public_key());
    let kex_pub2 = AppKexPublicKey::from_base64url(&kex_kp.public_key().to_base64url())?;
    assert_eq!(kex_kp.public_key(), kex_pub2);

    let mk1 = MasterKey::generate_with_rng("k1", &mut rng)?;
    let mk1_b64 = encode_base64url(&*mk1.to_secret_bytes());
    let mk1_reloaded = MasterKey::from_base64url("k1", &mk1_b64)?;
    assert_eq!(*mk1.to_secret_bytes(), *mk1_reloaded.to_secret_bytes());

    // Invalid key_ids rejected.
    assert!(matches!(
        MasterKey::new("", [1u8; 32]),
        Err(ProtoError::InvalidKey(_))
    ));
    assert!(matches!(
        MasterKey::new("bad:id", [1u8; 32]),
        Err(ProtoError::InvalidKey(_))
    ));
    assert!(matches!(
        MasterKey::new("bad id", [1u8; 32]),
        Err(ProtoError::InvalidKey(_))
    ));

    // MasterKeyRing validation: duplicate, empty, missing active, set_active.
    assert!(matches!(
        MasterKeyRing::from_keys("k1", std::iter::empty()),
        Err(ProtoError::EmptyKeyRing)
    ));
    let mk2 = MasterKey::generate_with_rng("k2", &mut rng)?;
    let mut key_ring = MasterKeyRing::from_keys("k1", [mk1.clone(), mk2])?;
    assert!(matches!(
        key_ring.add_key(mk1),
        Err(ProtoError::DuplicateKeyId(_))
    ));
    key_ring.set_active("k2")?;
    assert_eq!(key_ring.active_key_id(), "k2");
    assert!(matches!(
        key_ring.set_active("missing"),
        Err(ProtoError::KeyNotFound(_))
    ));
    Ok(())
}
