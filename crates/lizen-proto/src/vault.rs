//! Static envelope encryption (`XChaCha20-Poly1305` + `HKDF-SHA256`) for
//! sensitive server-side database columns (private keys, payment credentials,
//! encrypted remote variables).
//!
//! Ciphertext format:
//! `v1:<key_id>:<base64url(24B_nonce || xchacha20poly1305_ciphertext_with_tag)>`
//!
//! Both the derived field-level subkey (DEK) and the AEAD AAD are bound to
//! `(table, record_id, field)`, preventing cross-row and cross-column
//! ciphertext substitution attacks even with full database write access.

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand_core::CryptoRng;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::{ProtoError, ProtoResult};
use crate::keys::{
    ct_eq_str, decode_base64url, encode_base64url, validate_key_id, MasterKey, MasterKeyRing,
};

/// Wire prefix identifying Vault Envelope Encryption v1.
pub const VAULT_VERSION_PREFIX: &str = "v1";

/// `XChaCha20-Poly1305` extended nonce length in bytes (192 bits).
pub const VAULT_NONCE_LEN: usize = 24;

const VAULT_DEK_LEN: usize = 32;
const VAULT_TAG_LEN: usize = 16;

const VAULT_HKDF_SALT: &[u8] = b"lizen-vault-v1";
const VAULT_DEK_INFO_PREFIX: &[u8] = b"lizen-vault-v1-dek";
const VAULT_AAD_PREFIX: &str = "lizen-vault-v1:";

/// Context binding a vault ciphertext to a specific database table, row, and
/// column to prevent cross-row / cross-column substitution attacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VaultContext<'a> {
    /// Logical table name (e.g. `"applications"`, `"payment_channels"`).
    pub table: &'a str,
    /// Stable primary key / record identifier (e.g. application UUID string).
    pub record_id: &'a str,
    /// Column or field name (e.g. `"ed25519_priv_key_enc"`).
    pub field: &'a str,
}

impl<'a> VaultContext<'a> {
    /// Constructs a new [`VaultContext`].
    pub const fn new(table: &'a str, record_id: &'a str, field: &'a str) -> Self {
        Self {
            table,
            record_id,
            field,
        }
    }

    fn validate(&self) -> ProtoResult<()> {
        if self.table.is_empty() {
            return Err(ProtoError::InvalidVaultContext("table must not be empty"));
        }
        if self.table.contains(':') {
            return Err(ProtoError::InvalidVaultContext(
                "table must not contain ':'",
            ));
        }
        if self.record_id.is_empty() {
            return Err(ProtoError::InvalidVaultContext(
                "record_id must not be empty",
            ));
        }
        if self.field.is_empty() {
            return Err(ProtoError::InvalidVaultContext("field must not be empty"));
        }
        if self.field.contains(':') {
            return Err(ProtoError::InvalidVaultContext(
                "field must not contain ':'",
            ));
        }
        Ok(())
    }

    /// Builds canonical AAD: `"lizen-vault-v1:" || table || ":" || record_id || ":" || field`.
    ///
    /// Because `table` and `field` forbid `':'`, this encoding is injective
    /// across all valid `(table, record_id, field)` triples.
    fn build_aad(&self) -> String {
        let mut aad = String::with_capacity(
            VAULT_AAD_PREFIX.len()
                + self.table.len()
                + 1
                + self.record_id.len()
                + 1
                + self.field.len(),
        );
        aad.push_str(VAULT_AAD_PREFIX);
        aad.push_str(self.table);
        aad.push(':');
        aad.push_str(self.record_id);
        aad.push(':');
        aad.push_str(self.field);
        aad
    }
}

/// Seals `plaintext` using the active master key in `key_ring` and the default CSPRNG.
pub fn seal(
    key_ring: &MasterKeyRing,
    ctx: &VaultContext<'_>,
    plaintext: &[u8],
) -> ProtoResult<String> {
    let mut rng = rand::rng();
    seal_with_rng(key_ring, ctx, plaintext, &mut rng)
}

/// Deterministic variant of [`seal`] accepting a caller-provided CSPRNG.
pub fn seal_with_rng<R: CryptoRng + ?Sized>(
    key_ring: &MasterKeyRing,
    ctx: &VaultContext<'_>,
    plaintext: &[u8],
    rng: &mut R,
) -> ProtoResult<String> {
    let active_key = key_ring.active_key()?;
    seal_with_key_and_rng(active_key, ctx, plaintext, rng)
}

/// Seals `plaintext` directly with a single [`MasterKey`] and the default CSPRNG.
pub fn seal_with_key(
    master_key: &MasterKey,
    ctx: &VaultContext<'_>,
    plaintext: &[u8],
) -> ProtoResult<String> {
    let mut rng = rand::rng();
    seal_with_key_and_rng(master_key, ctx, plaintext, &mut rng)
}

/// Deterministic variant of [`seal_with_key`] accepting a caller-provided CSPRNG.
pub fn seal_with_key_and_rng<R: CryptoRng + ?Sized>(
    master_key: &MasterKey,
    ctx: &VaultContext<'_>,
    plaintext: &[u8],
    rng: &mut R,
) -> ProtoResult<String> {
    ctx.validate()?;

    let dek = derive_field_dek(master_key, ctx)?;
    let aad = ctx.build_aad();

    let mut nonce_bytes = [0u8; VAULT_NONCE_LEN];
    rng.fill_bytes(&mut nonce_bytes);

    let cipher = XChaCha20Poly1305::new(&Key::from(*dek));
    let xnonce = XNonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &xnonce,
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| ProtoError::EncryptionFailed)?;

    let mut combined = Vec::with_capacity(VAULT_NONCE_LEN + ciphertext.len());
    combined.extend_from_slice(&nonce_bytes);
    combined.extend_from_slice(&ciphertext);

    let payload_b64 = encode_base64url(&combined);
    Ok(format!(
        "{VAULT_VERSION_PREFIX}:{}:{payload_b64}",
        master_key.key_id()
    ))
}

/// Extracts the `<key_id>` header from an encoded vault ciphertext without
/// decrypting it (useful for identifying records pending key rotation).
pub fn inspect_key_id(encoded: &str) -> ProtoResult<&str> {
    let (key_id, _) = parse_vault_envelope(encoded)?;
    Ok(key_id)
}

/// Decrypts a vault ciphertext by looking up its `<key_id>` in `ring`.
///
/// The returned plaintext is wrapped in [`Zeroizing`] so decrypted secret
/// material is wiped on drop.
pub fn open(
    ring: &MasterKeyRing,
    ctx: &VaultContext<'_>,
    encoded: &str,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    ctx.validate()?;
    let (key_id, payload_b64) = parse_vault_envelope(encoded)?;
    let master_key = ring.get(key_id)?;
    decrypt_parsed(master_key, ctx, payload_b64)
}

/// Decrypts a vault ciphertext using a single [`MasterKey`].
///
/// Fails with [`ProtoError::KeyNotFound`] if the ciphertext's `<key_id>` does
/// not match `master_key.key_id()`.
pub fn open_with_key(
    master_key: &MasterKey,
    ctx: &VaultContext<'_>,
    encoded: &str,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    ctx.validate()?;
    let (key_id, payload_b64) = parse_vault_envelope(encoded)?;
    if !ct_eq_str(key_id, master_key.key_id()) {
        return Err(ProtoError::KeyNotFound(key_id.to_owned()));
    }
    decrypt_parsed(master_key, ctx, payload_b64)
}

/// Smoothly rotates a vault ciphertext by decrypting with its historical key in
/// `key_ring` and re-encrypting under `key_ring.active_key()` with a fresh nonce.
pub fn reencrypt(
    key_ring: &MasterKeyRing,
    ctx: &VaultContext<'_>,
    encoded: &str,
) -> ProtoResult<String> {
    let mut rng = rand::rng();
    reencrypt_with_rng(key_ring, ctx, encoded, &mut rng)
}

/// Deterministic variant of [`reencrypt`] accepting a caller-provided CSPRNG.
pub fn reencrypt_with_rng<R: CryptoRng + ?Sized>(
    key_ring: &MasterKeyRing,
    ctx: &VaultContext<'_>,
    encoded: &str,
    rng: &mut R,
) -> ProtoResult<String> {
    let plaintext = open(key_ring, ctx, encoded)?;
    seal_with_rng(key_ring, ctx, &plaintext, rng)
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn parse_vault_envelope(encoded: &str) -> ProtoResult<(&str, &str)> {
    let mut parts = encoded.split(':');
    let Some(version) = parts.next() else {
        return Err(ProtoError::InvalidFormat("empty vault ciphertext"));
    };
    let Some(key_id) = parts.next() else {
        return Err(ProtoError::InvalidFormat("vault ciphertext missing key_id"));
    };
    let Some(payload_b64) = parts.next() else {
        return Err(ProtoError::InvalidFormat(
            "vault ciphertext missing payload",
        ));
    };
    if parts.next().is_some() {
        return Err(ProtoError::InvalidFormat(
            "vault ciphertext contains unexpected extra segments",
        ));
    }
    if version != VAULT_VERSION_PREFIX {
        return Err(ProtoError::InvalidFormat(
            "vault ciphertext version prefix must be v1",
        ));
    }
    validate_key_id(key_id)?;
    if payload_b64.is_empty() {
        return Err(ProtoError::InvalidFormat(
            "vault ciphertext payload must not be empty",
        ));
    }
    Ok((key_id, payload_b64))
}

fn decrypt_parsed(
    master_key: &MasterKey,
    ctx: &VaultContext<'_>,
    payload_b64: &str,
) -> ProtoResult<Zeroizing<Vec<u8>>> {
    let combined = decode_base64url(payload_b64)?;
    if combined.len() < VAULT_NONCE_LEN + VAULT_TAG_LEN {
        return Err(ProtoError::InvalidFormat(
            "vault ciphertext shorter than nonce + authentication tag",
        ));
    }

    let (nonce_slice, ct_bytes) = combined.split_at(VAULT_NONCE_LEN);
    let nonce_bytes: [u8; VAULT_NONCE_LEN] =
        nonce_slice
            .try_into()
            .map_err(|_| ProtoError::InvalidLength {
                field: "vault.nonce",
                expected: VAULT_NONCE_LEN,
                actual: nonce_slice.len(),
            })?;

    let dek = derive_field_dek(master_key, ctx)?;
    let aad = ctx.build_aad();

    let cipher = XChaCha20Poly1305::new(&Key::from(*dek));
    let xnonce = XNonce::from(nonce_bytes);
    let plaintext = cipher
        .decrypt(
            &xnonce,
            Payload {
                msg: ct_bytes,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| ProtoError::DecryptionFailed)?;

    Ok(Zeroizing::new(plaintext))
}

fn derive_field_dek(
    master_key: &MasterKey,
    ctx: &VaultContext<'_>,
) -> ProtoResult<Zeroizing<[u8; VAULT_DEK_LEN]>> {
    let key_id_len = encode_u32_len(master_key.key_id().len())?;
    let table_len = encode_u32_len(ctx.table.len())?;
    let record_id_len = encode_u32_len(ctx.record_id.len())?;
    let field_len = encode_u32_len(ctx.field.len())?;

    let hkdf = Hkdf::<Sha256>::new(Some(VAULT_HKDF_SALT), master_key.as_bytes());
    let mut dek = Zeroizing::new([0u8; VAULT_DEK_LEN]);
    hkdf.expand_multi_info(
        &[
            VAULT_DEK_INFO_PREFIX,
            &key_id_len,
            master_key.key_id().as_bytes(),
            &table_len,
            ctx.table.as_bytes(),
            &record_id_len,
            ctx.record_id.as_bytes(),
            &field_len,
            ctx.field.as_bytes(),
        ],
        &mut *dek,
    )
    .map_err(|_| ProtoError::KeyDerivationFailed)?;

    Ok(dek)
}

fn encode_u32_len(len: usize) -> ProtoResult<[u8; 4]> {
    let len_u32 = u32::try_from(len)
        .map_err(|_| ProtoError::InvalidVaultContext("vault context segment exceeds u32::MAX"))?;
    Ok(len_u32.to_be_bytes())
}
