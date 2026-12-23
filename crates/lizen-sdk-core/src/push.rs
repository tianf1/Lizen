#![forbid(unsafe_code)]

//! Verification of Ed25519-signed WebSocket push frames.

use lizen_proto::{decode_base64url_array, AppSignPublicKey, HeartbeatCommand, ED25519_SIG_LEN};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::error::SdkError;

const WS_PUSH_DOMAIN: &[u8] = b"lizen-v1-ws-push:";

/// Parsed and authenticated push frame delivered to the host callback.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushFrame {
    /// Frame schema version (`1`).
    pub v: u8,
    /// Frame type (`"push"`).
    #[serde(rename = "type")]
    pub frame_type: String,
    /// Application UUID bound to this frame.
    pub app_id: Uuid,
    /// Target session UUID, or `None` for application-wide events.
    pub session_id: Option<Uuid>,
    /// Authenticated server command.
    pub command: HeartbeatCommand,
    /// Server timestamp included in the signed transcript.
    pub ts: i64,
    /// Signed JSON payload object.
    pub payload: Value,
    /// `Base64URL` Ed25519 signature.
    pub sig: String,
}

/// Serializes a command using the exact ASCII token used by the server.
pub(crate) const fn heartbeat_command_str(command: HeartbeatCommand) -> &'static str {
    match command {
        HeartbeatCommand::Ok => "ok",
        HeartbeatCommand::Kick => "kick",
        HeartbeatCommand::UpdateRequired => "update_required",
        HeartbeatCommand::Announcement => "announcement",
    }
}

/// Strictly verifies a raw WebSocket text frame against the embedded app key.
///
/// The transcript is
/// `"lizen-v1-ws-push:" || app_id(16) || be64(ts) || command_ascii || canonical_payload_json`.
pub fn verify_push_frame(
    raw_json: &str,
    expected_app_id: Uuid,
    app_sign_pub: &AppSignPublicKey,
) -> Result<PushFrame, SdkError> {
    if raw_json.len() > 64 * 1024 {
        return Err(SdkError::CryptoVerify("push frame too large".to_owned()));
    }
    let frame: PushFrame = serde_json::from_str(raw_json)
        .map_err(|error| SdkError::CryptoVerify(format!("malformed push frame: {error}")))?;
    if frame.v != 1 || frame.frame_type != "push" || frame.app_id != expected_app_id {
        return Err(SdkError::CryptoVerify(
            "push frame header does not match protocol or application".to_owned(),
        ));
    }
    if frame.command == HeartbeatCommand::Kick && frame.session_id.is_none() {
        return Err(SdkError::CryptoVerify(
            "kick push frame must bind an explicit session_id".to_owned(),
        ));
    }
    let payload_bytes = serde_json::to_vec(&frame.payload).map_err(|error| {
        SdkError::CryptoVerify(format!("payload serialization failed: {error}"))
    })?;
    let command = heartbeat_command_str(frame.command);
    let mut transcript = Vec::with_capacity(18 + 16 + 8 + command.len() + payload_bytes.len());
    transcript.extend_from_slice(WS_PUSH_DOMAIN);
    transcript.extend_from_slice(expected_app_id.as_bytes());
    transcript.extend_from_slice(&frame.ts.to_be_bytes());
    transcript.extend_from_slice(command.as_bytes());
    transcript.extend_from_slice(&payload_bytes);
    let signature = decode_base64url_array::<ED25519_SIG_LEN>(&frame.sig, "push.sig")
        .map_err(|error| SdkError::CryptoVerify(error.to_string()))?;
    app_sign_pub
        .verify_strict(&transcript, &signature)
        .map_err(|error| SdkError::CryptoVerify(error.to_string()))?;
    Ok(frame)
}

/// Checks whether a verified push timestamp is within the client freshness window.
pub(crate) fn push_frame_is_fresh(
    frame: &PushFrame,
    now_unix_secs: i64,
    max_skew_secs: u64,
) -> bool {
    frame.ts.abs_diff(now_unix_secs) <= max_skew_secs
}

#[cfg(test)]
mod tests {
    use super::*;
    use lizen_proto::{encode_base64url, AppSignKeypair};

    fn signed_frame(
        keypair: &AppSignKeypair,
        app_id: Uuid,
        session_id: Uuid,
        command: HeartbeatCommand,
        ts: i64,
        payload: &Value,
    ) -> String {
        let payload_bytes = serde_json::to_vec(&payload).expect("payload");
        let mut transcript = Vec::new();
        transcript.extend_from_slice(WS_PUSH_DOMAIN);
        transcript.extend_from_slice(app_id.as_bytes());
        transcript.extend_from_slice(&ts.to_be_bytes());
        transcript.extend_from_slice(heartbeat_command_str(command).as_bytes());
        transcript.extend_from_slice(&payload_bytes);
        let signature = keypair.sign(&transcript);
        serde_json::json!({
            "v": 1,
            "type": "push",
            "app_id": app_id,
            "session_id": session_id,
            "command": command,
            "ts": ts,
            "payload": payload,
            "sig": encode_base64url(&signature),
        })
        .to_string()
    }

    #[test]
    fn websocket_push_valid_signature_passes() {
        let keypair = AppSignKeypair::generate();
        let app_id = Uuid::now_v7();
        let session_id = Uuid::now_v7();
        let raw = signed_frame(
            &keypair,
            app_id,
            session_id,
            HeartbeatCommand::Kick,
            1_764_720_000,
            &serde_json::json!({"message": "revoked"}),
        );
        let verified =
            verify_push_frame(&raw, app_id, &keypair.public_key()).expect("valid signature");
        assert_eq!(verified.command, HeartbeatCommand::Kick);
        assert_eq!(verified.session_id, Some(session_id));
    }

    #[test]
    fn websocket_push_tampered_command_ts_or_payload_is_rejected() {
        let keypair = AppSignKeypair::generate();
        let app_id = Uuid::now_v7();
        let raw = signed_frame(
            &keypair,
            app_id,
            Uuid::now_v7(),
            HeartbeatCommand::Announcement,
            1_764_720_000,
            &serde_json::json!({"message": "hello"}),
        );
        let mut value: Value = serde_json::from_str(&raw).expect("frame json");
        let original = value.clone();

        value["command"] = serde_json::json!("kick");
        assert!(
            verify_push_frame(&value.to_string(), app_id, &keypair.public_key()).is_err(),
            "tampered command must fail"
        );
        value = original.clone();
        value["ts"] = serde_json::json!(1_764_720_001_i64);
        assert!(
            verify_push_frame(&value.to_string(), app_id, &keypair.public_key()).is_err(),
            "tampered timestamp must fail"
        );
        value = original;
        value["payload"] = serde_json::json!({"message": "changed"});
        assert!(
            verify_push_frame(&value.to_string(), app_id, &keypair.public_key()).is_err(),
            "tampered payload must fail"
        );
    }

    #[test]
    fn websocket_push_wrong_public_key_is_rejected() {
        let signer = AppSignKeypair::generate();
        let wrong = AppSignKeypair::generate();
        let app_id = Uuid::now_v7();
        let raw = signed_frame(
            &signer,
            app_id,
            Uuid::now_v7(),
            HeartbeatCommand::Kick,
            1_764_720_000,
            &serde_json::json!({}),
        );
        assert!(verify_push_frame(&raw, app_id, &wrong.public_key()).is_err());
    }

    #[test]
    fn websocket_push_kick_requires_session_and_fresh_timestamp() {
        let keypair = AppSignKeypair::generate();
        let app_id = Uuid::now_v7();
        let missing_session = signed_frame(
            &keypair,
            app_id,
            Uuid::nil(),
            HeartbeatCommand::Kick,
            1_764_720_000,
            &serde_json::json!({}),
        );
        let mut value: Value = serde_json::from_str(&missing_session).expect("frame");
        value["session_id"] = Value::Null;
        assert!(verify_push_frame(&value.to_string(), app_id, &keypair.public_key()).is_err());

        let raw = signed_frame(
            &keypair,
            app_id,
            Uuid::now_v7(),
            HeartbeatCommand::Kick,
            1_764_720_000,
            &serde_json::json!({}),
        );
        let frame =
            verify_push_frame(&raw, app_id, &keypair.public_key()).expect("signed kick frame");
        assert!(push_frame_is_fresh(&frame, 1_764_720_100, 300));
        assert!(!push_frame_is_fresh(&frame, 1_764_720_301, 300));
        assert!(!push_frame_is_fresh(&frame, 1_764_719_000, 300));
    }
}
