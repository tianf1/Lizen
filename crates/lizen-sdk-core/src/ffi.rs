#![allow(unsafe_code)]
#![allow(clippy::borrow_as_ptr)]
#![allow(clippy::not_unsafe_ptr_arg_deref)]

//! Stable C ABI for thin C/C++, C#/.NET, Python, and EPL wrappers.
//!
//! All raw-pointer access is isolated in this module, every unsafe block is
//! documented, and every exported function catches unwinding panics.

use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use serde::Serialize;
use zeroize::Zeroizing;

use crate::client::LizenClient as SdkClient;
use crate::config::SdkConfig;
use crate::error::SdkError;

/// Unified C ABI status codes.
#[allow(non_camel_case_types)]
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LizenStatus {
    /// Success.
    LIZEN_OK = 0,
    /// Invalid argument, UTF-8, JSON, or configuration.
    LIZEN_ERR_INVALID_ARG = -1,
    /// Network, DNS, HTTP, or WebSocket failure.
    LIZEN_ERR_NETWORK = -2,
    /// Valid certificate chain did not match any configured SPKI pin.
    LIZEN_ERR_TLS_PIN_MISMATCH = -3,
    /// Signature, nonce, AEAD, or envelope verification failed.
    LIZEN_ERR_CRYPTO_VERIFY = -4,
    /// Signed server business error.
    LIZEN_ERR_SERVER = -5,
    /// Session was kicked or hit token-rotation conflict.
    LIZEN_ERR_SESSION_KICKED = -6,
    /// Offline lease is malformed, forged, or not yet valid.
    LIZEN_ERR_LEASE_INVALID = -7,
    /// Offline lease expired.
    LIZEN_ERR_LEASE_EXPIRED = -8,
    /// Local HWID did not satisfy the lease policy.
    LIZEN_ERR_HWID_MISMATCH = -9,
    /// Local clock rollback exceeded allowed jitter.
    LIZEN_ERR_CLOCK_ROLLBACK = -10,
    /// No active local session.
    LIZEN_ERR_NO_SESSION = -11,
    /// A panic was caught at the FFI boundary.
    LIZEN_ERR_INTERNAL_PANIC = -99,
}

/// Opaque C client handle.
pub struct LizenClient {
    inner: SdkClient,
}

impl std::fmt::Debug for LizenClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("LizenClient").field(&"[OPAQUE]").finish()
    }
}

/// Host callback implemented in C for verified WebSocket push events.
pub type LizenPushCallback = Option<unsafe extern "C" fn(*const c_char, *mut c_void)>;

#[derive(Serialize)]
struct ErrorBody<'a> {
    status: i32,
    code: &'a str,
    message: String,
}

fn status_for(error: &SdkError) -> i32 {
    match error {
        SdkError::InvalidArgument(_) | SdkError::Config(_) => {
            LizenStatus::LIZEN_ERR_INVALID_ARG as i32
        }
        SdkError::Network(_) => LizenStatus::LIZEN_ERR_NETWORK as i32,
        SdkError::TlsPinMismatch => LizenStatus::LIZEN_ERR_TLS_PIN_MISMATCH as i32,
        SdkError::CryptoVerify(_) => LizenStatus::LIZEN_ERR_CRYPTO_VERIFY as i32,
        // -99 is reserved for panics caught at the FFI boundary; ordinary
        // server and internal failures use the stable generic error status.
        SdkError::Server { .. } | SdkError::Internal(_) => LizenStatus::LIZEN_ERR_SERVER as i32,
        SdkError::SessionKicked(_) => LizenStatus::LIZEN_ERR_SESSION_KICKED as i32,
        SdkError::LeaseInvalid(_) => LizenStatus::LIZEN_ERR_LEASE_INVALID as i32,
        SdkError::LeaseExpired(_) => LizenStatus::LIZEN_ERR_LEASE_EXPIRED as i32,
        SdkError::HwidMismatch(_) => LizenStatus::LIZEN_ERR_HWID_MISMATCH as i32,
        SdkError::ClockRollback(_) => LizenStatus::LIZEN_ERR_CLOCK_ROLLBACK as i32,
        SdkError::NoSession => LizenStatus::LIZEN_ERR_NO_SESSION as i32,
    }
}

fn serialize_error(error: &SdkError) -> String {
    let status = status_for(error);
    let body = ErrorBody {
        status,
        code: error.code(),
        message: error.to_string(),
    };
    match serde_json::to_string(&body) {
        Ok(json) => json,
        Err(_) => {
            "{\"status\":-99,\"code\":\"INTERNAL\",\"message\":\"error serialization failed\"}"
                .to_owned()
        }
    }
}

fn panic_error_json() -> String {
    "{\"status\":-99,\"code\":\"INTERNAL_PANIC\",\"message\":\"panic caught at FFI boundary\"}"
        .to_owned()
}

fn clear_out<T>(out: *mut *mut T) {
    if out.is_null() {
        return;
    }
    // SAFETY: The C ABI contract requires a non-null output parameter to point
    // to a writable `char*` slot for the duration of this call.
    unsafe {
        *out = ptr::null_mut();
    }
}

fn write_string_out(out: *mut *mut c_char, value: &str) {
    if out.is_null() {
        return;
    }
    let sanitized = value.replace('\0', "");
    let raw = match CString::new(sanitized) {
        Ok(text) => text.into_raw(),
        Err(_) => ptr::null_mut(),
    };
    // SAFETY: `out` was checked non-null and the C ABI requires it to point to
    // a writable `char*` slot for this call. Ownership of the Rust allocation
    // is transferred to the caller, which must release it with lizen_string_free.
    unsafe {
        *out = raw;
    }
}

const MAX_FFI_STRING_BYTES: usize = 1024 * 1024;

fn optional_string(
    ptr: *const c_char,
    argument: &str,
) -> Result<Option<Zeroizing<String>>, SdkError> {
    if ptr.is_null() {
        return Ok(None);
    }
    // SAFETY: Caller-supplied non-null C strings are NUL-terminated and valid
    // for the duration of the FFI call by the C ABI contract.
    let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
    if bytes.len() > MAX_FFI_STRING_BYTES {
        return Err(SdkError::InvalidArgument(format!(
            "{argument} exceeds {MAX_FFI_STRING_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| SdkError::InvalidArgument(format!("{argument} is not valid UTF-8")))?;
    Ok(Some(Zeroizing::new(text.to_owned())))
}

fn required_string(ptr: *const c_char, argument: &str) -> Result<Zeroizing<String>, SdkError> {
    optional_string(ptr, argument)?
        .ok_or_else(|| SdkError::InvalidArgument(format!("{argument} must not be NULL")))
}

fn client_ref<'a>(client: *const LizenClient) -> Result<&'a LizenClient, SdkError> {
    if client.is_null() {
        return Err(SdkError::InvalidArgument(
            "client must not be NULL".to_owned(),
        ));
    }
    // SAFETY: Non-null handles are produced only by lizen_client_create and
    // remain valid until lizen_client_free; immutable access is thread-safe.
    Ok(unsafe { &*client })
}

fn panic_finalize_json(out_json: *mut *mut c_char, out_err_json: *mut *mut c_char) -> i32 {
    clear_out(out_json);
    clear_out(out_err_json);
    if !out_err_json.is_null() {
        write_string_out(out_err_json, &panic_error_json());
    }
    LizenStatus::LIZEN_ERR_INTERNAL_PANIC as i32
}

fn panic_finalize_error(out_err_json: *mut *mut c_char) -> i32 {
    clear_out(out_err_json);
    if !out_err_json.is_null() {
        write_string_out(out_err_json, &panic_error_json());
    }
    LizenStatus::LIZEN_ERR_INTERNAL_PANIC as i32
}

fn guard_json<F>(out_json: *mut *mut c_char, out_err_json: *mut *mut c_char, body: F) -> i32
where
    F: FnOnce() -> Result<String, SdkError>,
{
    match catch_unwind(AssertUnwindSafe(|| -> i32 {
        if let Some(status) = begin_json_call(out_json, out_err_json) {
            return status;
        }
        match body() {
            Ok(value) => {
                write_string_out(out_json, &value);
                LizenStatus::LIZEN_OK as i32
            }
            Err(error) => {
                write_string_out(out_err_json, &serialize_error(&error));
                status_for(&error)
            }
        }
    })) {
        Ok(status) => status,
        Err(_) => panic_finalize_json(out_json, out_err_json),
    }
}

fn guard_error_only<F>(out_err_json: *mut *mut c_char, body: F) -> i32
where
    F: FnOnce() -> Result<(), SdkError>,
{
    match catch_unwind(AssertUnwindSafe(|| -> i32 {
        clear_out(out_err_json);
        if out_err_json.is_null() {
            return LizenStatus::LIZEN_ERR_INVALID_ARG as i32;
        }
        match body() {
            Ok(()) => LizenStatus::LIZEN_OK as i32,
            Err(error) => {
                write_string_out(out_err_json, &serialize_error(&error));
                status_for(&error)
            }
        }
    })) {
        Ok(status) => status,
        Err(_) => panic_finalize_error(out_err_json),
    }
}

fn guard_status<F>(body: F) -> i32
where
    F: FnOnce() -> Result<(), SdkError>,
{
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => LizenStatus::LIZEN_OK as i32,
        Ok(Err(error)) => status_for(&error),
        Err(_) => LizenStatus::LIZEN_ERR_INTERNAL_PANIC as i32,
    }
}

fn guard_client_create<F>(
    out_client: *mut *mut LizenClient,
    out_err_json: *mut *mut c_char,
    body: F,
) -> i32
where
    F: FnOnce() -> Result<(), SdkError>,
{
    if let Ok(status) = catch_unwind(AssertUnwindSafe(|| -> i32 {
        clear_out(out_client);
        clear_out(out_err_json);
        if out_err_json.is_null() {
            return LizenStatus::LIZEN_ERR_INVALID_ARG as i32;
        }
        if out_client.is_null() {
            write_string_out(
                out_err_json,
                &serialize_error(&SdkError::InvalidArgument(
                    "out_client must not be NULL".to_owned(),
                )),
            );
            return LizenStatus::LIZEN_ERR_INVALID_ARG as i32;
        }
        match body() {
            Ok(()) => LizenStatus::LIZEN_OK as i32,
            Err(error) => {
                clear_out(out_client);
                write_string_out(out_err_json, &serialize_error(&error));
                status_for(&error)
            }
        }
    })) {
        status
    } else {
        clear_out(out_client);
        panic_finalize_error(out_err_json)
    }
}

fn begin_json_call(out_json: *mut *mut c_char, out_err_json: *mut *mut c_char) -> Option<i32> {
    clear_out(out_json);
    clear_out(out_err_json);
    if out_json.is_null() {
        if !out_err_json.is_null() {
            write_string_out(
                out_err_json,
                &serialize_error(&SdkError::InvalidArgument(
                    "out_json must not be NULL".to_owned(),
                )),
            );
        }
        return Some(LizenStatus::LIZEN_ERR_INVALID_ARG as i32);
    }
    if out_err_json.is_null() {
        return Some(LizenStatus::LIZEN_ERR_INVALID_ARG as i32);
    }
    None
}

fn to_json<T: Serialize>(value: &T) -> Result<String, SdkError> {
    serde_json::to_string(value)
        .map_err(|error| SdkError::Internal(format!("output serialization failed: {error}")))
}

/// Returns the supported Lizen Wire Protocol version.
#[no_mangle]
pub extern "C" fn lizen_protocol_version() -> u8 {
    catch_unwind(crate::protocol_version).unwrap_or(0)
}

/// Returns a static NUL-terminated SDK version string that must not be freed.
#[no_mangle]
pub extern "C" fn lizen_sdk_version() -> *const c_char {
    match catch_unwind(|| {
        const VERSION: &[u8] =
            concat!("lizen-sdk-core/", env!("CARGO_PKG_VERSION"), "\0").as_bytes();
        VERSION.as_ptr().cast::<c_char>()
    }) {
        Ok(pointer) => pointer,
        Err(_) => ptr::null(),
    }
}

/// Releases a string allocated by any `lizen_*` output parameter.
#[no_mangle]
pub extern "C" fn lizen_string_free(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            // SAFETY: The pointer must originate from CString::into_raw inside
            // this module and is consumed exactly once here.
            let _ = unsafe { CString::from_raw(ptr) };
        }
    }));
}

/// Creates a validated client from a JSON configuration.
#[no_mangle]
pub extern "C" fn lizen_client_create(
    config_json: *const c_char,
    out_client: *mut *mut LizenClient,
    out_err_json: *mut *mut c_char,
) -> i32 {
    guard_client_create(out_client, out_err_json, || {
        let raw = required_string(config_json, "config_json")?;
        let config = SdkConfig::from_json(&raw)?;
        let inner = SdkClient::new(&config)?;
        let handle = Box::into_raw(Box::new(LizenClient { inner }));
        // SAFETY: `out_client` was validated non-null inside guard_client_create
        // and points to a writable `LizenClient*` output slot for this call.
        unsafe {
            *out_client = handle;
        }
        Ok(())
    })
}

/// Destroys a client handle and stops its background WebSocket thread.
#[no_mangle]
pub extern "C" fn lizen_client_free(client: *mut LizenClient) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !client.is_null() {
            // SAFETY: Handles are exclusively owned pointers returned by
            // lizen_client_create and must be freed exactly once.
            drop(unsafe { Box::from_raw(client) });
        }
    }));
}

/// Returns the current hashed HWID factors as a JSON object.
#[no_mangle]
pub extern "C" fn lizen_collect_hwid_json(
    client: *const LizenClient,
    out_json: *mut *mut c_char,
    out_err_json: *mut *mut c_char,
) -> i32 {
    guard_json(out_json, out_err_json, || {
        let client = client_ref(client)?;
        to_json(&client.inner.collect_hwid())
    })
}

/// Activates or re-authenticates a license key.
#[no_mangle]
pub extern "C" fn lizen_activate_key(
    client: *mut LizenClient,
    license_key: *const c_char,
    allow_rebind: bool,
    request_offline_lease: bool,
    out_json: *mut *mut c_char,
    out_err_json: *mut *mut c_char,
) -> i32 {
    guard_json(out_json, out_err_json, || {
        let client = client_ref(client)?;
        let key = required_string(license_key, "license_key")?;
        let value = client
            .inner
            .activate_key(&key, allow_rebind, request_offline_lease)?;
        to_json(&value)
    })
}

/// Registers an end-user account.
#[no_mangle]
pub extern "C" fn lizen_register_account(
    client: *mut LizenClient,
    username: *const c_char,
    email_nullable: *const c_char,
    password: *const c_char,
    out_json: *mut *mut c_char,
    out_err_json: *mut *mut c_char,
) -> i32 {
    guard_json(out_json, out_err_json, || {
        let client = client_ref(client)?;
        let username = required_string(username, "username")?;
        let email = optional_string(email_nullable, "email")?;
        let password = required_string(password, "password")?;
        let value = client.inner.register_account(
            &username,
            email.as_ref().map(|value| value.as_str()),
            &password,
        )?;
        to_json(&value)
    })
}

/// Logs in an end-user account.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn lizen_login_account(
    client: *mut LizenClient,
    username: *const c_char,
    password: *const c_char,
    plan_code_nullable: *const c_char,
    allow_rebind: bool,
    request_offline_lease: bool,
    out_json: *mut *mut c_char,
    out_err_json: *mut *mut c_char,
) -> i32 {
    guard_json(out_json, out_err_json, || {
        let client = client_ref(client)?;
        let username = required_string(username, "username")?;
        let password = required_string(password, "password")?;
        let plan_code = optional_string(plan_code_nullable, "plan_code")?;
        let value = client.inner.login_account(
            &username,
            &password,
            plan_code.as_ref().map(|value| value.as_str()),
            allow_rebind,
            request_offline_lease,
        )?;
        to_json(&value)
    })
}

/// Recharges an account with a license key.
#[no_mangle]
pub extern "C" fn lizen_recharge_key(
    client: *mut LizenClient,
    subject_id_nullable: *const c_char,
    license_key: *const c_char,
    password_nullable: *const c_char,
    out_json: *mut *mut c_char,
    out_err_json: *mut *mut c_char,
) -> i32 {
    guard_json(out_json, out_err_json, || {
        let client = client_ref(client)?;
        let subject_text = optional_string(subject_id_nullable, "subject_id")?;
        let subject_id = match subject_text {
            Some(text) => Some(uuid::Uuid::parse_str(text.trim()).map_err(|_| {
                SdkError::InvalidArgument("subject_id is not a valid UUID".to_owned())
            })?),
            None => None,
        };
        let license_key = required_string(license_key, "license_key")?;
        let password = optional_string(password_nullable, "password")?;
        let value = client.inner.recharge_key(
            subject_id,
            &license_key,
            password.as_ref().map(|value| value.as_str()),
        )?;
        to_json(&value)
    })
}

/// Sends a heartbeat and rotates the local session token.
#[no_mangle]
pub extern "C" fn lizen_heartbeat(
    client: *mut LizenClient,
    out_json: *mut *mut c_char,
    out_err_json: *mut *mut c_char,
) -> i32 {
    guard_json(out_json, out_err_json, || {
        let client = client_ref(client)?;
        let value = client.inner.heartbeat()?;
        to_json(&value)
    })
}

/// Consumes usage quota from the active entitlement.
#[no_mangle]
pub extern "C" fn lizen_consume_usage(
    client: *mut LizenClient,
    amount: i64,
    request_id_nullable: *const c_char,
    out_json: *mut *mut c_char,
    out_err_json: *mut *mut c_char,
) -> i32 {
    guard_json(out_json, out_err_json, || {
        let client = client_ref(client)?;
        let request_id = optional_string(request_id_nullable, "request_id")?;
        let value = client
            .inner
            .consume_usage(amount, request_id.as_ref().map(|value| value.as_str()))?;
        to_json(&value)
    })
}

/// Logs out and clears the active local session.
#[no_mangle]
pub extern "C" fn lizen_logout(
    client: *mut LizenClient,
    out_json: *mut *mut c_char,
    out_err_json: *mut *mut c_char,
) -> i32 {
    guard_json(out_json, out_err_json, || {
        let client = client_ref(client)?;
        let value = client.inner.logout()?;
        to_json(&value)
    })
}

/// Verifies a signed offline lease without network access.
#[no_mangle]
pub extern "C" fn lizen_verify_offline_lease(
    client: *const LizenClient,
    lease_str: *const c_char,
    high_water_ts: i64,
    max_rollback_jitter_secs: i64,
    out_json: *mut *mut c_char,
    out_err_json: *mut *mut c_char,
) -> i32 {
    guard_json(out_json, out_err_json, || {
        let client = client_ref(client)?;
        let lease = required_string(lease_str, "lease_str")?;
        let verified = client.inner.verify_offline_lease(
            &lease,
            (high_water_ts > 0).then_some(high_water_ts),
            max_rollback_jitter_secs,
        )?;
        to_json(&verified)
    })
}

struct CPushCallback {
    function: unsafe extern "C" fn(*const c_char, *mut c_void),
    user_data: usize,
}

// SAFETY: The host owns `user_data` and is responsible for keeping it valid
// until lizen_ws_disconnect/lizen_client_free and for synchronizing access.
// The raw pointer is never dereferenced by the SDK.
unsafe impl Send for CPushCallback {}
// SAFETY: `function` is an immutable C function pointer; synchronizing calls is
// the host's responsibility if it shares mutable `user_data` state.
unsafe impl Sync for CPushCallback {}

impl CPushCallback {
    fn invoke(&self, event_json: &str) {
        let Ok(event) = CString::new(event_json.replace('\0', "")) else {
            return;
        };
        let function = self.function;
        let user_data = self.user_data as *mut c_void;
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: Caller contract requires a valid C function pointer and
            // a `user_data` pointer kept alive until ws disconnect/free.
            unsafe {
                function(event.as_ptr(), user_data);
            }
        }));
    }
}

/// Starts the background WebSocket listener with a C push callback.
#[no_mangle]
pub extern "C" fn lizen_ws_connect(
    client: *mut LizenClient,
    callback: LizenPushCallback,
    user_data: *mut c_void,
    out_err_json: *mut *mut c_char,
) -> i32 {
    guard_error_only(out_err_json, || {
        let client = client_ref(client)?;
        let function = callback
            .ok_or_else(|| SdkError::InvalidArgument("callback must not be NULL".to_owned()))?;
        let bridge = CPushCallback {
            function,
            user_data: user_data as usize,
        };
        client.inner.ws_connect(move |event| bridge.invoke(event))
    })
}

/// Stops the background WebSocket listener. Safe to call when disconnected.
#[no_mangle]
pub extern "C" fn lizen_ws_disconnect(client: *mut LizenClient) -> i32 {
    guard_status(|| {
        let client = client_ref(client)?;
        client.inner.ws_disconnect()
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

    use super::*;
    use lizen_proto::{encode_base64url, AppKexKeypair, AppSignKeypair};
    use serde_json::json;
    use std::ffi::CStr;
    use std::ptr;

    fn take_string(ptr: *mut c_char) -> String {
        assert!(!ptr.is_null());
        // SAFETY: Test output pointers are NUL-terminated allocations produced
        // by the FFI layer and are released once after reading.
        let text = unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .expect("utf8")
            .to_owned();
        lizen_string_free(ptr);
        text
    }

    fn valid_config_json() -> String {
        let sign = AppSignKeypair::generate();
        let kex = AppKexKeypair::generate();
        json!({
            "base_url": "http://127.0.0.1:1",
            "app_id": uuid::Uuid::now_v7(),
            "sign_pub_key": sign.public_key().to_base64url(),
            "kex_pub_key": encode_base64url(kex.public_key().as_bytes()),
        })
        .to_string()
    }

    #[test]
    fn ffi_version_and_null_free_are_safe() {
        assert_eq!(lizen_protocol_version(), 1);
        // SAFETY: lizen_sdk_version returns a static NUL-terminated string
        // that remains valid for the process lifetime.
        let version = unsafe { CStr::from_ptr(lizen_sdk_version()) }
            .to_str()
            .expect("sdk version");
        assert!(version.starts_with("lizen-sdk-core/"));
        lizen_string_free(ptr::null_mut());
        lizen_client_free(ptr::null_mut());
        assert_eq!(lizen_ws_disconnect(ptr::null_mut()), -1);
    }

    #[test]
    fn ffi_null_and_invalid_utf8_inputs_return_errors_without_panicking() {
        let mut client: *mut LizenClient = ptr::null_mut();
        let mut err: *mut c_char = ptr::null_mut();
        let status = lizen_client_create(ptr::null(), &mut client, &mut err);
        assert_eq!(status, -1);
        assert!(client.is_null());
        let body: serde_json::Value = serde_json::from_str(&take_string(err)).expect("err json");
        assert_eq!(body["code"], "INVALID_ARG");

        let invalid_utf8 = [0xff_u8, 0xfe, 0x00];
        let mut err2: *mut c_char = ptr::null_mut();
        let status = lizen_client_create(
            invalid_utf8.as_ptr().cast::<c_char>(),
            &mut client,
            &mut err2,
        );
        assert_eq!(status, -1);
        assert!(client.is_null());
        let body: serde_json::Value = serde_json::from_str(&take_string(err2)).expect("err json");
        assert_eq!(body["status"], -1);
        assert_eq!(body["code"], "INVALID_ARG");
        assert!(body["message"]
            .as_str()
            .is_some_and(|text| text.contains("UTF-8")));
    }

    #[test]
    fn ffi_invalid_json_and_null_client_are_rejected() {
        let mut client: *mut LizenClient = ptr::null_mut();
        let mut err: *mut c_char = ptr::null_mut();
        let bad = CString::new("{not-json").expect("cstring");
        let status = lizen_client_create(bad.as_ptr(), &mut client, &mut err);
        assert_eq!(status, -1);
        assert!(client.is_null());
        let body: serde_json::Value = serde_json::from_str(&take_string(err)).expect("err json");
        assert_eq!(body["status"], -1);
        assert_eq!(body["code"], "INVALID_ARG");
        assert!(body["message"]
            .as_str()
            .is_some_and(|text| text.contains("JSON")));

        let mut null_out_err: *mut c_char = ptr::null_mut();
        let status = lizen_heartbeat(ptr::null_mut(), ptr::null_mut(), &mut null_out_err);
        assert_eq!(status, -1);
        let body: serde_json::Value =
            serde_json::from_str(&take_string(null_out_err)).expect("err json");
        assert_eq!(body["code"], "INVALID_ARG");
        assert!(body["message"]
            .as_str()
            .is_some_and(|text| text.contains("out_json")));
        assert_eq!(
            lizen_heartbeat(ptr::null_mut(), ptr::null_mut(), ptr::null_mut()),
            -1
        );

        let mut out_json: *mut c_char = ptr::null_mut();
        let mut out_err: *mut c_char = ptr::null_mut();
        let key = CString::new("KEY").expect("cstring");
        let status = lizen_activate_key(
            ptr::null_mut(),
            key.as_ptr(),
            false,
            false,
            &mut out_json,
            &mut out_err,
        );
        assert_eq!(status, -1);
        assert!(out_json.is_null());
        let _ = take_string(out_err);
    }

    #[test]
    fn ffi_create_collect_hwid_and_free() {
        let config = CString::new(valid_config_json()).expect("config");
        let mut client: *mut LizenClient = ptr::null_mut();
        let mut err: *mut c_char = ptr::null_mut();
        let status = lizen_client_create(config.as_ptr(), &mut client, &mut err);
        assert_eq!(
            status,
            0,
            "error: {}",
            if err.is_null() {
                String::new()
            } else {
                // SAFETY: err is a non-null NUL-terminated FFI error output
                // that remains alive until the caller frees it below.
                unsafe { CStr::from_ptr(err) }
                    .to_string_lossy()
                    .into_owned()
            }
        );
        assert!(!client.is_null());
        assert!(err.is_null());

        let mut hwid_json: *mut c_char = ptr::null_mut();
        let mut hwid_err: *mut c_char = ptr::null_mut();
        let status = lizen_collect_hwid_json(client, &mut hwid_json, &mut hwid_err);
        assert_eq!(status, 0);
        assert!(hwid_err.is_null());
        let factors: serde_json::Value =
            serde_json::from_str(&take_string(hwid_json)).expect("hwid json");
        assert!(factors.as_object().is_some_and(|object| !object.is_empty()));
        lizen_client_free(client);
    }

    #[test]
    fn ffi_rejects_invalid_uuid_null_ws_args_and_oversized_inputs() {
        let config = CString::new(valid_config_json()).expect("config");
        let mut client: *mut LizenClient = ptr::null_mut();
        let mut err: *mut c_char = ptr::null_mut();
        assert_eq!(
            lizen_client_create(config.as_ptr(), &mut client, &mut err),
            0
        );
        assert!(err.is_null());

        let bad_uuid = CString::new("not-a-uuid").expect("uuid");
        let key = CString::new("LZN-KEY").expect("key");
        let password = CString::new("secret").expect("password");
        let mut out_json: *mut c_char = ptr::null_mut();
        let mut out_err: *mut c_char = ptr::null_mut();
        let status = lizen_recharge_key(
            client,
            bad_uuid.as_ptr(),
            key.as_ptr(),
            password.as_ptr(),
            &mut out_json,
            &mut out_err,
        );
        assert_eq!(status, -1);
        assert!(out_json.is_null());
        let body: serde_json::Value =
            serde_json::from_str(&take_string(out_err)).expect("err json");
        assert_eq!(body["code"], "INVALID_ARG");
        assert!(body["message"]
            .as_str()
            .is_some_and(|text| text.contains("UUID")));

        let mut ws_err: *mut c_char = ptr::null_mut();
        assert_eq!(
            lizen_ws_connect(client, None, ptr::null_mut(), &mut ws_err),
            -1
        );
        let body: serde_json::Value = serde_json::from_str(&take_string(ws_err)).expect("err json");
        assert_eq!(body["code"], "INVALID_ARG");
        assert_eq!(
            lizen_ws_connect(client, None, ptr::null_mut(), ptr::null_mut()),
            -1
        );

        let mut null_client_err: *mut c_char = ptr::null_mut();
        assert_eq!(
            lizen_client_create(config.as_ptr(), ptr::null_mut(), &mut null_client_err),
            -1
        );
        let body: serde_json::Value =
            serde_json::from_str(&take_string(null_client_err)).expect("err json");
        assert!(body["message"]
            .as_str()
            .is_some_and(|text| text.contains("out_client")));

        let oversized = CString::new("x".repeat(MAX_FFI_STRING_BYTES + 1)).expect("oversized");
        let mut oversized_client: *mut LizenClient = ptr::null_mut();
        let mut oversized_err: *mut c_char = ptr::null_mut();
        assert_eq!(
            lizen_client_create(
                oversized.as_ptr(),
                &mut oversized_client,
                &mut oversized_err
            ),
            -1
        );
        assert!(oversized_client.is_null());
        let body: serde_json::Value =
            serde_json::from_str(&take_string(oversized_err)).expect("err json");
        assert!(body["message"]
            .as_str()
            .is_some_and(|text| text.contains("exceeds")));

        lizen_client_free(client);
    }

    #[test]
    fn ffi_guard_converts_panics_into_internal_panic_status() {
        let mut out_json: *mut c_char = ptr::null_mut();
        let mut out_err: *mut c_char = ptr::null_mut();
        let status = guard_json(
            &mut out_json,
            &mut out_err,
            || -> Result<String, SdkError> {
                panic!("injected panic");
            },
        );
        assert_eq!(status, LizenStatus::LIZEN_ERR_INTERNAL_PANIC as i32);
        assert!(out_json.is_null());
        let body: serde_json::Value =
            serde_json::from_str(&take_string(out_err)).expect("err json");
        assert_eq!(body["status"], -99);
        assert_eq!(body["code"], "INTERNAL_PANIC");
    }
}
