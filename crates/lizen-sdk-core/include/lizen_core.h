#ifndef LIZEN_CORE_H
#define LIZEN_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle. Create with lizen_client_create, release exactly once with
 * lizen_client_free. Never free NULL-derived or stack-copied handles. */
typedef struct LizenClient LizenClient;

typedef enum LizenStatus {
    LIZEN_OK = 0,
    LIZEN_ERR_INVALID_ARG = -1,
    LIZEN_ERR_NETWORK = -2,
    LIZEN_ERR_TLS_PIN_MISMATCH = -3,
    LIZEN_ERR_CRYPTO_VERIFY = -4,
    LIZEN_ERR_SERVER = -5,
    LIZEN_ERR_SESSION_KICKED = -6,
    LIZEN_ERR_LEASE_INVALID = -7,
    LIZEN_ERR_LEASE_EXPIRED = -8,
    LIZEN_ERR_HWID_MISMATCH = -9,
    LIZEN_ERR_CLOCK_ROLLBACK = -10,
    LIZEN_ERR_NO_SESSION = -11,
    LIZEN_ERR_INTERNAL_PANIC = -99
} LizenStatus;

/* Invoked on the SDK background WebSocket thread for each verified push event.
 * event_json is a read-only NUL-terminated string valid ONLY during this call;
 * copy it if retained, and NEVER pass it to lizen_string_free.
 * user_data is passed through verbatim and must remain valid and synchronized
 * by the host until lizen_ws_disconnect (or lizen_client_free) returns.
 * The callback must not throw C++ exceptions or use longjmp, and must not
 * synchronously re-enter lizen_ws_connect/lizen_ws_disconnect/lizen_client_free. */
typedef void (*LizenPushCallback)(const char* event_json, void* user_data);

uint8_t lizen_protocol_version(void);
/* Static NUL-terminated version string; do NOT free. */
const char* lizen_sdk_version(void);
/* Frees a non-NULL string returned through an output parameter exactly once. */
void lizen_string_free(char* ptr);

/* All output strings are heap allocated on success/error as applicable and must
 * be released with lizen_string_free. Error output is JSON {status,code,message}.
 * Activation/login/heartbeat success JSON may contain a plaintext session_token;
 * wrappers should keep it only as long as necessary and zeroize/free copies. */
int32_t lizen_client_create(const char* config_json, LizenClient** out_client, char** out_err_json);
void lizen_client_free(LizenClient* client);

int32_t lizen_collect_hwid_json(const LizenClient* client, char** out_json, char** out_err_json);

int32_t lizen_activate_key(
    LizenClient* client,
    const char* license_key,
    bool allow_rebind,
    bool request_offline_lease,
    char** out_json,
    char** out_err_json);

int32_t lizen_register_account(
    LizenClient* client,
    const char* username,
    const char* email_nullable,
    const char* password,
    char** out_json,
    char** out_err_json);

int32_t lizen_login_account(
    LizenClient* client,
    const char* username,
    const char* password,
    const char* plan_code_nullable,
    bool allow_rebind,
    bool request_offline_lease,
    char** out_json,
    char** out_err_json);

int32_t lizen_recharge_key(
    LizenClient* client,
    const char* subject_id_nullable,
    const char* license_key,
    const char* password_nullable,
    char** out_json,
    char** out_err_json);

int32_t lizen_heartbeat(LizenClient* client, char** out_json, char** out_err_json);

int32_t lizen_consume_usage(
    LizenClient* client,
    int64_t amount,
    const char* request_id_nullable,
    char** out_json,
    char** out_err_json);

int32_t lizen_logout(LizenClient* client, char** out_json, char** out_err_json);

/* high_water_ts <= 0 disables the high-water clock rollback check.
 * high_water_ts > 0 enables rollback detection against that Unix timestamp. */
int32_t lizen_verify_offline_lease(
    const LizenClient* client,
    const char* lease_str,
    int64_t high_water_ts,
    int64_t max_rollback_jitter_secs,
    char** out_json,
    char** out_err_json);

int32_t lizen_ws_connect(
    LizenClient* client,
    LizenPushCallback callback,
    void* user_data,
    char** out_err_json);

int32_t lizen_ws_disconnect(LizenClient* client);

#ifdef __cplusplus
}
#endif

#endif
