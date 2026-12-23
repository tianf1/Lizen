/*
 * Minimal pure C11 integration example for the Lizen C ABI.
 *
 * Required environment:
 *   LIZEN_BASE_URL, LIZEN_APP_ID, LIZEN_SIGN_PUB_KEY, LIZEN_KEX_PUB_KEY,
 *   LIZEN_LICENSE_KEY
 * Optional:
 *   LIZEN_DEVICE_LABEL, LIZEN_CUSTOM_HWID
 *
 * Flow: create -> collect_hwid -> activate -> heartbeat -> logout -> free.
 * Every non-NULL output pointer is released exactly once with lizen_string_free.
 * lizen_sdk_version() returns a static pointer and is intentionally never freed.
 */

#include "lizen_core.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *require_env(const char *name) {
    const char *value = getenv(name);
    if (value == NULL || value[0] == '\0') {
        fprintf(stderr, "missing required environment variable: %s\n", name);
        exit(2);
    }
    return value;
}

/* Reject characters that would need JSON escaping in this tiny demo builder. */
static int is_simple_json_value(const char *value) {
    const unsigned char *cursor = (const unsigned char *)value;
    while (*cursor != 0) {
        if (*cursor < 0x20 || *cursor == '"' || *cursor == '\\') {
            return 0;
        }
        ++cursor;
    }
    return 1;
}

static void print_error(const char *operation, int32_t status, char *err_json) {
    fprintf(stderr, "%s failed with status %d: %s\n", operation, (int)status,
            err_json != NULL ? err_json : "(no error JSON)");
    lizen_string_free(err_json);
}

/* Small extraction helpers for displaying the signed entitlement payload. */
static int extract_json_string(const char *json, const char *key, char *out, size_t out_size) {
    char pattern[96];
    const char *cursor;
    size_t index = 0;
    int written = snprintf(pattern, sizeof(pattern), "\"%s\":\"", key);
    if (written < 0 || (size_t)written >= sizeof(pattern)) {
        return 0;
    }
    cursor = strstr(json, pattern);
    if (cursor == NULL) {
        return 0;
    }
    cursor += (size_t)written;
    while (*cursor != '\0' && *cursor != '"' && index + 1 < out_size) {
        out[index++] = *cursor++;
    }
    if (*cursor != '"') {
        return 0;
    }
    out[index] = '\0';
    return 1;
}

static int extract_json_int64(const char *json, const char *key, int64_t *out) {
    char pattern[96];
    const char *cursor;
    char *end = NULL;
    long long value;
    int written = snprintf(pattern, sizeof(pattern), "\"%s\":", key);
    if (written < 0 || (size_t)written >= sizeof(pattern)) {
        return 0;
    }
    cursor = strstr(json, pattern);
    if (cursor == NULL) {
        return 0;
    }
    cursor += (size_t)written;
    if (strncmp(cursor, "null", 4) == 0) {
        *out = 0;
        return -1; /* present but JSON null */
    }
    value = strtoll(cursor, &end, 10);
    if (end == cursor) {
        return 0;
    }
    *out = (int64_t)value;
    return 1;
}

static int build_config_json(char *buffer, size_t buffer_size, const char *base_url,
                             const char *app_id, const char *sign_pub_key,
                             const char *kex_pub_key, const char *device_label,
                             const char *custom_hwid) {
    int written;
    if (device_label != NULL && custom_hwid != NULL) {
        written = snprintf(
            buffer, buffer_size,
            "{\"base_url\":\"%s\",\"app_id\":\"%s\",\"sign_pub_key\":\"%s\","
            "\"kex_pub_key\":\"%s\",\"client_version\":\"lizen-sdk-core/0.1.0\","
            "\"timeout_ms\":30000,\"device_label\":\"%s\","
            "\"custom_hwid_factors\":{\"device\":\"%s\"}}",
            base_url, app_id, sign_pub_key, kex_pub_key, device_label, custom_hwid);
    } else {
        written = snprintf(
            buffer, buffer_size,
            "{\"base_url\":\"%s\",\"app_id\":\"%s\",\"sign_pub_key\":\"%s\","
            "\"kex_pub_key\":\"%s\",\"client_version\":\"lizen-sdk-core/0.1.0\","
            "\"timeout_ms\":30000}",
            base_url, app_id, sign_pub_key, kex_pub_key);
    }
    return written >= 0 && (size_t)written < buffer_size;
}

int main(void) {
    const char *base_url = require_env("LIZEN_BASE_URL");
    const char *app_id = require_env("LIZEN_APP_ID");
    const char *sign_pub_key = require_env("LIZEN_SIGN_PUB_KEY");
    const char *kex_pub_key = require_env("LIZEN_KEX_PUB_KEY");
    const char *license_key = require_env("LIZEN_LICENSE_KEY");
    const char *device_label = getenv("LIZEN_DEVICE_LABEL");
    const char *custom_hwid = getenv("LIZEN_CUSTOM_HWID");
    char config_json[4096];
    LizenClient *client = NULL;
    char *err_json = NULL;
    char *out_json = NULL;
    int32_t status;

    if (!is_simple_json_value(base_url) || !is_simple_json_value(app_id) ||
        !is_simple_json_value(sign_pub_key) || !is_simple_json_value(kex_pub_key) ||
        (device_label != NULL && !is_simple_json_value(device_label)) ||
        (custom_hwid != NULL && !is_simple_json_value(custom_hwid))) {
        fprintf(stderr, "environment values contain unsupported JSON characters\n");
        return 2;
    }
    if (!build_config_json(config_json, sizeof(config_json), base_url, app_id, sign_pub_key,
                           kex_pub_key, device_label, custom_hwid)) {
        fprintf(stderr, "config JSON exceeds buffer\n");
        return 2;
    }

    printf("[c_basic] protocol_version=%u sdk_version=%s\n",
           (unsigned)lizen_protocol_version(), lizen_sdk_version());

    status = lizen_client_create(config_json, &client, &err_json);
    if (status != 0 || client == NULL) {
        print_error("lizen_client_create", status, err_json);
        return 1;
    }
    lizen_string_free(err_json); /* NULL-safe on success */
    err_json = NULL;

    status = lizen_collect_hwid_json(client, &out_json, &err_json);
    if (status != 0) {
        print_error("lizen_collect_hwid_json", status, err_json);
        lizen_client_free(client);
        return 1;
    }
    printf("[c_basic] hwid_json_bytes=%zu\n", strlen(out_json));
    lizen_string_free(out_json);
    out_json = NULL;

    status = lizen_activate_key(client, license_key, false, false, &out_json, &err_json);
    if (status != 0) {
        print_error("lizen_activate_key", status, err_json);
        lizen_client_free(client);
        return 1;
    }
    {
        char plan[64] = "unknown";
        char state[64] = "unknown";
        int64_t expires_at_ms = 0;
        int64_t remaining_uses = 0;
        int expires_kind = extract_json_int64(out_json, "expires_at_ms", &expires_at_ms);
        int remaining_kind = extract_json_int64(out_json, "remaining_uses", &remaining_uses);
        (void)extract_json_string(out_json, "plan_code", plan, sizeof(plan));
        (void)extract_json_string(out_json, "status", state, sizeof(state));
        printf("[c_basic] entitlement plan=%s status=%s expires_at_ms=%s", plan, state,
               expires_kind == -1 ? "null" : "");
        if (expires_kind == 1) {
            printf("%lld", (long long)expires_at_ms);
        }
        printf(" remaining_uses=%lld%s\n", (long long)remaining_uses,
               remaining_kind == 0 ? "(n/a)" : "");
    }
    lizen_string_free(out_json);
    out_json = NULL;

    status = lizen_heartbeat(client, &out_json, &err_json);
    if (status != 0) {
        print_error("lizen_heartbeat", status, err_json);
        lizen_client_free(client);
        return 1;
    }
    {
        int64_t rotation_seq = -1;
        (void)extract_json_int64(out_json, "rotation_seq", &rotation_seq);
        printf("[c_basic] heartbeat rotation_seq=%lld\n", (long long)rotation_seq);
    }
    lizen_string_free(out_json);
    out_json = NULL;

    status = lizen_logout(client, &out_json, &err_json);
    if (status != 0) {
        print_error("lizen_logout", status, err_json);
        lizen_client_free(client);
        return 1;
    }
    printf("[c_basic] logout ok: %s\n", out_json);
    lizen_string_free(out_json);
    out_json = NULL;

    /* lizen_sdk_version() is static; lizen_string_free(NULL) is a no-op. */
    lizen_client_free(client);
    printf("[c_basic] C11 example PASSED\n");
    return 0;
}
