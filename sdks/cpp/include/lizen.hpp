#ifndef LIZEN_CPP_LIZEN_HPP
#define LIZEN_CPP_LIZEN_HPP

// Header-only C++17 thin RAII wrapper over the stable Lizen C ABI.
// Zero third-party dependencies. All cryptography, networking, verification and
// HWID logic is delegated 100% to lizen-sdk-core via lizen_core.h.

#include "lizen_core.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace lizen {

/// Exact mirror of the 13 C ABI `LizenStatus` values.
enum class Status : int32_t {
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
};

inline const char* status_name(Status status) noexcept {
    switch (status) {
        case Status::LIZEN_OK:
            return "LIZEN_OK";
        case Status::LIZEN_ERR_INVALID_ARG:
            return "LIZEN_ERR_INVALID_ARG";
        case Status::LIZEN_ERR_NETWORK:
            return "LIZEN_ERR_NETWORK";
        case Status::LIZEN_ERR_TLS_PIN_MISMATCH:
            return "LIZEN_ERR_TLS_PIN_MISMATCH";
        case Status::LIZEN_ERR_CRYPTO_VERIFY:
            return "LIZEN_ERR_CRYPTO_VERIFY";
        case Status::LIZEN_ERR_SERVER:
            return "LIZEN_ERR_SERVER";
        case Status::LIZEN_ERR_SESSION_KICKED:
            return "LIZEN_ERR_SESSION_KICKED";
        case Status::LIZEN_ERR_LEASE_INVALID:
            return "LIZEN_ERR_LEASE_INVALID";
        case Status::LIZEN_ERR_LEASE_EXPIRED:
            return "LIZEN_ERR_LEASE_EXPIRED";
        case Status::LIZEN_ERR_HWID_MISMATCH:
            return "LIZEN_ERR_HWID_MISMATCH";
        case Status::LIZEN_ERR_CLOCK_ROLLBACK:
            return "LIZEN_ERR_CLOCK_ROLLBACK";
        case Status::LIZEN_ERR_NO_SESSION:
            return "LIZEN_ERR_NO_SESSION";
        case Status::LIZEN_ERR_INTERNAL_PANIC:
            return "LIZEN_ERR_INTERNAL_PANIC";
    }
    return "UNKNOWN";
}

/// Parsed error payload from the C ABI's `{status,code,message}` JSON.
struct Error {
    Status status = Status::LIZEN_ERR_INVALID_ARG;
    std::string code;
    std::string message;
};

/// Exception thrown by every non-OK Client call.
class Exception : public std::runtime_error {
public:
    explicit Exception(Error error)
        : std::runtime_error(describe(error)), error_(std::move(error)) {}

    const Error& error() const noexcept { return error_; }
    Status status() const noexcept { return error_.status; }
    const std::string& code() const noexcept { return error_.code; }
    const std::string& message() const noexcept { return error_.message; }

private:
    static std::string describe(const Error& error) {
        return error.code + ": " + error.message;
    }
    Error error_;
};

namespace detail {

inline void append_hex_escape(std::string& out, unsigned char byte) {
    static const char kHex[] = "0123456789abcdef";
    out += "\\u00";
    out.push_back(kHex[(byte >> 4) & 0x0F]);
    out.push_back(kHex[byte & 0x0F]);
}

/// Strict RFC 8259 string encoder: escapes `"`, `\`, all C0 controls as
/// `\u00xx`/short escapes, validates UTF-8 sequences and replaces malformed
/// bytes with `\ufffd` so the resulting document is always valid JSON.
inline void append_json_string(std::string& out, std::string_view value) {
    const unsigned char* data = reinterpret_cast<const unsigned char*>(value.data());
    const std::size_t size = value.size();
    std::size_t index = 0;
    out.push_back('"');
    while (index < size) {
        const unsigned char byte = data[index];
        if (byte < 0x80U) {
            switch (byte) {
                case '"':
                    out += "\\\"";
                    break;
                case '\\':
                    out += "\\\\";
                    break;
                case '\b':
                    out += "\\b";
                    break;
                case '\f':
                    out += "\\f";
                    break;
                case '\n':
                    out += "\\n";
                    break;
                case '\r':
                    out += "\\r";
                    break;
                case '\t':
                    out += "\\t";
                    break;
                default:
                    if (byte < 0x20U) {
                        append_hex_escape(out, byte);
                    } else {
                        out.push_back(static_cast<char>(byte));
                    }
                    break;
            }
            ++index;
            continue;
        }

        std::size_t length = 0;
        std::uint32_t codepoint = 0;
        if ((byte & 0xE0U) == 0xC0U) {
            length = 2;
            codepoint = static_cast<std::uint32_t>(byte & 0x1FU);
        } else if ((byte & 0xF0U) == 0xE0U) {
            length = 3;
            codepoint = static_cast<std::uint32_t>(byte & 0x0FU);
        } else if ((byte & 0xF8U) == 0xF0U) {
            length = 4;
            codepoint = static_cast<std::uint32_t>(byte & 0x07U);
        } else {
            out += "\\ufffd";
            ++index;
            continue;
        }
        if (index + length > size) {
            out += "\\ufffd";
            ++index;
            continue;
        }
        bool valid = true;
        for (std::size_t offset = 1; offset < length; ++offset) {
            const unsigned char continuation = data[index + offset];
            if ((continuation & 0xC0U) != 0x80U) {
                valid = false;
                break;
            }
            codepoint = (codepoint << 6U) | static_cast<std::uint32_t>(continuation & 0x3FU);
        }
        if (!valid) {
            out += "\\ufffd";
            ++index;
            continue;
        }
        const bool overlong = (length == 2 && codepoint < 0x80U) ||
                              (length == 3 && codepoint < 0x800U) ||
                              (length == 4 && codepoint < 0x10000U);
        const bool surrogate = codepoint >= 0xD800U && codepoint <= 0xDFFFU;
        if (overlong || surrogate || codepoint > 0x10FFFFU) {
            out += "\\ufffd";
            ++index;
            continue;
        }
        out.append(value.data() + index, length);
        index += length;
    }
    out.push_back('"');
}

/// RAII holder for a heap string returned through an `out_*` parameter.
/// Zeroizes the buffer through a volatile pointer before calling
/// `lizen_string_free` so sensitive JSON (session_token, keys, errors) does not
/// linger in freed heap memory. Never constructed from static version strings
/// or callback event pointers.
class OwnedCString {
public:
    OwnedCString() noexcept = default;
    explicit OwnedCString(char* pointer) noexcept : pointer_(pointer) {}
    ~OwnedCString() { reset(); }

    OwnedCString(const OwnedCString&) = delete;
    OwnedCString& operator=(const OwnedCString&) = delete;

    OwnedCString(OwnedCString&& other) noexcept : pointer_(other.pointer_) {
        other.pointer_ = nullptr;
    }
    OwnedCString& operator=(OwnedCString&& other) noexcept {
        if (this != &other) {
            reset();
            pointer_ = other.pointer_;
            other.pointer_ = nullptr;
        }
        return *this;
    }

    const char* c_str() const noexcept { return pointer_ != nullptr ? pointer_ : ""; }
    bool empty() const noexcept { return pointer_ == nullptr || pointer_[0] == '\0'; }
    std::string str() const { return pointer_ != nullptr ? std::string(pointer_) : std::string(); }

private:
    void reset() noexcept {
        if (pointer_ != nullptr) {
            const std::size_t length = std::strlen(pointer_);
            volatile unsigned char* bytes =
                reinterpret_cast<volatile unsigned char*>(pointer_);
            for (std::size_t index = 0; index <= length; ++index) {
                bytes[index] = 0;
            }
            lizen_string_free(pointer_);
            pointer_ = nullptr;
        }
    }

    char* pointer_ = nullptr;
};

inline std::size_t skip_whitespace(std::string_view text, std::size_t position) {
    while (position < text.size()) {
        const char c = text[position];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            ++position;
        } else {
            break;
        }
    }
    return position;
}

inline int hex_digit(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

inline void append_utf8_codepoint(std::string& out, std::uint32_t codepoint) {
    if (codepoint <= 0x7FU) {
        out.push_back(static_cast<char>(codepoint));
    } else if (codepoint <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | (codepoint >> 6U)));
        out.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
    } else if (codepoint <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | (codepoint >> 12U)));
        out.push_back(static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | (codepoint >> 18U)));
        out.push_back(static_cast<char>(0x80U | ((codepoint >> 12U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((codepoint >> 6U) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (codepoint & 0x3FU)));
    }
}

inline bool read_u16_escape(std::string_view text, std::size_t position, std::uint32_t& value) {
    if (position + 4 > text.size()) {
        return false;
    }
    std::uint32_t result = 0;
    for (std::size_t index = 0; index < 4; ++index) {
        const int digit = hex_digit(text[position + index]);
        if (digit < 0) {
            return false;
        }
        result = (result << 4U) | static_cast<std::uint32_t>(digit);
    }
    value = result;
    return true;
}

/// Parses a JSON string starting at `position` (which must point at `"`).
inline bool parse_json_string(std::string_view text, std::size_t position, std::string& out) {
    if (position >= text.size() || text[position] != '"') {
        return false;
    }
    ++position;
    out.clear();
    while (position < text.size()) {
        const char c = text[position++];
        if (c == '"') {
            return true;
        }
        if (c != '\\') {
            out.push_back(c);
            continue;
        }
        if (position >= text.size()) {
            return false;
        }
        const char escape = text[position++];
        switch (escape) {
            case '"':
                out.push_back('"');
                break;
            case '\\':
                out.push_back('\\');
                break;
            case '/':
                out.push_back('/');
                break;
            case 'b':
                out.push_back('\b');
                break;
            case 'f':
                out.push_back('\f');
                break;
            case 'n':
                out.push_back('\n');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 't':
                out.push_back('\t');
                break;
            case 'u': {
                std::uint32_t unit = 0;
                if (!read_u16_escape(text, position, unit)) {
                    return false;
                }
                position += 4;
                std::uint32_t codepoint = unit;
                if (unit >= 0xD800U && unit <= 0xDBFFU && position + 6 <= text.size() &&
                    text[position] == '\\' && text[position + 1] == 'u') {
                    std::uint32_t low = 0;
                    if (read_u16_escape(text, position + 2, low) && low >= 0xDC00U &&
                        low <= 0xDFFFU) {
                        codepoint = 0x10000U + ((unit - 0xD800U) << 10U) + (low - 0xDC00U);
                        position += 6;
                    }
                }
                if (codepoint >= 0xD800U && codepoint <= 0xDFFFU) {
                    codepoint = 0xFFFDU;
                }
                append_utf8_codepoint(out, codepoint);
                break;
            }
            default:
                out.push_back(escape);
                break;
        }
    }
    return false;
}

/// Minimal JSON field locator used only for the SDK's own flat/known output
/// objects and its `{status,code,message}` error payload.
inline std::size_t find_json_field_value(std::string_view json, std::string_view key) {
    std::string needle;
    needle.reserve(key.size() + 2);
    needle.push_back('"');
    needle += key;
    needle.push_back('"');
    std::size_t search_from = 0;
    while (search_from < json.size()) {
        const std::size_t position = json.find(needle, search_from);
        if (position == std::string_view::npos) {
            return std::string_view::npos;
        }
        const std::size_t after = skip_whitespace(json, position + needle.size());
        if (after < json.size() && json[after] == ':') {
            return skip_whitespace(json, after + 1);
        }
        search_from = position + 1;
    }
    return std::string_view::npos;
}

inline std::string json_string(std::string_view json, std::string_view key, bool* found = nullptr) {
    const std::size_t position = find_json_field_value(json, key);
    std::string value;
    const bool ok = position != std::string_view::npos && parse_json_string(json, position, value);
    if (found != nullptr) {
        *found = ok;
    }
    return ok ? value : std::string();
}

inline std::int64_t json_int64(std::string_view json, std::string_view key, bool* found = nullptr) {
    const std::size_t position = find_json_field_value(json, key);
    if (position == std::string_view::npos) {
        if (found != nullptr) {
            *found = false;
        }
        return 0;
    }
    std::size_t cursor = position;
    bool negative = false;
    if (cursor < json.size() && json[cursor] == '-') {
        negative = true;
        ++cursor;
    }
    if (cursor >= json.size() || json[cursor] < '0' || json[cursor] > '9') {
        if (found != nullptr) {
            *found = false;
        }
        return 0;
    }
    std::int64_t value = 0;
    while (cursor < json.size() && json[cursor] >= '0' && json[cursor] <= '9') {
        value = value * 10 + static_cast<std::int64_t>(json[cursor] - '0');
        ++cursor;
    }
    if (found != nullptr) {
        *found = true;
    }
    return negative ? -value : value;
}

inline bool json_bool(std::string_view json, std::string_view key, bool* found = nullptr) {
    const std::size_t position = find_json_field_value(json, key);
    if (position == std::string_view::npos) {
        if (found != nullptr) {
            *found = false;
        }
        return false;
    }
    if (json.compare(position, 4, "true") == 0) {
        if (found != nullptr) {
            *found = true;
        }
        return true;
    }
    if (json.compare(position, 5, "false") == 0) {
        if (found != nullptr) {
            *found = true;
        }
        return false;
    }
    if (found != nullptr) {
        *found = false;
    }
    return false;
}

inline Error parse_error(Status fallback, std::string_view error_json) {
    Error error;
    error.status = fallback;
    if (!error_json.empty()) {
        bool status_found = false;
        const std::int64_t parsed_status = json_int64(error_json, "status", &status_found);
        if (status_found) {
            error.status = static_cast<Status>(static_cast<std::int32_t>(parsed_status));
        }
        bool code_found = false;
        error.code = json_string(error_json, "code", &code_found);
        bool message_found = false;
        error.message = json_string(error_json, "message", &message_found);
        if (!message_found) {
            error.message = std::string(error_json);
        }
    }
    if (error.code.empty()) {
        error.code = status_name(fallback);
    }
    if (error.message.empty() && error_json.empty()) {
        error.message = std::string("native call failed with status ") +
                        std::to_string(static_cast<std::int32_t>(fallback));
    }
    return error;
}

/// Owns both output slots exactly once, parses errors, and returns the success
/// JSON. Both pointers are zeroized and freed before this function returns.
inline std::string finish_json(std::int32_t raw_status, char* out_json, char* out_err_json) {
    OwnedCString out(out_json);
    OwnedCString err(out_err_json);
    const Status status = static_cast<Status>(raw_status);
    if (raw_status != static_cast<std::int32_t>(Status::LIZEN_OK)) {
        throw Exception(parse_error(status, err.c_str()));
    }
    return out.str();
}

struct CallbackSlot {
    std::function<void(std::string_view)> callback;
};

inline bool& callback_thread_flag() noexcept {
    static thread_local bool in_callback = false;
    return in_callback;
}

inline bool in_callback_thread() noexcept { return callback_thread_flag(); }

struct CallbackThreadScope {
    CallbackThreadScope() noexcept { callback_thread_flag() = true; }
    ~CallbackThreadScope() noexcept { callback_thread_flag() = false; }
    CallbackThreadScope(const CallbackThreadScope&) = delete;
    CallbackThreadScope& operator=(const CallbackThreadScope&) = delete;
};

}  // namespace detail

/// Client configuration serialized to strict RFC 8259 JSON.
struct Config {
    std::string base_url;
    std::string app_id;
    std::string sign_pub_key;
    std::string kex_pub_key;
    std::string client_version = "lizen-sdk-core/0.1.0";
    std::vector<std::string> spki_pins;
    std::uint64_t timeout_ms = 15000;
    std::optional<std::string> device_label;
    std::map<std::string, std::string> custom_hwid_factors;

    std::string to_json() const {
        std::string out;
        out.reserve(384);
        out.push_back('{');
        out += "\"base_url\":";
        detail::append_json_string(out, base_url);
        out += ",\"app_id\":";
        detail::append_json_string(out, app_id);
        out += ",\"sign_pub_key\":";
        detail::append_json_string(out, sign_pub_key);
        out += ",\"kex_pub_key\":";
        detail::append_json_string(out, kex_pub_key);
        out += ",\"client_version\":";
        detail::append_json_string(out, client_version);
        out += ",\"spki_pins\":[";
        for (std::size_t index = 0; index < spki_pins.size(); ++index) {
            if (index != 0) {
                out.push_back(',');
            }
            detail::append_json_string(out, spki_pins[index]);
        }
        out += "],\"timeout_ms\":";
        out += std::to_string(timeout_ms);
        if (device_label.has_value()) {
            out += ",\"device_label\":";
            detail::append_json_string(out, *device_label);
        }
        out += ",\"custom_hwid_factors\":{";
        bool first = true;
        for (const auto& entry : custom_hwid_factors) {
            if (!first) {
                out.push_back(',');
            }
            first = false;
            detail::append_json_string(out, entry.first);
            out.push_back(':');
            detail::append_json_string(out, entry.second);
        }
        out += "}}";
        return out;
    }
};

namespace detail {

extern "C" {
inline void lizen_cpp_push_trampoline(const char* event_json, void* user_data) {
    CallbackThreadScope callback_scope;
    try {
        if (event_json == nullptr || user_data == nullptr) {
            return;
        }
        auto* slot = static_cast<CallbackSlot*>(user_data);
        if (slot->callback) {
            slot->callback(std::string_view(event_json));
        }
    } catch (...) {
        // Never allow a C++ exception to unwind across the extern "C" boundary.
    }
}
}

}  // namespace detail

/// RAII, non-copyable, movable client wrapper.
class Client {
public:
    explicit Client(const Config& config) : Client(config.to_json()) {}

    explicit Client(const std::string& config_json) {
        LizenClient* raw_handle = nullptr;
        char* raw_error = nullptr;
        const std::int32_t raw_status =
            lizen_client_create(config_json.c_str(), &raw_handle, &raw_error);
        detail::OwnedCString error(raw_error);
        if (raw_status != static_cast<std::int32_t>(Status::LIZEN_OK)) {
            throw Exception(detail::parse_error(static_cast<Status>(raw_status), error.c_str()));
        }
        if (raw_handle == nullptr) {
            throw Exception(Error{Status::LIZEN_ERR_INVALID_ARG, "INVALID_ARG",
                                  "native client handle is NULL"});
        }
        handle_ = raw_handle;
    }

    ~Client() { cleanup_noexcept(); }

    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    Client(Client&& other) noexcept
        : handle_(other.handle_), callback_slot_(std::move(other.callback_slot_)) {
        other.handle_ = nullptr;
    }

    Client& operator=(Client&& other) noexcept {
        if (this != &other) {
            cleanup_noexcept();
            handle_ = other.handle_;
            callback_slot_ = std::move(other.callback_slot_);
            other.handle_ = nullptr;
        }
        return *this;
    }

    /// Supported Wire protocol version (uint8_t).
    static std::uint8_t protocol_version() noexcept { return lizen_protocol_version(); }

    /// Static SDK version string. Never passed to lizen_string_free.
    static std::string_view sdk_version() noexcept {
        const char* version = lizen_sdk_version();
        return version != nullptr ? std::string_view(version) : std::string_view();
    }

    std::string collect_hwid_json() const {
        char* out_json = nullptr;
        char* out_error = nullptr;
        const std::int32_t status = lizen_collect_hwid_json(require_handle(), &out_json, &out_error);
        return detail::finish_json(status, out_json, out_error);
    }

    std::string activate_key(const std::string& license_key, bool allow_rebind = false,
                             bool request_offline_lease = false) {
        char* out_json = nullptr;
        char* out_error = nullptr;
        const std::int32_t status = lizen_activate_key(
            require_handle(), license_key.c_str(), allow_rebind, request_offline_lease, &out_json,
            &out_error);
        return detail::finish_json(status, out_json, out_error);
    }

    std::string register_account(const std::string& username,
                                 const std::optional<std::string>& email,
                                 const std::string& password) {
        char* out_json = nullptr;
        char* out_error = nullptr;
        const std::int32_t status = lizen_register_account(
            require_handle(), username.c_str(), email.has_value() ? email->c_str() : nullptr,
            password.c_str(), &out_json, &out_error);
        return detail::finish_json(status, out_json, out_error);
    }

    std::string login_account(const std::string& username, const std::string& password,
                              const std::optional<std::string>& plan_code = std::nullopt,
                              bool allow_rebind = false, bool request_offline_lease = false) {
        char* out_json = nullptr;
        char* out_error = nullptr;
        const std::int32_t status = lizen_login_account(
            require_handle(), username.c_str(), password.c_str(),
            plan_code.has_value() ? plan_code->c_str() : nullptr, allow_rebind,
            request_offline_lease, &out_json, &out_error);
        return detail::finish_json(status, out_json, out_error);
    }

    std::string recharge_key(const std::string& license_key,
                             const std::optional<std::string>& subject_id = std::nullopt,
                             const std::optional<std::string>& password = std::nullopt) {
        char* out_json = nullptr;
        char* out_error = nullptr;
        const std::int32_t status = lizen_recharge_key(
            require_handle(), subject_id.has_value() ? subject_id->c_str() : nullptr,
            license_key.c_str(), password.has_value() ? password->c_str() : nullptr, &out_json,
            &out_error);
        return detail::finish_json(status, out_json, out_error);
    }

    std::string heartbeat() {
        char* out_json = nullptr;
        char* out_error = nullptr;
        const std::int32_t status = lizen_heartbeat(require_handle(), &out_json, &out_error);
        return detail::finish_json(status, out_json, out_error);
    }

    std::string consume_usage(std::int64_t amount,
                              const std::optional<std::string>& request_id = std::nullopt) {
        char* out_json = nullptr;
        char* out_error = nullptr;
        const std::int32_t status = lizen_consume_usage(
            require_handle(), amount, request_id.has_value() ? request_id->c_str() : nullptr,
            &out_json, &out_error);
        return detail::finish_json(status, out_json, out_error);
    }

    std::string logout() {
        char* out_json = nullptr;
        char* out_error = nullptr;
        const std::int32_t status = lizen_logout(require_handle(), &out_json, &out_error);
        return detail::finish_json(status, out_json, out_error);
    }

    std::string verify_offline_lease(const std::string& lease_str,
                                     std::int64_t high_water_ts = 0,
                                     std::int64_t max_rollback_jitter_secs = 0) const {
        char* out_json = nullptr;
        char* out_error = nullptr;
        const std::int32_t status = lizen_verify_offline_lease(
            require_handle(), lease_str.c_str(), high_water_ts, max_rollback_jitter_secs,
            &out_json, &out_error);
        return detail::finish_json(status, out_json, out_error);
    }

    /// Starts the background WebSocket listener. The callback slot is heap
    /// allocated and stays alive until lizen_ws_disconnect has joined the
    /// background thread in ws_disconnect()/the destructor. All exceptions
    /// thrown by `callback` are swallowed in the C trampoline.
    void ws_connect(std::function<void(std::string_view)> callback) {
        if (!callback) {
            throw Exception(
                Error{Status::LIZEN_ERR_INVALID_ARG, "INVALID_ARG", "callback must not be empty"});
        }
        if (detail::in_callback_thread()) {
            throw Exception(Error{Status::LIZEN_ERR_INVALID_ARG, "REENTRANT",
                                  "ws_connect cannot be called from the callback thread"});
        }
        std::lock_guard<std::mutex> lock(ws_mutex_);
        LizenClient* handle = require_handle();
        // Always stop and join any older listener before replacing its slot.
        (void)lizen_ws_disconnect(handle);
        callback_slot_.reset();

        auto fresh = std::make_unique<detail::CallbackSlot>();
        fresh->callback = std::move(callback);
        detail::CallbackSlot* raw_slot = fresh.get();
        char* out_error = nullptr;
        const std::int32_t status =
            lizen_ws_connect(handle, &detail::lizen_cpp_push_trampoline, raw_slot, &out_error);
        detail::OwnedCString error(out_error);
        if (status != static_cast<std::int32_t>(Status::LIZEN_OK)) {
            // Joining here guarantees the raw slot cannot be observed after it
            // is destroyed on the failure path.
            (void)lizen_ws_disconnect(handle);
            throw Exception(detail::parse_error(static_cast<Status>(status), error.c_str()));
        }
        callback_slot_ = std::move(fresh);
    }

    /// Stops and joins the WS thread, then releases the callback slot. Safe to
    /// call repeatedly. Never call synchronously from inside the callback.
    Status ws_disconnect() noexcept {
        if (detail::in_callback_thread()) {
            return Status::LIZEN_ERR_INVALID_ARG;
        }
        std::lock_guard<std::mutex> lock(ws_mutex_);
        if (handle_ == nullptr) {
            return Status::LIZEN_OK;
        }
        const std::int32_t status = lizen_ws_disconnect(handle_);
        if (status == static_cast<std::int32_t>(Status::LIZEN_OK)) {
            callback_slot_.reset();
        }
        return static_cast<Status>(status);
    }

private:
    LizenClient* require_handle() const {
        if (handle_ == nullptr) {
            throw Exception(
                Error{Status::LIZEN_ERR_INVALID_ARG, "CLOSED", "LizenClient is closed"});
        }
        return handle_;
    }

    void cleanup_noexcept() noexcept {
        if (handle_ == nullptr) {
            return;
        }
        if (detail::in_callback_thread()) {
            // Destroying the client from inside its own callback would destroy
            // the executing function object. Leak rather than UAF on misuse.
            return;
        }
        // Order is strict: join WS thread -> release callback slot -> free client.
        (void)lizen_ws_disconnect(handle_);
        callback_slot_.reset();
        lizen_client_free(handle_);
        handle_ = nullptr;
    }

    LizenClient* handle_ = nullptr;
    std::unique_ptr<detail::CallbackSlot> callback_slot_;
    std::mutex ws_mutex_;
};

}  // namespace lizen

#endif  // LIZEN_CPP_LIZEN_HPP
