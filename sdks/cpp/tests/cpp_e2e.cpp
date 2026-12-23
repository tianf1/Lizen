/*
 * Real end-to-end test for the C++17 header-only SDK against lizen-server.
 *
 * Exercises all 16 C ABI exports: protocol_version, sdk_version, string_free
 * (through OwnedCString), client_create/free, collect_hwid_json, activate_key,
 * register_account, login_account, recharge_key, heartbeat, consume_usage,
 * logout, verify_offline_lease, ws_connect, ws_disconnect.
 *
 * Environment (provided by sdks/run_e2e.py):
 *   LIZEN_BASE_URL, LIZEN_APP_ID, LIZEN_SIGN_PUB_KEY, LIZEN_KEX_PUB_KEY,
 *   LIZEN_LICENSE_KEY_CPP, LIZEN_LICENSE_KEY_CPP_RECHARGE1,
 *   LIZEN_LICENSE_KEY_CPP_RECHARGE2, LIZEN_ADMIN_BASE, LIZEN_ADMIN_TOKEN
 */

#include "lizen.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace {

#ifdef _WIN32
using SocketHandle = SOCKET;
using SocketLength = int;
constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
void close_socket(SocketHandle socket_fd) { closesocket(socket_fd); }
#else
using SocketHandle = int;
using SocketLength = socklen_t;
constexpr SocketHandle kInvalidSocket = -1;
void close_socket(SocketHandle socket_fd) { ::close(socket_fd); }
#endif

std::string require_env(const char *name) {
    const char *value = std::getenv(name);
    if (value == nullptr || value[0] == '\0') {
        throw std::runtime_error(std::string("missing required environment variable ") + name);
    }
    return std::string(value);
}

void check(bool condition, const std::string &message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void step(const std::string &message) {
    std::cout << "[PASS] " << message << std::endl;
}

struct WsDisconnectGuard {
    lizen::Client *client;
    ~WsDisconnectGuard() noexcept {
        if (client != nullptr) {
            (void)client->ws_disconnect();
        }
    }
};

void check_json_int64(const std::string &json, const char *key, std::int64_t expected,
                      const std::string &message) {
    bool found = false;
    const std::int64_t value = lizen::detail::json_int64(json, key, &found);
    check(found && value == expected,
          message + " (found=" + (found ? "true" : "false") + ", value=" +
              std::to_string(value) + ")");
}

std::string subject_id_from_recharge(const std::string &json) {
    const std::size_t anchor = json.find("\"subject\"");
    if (anchor == std::string::npos) {
        return std::string();
    }
    return lizen::detail::json_string(std::string_view(json).substr(anchor), "id");
}

/* Minimal HTTP/1.1 POST with Bearer auth for the local test server. */
bool http_post_bearer(const std::string &base_url, const std::string &path,
                      const std::string &token) {
    if (base_url.rfind("http://", 0) != 0) {
        return false;
    }
    std::string authority = base_url.substr(7);
    const std::size_t slash = authority.find('/');
    if (slash != std::string::npos) {
        authority = authority.substr(0, slash);
    }
    if (authority.empty()) {
        return false;
    }
    std::string host = authority;
    std::string port = "80";
    const std::size_t colon = authority.rfind(':');
    if (colon != std::string::npos && authority.find(']') == std::string::npos) {
        host = authority.substr(0, colon);
        port = authority.substr(colon + 1);
    }

#ifdef _WIN32
    WSADATA winsock_data;
    if (WSAStartup(MAKEWORD(2, 2), &winsock_data) != 0) {
        return false;
    }
#endif
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *results = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &results) != 0) {
#ifdef _WIN32
        WSACleanup();
#endif
        return false;
    }
    SocketHandle socket_fd = kInvalidSocket;
    for (addrinfo *entry = results; entry != nullptr; entry = entry->ai_next) {
        socket_fd = ::socket(entry->ai_family, entry->ai_socktype, entry->ai_protocol);
        if (socket_fd == kInvalidSocket) {
            continue;
        }
        if (::connect(socket_fd, entry->ai_addr,
                      static_cast<SocketLength>(entry->ai_addrlen)) == 0) {
            break;
        }
        close_socket(socket_fd);
        socket_fd = kInvalidSocket;
    }
    freeaddrinfo(results);
    if (socket_fd == kInvalidSocket) {
#ifdef _WIN32
        WSACleanup();
#endif
        return false;
    }

#ifdef _WIN32
    DWORD timeout_ms = 5000;
    (void)setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO,
                     reinterpret_cast<const char *>(&timeout_ms), sizeof(timeout_ms));
#else
    timeval timeout{};
    timeout.tv_sec = 5;
    timeout.tv_usec = 0;
    (void)setsockopt(socket_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
#endif

    const std::string request =
        "POST " + path + " HTTP/1.1\r\nHost: " + host + ":" + port +
        "\r\nAuthorization: Bearer " + token + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    std::size_t sent = 0;
    bool send_ok = true;
    while (sent < request.size()) {
        const int chunk = static_cast<int>(request.size() - sent);
        const int result = ::send(socket_fd, request.data() + sent, chunk, 0);
        if (result <= 0) {
            send_ok = false;
            break;
        }
        sent += static_cast<std::size_t>(result);
    }
    bool ok = false;
    if (send_ok) {
        std::string response;
        char buffer[1024];
        while (response.size() < 65536) {
            const int received = ::recv(socket_fd, buffer, static_cast<int>(sizeof(buffer)), 0);
            if (received <= 0) {
                break;
            }
            response.append(buffer, static_cast<std::size_t>(received));
        }
        const std::size_t line_end = response.find("\r\n");
        const std::string status_line =
            response.substr(0, line_end == std::string::npos ? response.size() : line_end);
        ok = status_line.find(" 200") != std::string::npos;
    }
    close_socket(socket_fd);
#ifdef _WIN32
    WSACleanup();
#endif
    return ok;
}

}  // namespace

int main() {
    try {
        const std::string base_url = require_env("LIZEN_BASE_URL");
        const std::string app_id = require_env("LIZEN_APP_ID");
        const std::string sign_pub_key = require_env("LIZEN_SIGN_PUB_KEY");
        const std::string kex_pub_key = require_env("LIZEN_KEX_PUB_KEY");
        const std::string license_lifecycle = require_env("LIZEN_LICENSE_KEY_CPP");
        const std::string license_recharge1 = require_env("LIZEN_LICENSE_KEY_CPP_RECHARGE1");
        const std::string license_recharge2 = require_env("LIZEN_LICENSE_KEY_CPP_RECHARGE2");
        const std::string admin_base = std::getenv("LIZEN_ADMIN_BASE") != nullptr
                                           ? std::string(std::getenv("LIZEN_ADMIN_BASE"))
                                           : base_url;
        const std::string admin_token = require_env("LIZEN_ADMIN_TOKEN");
        const std::string device_suffix = std::getenv("LIZEN_HWID_SUFFIX") != nullptr
                                              ? std::string(std::getenv("LIZEN_HWID_SUFFIX"))
                                              : std::string("cpp");
        const std::string run_tag =
            std::to_string(static_cast<long long>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch())
                    .count() % 10000007LL));

        check(lizen::Client::protocol_version() == 1, "protocol_version must be 1");
        const std::string_view sdk_version = lizen::Client::sdk_version();
        check(sdk_version.rfind("lizen-sdk-core/", 0) == 0,
              "unexpected sdk_version: " + std::string(sdk_version));
        step("protocol_version=1, sdk_version=" + std::string(sdk_version));

        auto make_config = [&](const std::string &device) {
            lizen::Config config;
            config.base_url = base_url;
            config.app_id = app_id;
            config.sign_pub_key = sign_pub_key;
            config.kex_pub_key = kex_pub_key;
            config.timeout_ms = 30000;
            config.device_label = "t08-cpp-e2e";
            config.custom_hwid_factors["device"] = device;
            return config;
        };

        // Config::to_json must escape hostile characters into valid JSON.
        {
            lizen::Config escaped = make_config("device-a");
            escaped.device_label = std::string("quote\" slash\\ newline\n control\x01");
            const std::string json = escaped.to_json();
            bool found = false;
            check(lizen::detail::json_string(json, "device_label", &found) ==
                      *escaped.device_label,
                  "Config::to_json escaping round-trip failed");
            check(found, "escaped device_label not found");
            step("Config::to_json strict escaping round-trip (quotes/backslash/newline/control)");
        }

        lizen::Client client(make_config(device_suffix + "-device-a"));
        {
            const std::string factors = client.collect_hwid_json();
            check(!factors.empty() && factors.find("custom:") != std::string::npos,
                  "HWID factors must be non-empty and include custom factors: " + factors);
            step("collect_hwid_json returned hashed factors including custom:device");
        }

        const std::string activation =
            client.activate_key(license_lifecycle, false, true);
        {
            check_json_int64(activation, "rotation_seq", 0,
                             "activation rotation_seq must be 0");
            check(activation.find("\"expires_at_ms\"") != std::string::npos,
                  "activation entitlement must expose expires_at_ms");
            const std::string session_id = lizen::detail::json_string(activation, "session_id");
            check(!session_id.empty(), "activation must return session_id");
            const std::string plan_code = lizen::detail::json_string(activation, "plan_code");
            const std::string entitlement_status =
                lizen::detail::json_string(activation, "status");
            const std::int64_t remaining_uses =
                lizen::detail::json_int64(activation, "remaining_uses");
            check(plan_code == "quota", "plan_code must be quota, got " + plan_code);
            check(entitlement_status == "active", "status must be active");
            check_json_int64(activation, "remaining_uses", 10, "remaining_uses must be 10");
            const std::string lease = lizen::detail::json_string(activation, "offline_lease");
            check(!lease.empty(), "offline_lease missing from activation");
            step("activate_key -> plan=" + plan_code + " status=" + entitlement_status +
                 " remaining_uses=" + std::to_string(remaining_uses) + " offline_lease=" +
                 std::to_string(lease.size()) + " bytes");

            const std::string first_hb = client.heartbeat();
            check_json_int64(first_hb, "rotation_seq", 1,
                             "first heartbeat rotation_seq must be 1");
            const std::string second_hb = client.heartbeat();
            check_json_int64(second_hb, "rotation_seq", 2,
                             "second heartbeat rotation_seq must be 2");
            bool token_found = false;
            const std::string token =
                lizen::detail::json_string(second_hb, "session_token", &token_found);
            check(token_found && !token.empty(), "heartbeat must rotate session_token");
            step("heartbeat x2 rotated rotation_seq 0 -> 1 -> 2");

            const std::string consumed = client.consume_usage(
                2, std::optional<std::string>("cpp-e2e-consume-" + run_tag));
            check_json_int64(consumed, "remaining_uses", 8,
                             "remaining_uses must be 8 after consuming 2");
            step("consume_usage(2) -> remaining_uses=8");

            // ---- WebSocket kick within 500ms ----
            std::mutex event_mutex;
            std::condition_variable event_cv;
            bool got_kick = false;
            bool reentrant_blocked = false;
            std::string event_json;
            std::int64_t callback_elapsed_ms = -1;
            WsDisconnectGuard ws_guard{&client};
            const auto kick_started = std::chrono::steady_clock::now();
            client.ws_connect([&](std::string_view view) {
                try {
                    if (lizen::detail::json_string(view, "command") != "kick") {
                        return;
                    }
                    const lizen::Status reentrant_status = client.ws_disconnect();
                    std::lock_guard<std::mutex> lock(event_mutex);
                    reentrant_blocked =
                        reentrant_status == lizen::Status::LIZEN_ERR_INVALID_ARG;
                    event_json.assign(view.data(), view.size());
                    callback_elapsed_ms =
                        std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - kick_started)
                            .count();
                    got_kick = true;
                    event_cv.notify_one();
                } catch (...) {
                    // Host callbacks must never throw across the C boundary.
                }
            });
            const std::string kick_path =
                "/api/v1/admin/apps/" + app_id + "/sessions/" + session_id + "/kick";
            check(http_post_bearer(admin_base, kick_path, admin_token),
                  "admin kick HTTP request failed");
            {
                std::unique_lock<std::mutex> lock(event_mutex);
                const bool signalled = event_cv.wait_for(
                    lock, std::chrono::milliseconds(500), [&]() { return got_kick; });
                check(signalled, "WebSocket kick callback did not fire within 500ms");
            }
            {
                std::lock_guard<std::mutex> lock(event_mutex);
                check(callback_elapsed_ms >= 0 && callback_elapsed_ms < 500,
                      "WebSocket kick callback exceeded 500ms: " +
                          std::to_string(callback_elapsed_ms) + "ms");
                check(lizen::detail::json_string(event_json, "type") == "push",
                      "event type must be push: " + event_json);
                check(lizen::detail::json_string(event_json, "command") == "kick",
                      "event command must be kick");
                check(lizen::detail::json_string(event_json, "app_id") == app_id,
                      "event app_id mismatch");
                check(lizen::detail::json_string(event_json, "session_id") == session_id,
                      "event session_id mismatch");
                check(reentrant_blocked,
                      "ws_disconnect from inside callback must return LIZEN_ERR_INVALID_ARG");
            }
            step("WebSocket kick callback fired in " + std::to_string(callback_elapsed_ms) +
                 "ms (<500ms)");

            bool no_session = false;
            try {
                (void)client.heartbeat();
            } catch (const lizen::Exception &exc) {
                no_session = exc.status() == lizen::Status::LIZEN_ERR_NO_SESSION &&
                             exc.code() == "NO_SESSION";
            }
            check(no_session, "post-kick heartbeat must raise NO_SESSION (-11)");
            step("post-kick heartbeat -> Exception(LIZEN_ERR_NO_SESSION=-11, NO_SESSION)");

            check(client.ws_disconnect() == lizen::Status::LIZEN_OK,
                  "ws_disconnect must return LIZEN_OK");
            check(client.ws_disconnect() == lizen::Status::LIZEN_OK,
                  "second ws_disconnect must be idempotent");
            step("ws_disconnect joined background thread and is idempotent");

            // ---- Offline lease verification ----
            const std::string verified = client.verify_offline_lease(lease, 0, 60);
            check(lizen::detail::json_string(verified, "app_id") == app_id,
                  "lease payload app_id mismatch");
            bool matched_found = false;
            check(lizen::detail::json_bool(verified, "matched", &matched_found) && matched_found,
                  "lease HWID must match");
            step("verify_offline_lease ok (HWID matched)");

            const std::int64_t high_water =
                static_cast<std::int64_t>(std::time(nullptr)) + 600;
            bool rollback_detected = false;
            try {
                (void)client.verify_offline_lease(lease, high_water, 60);
            } catch (const lizen::Exception &exc) {
                rollback_detected =
                    exc.status() == lizen::Status::LIZEN_ERR_CLOCK_ROLLBACK &&
                    exc.code() == "CLOCK_ROLLBACK";
            }
            check(rollback_detected, "lease rollback must raise CLOCK_ROLLBACK (-10)");
            step("verify_offline_lease rollback -> Exception(LIZEN_ERR_CLOCK_ROLLBACK=-10)");

            {
                lizen::Client other(make_config(device_suffix + "-device-b"));
                bool mismatch = false;
                try {
                    (void)other.verify_offline_lease(lease, 0, 60);
                } catch (const lizen::Exception &exc) {
                    mismatch = exc.status() == lizen::Status::LIZEN_ERR_HWID_MISMATCH &&
                               exc.code() == "HWID_MISMATCH";
                }
                check(mismatch, "lease on other HWID must raise HWID_MISMATCH (-9)");
            }
            step("verify_offline_lease on other device -> Exception(LIZEN_ERR_HWID_MISMATCH=-9)");
        }

        // ---- Account register + recharge + login + session recharge + logout ----
        {
            const std::string username = "cpp-e2e-" + run_tag;
            const std::string password = "CorrectPass!123";
            const std::string registered = client.register_account(
                username, std::optional<std::string>("cpp-e2e@example.com"), password);
            const std::string subject_id = lizen::detail::json_string(registered, "id");
            check(!subject_id.empty(), "register_account must return subject id");
            check(lizen::detail::json_string(registered, "username") == username,
                  "registered username mismatch");
            step("register_account -> subject " + subject_id);

            bool pre_login_no_session = false;
            try {
                (void)client.heartbeat();
            } catch (const lizen::Exception &exc) {
                pre_login_no_session = exc.status() == lizen::Status::LIZEN_ERR_NO_SESSION;
            }
            check(pre_login_no_session, "no local session should exist before account login");

            const std::string recharge1 = client.recharge_key(
                license_recharge1, std::optional<std::string>(subject_id),
                std::optional<std::string>(password));
            check(subject_id_from_recharge(recharge1) == subject_id,
                  "password-mode recharge subject mismatch");
            step("recharge_key (password mode) ok");

            const std::string login = client.login_account(
                username, password, std::optional<std::string>("quota"), false, false);
            check_json_int64(login, "rotation_seq", 0, "login rotation_seq must be 0");
            check(!lizen::detail::json_string(login, "session_id").empty(),
                  "login must return session_id");
            step("login_account -> session issued (rotation_seq=0)");

            const std::string recharge2 = client.recharge_key(license_recharge2);
            check(subject_id_from_recharge(recharge2) == subject_id,
                  "session-mode recharge subject mismatch");
            step("recharge_key (session mode) ok");

            const std::string logout = client.logout();
            bool logged_out_found = false;
            check(lizen::detail::json_bool(logout, "logged_out", &logged_out_found) &&
                      logged_out_found,
                  "logout must return logged_out=true");
            bool post_logout_no_session = false;
            try {
                (void)client.heartbeat();
            } catch (const lizen::Exception &exc) {
                post_logout_no_session = exc.status() == lizen::Status::LIZEN_ERR_NO_SESSION;
            }
            check(post_logout_no_session, "heartbeat after logout must raise NO_SESSION");
            step("logout ok; post-logout heartbeat -> NO_SESSION (-11)");
        }

        std::cout << "C++17 SDK E2E PASSED (all 16 C ABI exports exercised)" << std::endl;
        return 0;
    } catch (const std::exception &exc) {
        std::cerr << "C++17 SDK E2E FAILED: " << exc.what() << std::endl;
        return 1;
    }
}
