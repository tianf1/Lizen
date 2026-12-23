/*
 * C++17 SDK lifecycle demo: Config -> activate -> grant payload consumption ->
 * heartbeat -> signed WebSocket `kick` callback -> logout.
 *
 * Environment:
 *   LIZEN_BASE_URL, LIZEN_APP_ID, LIZEN_SIGN_PUB_KEY, LIZEN_KEX_PUB_KEY,
 *   LIZEN_LICENSE_KEY, optional LIZEN_DEVICE_LABEL, LIZEN_CUSTOM_HWID,
 *   optional LIZEN_WAIT_KICK_MS (wait this long for an admin-triggered kick).
 */

#include "lizen.hpp"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <thread>

namespace {

std::string require_env(const char *name) {
    const char *value = std::getenv(name);
    if (value == nullptr || value[0] == '\0') {
        std::cerr << "missing required environment variable: " << name << "\n";
        std::exit(2);
    }
    return std::string(value);
}

}  // namespace

int main() {
    try {
        lizen::Config config;
        config.base_url = require_env("LIZEN_BASE_URL");
        config.app_id = require_env("LIZEN_APP_ID");
        config.sign_pub_key = require_env("LIZEN_SIGN_PUB_KEY");
        config.kex_pub_key = require_env("LIZEN_KEX_PUB_KEY");
        config.timeout_ms = 30000;
        if (const char *label = std::getenv("LIZEN_DEVICE_LABEL")) {
            config.device_label = std::string(label);
        }
        if (const char *hwid = std::getenv("LIZEN_CUSTOM_HWID")) {
            config.custom_hwid_factors["device"] = std::string(hwid);
        }

        std::atomic<bool> kicked{false};
        lizen::Client client(config);
        const std::string activation = client.activate_key(
            require_env("LIZEN_LICENSE_KEY"), false, true);
        std::cout << "activated: plan=" << lizen::detail::json_string(activation, "plan_code")
                  << " status=" << lizen::detail::json_string(activation, "status")
                  << " remaining_uses="
                  << lizen::detail::json_int64(activation, "remaining_uses")
                  << " expires_at_ms="
                  << lizen::detail::json_int64(activation, "expires_at_ms") << "\n";

        client.ws_connect([&kicked](std::string_view event_json) {
            try {
                const std::string command = lizen::detail::json_string(event_json, "command");
                if (command == "kick") {
                    kicked.store(true);
                    std::cout << "received signed kick push; degrading business features\n";
                } else {
                    std::cout << "push event: " << event_json << "\n";
                }
            } catch (...) {
                // Never let a host exception escape across the C callback boundary.
            }
        });

        const char *wait_env = std::getenv("LIZEN_WAIT_KICK_MS");
        long wait_ms = wait_env != nullptr ? std::strtol(wait_env, nullptr, 10) : 0;
        if (wait_ms < 0) {
            wait_ms = 0;
        }
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(wait_ms);
        while (!kicked.load() && std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }

        if (!kicked.load()) {
            const std::string heartbeat = client.heartbeat();
            std::cout << "heartbeat rotation_seq="
                      << lizen::detail::json_int64(heartbeat, "rotation_seq") << "\n";
            const std::string logout = client.logout();
            std::cout << "logout logged_out="
                      << (lizen::detail::json_bool(logout, "logged_out") ? "true" : "false")
                      << "\n";
        }
        (void)client.ws_disconnect();
        std::cout << "C++17 lifecycle example finished" << std::endl;
        return 0;
    } catch (const lizen::Exception &exc) {
        std::cerr << "lizen error " << static_cast<int>(exc.status()) << " (" << exc.code()
                  << "): " << exc.message() << "\n";
        return 1;
    } catch (const std::exception &exc) {
        std::cerr << "error: " << exc.what() << "\n";
        return 1;
    }
}
