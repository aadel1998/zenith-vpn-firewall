#pragma once

#include <cstdint>
#include <string>
#include <nlohmann/json.hpp>

namespace zenith::ipc {

inline constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\ZenithStudioFirewallIPC";
inline constexpr wchar_t kServiceName[] = L"ZenithFirewallService";
inline constexpr wchar_t kServiceDisplayName[] = L"Zenith VPN Firewall & Split-Tunnel Service";

// Wire framing: 4-byte little-endian uint32 payload length followed by UTF-8 JSON bytes.
// Max message size: 16 MB.
inline constexpr uint32_t kMaxMessageBytes = 16 * 1024 * 1024;

struct RpcRequest {
    std::string id;
    std::string method;
    nlohmann::json params = nlohmann::json::object();
    std::string auth_token;
};

inline void to_json(nlohmann::json& j, const RpcRequest& r) {
    j = nlohmann::json{
        {"id", r.id},
        {"method", r.method},
        {"params", r.params},
        {"auth_token", r.auth_token}
    };
}

inline void from_json(const nlohmann::json& j, RpcRequest& r) {
    r.id = j.value("id", "");
    r.method = j.value("method", "");
    if (j.contains("params")) r.params = j.at("params");
    r.auth_token = j.value("auth_token", "");
}

struct RpcResponse {
    std::string id;
    bool ok = false;
    nlohmann::json result = nlohmann::json::object();
    std::string error;
};

inline void to_json(nlohmann::json& j, const RpcResponse& r) {
    j = nlohmann::json{
        {"id", r.id},
        {"ok", r.ok},
        {"result", r.result},
        {"error", r.error}
    };
}

inline void from_json(const nlohmann::json& j, RpcResponse& r) {
    r.id = j.value("id", "");
    r.ok = j.value("ok", false);
    if (j.contains("result")) r.result = j.at("result");
    r.error = j.value("error", "");
}

} // namespace zenith::ipc
