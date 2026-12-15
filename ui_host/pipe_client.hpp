#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <mutex>
#include <string>

#include "ipc_protocol.hpp"

namespace zenith::ui {

class PipeClient {
public:
    PipeClient() = default;
    ~PipeClient();

    PipeClient(const PipeClient&) = delete;
    PipeClient& operator=(const PipeClient&) = delete;

    // Launches elevated ZenithEngine.exe via UAC if pipe is not yet reachable.
    bool launch_elevated_engine(std::string& out_error);

    // Checks whether pipe server is currently reachable.
    bool is_engine_reachable();

    // Sends an RPC request and waits for response. Automatically reconnects if needed.
    ipc::RpcResponse call(const std::string& method, const nlohmann::json& params = nlohmann::json::object());

    void disconnect();

private:
    bool ensure_connected(std::string& out_error);
    static bool pipe_server_is_privileged(HANDLE pipe);
    static std::string generate_random_token();

    std::mutex mu_;
    HANDLE pipe_ = INVALID_HANDLE_VALUE;
    std::string auth_token_;
    uint64_t next_id_ = 1;
};

} // namespace zenith::ui
