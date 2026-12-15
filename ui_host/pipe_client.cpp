#include "pipe_client.hpp"

#include <aclapi.h>
#include <bcrypt.h>
#include <shellapi.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>

#include "win_helpers.hpp"

namespace zenith::ui {

namespace {

bool read_exact_pipe(HANDLE h, void* buf, DWORD bytes) {
    DWORD total = 0;
    auto* p = static_cast<uint8_t*>(buf);
    while (total < bytes) {
        DWORD got = 0;
        if (!ReadFile(h, p + total, bytes - total, &got, nullptr) || got == 0) return false;
        total += got;
    }
    return true;
}

bool write_exact_pipe(HANDLE h, const void* buf, DWORD bytes) {
    DWORD total = 0;
    const auto* p = static_cast<const uint8_t*>(buf);
    while (total < bytes) {
        DWORD put = 0;
        if (!WriteFile(h, p + total, bytes - total, &put, nullptr) || put == 0) return false;
        total += put;
    }
    return true;
}

} // namespace

PipeClient::~PipeClient() {
    disconnect();
}

void PipeClient::disconnect() {
    std::lock_guard<std::mutex> lock(mu_);
    if (pipe_ != INVALID_HANDLE_VALUE) {
        CloseHandle(pipe_);
        pipe_ = INVALID_HANDLE_VALUE;
    }
}

std::string PipeClient::generate_random_token() {
    uint8_t raw[32]{};
    BCryptGenRandom(nullptr, raw, sizeof(raw), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint8_t b : raw) {
        out.push_back(kHex[(b >> 4) & 0xF]);
        out.push_back(kHex[b & 0xF]);
    }
    return out;
}

bool PipeClient::is_engine_reachable() {
    std::lock_guard<std::mutex> lock(mu_);
    std::string err;
    return ensure_connected(err);
}

bool PipeClient::ensure_connected(std::string& out_error) {
    if (pipe_ != INVALID_HANDLE_VALUE) return true;

    if (!WaitNamedPipeW(ipc::kPipeName, 250)) {
        out_error = "Zenith Engine IPC pipe is not listening";
        return false;
    }

    HANDLE h = CreateFileW(
        ipc::kPipeName,
        GENERIC_READ | GENERIC_WRITE,
        0,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        out_error = "Failed to connect to Zenith Engine pipe (" + std::to_string(GetLastError()) + ")";
        return false;
    }
    if (!pipe_server_is_privileged(h)) {
        CloseHandle(h);
        out_error = "Refusing Zenith IPC pipe that is not owned by SYSTEM or Administrators";
        return false;
    }
    pipe_ = h;
    return true;
}

// Any local program can create a pipe with our name before the engine does. Such a fake server
// would receive the session token. The real engine runs elevated or as SYSTEM, so its pipe is
// owned by BUILTIN\Administrators or LocalSystem; a standard user's pipe is owned by that user.
bool PipeClient::pipe_server_is_privileged(HANDLE pipe) {
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
                        &owner, nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS || !owner) {
        if (sd) LocalFree(sd);
        return false;
    }
    bool ok = IsWellKnownSid(owner, WinLocalSystemSid) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid);
    LocalFree(sd);
    return ok;
}

bool PipeClient::launch_elevated_engine(std::string& out_error) {
    if (is_engine_reachable()) return true;

    std::filesystem::path exe_dir = util::utf8_to_wide(util::get_executable_dir());
    std::filesystem::path engine_exe = exe_dir / L"ZenithEngine.exe";
    std::error_code ec;
    if (!std::filesystem::exists(engine_exe, ec)) {
        out_error = "ZenithEngine.exe not found next to ZenithStudio.exe";
        return false;
    }

    std::string token = generate_random_token();
    wchar_t temp_dir[MAX_PATH]{};
    GetTempPathW(MAX_PATH, temp_dir);
    std::filesystem::path tok_path = std::filesystem::path(temp_dir) /
                                     (L"zenith_ipc_" + std::to_wstring(GetCurrentProcessId()) + L".tok");
    {
        std::ofstream ofs(tok_path, std::ios::binary | std::ios::trunc);
        if (!ofs) {
            out_error = "Failed to write temporary IPC token";
            return false;
        }
        ofs << token;
    }

    {
        std::lock_guard<std::mutex> lock(mu_);
        auth_token_ = token;
    }

    std::wstring params = L"--portable-pipe --parent-pid " + std::to_wstring(GetCurrentProcessId()) +
                          L" --token-file \"" + tok_path.wstring() + L"\"";

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = util::is_process_elevated() ? L"open" : L"runas";
    sei.lpFile = engine_exe.c_str();
    sei.lpParameters = params.c_str();
    sei.lpDirectory = exe_dir.c_str();
    sei.nShow = SW_HIDE;

    if (!ShellExecuteExW(&sei)) {
        DWORD err = GetLastError();
        DeleteFileW(tok_path.c_str());
        out_error = (err == ERROR_CANCELLED)
                        ? "Administrator elevation (UAC) was cancelled by user."
                        : ("Failed to start ZenithEngine.exe (error " + std::to_string(err) + ")");
        return false;
    }

    if (sei.hProcess) CloseHandle(sei.hProcess);

    // Wait up to 5 seconds for pipe to come online
    for (int i = 0; i < 50; ++i) {
        if (is_engine_reachable()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    out_error = "ZenithEngine.exe started but IPC pipe did not respond in time.";
    return false;
}

ipc::RpcResponse PipeClient::call(const std::string& method, const nlohmann::json& params) {
    std::lock_guard<std::mutex> lock(mu_);
    ipc::RpcResponse resp;

    std::string err;
    if (!ensure_connected(err)) {
        resp.ok = false;
        resp.error = err;
        return resp;
    }

    ipc::RpcRequest req;
    req.id = std::to_string(next_id_++);
    req.method = method;
    req.params = params;
    req.auth_token = auth_token_;

    std::string payload = nlohmann::json(req).dump();
    uint32_t len = static_cast<uint32_t>(payload.size());

    auto send_once = [&]() -> bool {
        if (!write_exact_pipe(pipe_, &len, sizeof(len))) return false;
        if (!write_exact_pipe(pipe_, payload.data(), len)) return false;

        uint32_t resp_len = 0;
        if (!read_exact_pipe(pipe_, &resp_len, sizeof(resp_len))) return false;
        if (resp_len == 0 || resp_len > ipc::kMaxMessageBytes) return false;

        std::string resp_str(resp_len, '\0');
        if (!read_exact_pipe(pipe_, resp_str.data(), resp_len)) return false;
        resp = nlohmann::json::parse(resp_str).get<ipc::RpcResponse>();
        return true;
    };

    if (!send_once()) {
        // Reconnect once in case engine restarted
        CloseHandle(pipe_);
        pipe_ = INVALID_HANDLE_VALUE;
        if (ensure_connected(err) && send_once()) {
            return resp;
        }
        resp.ok = false;
        resp.error = err.empty() ? "Lost connection to ZenithEngine IPC" : err;
    }

    return resp;
}

} // namespace zenith::ui
