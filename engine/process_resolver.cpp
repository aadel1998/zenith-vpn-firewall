#include "process_resolver.hpp"

#include <objbase.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <tlhelp32.h>
#include <winver.h>

#include <algorithm>
#include <filesystem>
#include <unordered_set>

#include "win_helpers.hpp"

namespace zenith {

namespace {

std::string query_pe_product_name(const std::wstring& exe_path) {
    DWORD dummy = 0;
    DWORD info_size = GetFileVersionInfoSizeW(exe_path.c_str(), &dummy);
    if (info_size == 0) return {};

    std::vector<BYTE> data(info_size);
    if (!GetFileVersionInfoW(exe_path.c_str(), 0, info_size, data.data())) return {};

    struct LangCodePage {
        WORD lang;
        WORD code_page;
    };
    LangCodePage* trans = nullptr;
    UINT trans_len = 0;
    if (!VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation", reinterpret_cast<LPVOID*>(&trans), &trans_len) ||
        !trans || trans_len < sizeof(LangCodePage)) {
        return {};
    }

    const wchar_t* keys[] = {L"FileDescription", L"ProductName"};
    for (const wchar_t* key : keys) {
        wchar_t subblock[128]{};
        swprintf_s(subblock, L"\\StringFileInfo\\%04x%04x\\%s", trans[0].lang, trans[0].code_page, key);
        wchar_t* value = nullptr;
        UINT value_len = 0;
        if (VerQueryValueW(data.data(), subblock, reinterpret_cast<LPVOID*>(&value), &value_len) && value && value_len > 1) {
            std::string s = util::trim_ascii(util::wide_to_utf8(std::wstring(value)));
            if (!s.empty()) return s;
        }
    }
    return {};
}

std::string pretty_name_from_exe(const std::string& exe_path, const std::string& proc_name) {
    if (!exe_path.empty()) {
        std::string ver_name = query_pe_product_name(util::utf8_to_wide(exe_path));
        if (!ver_name.empty()) return ver_name;
    }
    std::string stem = proc_name;
    if (stem.size() > 4 && util::to_lower_ascii(stem.substr(stem.size() - 4)) == ".exe") {
        stem.resize(stem.size() - 4);
    }
    if (!stem.empty()) {
        stem[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(stem[0])));
    }
    return stem;
}

uint64_t get_process_create_time(HANDLE hProc) {
    FILETIME ft_create{}, ft_exit{}, ft_kernel{}, ft_user{};
    if (!GetProcessTimes(hProc, &ft_create, &ft_exit, &ft_kernel, &ft_user)) return 0;
    return (static_cast<uint64_t>(ft_create.dwHighDateTime) << 32) | ft_create.dwLowDateTime;
}

void scan_start_menu_shortcuts(std::vector<DiscoveredApp>& out, std::unordered_set<std::string>& seen_paths) {
    HRESULT hr_init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    bool should_uninit = SUCCEEDED(hr_init);

    IShellLinkW* psl = nullptr;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, reinterpret_cast<void**>(&psl)))) {
        if (should_uninit) CoUninitialize();
        return;
    }
    IPersistFile* ppf = nullptr;
    if (FAILED(psl->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&ppf)))) {
        psl->Release();
        if (should_uninit) CoUninitialize();
        return;
    }

    const std::vector<std::string> roots = {
        util::expand_portable_path("%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs"),
        util::expand_portable_path("%AppData%\\Microsoft\\Windows\\Start Menu\\Programs"),
    };

    for (const auto& root : roots) {
        std::error_code ec;
        if (!std::filesystem::exists(root, ec)) continue;
        for (const auto& entry : std::filesystem::recursive_directory_iterator(
                 root, std::filesystem::directory_options::skip_permission_denied, ec)) {
            if (ec) continue;
            if (!entry.is_regular_file(ec)) continue;
            auto ext = util::to_lower_ascii(util::wide_to_utf8(entry.path().extension().wstring()));
            if (ext != ".lnk") continue;

            if (FAILED(ppf->Load(entry.path().wstring().c_str(), STGM_READ))) continue;

            wchar_t target[MAX_PATH * 2]{};
            WIN32_FIND_DATAW wfd{};
            if (FAILED(psl->GetPath(target, MAX_PATH * 2, &wfd, SLGP_RAWPATH))) continue;

            std::string raw_target = util::expand_portable_path(util::wide_to_utf8(target));
            std::string lower_target = util::to_lower_ascii(raw_target);
            if (lower_target.size() < 5 || lower_target.substr(lower_target.size() - 4) != ".exe") continue;
            if (lower_target.find("unins") != std::string::npos || lower_target.find("setup") != std::string::npos) continue;
            if (!std::filesystem::exists(util::utf8_to_wide(raw_target), ec)) continue;

            if (!seen_paths.insert(lower_target).second) continue;

            DiscoveredApp app;
            app.display_name = util::wide_to_utf8(entry.path().stem().wstring());
            app.exe_path = raw_target;
            app.portable_pattern = util::normalize_portable_path(raw_target);
            app.process_name = util::basename_lower(raw_target);
            app.source = "INSTALLED";
            app.is_running = false;
            out.push_back(std::move(app));
        }
    }

    ppf->Release();
    psl->Release();
    if (should_uninit) CoUninitialize();
}

void scan_app_paths_registry(std::vector<DiscoveredApp>& out, std::unordered_set<std::string>& seen_paths) {
    static const HKEY kHives[] = {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER};
    for (HKEY hive : kHives) {
        HKEY hKey = nullptr;
        if (RegOpenKeyExW(hive, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths", 0, KEY_READ, &hKey) != ERROR_SUCCESS) {
            continue;
        }
        DWORD idx = 0;
        wchar_t sub[256]{};
        DWORD sub_len = 256;
        while (RegEnumKeyExW(hKey, idx++, sub, &sub_len, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
            sub_len = 256;
            HKEY hSub = nullptr;
            if (RegOpenKeyExW(hKey, sub, 0, KEY_READ, &hSub) == ERROR_SUCCESS) {
                wchar_t val[MAX_PATH * 2]{};
                DWORD val_bytes = sizeof(val);
                DWORD type = 0;
                if (RegQueryValueExW(hSub, nullptr, nullptr, &type, reinterpret_cast<LPBYTE>(val), &val_bytes) == ERROR_SUCCESS &&
                    (type == REG_SZ || type == REG_EXPAND_SZ)) {
                    std::string p = util::trim_ascii(util::wide_to_utf8(val));
                    if (p.size() >= 2 && p.front() == '"' && p.back() == '"') {
                        p = p.substr(1, p.size() - 2);
                    }
                    p = util::expand_portable_path(p);
                    std::string pl = util::to_lower_ascii(p);
                    std::error_code ec;
                    if (pl.size() > 4 && pl.substr(pl.size() - 4) == ".exe" &&
                        std::filesystem::exists(util::utf8_to_wide(p), ec) &&
                        seen_paths.insert(pl).second) {
                        DiscoveredApp app;
                        app.process_name = util::basename_lower(p);
                        app.display_name = pretty_name_from_exe(p, app.process_name);
                        app.exe_path = p;
                        app.portable_pattern = util::normalize_portable_path(p);
                        app.source = "INSTALLED";
                        out.push_back(std::move(app));
                    }
                }
                RegCloseKey(hSub);
            }
        }
        RegCloseKey(hKey);
    }
}

} // namespace

std::optional<ProcessIdentity> ProcessResolver::query_pid_uncached(uint32_t pid) {
    if (pid == 0 || pid == 4) {
        ProcessIdentity id;
        id.pid = pid;
        id.exe_path = "System";
        id.exe_path_lower = "system";
        id.process_name = "system";
        id.portable_pattern = "System";
        id.display_name = (pid == 0) ? "System Idle" : "Windows Kernel / System";
        return id;
    }

    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return std::nullopt;

    wchar_t path_buf[MAX_PATH * 4]{};
    DWORD size = MAX_PATH * 4;
    BOOL ok = QueryFullProcessImageNameW(hProc, 0, path_buf, &size);
    uint64_t create_time = get_process_create_time(hProc);
    CloseHandle(hProc);

    if (!ok || size == 0) return std::nullopt;

    ProcessIdentity id;
    id.pid = pid;
    id.create_time = create_time;
    id.exe_path = util::wide_to_utf8(std::wstring(path_buf, size));
    id.exe_path_lower = util::to_lower_ascii(id.exe_path);
    id.process_name = util::basename_lower(id.exe_path);
    id.portable_pattern = util::normalize_portable_path(id.exe_path);
    id.display_name = pretty_name_from_exe(id.exe_path, id.process_name);
    return id;
}

std::optional<ProcessIdentity> ProcessResolver::resolve_pid(uint32_t pid) {
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = cache_.find(pid);
        if (it != cache_.end()) {
            if (pid <= 4) return it->second;
            HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (hProc) {
                uint64_t ct = get_process_create_time(hProc);
                CloseHandle(hProc);
                if (ct == 0 || ct == it->second.create_time) {
                    return it->second;
                }
            }
            cache_.erase(it);
        }
    }

    auto fresh = query_pid_uncached(pid);
    if (fresh) {
        std::lock_guard<std::mutex> lock(mu_);
        cache_[pid] = *fresh;
    }
    return fresh;
}

std::unordered_map<uint32_t, uint32_t> ProcessResolver::snapshot_parent_map() {
    std::unordered_map<uint32_t, uint32_t> parents;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return parents;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            parents[pe.th32ProcessID] = pe.th32ParentProcessID;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return parents;
}

std::vector<std::string> ProcessResolver::compute_ancestry(
    uint32_t pid, const std::unordered_map<uint32_t, uint32_t>& parents) {

    std::vector<std::string> chain;
    auto self = resolve_pid(pid);
    if (!self) return chain;

    uint32_t cur = pid;
    uint64_t cur_ct = self->create_time;
    for (int depth = 0; depth < 16; ++depth) {
        auto it = parents.find(cur);
        if (it == parents.end()) break;
        const uint32_t ppid = it->second;
        if (ppid <= 4 || ppid == cur) break;

        // A parent already in the cache brings its whole chain, even if its own parent is gone.
        {
            std::lock_guard<std::mutex> lock(ancestry_mu_);
            auto cached = ancestry_cache_.find(ppid);
            if (cached != ancestry_cache_.end()) {
                auto parent = resolve_pid(ppid);
                if (parent && parent->create_time == cached->second.create_time &&
                    (cur_ct == 0 || parent->create_time <= cur_ct)) {
                    chain.push_back(parent->exe_path);
                    chain.insert(chain.end(), cached->second.ancestors.begin(), cached->second.ancestors.end());
                    break;
                }
            }
        }

        auto parent = resolve_pid(ppid);
        if (!parent || parent->exe_path.empty()) break;
        // Windows reuses PIDs: a "parent" that started after the child is a stranger.
        if (cur_ct != 0 && parent->create_time != 0 && parent->create_time > cur_ct) break;
        chain.push_back(parent->exe_path);
        cur = ppid;
        cur_ct = parent->create_time;
    }
    if (chain.size() > 16) chain.resize(16);

    std::lock_guard<std::mutex> lock(ancestry_mu_);
    ancestry_cache_[pid] = AncestryEntry{self->create_time, chain, std::chrono::steady_clock::now()};
    return chain;
}

std::vector<std::string> ProcessResolver::ancestor_exe_paths(uint32_t pid) {
    if (pid <= 4) return {};
    const auto now = std::chrono::steady_clock::now();
    // Called for every packet: trust a fresh cache entry without re-opening the process.
    {
        std::lock_guard<std::mutex> lock(ancestry_mu_);
        auto it = ancestry_cache_.find(pid);
        if (it != ancestry_cache_.end() && now - it->second.checked_at < std::chrono::seconds(2)) {
            return it->second.ancestors;
        }
    }
    auto self = resolve_pid(pid);
    if (!self) return {};
    {
        std::lock_guard<std::mutex> lock(ancestry_mu_);
        auto it = ancestry_cache_.find(pid);
        if (it != ancestry_cache_.end() && it->second.create_time == self->create_time) {
            it->second.checked_at = now;
            return it->second.ancestors;
        }
    }
    return compute_ancestry(pid, snapshot_parent_map());
}

void ProcessResolver::refresh_all_ancestry() {
    auto parents = snapshot_parent_map();
    for (const auto& [pid, ppid] : parents) {
        if (pid <= 4) continue;
        auto self = resolve_pid(pid);
        if (!self) continue;
        bool known = false;
        {
            std::lock_guard<std::mutex> lock(ancestry_mu_);
            auto it = ancestry_cache_.find(pid);
            known = it != ancestry_cache_.end() && it->second.create_time == self->create_time;
        }
        if (!known) compute_ancestry(pid, parents);
    }
    // Forget processes that are gone.
    std::lock_guard<std::mutex> lock(ancestry_mu_);
    for (auto it = ancestry_cache_.begin(); it != ancestry_cache_.end();) {
        if (parents.count(it->first) == 0) it = ancestry_cache_.erase(it);
        else ++it;
    }
}

void ProcessResolver::prune_exited() {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = cache_.begin(); it != cache_.end();) {
        if (it->first <= 4) {
            ++it;
            continue;
        }
        HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, it->first);
        if (!hProc) {
            it = cache_.erase(it);
            continue;
        }
        DWORD exit_code = 0;
        bool alive = GetExitCodeProcess(hProc, &exit_code) && exit_code == STILL_ACTIVE;
        CloseHandle(hProc);
        if (!alive) {
            it = cache_.erase(it);
        } else {
            ++it;
        }
    }
}

std::vector<DiscoveredApp> ProcessResolver::discover_apps(bool include_installed) {
    std::vector<DiscoveredApp> apps;
    std::unordered_set<std::string> seen_paths;

    // 1. Running processes via Toolhelp snapshot
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID <= 4) continue;
                auto id = resolve_pid(pe.th32ProcessID);
                if (!id || id->exe_path.empty()) continue;
                if (!seen_paths.insert(id->exe_path_lower).second) continue;

                DiscoveredApp app;
                app.display_name = id->display_name;
                app.exe_path = id->exe_path;
                app.portable_pattern = id->portable_pattern;
                app.process_name = id->process_name;
                app.source = (id->exe_path_lower.find("\\windowsapps\\") != std::string::npos) ? "UWP" : "RUNNING";
                app.pid = pe.th32ProcessID;
                app.is_running = true;
                apps.push_back(std::move(app));
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    // 2. Installed apps via Start Menu shortcuts & App Paths
    if (include_installed) {
        scan_start_menu_shortcuts(apps, seen_paths);
        scan_app_paths_registry(apps, seen_paths);
    }

    std::sort(apps.begin(), apps.end(), [](const DiscoveredApp& a, const DiscoveredApp& b) {
        if (a.is_running != b.is_running) return a.is_running > b.is_running;
        return util::to_lower_ascii(a.display_name) < util::to_lower_ascii(b.display_name);
    });
    return apps;
}

} // namespace zenith
