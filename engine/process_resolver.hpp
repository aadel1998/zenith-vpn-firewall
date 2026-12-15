#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "rule_model.hpp"

namespace zenith {

struct ProcessIdentity {
    uint32_t pid = 0;
    std::string exe_path;
    std::string exe_path_lower;
    std::string process_name;     // lowercase basename, e.g. "chrome.exe"
    std::string portable_pattern; // e.g. "%PROGRAMFILES%\Google\Chrome\Application\chrome.exe"
    std::string display_name;
    uint64_t create_time = 0;
};

class ProcessResolver {
public:
    ProcessResolver() = default;

    // Resolves a live PID to its executable identity (with caching + create_time verification
    // so recycled PIDs never return stale exe paths).
    std::optional<ProcessIdentity> resolve_pid(uint32_t pid);

    // Discovers running processes, Start Menu / Registry installed apps, and Windows Store UWP apps.
    std::vector<DiscoveredApp> discover_apps(bool include_installed = true);

    // Clears stale cache entries.
    void prune_exited();

    // Exe paths of the process's parent, grandparent, ... (closest first, at most 16).
    // Results are cached per process instance, so a chain stays known even after a middle
    // process (e.g. a short-lived cmd.exe) has exited.
    std::vector<std::string> ancestor_exe_paths(uint32_t pid);

    // Computes and caches the parent chain of every running process. Call it regularly so
    // short-lived middle processes are recorded before they exit.
    void refresh_all_ancestry();

private:
    struct AncestryEntry {
        uint64_t create_time = 0;
        std::vector<std::string> ancestors;
        std::chrono::steady_clock::time_point checked_at{};
    };

    std::unordered_map<uint32_t, uint32_t> snapshot_parent_map();
    std::vector<std::string> compute_ancestry(uint32_t pid, const std::unordered_map<uint32_t, uint32_t>& parents);

    std::mutex ancestry_mu_;
    std::unordered_map<uint32_t, AncestryEntry> ancestry_cache_;

    static std::optional<ProcessIdentity> query_pid_uncached(uint32_t pid);

    mutable std::mutex mu_;
    std::unordered_map<uint32_t, ProcessIdentity> cache_;
};

} // namespace zenith
