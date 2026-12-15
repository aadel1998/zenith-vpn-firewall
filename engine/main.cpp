#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sddl.h>

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "adapter_inventory.hpp"
#include "config_store.hpp"
#include "divert_engine.hpp"
#include "dns_sni_inspector.hpp"
#include "ipc_protocol.hpp"
#include "leak_diagnostics.hpp"
#include "process_resolver.hpp"
#include "route_manager.hpp"
#include "rule_engine.hpp"
#include "rule_model.hpp"
#include "service_installer.hpp"
#include "wfp_firewall.hpp"
#include "win_helpers.hpp"

namespace zenith {

namespace {

int64_t now_epoch_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

std::string generate_rule_id(const std::string& prefix) {
    static std::atomic<uint64_t> seq{1};
    return prefix + "_" + std::to_string(now_epoch_ms()) + "_" + std::to_string(seq.fetch_add(1));
}

bool read_exact(HANDLE h, void* buf, DWORD bytes) {
    DWORD total = 0;
    auto* p = static_cast<uint8_t*>(buf);
    while (total < bytes) {
        DWORD got = 0;
        if (!ReadFile(h, p + total, bytes - total, &got, nullptr) || got == 0) return false;
        total += got;
    }
    return true;
}

bool write_exact(HANDLE h, const void* buf, DWORD bytes) {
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

class ZenithCoreController {
public:
    ZenithCoreController(bool portable_mode, std::string auth_token, DWORD parent_pid)
        : portable_mode_(portable_mode),
          auth_token_(std::move(auth_token)),
          parent_pid_(parent_pid),
          config_store_(portable_mode) {}

    ~ZenithCoreController() {
        stop();
    }

    bool start() {
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            last_error_ = "WSAStartup failed";
            return false;
        }
        wsa_started_ = true;

        ZenithConfig cfg = config_store_.load();
        rule_engine_.update_config(cfg);
        rule_engine_.set_ancestry_provider([this](uint32_t pid) {
            return proc_resolver_.ancestor_exe_paths(pid);
        });

        if (util::is_process_elevated()) {
            std::string wfp_err;
            if (!wfp_.initialize(wfp_err)) {
                last_error_ = "WFP Init Warning: " + wfp_err;
            }

            divert_ = std::make_unique<DivertEngine>(
                rule_engine_,
                proc_resolver_,
                route_mgr_,
                domain_cache_,
                [this](const FlowEvent& fe) { push_flow_event(fe); });

            std::string div_err;
            if (!divert_->start(div_err)) {
                if (!last_error_.empty()) last_error_ += " | ";
                last_error_ += "WinDivert Warning: " + div_err;
                divert_.reset();
            }
        } else {
            last_error_ = "Engine running without Administrator privileges; kernel WFP & WinDivert enforcement disabled.";
        }

        running_.store(true);

        // Initial adapter scan + policy reconcile
        reconcile_now(true);

        // Sub-100ms OS interface/route change watcher
        adapters_.start_watching([this]() {
            reconcile_requested_.store(true);
        });

        reconcile_thread_ = std::thread(&ZenithCoreController::reconcile_loop, this);
        ipc_thread_ = std::thread(&ZenithCoreController::ipc_accept_loop, this);

        if (parent_pid_ != 0) {
            parent_watch_thread_ = std::thread(&ZenithCoreController::watch_parent_loop, this);
        }
        return true;
    }

    void stop() {
        if (!running_.exchange(false)) return;

        adapters_.stop_watching();

        // Wake up ConnectNamedPipe by connecting a dummy client if waiting
        HANDLE wake = CreateFileW(ipc::kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (wake != INVALID_HANDLE_VALUE) CloseHandle(wake);

        if (ipc_thread_.joinable()) ipc_thread_.join();
        stop_pipe_clients();
        if (reconcile_thread_.joinable()) reconcile_thread_.join();
        if (parent_watch_thread_.joinable()) parent_watch_thread_.join();

        if (divert_) {
            divert_->stop();
            divert_.reset();
        }

        // Service mode keeps the kill-switch blocks over a restart (Windows shutdown stops the
        // service too), so locked apps can't reach the internet before the service is back up.
        // Uninstalling the service clears them.
        bool preserve_boot = !portable_mode_ && !purge_on_stop_.load();
        wfp_.shutdown(preserve_boot);
        route_mgr_.cleanup_transient_routes();

        if (wsa_started_) {
            WSACleanup();
            wsa_started_ = false;
        }
    }

    // Brings WFP + WinDivert back after a failed hand-over to the service.
    void restart_enforcement() {
        if (!util::is_process_elevated()) return;
        std::string err;
        if (!wfp_.initialize(err)) set_last_error("WFP Init Warning: " + err);
        if (!divert_) {
            divert_ = std::make_unique<DivertEngine>(
                rule_engine_, proc_resolver_, route_mgr_, domain_cache_,
                [this](const FlowEvent& fe) { push_flow_event(fe); });
            std::string div_err;
            if (!divert_->start(div_err)) {
                set_last_error("WinDivert Warning: " + div_err);
                divert_.reset();
            }
        }
        rules_dirty_.store(true);
        reconcile_now(true);
    }

    void request_stop() {
        stop_requested_.store(true);
    }

    bool stop_requested() const {
        return stop_requested_.load();
    }

private:
    void push_flow_event(const FlowEvent& fe_in) {
        FlowEvent fe = fe_in;
        std::lock_guard<std::mutex> lock(events_mu_);
        fe.id = next_event_id_++;
        events_.push_back(std::move(fe));
        while (events_.size() > 600) {
            events_.pop_front();
        }
    }

    void reconcile_loop() {
        int tick = 0;
        while (running_.load()) {
            for (int i = 0; i < 15 && running_.load(); ++i) {
                if (reconcile_requested_.exchange(false)) {
                    reconcile_now(true);
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            if (!running_.load()) break;
            // Record parent chains often, so a child stays linked to its locked app even after
            // a short-lived middle process (cmd.exe, a shell) has exited.
            {
                auto cfg_now = rule_engine_.get_config();
                bool any_children = false;
                for (const auto& r : cfg_now.app_rules) any_children |= (r.enabled && r.include_children);
                if (any_children) proc_resolver_.refresh_all_ancestry();
            }
            reconcile_now(false);
            if (++tick % 20 == 0) {
                proc_resolver_.prune_exited();
                domain_cache_.prune_expired();
            }
        }
    }

    void watch_parent_loop() {
        HANDLE hParent = OpenProcess(SYNCHRONIZE, FALSE, parent_pid_);
        if (!hParent) return;
        while (running_.load()) {
            DWORD r = WaitForSingleObject(hParent, 400);
            if (r == WAIT_OBJECT_0) {
                stop_requested_.store(true);
                break;
            }
        }
        CloseHandle(hParent);
    }

    void reconcile_now(bool force_sync) {
        std::lock_guard<std::mutex> lock(reconcile_mu_);

        // Consume before taking the snapshot so concurrent edits remain pending.
        const bool dirty = rules_dirty_.exchange(false);
        auto scanned = adapters_.scan();
        rule_engine_.update_adapters(scanned);

        auto cfg = rule_engine_.get_config();

        // Detect any adapters that transitioned UP -> DOWN so we abort active sessions immediately!
        std::unordered_map<uint32_t, bool> now_up;
        for (const auto& a : scanned) {
            if (a.if_index != 0) now_up[a.if_index] = (a.is_up && a.has_ipv4);
        }

        bool topology_changed = force_sync;
        std::vector<uint32_t> dropped_ifs;
        for (const auto& [if_idx, was_up] : prev_if_up_) {
            bool currently_up = now_up.count(if_idx) ? now_up[if_idx] : false;
            if (was_up && !currently_up) {
                dropped_ifs.push_back(if_idx);
                topology_changed = true;
            } else if (!was_up && currently_up) {
                topology_changed = true;
            }
        }
        if (now_up.size() != prev_if_up_.size()) topology_changed = true;
        prev_if_up_ = std::move(now_up);

        // Immediately sever active proxied connections on dropped VPN interfaces
        if (!dropped_ifs.empty() && divert_) {
            for (uint32_t dif : dropped_ifs) {
                divert_->abort_interface_sessions(dif);
            }
        }

        // Ensure transient high-metric 0.0.0.0/0 routes exist on connected secondary VPNs referenced by rules
        if (cfg.settings.protection_enabled && util::is_process_elevated()) {
            auto ensure_for_selector = [&](const AdapterSelector& sel) {
                auto resolved = AdapterInventory::resolve_selector(sel, cfg.settings.primary_vpn, scanned);
                if (resolved && resolved->is_up && resolved->has_ipv4 && !resolved->has_default_v4_route &&
                    (resolved->category == AdapterCategory::VPN_COMMERCIAL ||
                     resolved->category == AdapterCategory::VPN_TUNNEL ||
                     resolved->category == AdapterCategory::VPN_RAS)) {
                    route_mgr_.ensure_transient_route_v4(*resolved);
                }
            };
            ensure_for_selector(cfg.settings.primary_vpn);
            for (const auto& ar : cfg.app_rules) {
                if (ar.enabled && ar.action == RuleAction::VPN_ONLY) ensure_for_selector(ar.target_adapter);
            }
            for (const auto& wr : cfg.website_rules) {
                if (wr.enabled && wr.action == RuleAction::VPN_ONLY) ensure_for_selector(wr.target_adapter);
            }
        }

        // A newly started program (an app's helper, or a PROCESS_NAME / folder match) needs its
        // kernel filters now, not at the next network change. So a change in the set of
        // running programs also triggers a re-sync.
        std::vector<DiscoveredApp> apps;
        if (wfp_.is_initialized()) {
            apps = proc_resolver_.discover_apps(false);
            std::set<std::string> exe_set;
            // Only programs that some rule cares about; any other process starting must not
            // cause a full filter rebuild.
            for (const auto& app : apps) {
                if (app.exe_path.empty()) continue;
                if (rule_engine_.match_app_rule(app.exe_path, app.process_name) ||
                    RuleEngine::is_protected_vpn_infrastructure(app.exe_path, app.process_name)) {
                    exe_set.insert(util::to_lower_ascii(app.exe_path));
                }
            }
            if (exe_set != prev_running_exes_) {
                prev_running_exes_ = std::move(exe_set);
                topology_changed = true;
            }
        }

        if (!topology_changed && !dirty) {
            return;
        }

        // Sync WFP Kernel Filters + Sever any native OS TCP connections for apps whose VPN just dropped!
        if (wfp_.is_initialized()) {
            std::vector<std::string> running_exes;
            std::set<uint32_t> kill_pids;
            std::set<uint32_t> allowed_local_ips;

            for (const auto& app : apps) {
                if (!app.exe_path.empty()) running_exes.push_back(app.exe_path);
                if (app.pid > 4 && cfg.settings.protection_enabled) {
                    auto ev = rule_engine_.evaluate(app.exe_path, app.process_name, 0, 0, "", app.pid);
                    if (ev.should_block_now) {
                        kill_pids.insert(app.pid);
                    } else if (ev.action == RuleAction::VPN_ONLY && ev.resolved_adapter) {
                        for (const auto& ip_s : ev.resolved_adapter->ipv4_addresses) {
                            IN_ADDR in{};
                            if (inet_pton(AF_INET, ip_s.c_str(), &in) == 1) {
                                allowed_local_ips.insert(in.s_addr);
                            }
                        }
                        if (!dropped_ifs.empty()) kill_pids.insert(app.pid);
                    }
                }
            }

            if (!kill_pids.empty()) {
                wfp_.kill_leaking_tcp_connections(kill_pids, allowed_local_ips);
            }

            // Build blocked domain IPs map for offline VPN_ONLY or BLOCK website rules
            std::unordered_map<std::string, std::vector<uint32_t>> blocked_domain_ips;
            for (const auto& wr : cfg.website_rules) {
                if (!wr.enabled) continue;
                bool should_block = (wr.action == RuleAction::BLOCK || wr.action == RuleAction::BLOCK_WAN);
                if (wr.action == RuleAction::VPN_ONLY) {
                    auto target = AdapterInventory::resolve_selector(wr.target_adapter, cfg.settings.primary_vpn, scanned);
                    if (!target || !target->is_up || !target->has_ipv4) {
                        should_block = true;
                    }
                }
                if (should_block && !wr.is_cidr) {
                    auto ips = domain_cache_.get_ips_for_pattern(wr.domain_pattern);
                    std::vector<uint32_t> nets;
                    for (const auto& ips_str : ips) {
                        IN_ADDR in{};
                        if (inet_pton(AF_INET, ips_str.c_str(), &in) == 1) {
                            nets.push_back(in.s_addr);
                        }
                    }
                    if (!nets.empty()) {
                        blocked_domain_ips[wr.domain_pattern] = std::move(nets);
                    }
                }
            }

            std::string sync_err;
            // In service mode the block filters are saved by Windows (persistent), so they are
            // in force from the moment the PC starts, before the service and before any app.
            if (!portable_mode_) cfg.settings.boot_time_kill_switch = true;
            if (!wfp_.sync_rules(cfg, scanned, running_exes, blocked_domain_ips,
                                 divert_ && divert_->is_running(), sync_err)) {
                rules_dirty_.store(true);
                set_last_error(sync_err);
            }
        }
    }

    EngineStatus build_status() {
        EngineStatus st;
        st.engine_connected = true;
        st.is_elevated = util::is_process_elevated();
        auto svc_state = ServiceInstaller::query_state();
        st.is_service_installed = svc_state.installed;
        st.is_service_running = svc_state.running;
        st.portable_mode = portable_mode_;
        st.wfp_active = wfp_.is_initialized();
        st.wfp_filter_count = wfp_.active_filter_count();
        st.divert_active = divert_ && divert_->is_running();
        st.last_error = get_last_error();

        if (divert_) {
            auto ds = divert_->get_stats();
            st.active_proxied_tcp = ds.active_tcp;
            st.active_proxied_udp = ds.active_udp;
            st.total_blocked_packets = ds.blocked_packets;
            st.total_vpn_routed_packets = ds.vpn_routed_packets;
            st.total_bytes_tx = ds.total_bytes_tx;
            st.total_bytes_rx = ds.total_bytes_rx;
            st.tx_bps = ds.tx_bps;
            st.rx_bps = ds.rx_bps;
        }

        auto cfg = rule_engine_.get_config();
        auto adapters = rule_engine_.get_adapters();
        auto primary = AdapterInventory::resolve_selector(cfg.settings.primary_vpn, cfg.settings.primary_vpn, adapters);
        if (primary) {
            st.active_primary_vpn_name = primary->display_name;
            st.active_primary_vpn_up = primary->is_up && primary->has_ipv4;
        } else {
            st.active_primary_vpn_name = "No VPN Detected";
            st.active_primary_vpn_up = false;
        }

        // The old expression reduced to "VPN is down", so it showed "engaged" even with no
        // kill-switch rule at all. Engaged = something is actually being held back.
        bool has_vpn_only_rule = false;
        for (const auto& ar : cfg.app_rules) has_vpn_only_rule |= (ar.enabled && ar.action == RuleAction::VPN_ONLY);
        for (const auto& wr : cfg.website_rules) has_vpn_only_rule |= (wr.enabled && wr.action == RuleAction::VPN_ONLY);
        st.kill_switch_engaged = cfg.settings.protection_enabled && !st.active_primary_vpn_up &&
                                 (cfg.settings.global_kill_switch || has_vpn_only_rule);
        return st;
    }

    ZenithConfig enrich_config_with_runtime(ZenithConfig cfg) {
        for (auto& wr : cfg.website_rules) {
            if (!wr.is_cidr) {
                wr.resolved_ips = domain_cache_.get_ips_for_pattern(wr.domain_pattern);
            }
        }
        return cfg;
    }

    static bool constant_time_equals(const std::string& a, const std::string& b) {
        if (a.size() != b.size()) return false;
        unsigned char diff = 0;
        for (size_t i = 0; i < a.size(); ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
        return diff == 0;
    }

    void set_last_error(std::string e) {
        std::lock_guard<std::mutex> lock(last_error_mu_);
        last_error_ = std::move(e);
    }

    std::string get_last_error() {
        std::lock_guard<std::mutex> lock(last_error_mu_);
        return last_error_;
    }

    ipc::RpcResponse handle_rpc(const ipc::RpcRequest& req) {
        ipc::RpcResponse resp;
        resp.id = req.id;

        if (!auth_token_.empty()) {
            // Portable mode: the UI that launched us holds the random session token.
            if (!constant_time_equals(req.auth_token, auth_token_)) {
                resp.ok = false;
                resp.error = "Unauthorized IPC client";
                return resp;
            }
        }
        // Service mode has no token: any signed-in user of this PC may use the app.

        // One RPC at a time: handlers read, change and save the whole config, and two clients
        // at once would silently lose one of the changes.
        std::lock_guard<std::mutex> rpc_lock(rpc_mu_);

        try {
            if (req.method == "get_snapshot") {
                auto cfg = enrich_config_with_runtime(rule_engine_.get_config());
                std::vector<FlowEvent> recent;
                uint64_t last_id = 0;
                {
                    std::lock_guard<std::mutex> lock(events_mu_);
                    for (const auto& e : events_) recent.push_back(e);
                    if (!events_.empty()) last_id = events_.back().id;
                }
                resp.result = nlohmann::json{
                    {"status", build_status()},
                    {"config", cfg},
                    {"adapters", rule_engine_.get_adapters()},
                    {"pending_prompts", rule_engine_.get_pending_prompts()},
                    {"recent_flows", recent},
                    {"last_event_id", last_id}
                };
                resp.ok = true;
            } else if (req.method == "get_events") {
                uint64_t since_id = req.params.value("since_id", uint64_t{0});
                std::vector<FlowEvent> delta;
                uint64_t last_id = since_id;
                {
                    std::lock_guard<std::mutex> lock(events_mu_);
                    for (const auto& e : events_) {
                        if (e.id > since_id) {
                            delta.push_back(e);
                            last_id = e.id;
                        }
                    }
                }
                resp.result = nlohmann::json{
                    {"status", build_status()},
                    {"config", enrich_config_with_runtime(rule_engine_.get_config())},
                    {"adapters", rule_engine_.get_adapters()},
                    {"pending_prompts", rule_engine_.get_pending_prompts()},
                    {"events", delta},
                    {"last_event_id", last_id}
                };
                resp.ok = true;
            } else if (req.method == "set_settings") {
                auto cfg = rule_engine_.get_config();
                cfg.settings = req.params.at("settings").get<GlobalSettings>();
                std::string err;
                if (!config_store_.save(cfg, err)) {
                    resp.error = err;
                    return resp;
                }
                rule_engine_.update_config(cfg);
                rules_dirty_.store(true);
                reconcile_now(true);
                resp.result = nlohmann::json{{"config", cfg}, {"status", build_status()}};
                resp.ok = true;
            } else if (req.method == "upsert_app_rule") {
                AppRule r = req.params.at("rule").get<AppRule>();
                if (r.id.empty()) r.id = generate_rule_id("app");
                if (r.match_type == AppMatchType::PORTABLE_PATH && !r.pattern.empty()) {
                    if (r.raw_path_hint.empty()) r.raw_path_hint = util::expand_portable_path(r.pattern);
                    r.pattern = util::normalize_portable_path(r.pattern);
                }
                auto cfg = rule_engine_.get_config();
                bool replaced = false;
                for (auto& existing : cfg.app_rules) {
                    if (existing.id == r.id) {
                        existing = r;
                        replaced = true;
                        break;
                    }
                }
                if (!replaced) cfg.app_rules.push_back(r);

                std::string err;
                if (!config_store_.save(cfg, err)) {
                    resp.error = err;
                    return resp;
                }
                rule_engine_.update_config(cfg);
                rules_dirty_.store(true);
                reconcile_now(true);
                resp.result = nlohmann::json{{"rule", r}, {"config", cfg}};
                resp.ok = true;
            } else if (req.method == "delete_app_rule") {
                std::string id = req.params.at("id").get<std::string>();
                auto cfg = rule_engine_.get_config();
                cfg.app_rules.erase(
                    std::remove_if(cfg.app_rules.begin(), cfg.app_rules.end(), [&](const AppRule& x) { return x.id == id; }),
                    cfg.app_rules.end());
                std::string err;
                if (!config_store_.save(cfg, err)) {
                    resp.error = err;
                    return resp;
                }
                rule_engine_.update_config(cfg);
                rules_dirty_.store(true);
                reconcile_now(true);
                resp.result = nlohmann::json{{"config", cfg}};
                resp.ok = true;
            } else if (req.method == "upsert_website_rule") {
                WebsiteRule w = req.params.at("rule").get<WebsiteRule>();
                if (w.id.empty()) w.id = generate_rule_id("web");
                w.domain_pattern = util::to_lower_ascii(util::trim_ascii(w.domain_pattern));
                // Strip optional http(s):// and path if user pasted a full URL!
                auto scheme_pos = w.domain_pattern.find("://");
                if (scheme_pos != std::string::npos) {
                    w.domain_pattern = w.domain_pattern.substr(scheme_pos + 3);
                }
                auto slash_pos = w.domain_pattern.find('/');
                if (slash_pos != std::string::npos && !CidrBlockV4::parse(w.domain_pattern).has_value()) {
                    w.domain_pattern = w.domain_pattern.substr(0, slash_pos);
                }
                w.is_cidr = CidrBlockV4::parse(w.domain_pattern).has_value();

                auto cfg = rule_engine_.get_config();
                bool replaced = false;
                for (auto& existing : cfg.website_rules) {
                    if (existing.id == w.id) {
                        existing = w;
                        replaced = true;
                        break;
                    }
                }
                if (!replaced) cfg.website_rules.push_back(w);

                std::string err;
                if (!config_store_.save(cfg, err)) {
                    resp.error = err;
                    return resp;
                }
                rule_engine_.update_config(cfg);
                rules_dirty_.store(true);
                reconcile_now(true);
                resp.result = nlohmann::json{{"rule", w}, {"config", enrich_config_with_runtime(cfg)}};
                resp.ok = true;
            } else if (req.method == "delete_website_rule") {
                std::string id = req.params.at("id").get<std::string>();
                auto cfg = rule_engine_.get_config();
                cfg.website_rules.erase(
                    std::remove_if(cfg.website_rules.begin(), cfg.website_rules.end(), [&](const WebsiteRule& x) { return x.id == id; }),
                    cfg.website_rules.end());
                std::string err;
                if (!config_store_.save(cfg, err)) {
                    resp.error = err;
                    return resp;
                }
                rule_engine_.update_config(cfg);
                rules_dirty_.store(true);
                reconcile_now(true);
                resp.result = nlohmann::json{{"config", enrich_config_with_runtime(cfg)}};
                resp.ok = true;
            } else if (req.method == "list_apps") {
                bool include_installed = req.params.value("include_installed", true);
                resp.result = nlohmann::json{{"apps", proc_resolver_.discover_apps(include_installed)}};
                resp.ok = true;
            } else if (req.method == "list_adapters") {
                auto list = adapters_.scan();
                rule_engine_.update_adapters(list);
                resp.result = nlohmann::json{{"adapters", list}};
                resp.ok = true;
            } else if (req.method == "resolve_prompt") {
                std::string prompt_id = req.params.at("prompt_id").get<std::string>();
                std::string action_str = req.params.at("action").get<std::string>();
                bool remember = req.params.value("remember", true);
                RuleAction action = action_from_string(action_str);

                auto pending = rule_engine_.get_pending_prompts();
                for (const auto& p : pending) {
                    if (p.prompt_id == prompt_id) {
                        if (remember) {
                            AppRule ar;
                            ar.id = generate_rule_id("app");
                            ar.enabled = true;
                            ar.display_name = p.app_name;
                            ar.match_type = AppMatchType::PORTABLE_PATH;
                            ar.pattern = p.portable_pattern;
                            ar.raw_path_hint = p.exe_path;
                            ar.action = action;
                            if (req.params.contains("target_adapter")) {
                                ar.target_adapter = req.params.at("target_adapter").get<AdapterSelector>();
                            }
                            auto cfg = rule_engine_.get_config();
                            cfg.app_rules.push_back(ar);
                            std::string err;
                            if (!config_store_.save(cfg, err)) {
                                resp.error = err;
                                return resp;
                            }
                            rule_engine_.update_config(cfg);
                        } else {
                            rule_engine_.set_temp_decision(util::to_lower_ascii(p.exe_path), action, 600);
                        }
                        break;
                    }
                }
                rule_engine_.clear_prompt(prompt_id);
                rules_dirty_.store(true);
                reconcile_now(true);
                resp.result = nlohmann::json{{"config", rule_engine_.get_config()}};
                resp.ok = true;
            } else if (req.method == "run_diagnostics") {
                auto cfg = rule_engine_.get_config();
                auto list = adapters_.scan();
                auto rep = LeakDiagnostics::run(list, wfp_, divert_ && divert_->is_running(), cfg.settings.vpn_dns_fallback);
                resp.result = nlohmann::json{{"report", rep}};
                resp.ok = true;
            } else if (req.method == "export_config") {
                nlohmann::json j = rule_engine_.get_config();
                resp.result = nlohmann::json{{"json", j.dump(2)}, {"path", config_store_.config_file_path()}};
                resp.ok = true;
            } else if (req.method == "import_config") {
                ZenithConfig imported = req.params.at("config").get<ZenithConfig>();
                std::string err;
                if (!config_store_.save(imported, err)) {
                    resp.error = err;
                    return resp;
                }
                rule_engine_.update_config(imported);
                rules_dirty_.store(true);
                reconcile_now(true);
                resp.result = nlohmann::json{{"config", enrich_config_with_runtime(imported)}};
                resp.ok = true;
            } else if (req.method == "install_service") {
                wchar_t exe_buf[MAX_PATH * 2]{};
                GetModuleFileNameW(nullptr, exe_buf, MAX_PATH * 2);
                std::string err;

                // The service reads %ProgramData%\ZenithStudio\config.json, not the portable
                // data\config.json. Hand the current rules over, or the service starts with none.
                if (portable_mode_) {
                    ConfigStore service_store(false);
                    if (!service_store.save(rule_engine_.get_config(), err)) {
                        resp.error = "Could not copy rules for the service: " + err;
                        return resp;
                    }
                    // Release WFP and WinDivert first. Both engines share one WFP provider, so
                    // stopping this engine AFTER the service started would delete the service's
                    // filters. The gap is the second or two the service needs to start.
                    if (divert_) { divert_->stop(); divert_.reset(); }
                    wfp_.shutdown(false);
                }

                if (!ServiceInstaller::install_and_start(exe_buf, err)) {
                    if (portable_mode_) restart_enforcement();
                    resp.error = err;
                    return resp;
                }
                resp.result = nlohmann::json{{"status", build_status()}};
                resp.ok = true;
                // The service is now the engine; the UI reconnects to it on its next call.
                if (portable_mode_) request_stop();
            } else if (req.method == "uninstall_service") {
                std::string err;
                // Uninstalling must not leave boot-time block filters behind.
                purge_on_stop_.store(true);
                if (!ServiceInstaller::stop_and_uninstall(err)) {
                    purge_on_stop_.store(false);
                    resp.error = err;
                    return resp;
                }
                resp.result = nlohmann::json{{"status", build_status()}};
                resp.ok = true;
            } else if (req.method == "shutdown_engine") {
                resp.ok = true;
                request_stop();
            } else {
                resp.error = "Unknown RPC method: " + req.method;
            }
        } catch (const std::exception& ex) {
            resp.ok = false;
            resp.error = ex.what();
        }
        return resp;
    }
    void handle_pipe_client(HANDLE pipe) {
        while (running_.load()) {
            uint32_t len = 0;
            if (!read_exact(pipe, &len, sizeof(len))) break;
            if (len == 0 || len > ipc::kMaxMessageBytes) break;

            std::string req_str(len, '\0');
            if (!read_exact(pipe, req_str.data(), len)) break;

            ipc::RpcResponse resp;
            try {
                auto j = nlohmann::json::parse(req_str);
                auto req = j.get<ipc::RpcRequest>();
                resp = handle_rpc(req);
            } catch (const std::exception& ex) {
                resp.ok = false;
                resp.error = std::string("Invalid JSON RPC: ") + ex.what();
            }

            std::string resp_str = nlohmann::json(resp).dump();
            uint32_t out_len = static_cast<uint32_t>(resp_str.size());
            if (!write_exact(pipe, &out_len, sizeof(out_len))) break;
            if (!write_exact(pipe, resp_str.data(), out_len)) break;
        }
        {
            std::lock_guard<std::mutex> lock(clients_mu_);
            client_pipes_.erase(pipe);
        }
        FlushFileBuffers(pipe);
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
        active_clients_.fetch_sub(1);
    }

    // Client threads are detached and use `this`. Unblock their pending ReadFile calls and wait
    // (bounded) for them to leave before the controller is destroyed.
    void stop_pipe_clients() {
        {
            std::lock_guard<std::mutex> lock(clients_mu_);
            for (HANDLE p : client_pipes_) CancelIoEx(p, nullptr);
        }
        for (int i = 0; i < 50 && active_clients_.load() > 0; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            std::lock_guard<std::mutex> lock(clients_mu_);
            for (HANDLE p : client_pipes_) CancelIoEx(p, nullptr);
        }
    }

    void ipc_accept_loop() {
        PSECURITY_DESCRIPTOR sd = nullptr;
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = FALSE;
        // Grant SYSTEM, Administrators Full Access; Authenticated Users Read/Write (auth_token verified inside RPC)
        if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)",
                SDDL_REVISION_1, &sd, nullptr)) {
            sa.lpSecurityDescriptor = sd;
        }

        while (running_.load()) {
            HANDLE pipe = CreateNamedPipeW(
                ipc::kPipeName,
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                262144,
                262144,
                0,
                sd ? &sa : nullptr);
            if (pipe == INVALID_HANDLE_VALUE) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                continue;
            }

            BOOL connected = ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
            if (!running_.load()) {
                CloseHandle(pipe);
                break;
            }
            if (connected) {
                {
                    std::lock_guard<std::mutex> lock(clients_mu_);
                    client_pipes_.insert(pipe);
                }
                active_clients_.fetch_add(1);
                std::thread(&ZenithCoreController::handle_pipe_client, this, pipe).detach();
            } else {
                CloseHandle(pipe);
            }
        }

        if (sd) LocalFree(sd);
    }

    bool portable_mode_ = true;
    std::string auth_token_;
    DWORD parent_pid_ = 0;

    ConfigStore config_store_;
    AdapterInventory adapters_;
    ProcessResolver proc_resolver_;
    RouteManager route_mgr_;
    DomainIpCache domain_cache_;
    RuleEngine rule_engine_;
    WfpFirewall wfp_;
    std::unique_ptr<DivertEngine> divert_;

    bool wsa_started_ = false;
    std::atomic<bool> running_{false};
    std::atomic<bool> stop_requested_{false};
    std::atomic<bool> reconcile_requested_{false};
    std::atomic<bool> rules_dirty_{true};

    std::thread reconcile_thread_;
    std::thread ipc_thread_;
    std::thread parent_watch_thread_;

    std::mutex reconcile_mu_;
    std::unordered_map<uint32_t, bool> prev_if_up_;
    std::set<std::string> prev_running_exes_;

    std::mutex events_mu_;
    std::deque<FlowEvent> events_;
    uint64_t next_event_id_ = 1;

    std::mutex rpc_mu_;
    std::atomic<bool> purge_on_stop_{false};

    std::mutex clients_mu_;
    std::set<HANDLE> client_pipes_;
    std::atomic<int> active_clients_{0};

    std::mutex last_error_mu_;
    std::string last_error_;
};

} // namespace zenith

namespace {

SERVICE_STATUS_HANDLE g_svc_status_handle = nullptr;
HANDLE g_svc_stop_event = nullptr;
std::atomic<bool> g_console_stop{false};

void report_svc_status(DWORD state, DWORD win32_exit = NO_ERROR, DWORD wait_hint = 0) {
    if (!g_svc_status_handle) return;
    SERVICE_STATUS ss{};
    ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    ss.dwCurrentState = state;
    ss.dwControlsAccepted = (state == SERVICE_START_PENDING) ? 0 : (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
    ss.dwWin32ExitCode = win32_exit;
    ss.dwWaitHint = wait_hint;
    SetServiceStatus(g_svc_status_handle, &ss);
}

DWORD WINAPI service_ctrl_handler(DWORD ctrl, DWORD /*event_type*/, LPVOID /*event_data*/, LPVOID /*ctx*/) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        report_svc_status(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        if (g_svc_stop_event) SetEvent(g_svc_stop_event);
        return NO_ERROR;
    }
    return NO_ERROR;
}

void WINAPI service_main(DWORD /*argc*/, LPWSTR* /*argv*/) {
    g_svc_status_handle = RegisterServiceCtrlHandlerExW(zenith::ipc::kServiceName, service_ctrl_handler, nullptr);
    if (!g_svc_status_handle) return;

    report_svc_status(SERVICE_START_PENDING, NO_ERROR, 3000);
    g_svc_stop_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);

    zenith::ZenithCoreController ctrl(false, "", 0);
    if (!ctrl.start()) {
        report_svc_status(SERVICE_STOPPED, ERROR_GEN_FAILURE);
        CloseHandle(g_svc_stop_event);
        return;
    }

    report_svc_status(SERVICE_RUNNING);

    while (!ctrl.stop_requested()) {
        if (WaitForSingleObject(g_svc_stop_event, 500) == WAIT_OBJECT_0) break;
    }

    ctrl.stop();
    CloseHandle(g_svc_stop_event);
    report_svc_status(SERVICE_STOPPED);
}

BOOL WINAPI console_ctrl_handler(DWORD /*type*/) {
    g_console_stop.store(true);
    return TRUE;
}

std::string read_and_delete_token_file(const std::wstring& path) {
    std::ifstream ifs(path, std::ios::binary);
    std::string tok;
    if (ifs) {
        std::getline(ifs, tok);
    }
    ifs.close();
    DeleteFileW(path.c_str());
    return zenith::util::trim_ascii(tok);
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    bool run_service = false;
    bool install_svc = false;
    bool uninstall_svc = false;
    bool portable = true;
    DWORD parent_pid = 0;
    std::string auth_token;

    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"--service") {
            run_service = true;
            portable = false;
        } else if (arg == L"--install-service") {
            install_svc = true;
        } else if (arg == L"--uninstall-service") {
            uninstall_svc = true;
        } else if (arg == L"--parent-pid" && i + 1 < argc) {
            parent_pid = static_cast<DWORD>(_wtoi(argv[++i]));
        } else if (arg == L"--token-file" && i + 1 < argc) {
            auth_token = read_and_delete_token_file(argv[++i]);
        }
    }

    if (install_svc) {
        wchar_t exe_buf[MAX_PATH * 2]{};
        GetModuleFileNameW(nullptr, exe_buf, MAX_PATH * 2);
        std::string err;
        if (!zenith::ServiceInstaller::install_and_start(exe_buf, err)) {
            fwprintf(stderr, L"Install service failed: %S\n", err.c_str());
            return 1;
        }
        wprintf(L"ZenithFirewallService installed and started.\n");
        return 0;
    }

    if (uninstall_svc) {
        std::string err;
        if (!zenith::ServiceInstaller::stop_and_uninstall(err)) {
            fwprintf(stderr, L"Uninstall service failed: %S\n", err.c_str());
            return 1;
        }
        // The service kept its boot-time blocks when it stopped; remove them now.
        {
            zenith::WfpFirewall cleanup;
            std::string werr;
            if (cleanup.initialize(werr)) cleanup.shutdown(false); // initialize() sweeps old filters
        }
        wprintf(L"ZenithFirewallService stopped and uninstalled.\n");
        return 0;
    }

    if (run_service) {
        SERVICE_TABLE_ENTRYW table[] = {
            {const_cast<LPWSTR>(zenith::ipc::kServiceName), service_main},
            {nullptr, nullptr}
        };
        StartServiceCtrlDispatcherW(table);
        return 0;
    }

    // Portable / Interactive mode
    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
    zenith::ZenithCoreController ctrl(portable, std::move(auth_token), parent_pid);
    if (!ctrl.start()) return 1;

    while (!g_console_stop.load() && !ctrl.stop_requested()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    ctrl.stop();
    return 0;
}
