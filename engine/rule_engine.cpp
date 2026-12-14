#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include "rule_engine.hpp"

#include <algorithm>
#include <cstring>

#include "win_helpers.hpp"

namespace zenith {

namespace {

int action_priority(RuleAction a) {
    switch (a) {
        case RuleAction::BLOCK: return 60;
        case RuleAction::BLOCK_WAN: return 50;
        case RuleAction::VPN_ONLY: return 40;
        case RuleAction::DIRECT_ONLY: return 30;
        case RuleAction::PROMPT: return 20;
        case RuleAction::ALLOW: return 10;
    }
    return 0;
}

int match_type_specificity(AppMatchType t) {
    switch (t) {
        case AppMatchType::EXACT_PATH: return 500;
        case AppMatchType::PORTABLE_PATH: return 400;
        case AppMatchType::UWP_FAMILY: return 300;
        case AppMatchType::FOLDER_TREE: return 200;
        case AppMatchType::PROCESS_NAME: return 100;
    }
    return 0;
}

bool matches_app_rule(const AppRule& r, const std::string& exe_lower, const std::string& proc_lower) {
    if (!r.enabled || r.pattern.empty()) return false;
    std::string pat = util::expand_portable_path(r.pattern);
    std::replace(pat.begin(), pat.end(), '/', '\\');
    std::string pat_lower = util::to_lower_ascii(pat);

    switch (r.match_type) {
        case AppMatchType::EXACT_PATH:
        case AppMatchType::PORTABLE_PATH: {
            if (!exe_lower.empty() && exe_lower == pat_lower) return true;
            // Fallback to basename only if raw_path_hint didn't exist and pattern has no dir separator
            if (pat_lower.find('\\') == std::string::npos && !proc_lower.empty()) {
                return proc_lower == pat_lower;
            }
            return false;
        }
        case AppMatchType::FOLDER_TREE: {
            if (exe_lower.empty()) return false;
            std::string prefix = pat_lower;
            while (!prefix.empty() && (prefix.back() == '*' || prefix.back() == '\\')) {
                prefix.pop_back();
            }
            if (prefix.empty()) return false;
            if (exe_lower.rfind(prefix, 0) == 0) {
                return exe_lower.size() == prefix.size() || exe_lower[prefix.size()] == '\\';
            }
            return false;
        }
        case AppMatchType::PROCESS_NAME: {
            if (proc_lower.empty()) return false;
            return RuleEngine::wildcard_match_ci(pat_lower, proc_lower);
        }
        case AppMatchType::UWP_FAMILY: {
            if (exe_lower.empty()) return false;
            return exe_lower.find(pat_lower) != std::string::npos;
        }
    }
    return false;
}

} // namespace

bool RuleEngine::wildcard_match_ci(const std::string& pattern, const std::string& text) {
    std::string p = util::to_lower_ascii(pattern);
    std::string t = util::to_lower_ascii(text);
    size_t pi = 0, ti = 0, star = std::string::npos, match = 0;
    while (ti < t.size()) {
        if (pi < p.size() && (p[pi] == '?' || p[pi] == t[ti])) {
            ++pi;
            ++ti;
        } else if (pi < p.size() && p[pi] == '*') {
            star = pi++;
            match = ti;
        } else if (star != std::string::npos) {
            pi = star + 1;
            ti = ++match;
        } else {
            return false;
        }
    }
    while (pi < p.size() && p[pi] == '*') ++pi;
    return pi == p.size();
}

bool RuleEngine::is_loopback_v4(uint32_t ip_net) {
    uint32_t ip = ntohl(ip_net);
    return (ip & 0xFF000000u) == 0x7F000000u;
}

bool RuleEngine::is_lan_v4(uint32_t ip_net) {
    uint32_t ip = ntohl(ip_net);
    if ((ip & 0xFF000000u) == 0x7F000000u) return true; // 127.0.0.0/8 loopback
    if ((ip & 0xFF000000u) == 0x0A000000u) return true; // 10.0.0.0/8
    if ((ip & 0xFFF00000u) == 0xAC100000u) return true; // 172.16.0.0/12
    if ((ip & 0xFFFF0000u) == 0xC0A80000u) return true; // 192.168.0.0/16
    if ((ip & 0xFFFF0000u) == 0xA9FE0000u) return true; // 169.254.0.0/16 link-local
    if ((ip & 0xF0000000u) == 0xE0000000u) return true; // 224.0.0.0/4 multicast
    if (ip == 0xFFFFFFFFu) return true;                 // broadcast
    return false;
}

bool RuleEngine::is_known_doh_resolver_v4(uint32_t ip_net) {
    uint32_t ip = ntohl(ip_net);
    static constexpr uint32_t kDohIps[] = {
        0x01010101u, // 1.1.1.1
        0x01000001u, // 1.0.0.1
        0x08080808u, // 8.8.8.8
        0x08080404u, // 8.8.4.4
        0x09090909u, // 9.9.9.9
        0x95707070u, // 149.112.112.112
        0xD043DCDC,  // 208.67.220.220
        0xD043DEDE,  // 208.67.222.222
    };
    for (uint32_t k : kDohIps) {
        if (ip == k) return true;
    }
    return false;
}

bool RuleEngine::is_protected_vpn_infrastructure(const std::string& exe_path, const std::string& process_name) {
    const std::string p = util::to_lower_ascii(process_name.empty() ? util::basename_lower(exe_path) : process_name);
    const std::string full = util::to_lower_ascii(exe_path);

    // Never block ourselves or core VPN tunnel clients so VPN handshakes & keepalives never deadlock!
    static constexpr const char* kProtectedNames[] = {
        "zenithengine.exe", "zenithservice.exe", "zenithstudio.exe",
        "expressvpnd.exe", "expressvpn.exe", "expressvpn-tun.exe", "openvpn.exe",
        "windscribeservice.exe", "windscribe.exe", "windscribewstunnel.exe", "windscribeopenvpn.exe",
        "wireguard.exe", "wg.exe", "tailscaled.exe", "tailscale-ipn.exe",
        "hideme.exe", "hidemeservice.exe", "hsswd.exe", "hotspotshield.exe",
        "wiresock-client.exe", "protonvpnservice.exe", "nordvpn-service.exe",
        "mullvad-daemon.exe", "x-vpn.exe", "xvpnservice.exe"
    };
    for (const char* name : kProtectedNames) {
        if (p == name) return true;
    }
    if (full.find("\\expressvpn\\") != std::string::npos ||
        full.find("\\windscribe\\") != std::string::npos ||
        full.find("\\wireguard\\") != std::string::npos ||
        full.find("\\tailscale\\") != std::string::npos ||
        full.find("\\hide.me\\") != std::string::npos ||
        full.find("\\hotspot shield\\") != std::string::npos ||
        full.find("\\wiresock") != std::string::npos) {
        return true;
    }
    return false;
}

void RuleEngine::update_config(const ZenithConfig& cfg) {
    std::lock_guard<std::mutex> lock(mu_);
    config_ = cfg;
    compiled_websites_.clear();
    compiled_websites_.reserve(cfg.website_rules.size());
    for (const auto& w : cfg.website_rules) {
        CompiledWebsiteRule cw;
        cw.rule = w;
        if (w.is_cidr || CidrBlockV4::parse(w.domain_pattern).has_value()) {
            cw.cidr = CidrBlockV4::parse(w.domain_pattern);
            cw.rule.is_cidr = cw.cidr.has_value();
        }
        compiled_websites_.push_back(std::move(cw));
    }
}

void RuleEngine::update_adapters(const std::vector<AdapterInfo>& adapters) {
    std::lock_guard<std::mutex> lock(mu_);
    adapters_ = adapters;
}

ZenithConfig RuleEngine::get_config() const {
    std::lock_guard<std::mutex> lock(mu_);
    return config_;
}

std::vector<AdapterInfo> RuleEngine::get_adapters() const {
    std::lock_guard<std::mutex> lock(mu_);
    return adapters_;
}

bool RuleEngine::has_active_domain_rules() const {
    std::lock_guard<std::mutex> lock(mu_);
    for (const auto& cw : compiled_websites_) {
        if (cw.rule.enabled && !cw.rule.is_cidr) return true;
    }
    return false;
}

std::optional<AppRule> RuleEngine::match_app_rule(const std::string& exe_path, const std::string& process_name) const {
    std::string exe_lower = util::to_lower_ascii(exe_path);
    std::replace(exe_lower.begin(), exe_lower.end(), '/', '\\');
    std::string proc_lower = util::to_lower_ascii(process_name.empty() ? util::basename_lower(exe_path) : process_name);

    std::lock_guard<std::mutex> lock(mu_);
    const AppRule* best = nullptr;
    int best_score = -1;

    for (const auto& r : config_.app_rules) {
        if (!matches_app_rule(r, exe_lower, proc_lower)) continue;
        int score = match_type_specificity(r.match_type) * 100 + action_priority(r.action);
        if (score > best_score) {
            best_score = score;
            best = &r;
        }
    }
    if (best) return *best;
    return std::nullopt;
}

std::optional<WebsiteRule> RuleEngine::match_website_rule(const std::string& hostname, uint32_t dst_ipv4_net) const {
    std::string host_lower = util::to_lower_ascii(hostname);
    std::lock_guard<std::mutex> lock(mu_);

    const WebsiteRule* best = nullptr;
    int best_score = -1;

    for (const auto& cw : compiled_websites_) {
        if (!cw.rule.enabled) continue;
        int score = -1;
        if (cw.cidr.has_value()) {
            if (dst_ipv4_net != 0 && cw.cidr->contains_net(dst_ipv4_net)) {
                score = 1000 + static_cast<int>(cw.cidr->prefix_len) * 10 + action_priority(cw.rule.action);
            }
        } else if (!host_lower.empty()) {
            if (DnsSniInspector::domain_matches(cw.rule.domain_pattern, host_lower)) {
                bool exact = cw.rule.domain_pattern.rfind("*.", 0) != 0;
                score = (exact ? 5000 : 2000) + static_cast<int>(cw.rule.domain_pattern.size()) * 10 + action_priority(cw.rule.action);
            }
        }
        if (score > best_score) {
            best_score = score;
            best = &cw.rule;
        }
    }

    if (best) return *best;
    return std::nullopt;
}

RuleEvaluation RuleEngine::evaluate(
    const std::string& exe_path,
    const std::string& process_name,
    uint32_t dst_ipv4_net,
    uint16_t /*dst_port*/,
    const std::string& hostname) const {

    RuleEvaluation ev;

    if (is_loopback_v4(dst_ipv4_net)) {
        ev.action = RuleAction::ALLOW;
        ev.reason = "Loopback";
        return ev;
    }

    if (is_protected_vpn_infrastructure(exe_path, process_name)) {
        ev.action = RuleAction::ALLOW;
        ev.reason = "Protected VPN Infrastructure";
        return ev;
    }

    std::lock_guard<std::mutex> lock(mu_);

    if (!config_.settings.protection_enabled) {
        ev.action = RuleAction::ALLOW;
        ev.reason = "Protection paused";
        return ev;
    }

    // 1. Evaluate AppRule
    std::string exe_lower = util::to_lower_ascii(exe_path);
    std::replace(exe_lower.begin(), exe_lower.end(), '/', '\\');
    std::string proc_lower = util::to_lower_ascii(process_name.empty() ? util::basename_lower(exe_path) : process_name);

    const AppRule* matched_app = nullptr;
    int best_app_score = -1;
    for (const auto& r : config_.app_rules) {
        if (!matches_app_rule(r, exe_lower, proc_lower)) continue;
        int score = match_type_specificity(r.match_type) * 100 + action_priority(r.action);
        if (score > best_app_score) {
            best_app_score = score;
            matched_app = &r;
        }
    }

    // 2. Evaluate Website/CIDR Rule
    std::string host_lower = util::to_lower_ascii(hostname);
    const WebsiteRule* matched_web = nullptr;
    int best_web_score = -1;
    for (const auto& cw : compiled_websites_) {
        if (!cw.rule.enabled) continue;
        int score = -1;
        if (cw.cidr.has_value()) {
            if (dst_ipv4_net != 0 && cw.cidr->contains_net(dst_ipv4_net)) {
                score = 1000 + static_cast<int>(cw.cidr->prefix_len) * 10 + action_priority(cw.rule.action);
            }
        } else if (!host_lower.empty() && DnsSniInspector::domain_matches(cw.rule.domain_pattern, host_lower)) {
            bool exact = cw.rule.domain_pattern.rfind("*.", 0) != 0;
            score = (exact ? 5000 : 2000) + static_cast<int>(cw.rule.domain_pattern.size()) * 10 + action_priority(cw.rule.action);
        }
        if (score > best_web_score) {
            best_web_score = score;
            matched_web = &cw.rule;
        }
    }

    // 3. Combine AppRule + WebsiteRule with clear deterministic precedence
    AdapterSelector target_sel = config_.settings.primary_vpn;

    if (matched_app && matched_app->action == RuleAction::BLOCK) {
        ev.action = RuleAction::BLOCK;
        ev.matched_rule_id = matched_app->id;
        ev.matched_rule_label = matched_app->display_name;
        ev.allow_lan = false;
        ev.should_block_now = true;
        ev.reason = "Blocked by App Rule";
        return ev;
    }

    if (matched_web) {
        ev.from_website_rule = true;
        ev.action = matched_web->action;
        ev.matched_rule_id = matched_web->id;
        ev.matched_rule_label = matched_web->domain_pattern;
        ev.allow_lan = matched_web->allow_lan;
        ev.force_vpn_dns = matched_web->force_vpn_dns;
        ev.block_quic_fallback = matched_web->block_quic_fallback;
        ev.block_ipv6_leak = config_.settings.block_ipv6_globally_on_vpn;
        target_sel = matched_web->target_adapter;
        ev.reason = "Matched Website/IP Rule";
    } else if (matched_app) {
        ev.action = matched_app->action;
        ev.matched_rule_id = matched_app->id;
        ev.matched_rule_label = matched_app->display_name;
        ev.allow_lan = matched_app->allow_lan;
        ev.block_ipv6_leak = matched_app->block_ipv6_leak;
        ev.force_vpn_dns = matched_app->force_vpn_dns;
        target_sel = matched_app->target_adapter;
        ev.reason = "Matched App Rule";
    } else {
        // Check temporary prompt decisions
        auto now = std::chrono::steady_clock::now();
        if (auto it = temp_decisions_.find(exe_lower); it != temp_decisions_.end() && it->second.expires_at > now) {
            ev.action = it->second.action;
            ev.reason = "Temporary Interactive Decision";
        } else if (config_.settings.global_kill_switch) {
            ev.action = RuleAction::VPN_ONLY;
            ev.allow_lan = config_.settings.allow_lan_globally;
            ev.block_ipv6_leak = config_.settings.block_ipv6_globally_on_vpn;
            target_sel = config_.settings.primary_vpn;
            ev.reason = "Global Kill Switch";
        } else if (config_.settings.unknown_app_mode == "BLOCK_DEFAULT") {
            ev.action = RuleAction::BLOCK_WAN;
            ev.allow_lan = config_.settings.allow_lan_globally;
            ev.reason = "Strict Whitelist Mode";
        } else if (config_.settings.unknown_app_mode == "PROMPT" && !exe_lower.empty()) {
            ev.action = RuleAction::PROMPT;
            ev.allow_lan = config_.settings.allow_lan_globally;
            ev.reason = "Awaiting User Prompt";
        } else {
            ev.action = RuleAction::ALLOW;
            ev.reason = "Default Allow";
        }
    }

    // Handle LAN exemptions cleanly (never send LAN RFC1918 through VPN unless rule explicitly blocks LAN)
    if (dst_ipv4_net != 0 && is_lan_v4(dst_ipv4_net)) {
        if (ev.action == RuleAction::BLOCK) {
            ev.should_block_now = true;
            return ev;
        }
        if (ev.allow_lan) {
            ev.action = RuleAction::ALLOW;
            ev.should_block_now = false;
            ev.reason = "Local Network (LAN) Permitted";
            return ev;
        }
    }

    if (ev.action == RuleAction::BLOCK || ev.action == RuleAction::BLOCK_WAN) {
        ev.should_block_now = true;
        return ev;
    }

    if (ev.action == RuleAction::PROMPT) {
        ev.should_block_now = true;
        return ev;
    }

    if (ev.action == RuleAction::VPN_ONLY || ev.action == RuleAction::DIRECT_ONLY) {
        auto resolved = AdapterInventory::resolve_selector(target_sel, config_.settings.primary_vpn, adapters_);
        if (resolved && resolved->is_up && resolved->has_ipv4) {
            ev.resolved_adapter = resolved;
            ev.target_adapter_online = true;
            ev.should_block_now = false;
        } else {
            ev.resolved_adapter = resolved;
            ev.target_adapter_online = false;
            // CRITICAL KILL SWITCH INVARIANT:
            // VPN_ONLY MUST NEVER FALL BACK TO INTERNET WHEN VPN IS DOWN!
            if (ev.action == RuleAction::VPN_ONLY) {
                ev.should_block_now = true;
                ev.reason = "Kill Switch: Target VPN Offline";
            } else {
                ev.should_block_now = true;
                ev.reason = "Direct WAN Adapter Offline";
            }
        }
    }

    return ev;
}

void RuleEngine::record_prompt_if_new(const PromptRequest& req) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string key = util::to_lower_ascii(req.exe_path);
    if (key.empty()) return;
    if (pending_prompts_.find(key) == pending_prompts_.end()) {
        pending_prompts_[key] = req;
    }
}

std::vector<PromptRequest> RuleEngine::get_pending_prompts() const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<PromptRequest> out;
    out.reserve(pending_prompts_.size());
    for (const auto& [k, v] : pending_prompts_) {
        out.push_back(v);
    }
    return out;
}

void RuleEngine::clear_prompt(const std::string& prompt_id) {
    std::lock_guard<std::mutex> lock(mu_);
    for (auto it = pending_prompts_.begin(); it != pending_prompts_.end();) {
        if (it->second.prompt_id == prompt_id || util::to_lower_ascii(it->second.exe_path) == util::to_lower_ascii(prompt_id)) {
            it = pending_prompts_.erase(it);
        } else {
            ++it;
        }
    }
}

void RuleEngine::set_temp_decision(const std::string& exe_path_lower, RuleAction action, int ttl_seconds) {
    std::lock_guard<std::mutex> lock(mu_);
    temp_decisions_[exe_path_lower] = TempDecision{
        action,
        std::chrono::steady_clock::now() + std::chrono::seconds(ttl_seconds)
    };
}

} // namespace zenith
