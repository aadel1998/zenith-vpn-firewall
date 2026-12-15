#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "adapter_inventory.hpp"
#include "dns_sni_inspector.hpp"
#include "rule_model.hpp"

namespace zenith {

struct RuleEvaluation {
    RuleAction action = RuleAction::ALLOW;
    std::string matched_rule_id;
    std::string matched_rule_label;
    bool from_website_rule = false;
    bool allow_lan = true;
    bool block_ipv6_leak = true;
    bool force_vpn_dns = true;
    bool block_quic_fallback = true;
    std::optional<AdapterInfo> resolved_adapter;
    bool target_adapter_online = false;
    bool should_block_now = false;
    std::string reason;
};

class RuleEngine {
public:
    RuleEngine() = default;

    void update_config(const ZenithConfig& cfg);
    void update_adapters(const std::vector<AdapterInfo>& adapters);

    ZenithConfig get_config() const;
    std::vector<AdapterInfo> get_adapters() const;

    // Evaluates the policy for a specific connection / packet flow.
    // hostname can come from DNS query, TLS SNI, HTTP Host, or DomainIpCache.
    RuleEvaluation evaluate(
        const std::string& exe_path,
        const std::string& process_name,
        uint32_t dst_ipv4_net,
        uint16_t dst_port,
        const std::string& hostname = "",
        uint32_t pid = 0) const;

    // Returns the exe paths of a process's parents (closest first). When set, a process with no
    // rule of its own inherits the rule of the nearest parent whose rule has include_children.
    using AncestryProvider = std::function<std::vector<std::string>(uint32_t pid)>;
    void set_ancestry_provider(AncestryProvider provider);

    // Evaluates app-level match only (used for WFP static/dynamic filter synthesis).
    std::optional<AppRule> match_app_rule(const std::string& exe_path, const std::string& process_name) const;

    // Evaluates website/IP-level match only.
    std::optional<WebsiteRule> match_website_rule(const std::string& hostname, uint32_t dst_ipv4_net) const;

    // Returns true if any enabled WebsiteRule uses domain matching (so TCP 80/443 SNI inspection should run).
    bool has_active_domain_rules() const;

    // Utility checks (also unit-tested)
    static bool is_lan_v4(uint32_t ip_net);
    static bool is_loopback_v4(uint32_t ip_net);
    static bool is_known_doh_resolver_v4(uint32_t ip_net);
    static bool is_protected_vpn_infrastructure(const std::string& exe_path, const std::string& process_name);
    static bool in_folder(const std::string& path, const std::string& folder) {
        return !folder.empty() && path.rfind(folder, 0) == 0 &&
               (path.size() == folder.size() || path[folder.size()] == '\\');
    }
    static bool wildcard_match_ci(const std::string& pattern, const std::string& text);

    // Interactive prompt management
    void record_prompt_if_new(const PromptRequest& req);
    std::vector<PromptRequest> get_pending_prompts() const;
    void clear_prompt(const std::string& prompt_id);
    void set_temp_decision(const std::string& exe_path_lower, RuleAction action, int ttl_seconds = 300);

private:
    struct CompiledWebsiteRule {
        WebsiteRule rule;
        std::optional<CidrBlockV4> cidr;
    };

    struct TempDecision {
        RuleAction action;
        std::chrono::steady_clock::time_point expires_at;
    };

    mutable std::mutex mu_;
    ZenithConfig config_;
    std::vector<CompiledWebsiteRule> compiled_websites_;
    std::vector<AdapterInfo> adapters_;
    std::unordered_map<std::string, PromptRequest> pending_prompts_;
    std::unordered_map<std::string, TempDecision> temp_decisions_;

    mutable std::mutex ancestry_mu_;
    AncestryProvider ancestry_provider_;
    std::atomic<bool> any_rule_includes_children_{false};
};

} // namespace zenith
