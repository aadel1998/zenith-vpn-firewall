#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <nlohmann/json.hpp>

namespace zenith {

enum class RuleAction {
    VPN_ONLY,     // Strict: must use target VPN; blocked immediately if VPN is down
    DIRECT_ONLY,  // Bypass VPN: route via physical WAN adapter
    BLOCK,        // Block all WAN and LAN
    BLOCK_WAN,    // Block internet; allow RFC1918/link-local LAN
    ALLOW,        // Normal OS routing
    PROMPT        // Hold / ask user on first connection
};

inline std::string to_string(RuleAction a) {
    switch (a) {
        case RuleAction::VPN_ONLY: return "VPN_ONLY";
        case RuleAction::DIRECT_ONLY: return "DIRECT_ONLY";
        case RuleAction::BLOCK: return "BLOCK";
        case RuleAction::BLOCK_WAN: return "BLOCK_WAN";
        case RuleAction::ALLOW: return "ALLOW";
        case RuleAction::PROMPT: return "PROMPT";
    }
    return "ALLOW";
}

inline RuleAction action_from_string(const std::string& s) {
    if (s == "VPN_ONLY") return RuleAction::VPN_ONLY;
    if (s == "DIRECT_ONLY") return RuleAction::DIRECT_ONLY;
    if (s == "BLOCK") return RuleAction::BLOCK;
    if (s == "BLOCK_WAN") return RuleAction::BLOCK_WAN;
    if (s == "PROMPT") return RuleAction::PROMPT;
    return RuleAction::ALLOW;
}

enum class AdapterCategory {
    VPN_COMMERCIAL,
    VPN_TUNNEL,
    VPN_RAS,
    HOTSPOT_TETHER,
    PHYSICAL_WAN,
    VIRTUAL_OTHER
};

inline std::string to_string(AdapterCategory c) {
    switch (c) {
        case AdapterCategory::VPN_COMMERCIAL: return "VPN_COMMERCIAL";
        case AdapterCategory::VPN_TUNNEL: return "VPN_TUNNEL";
        case AdapterCategory::VPN_RAS: return "VPN_RAS";
        case AdapterCategory::HOTSPOT_TETHER: return "HOTSPOT_TETHER";
        case AdapterCategory::PHYSICAL_WAN: return "PHYSICAL_WAN";
        case AdapterCategory::VIRTUAL_OTHER: return "VIRTUAL_OTHER";
    }
    return "VIRTUAL_OTHER";
}

inline AdapterCategory category_from_string(const std::string& s) {
    if (s == "VPN_COMMERCIAL") return AdapterCategory::VPN_COMMERCIAL;
    if (s == "VPN_TUNNEL") return AdapterCategory::VPN_TUNNEL;
    if (s == "VPN_RAS") return AdapterCategory::VPN_RAS;
    if (s == "HOTSPOT_TETHER") return AdapterCategory::HOTSPOT_TETHER;
    if (s == "PHYSICAL_WAN") return AdapterCategory::PHYSICAL_WAN;
    return AdapterCategory::VIRTUAL_OTHER;
}

enum class SelectorMode {
    PRIMARY_VPN,
    SPECIFIC_ADAPTER,
    DIRECT_WAN
};

inline std::string to_string(SelectorMode m) {
    switch (m) {
        case SelectorMode::PRIMARY_VPN: return "PRIMARY_VPN";
        case SelectorMode::SPECIFIC_ADAPTER: return "SPECIFIC_ADAPTER";
        case SelectorMode::DIRECT_WAN: return "DIRECT_WAN";
    }
    return "PRIMARY_VPN";
}

inline SelectorMode selector_mode_from_string(const std::string& s) {
    if (s == "SPECIFIC_ADAPTER") return SelectorMode::SPECIFIC_ADAPTER;
    if (s == "DIRECT_WAN") return SelectorMode::DIRECT_WAN;
    return SelectorMode::PRIMARY_VPN;
}

enum class AppMatchType {
    EXACT_PATH,
    PORTABLE_PATH,
    FOLDER_TREE,
    PROCESS_NAME,
    UWP_FAMILY
};

inline std::string to_string(AppMatchType t) {
    switch (t) {
        case AppMatchType::EXACT_PATH: return "EXACT_PATH";
        case AppMatchType::PORTABLE_PATH: return "PORTABLE_PATH";
        case AppMatchType::FOLDER_TREE: return "FOLDER_TREE";
        case AppMatchType::PROCESS_NAME: return "PROCESS_NAME";
        case AppMatchType::UWP_FAMILY: return "UWP_FAMILY";
    }
    return "PORTABLE_PATH";
}

inline AppMatchType match_type_from_string(const std::string& s) {
    if (s == "EXACT_PATH") return AppMatchType::EXACT_PATH;
    if (s == "FOLDER_TREE") return AppMatchType::FOLDER_TREE;
    if (s == "PROCESS_NAME") return AppMatchType::PROCESS_NAME;
    if (s == "UWP_FAMILY") return AppMatchType::UWP_FAMILY;
    return AppMatchType::PORTABLE_PATH;
}

struct AdapterSelector {
    SelectorMode mode = SelectorMode::PRIMARY_VPN;
    std::string vendor_tag;           // e.g. "expressvpn", "windscribe", "hideme", "hotspot_shield"
    std::string description_pattern;  // Portable substring matched against description/display name
    std::string alias_pattern;        // Optional friendly alias
    std::string preferred_guid;       // Local-machine fast hint
};

inline void to_json(nlohmann::json& j, const AdapterSelector& s) {
    j = nlohmann::json{
        {"mode", to_string(s.mode)},
        {"vendor_tag", s.vendor_tag},
        {"description_pattern", s.description_pattern},
        {"alias_pattern", s.alias_pattern},
        {"preferred_guid", s.preferred_guid}
    };
}

inline void from_json(const nlohmann::json& j, AdapterSelector& s) {
    s.mode = selector_mode_from_string(j.value("mode", "PRIMARY_VPN"));
    s.vendor_tag = j.value("vendor_tag", "");
    s.description_pattern = j.value("description_pattern", "");
    s.alias_pattern = j.value("alias_pattern", "");
    s.preferred_guid = j.value("preferred_guid", "");
}

struct AdapterInfo {
    std::string id;
    std::string guid;
    uint64_t luid = 0;
    uint32_t if_index = 0;
    std::string friendly_name;
    std::string display_name;
    std::string description;
    std::string vendor_tag;
    AdapterCategory category = AdapterCategory::VIRTUAL_OTHER;
    bool is_up = false;
    bool is_connected = false;
    bool is_default_route = false;
    bool has_default_v4_route = false;
    bool transient_route_managed = false;
    bool has_ipv4 = false;
    bool has_ipv6 = false;
    bool is_installed_only = false;
    uint32_t interface_metric = 0;
    uint64_t rx_bytes = 0;
    uint64_t tx_bytes = 0;
    std::vector<std::string> ipv4_addresses;
    std::vector<std::string> ipv6_addresses;
    std::vector<std::string> gateways_v4;
    std::vector<std::string> dns_v4;
};

inline void to_json(nlohmann::json& j, const AdapterInfo& a) {
    j = nlohmann::json{
        {"id", a.id},
        {"guid", a.guid},
        {"luid", a.luid},
        {"if_index", a.if_index},
        {"friendly_name", a.friendly_name},
        {"display_name", a.display_name},
        {"description", a.description},
        {"vendor_tag", a.vendor_tag},
        {"category", to_string(a.category)},
        {"is_up", a.is_up},
        {"is_connected", a.is_connected},
        {"is_default_route", a.is_default_route},
        {"has_default_v4_route", a.has_default_v4_route},
        {"transient_route_managed", a.transient_route_managed},
        {"has_ipv4", a.has_ipv4},
        {"has_ipv6", a.has_ipv6},
        {"is_installed_only", a.is_installed_only},
        {"interface_metric", a.interface_metric},
        {"rx_bytes", a.rx_bytes},
        {"tx_bytes", a.tx_bytes},
        {"ipv4_addresses", a.ipv4_addresses},
        {"ipv6_addresses", a.ipv6_addresses},
        {"gateways_v4", a.gateways_v4},
        {"dns_v4", a.dns_v4}
    };
}

inline void from_json(const nlohmann::json& j, AdapterInfo& a) {
    a.id = j.value("id", "");
    a.guid = j.value("guid", "");
    a.luid = j.value("luid", uint64_t{0});
    a.if_index = j.value("if_index", uint32_t{0});
    a.friendly_name = j.value("friendly_name", "");
    a.display_name = j.value("display_name", "");
    a.description = j.value("description", "");
    a.vendor_tag = j.value("vendor_tag", "");
    a.category = category_from_string(j.value("category", "VIRTUAL_OTHER"));
    a.is_up = j.value("is_up", false);
    a.is_connected = j.value("is_connected", false);
    a.is_default_route = j.value("is_default_route", false);
    a.has_default_v4_route = j.value("has_default_v4_route", false);
    a.transient_route_managed = j.value("transient_route_managed", false);
    a.has_ipv4 = j.value("has_ipv4", false);
    a.has_ipv6 = j.value("has_ipv6", false);
    a.is_installed_only = j.value("is_installed_only", false);
    a.interface_metric = j.value("interface_metric", uint32_t{0});
    a.rx_bytes = j.value("rx_bytes", uint64_t{0});
    a.tx_bytes = j.value("tx_bytes", uint64_t{0});
    a.ipv4_addresses = j.value("ipv4_addresses", std::vector<std::string>{});
    a.ipv6_addresses = j.value("ipv6_addresses", std::vector<std::string>{});
    a.gateways_v4 = j.value("gateways_v4", std::vector<std::string>{});
    a.dns_v4 = j.value("dns_v4", std::vector<std::string>{});
}

struct AppRule {
    std::string id;
    bool enabled = true;
    std::string display_name;
    AppMatchType match_type = AppMatchType::PORTABLE_PATH;
    std::string pattern;        // Portable normalized path, folder, or exe name
    std::string raw_path_hint;  // Optional local resolved path for icon & WFP AppId
    RuleAction action = RuleAction::VPN_ONLY;
    AdapterSelector target_adapter;
    bool allow_lan = true;
    bool block_ipv6_leak = true;
    bool force_vpn_dns = true;
    bool kill_existing_on_drop = true;
    bool include_children = true; // Programs this app starts (terminals, git, node, helpers) get the same rule
    std::string notes;
    uint64_t hit_count = 0;
    uint64_t blocked_count = 0;
};

inline void to_json(nlohmann::json& j, const AppRule& r) {
    j = nlohmann::json{
        {"id", r.id},
        {"enabled", r.enabled},
        {"display_name", r.display_name},
        {"match_type", to_string(r.match_type)},
        {"pattern", r.pattern},
        {"raw_path_hint", r.raw_path_hint},
        {"action", to_string(r.action)},
        {"target_adapter", r.target_adapter},
        {"allow_lan", r.allow_lan},
        {"block_ipv6_leak", r.block_ipv6_leak},
        {"force_vpn_dns", r.force_vpn_dns},
        {"kill_existing_on_drop", r.kill_existing_on_drop},
        {"include_children", r.include_children},
        {"notes", r.notes},
        {"hit_count", r.hit_count},
        {"blocked_count", r.blocked_count}
    };
}

inline void from_json(const nlohmann::json& j, AppRule& r) {
    r.id = j.value("id", "");
    r.enabled = j.value("enabled", true);
    r.display_name = j.value("display_name", "");
    r.match_type = match_type_from_string(j.value("match_type", "PORTABLE_PATH"));
    r.pattern = j.value("pattern", "");
    r.raw_path_hint = j.value("raw_path_hint", "");
    r.action = action_from_string(j.value("action", "VPN_ONLY"));
    if (j.contains("target_adapter")) r.target_adapter = j.at("target_adapter").get<AdapterSelector>();
    r.allow_lan = j.value("allow_lan", true);
    r.block_ipv6_leak = j.value("block_ipv6_leak", true);
    r.force_vpn_dns = j.value("force_vpn_dns", true);
    r.kill_existing_on_drop = j.value("kill_existing_on_drop", true);
    r.include_children = j.value("include_children", true);
    r.notes = j.value("notes", "");
    r.hit_count = j.value("hit_count", uint64_t{0});
    r.blocked_count = j.value("blocked_count", uint64_t{0});
}

struct WebsiteRule {
    std::string id;
    bool enabled = true;
    std::string domain_pattern;   // e.g. "ifconfig.me", "*.openai.com", "104.16.0.0/12"
    bool is_cidr = false;
    RuleAction action = RuleAction::VPN_ONLY;
    AdapterSelector target_adapter;
    bool allow_lan = false;
    bool block_quic_fallback = true;
    bool force_vpn_dns = true;
    std::string notes;
    std::vector<std::string> resolved_ips;
    uint64_t hit_count = 0;
    uint64_t blocked_count = 0;
};

inline void to_json(nlohmann::json& j, const WebsiteRule& w) {
    j = nlohmann::json{
        {"id", w.id},
        {"enabled", w.enabled},
        {"domain_pattern", w.domain_pattern},
        {"is_cidr", w.is_cidr},
        {"action", to_string(w.action)},
        {"target_adapter", w.target_adapter},
        {"allow_lan", w.allow_lan},
        {"block_quic_fallback", w.block_quic_fallback},
        {"force_vpn_dns", w.force_vpn_dns},
        {"notes", w.notes},
        {"resolved_ips", w.resolved_ips},
        {"hit_count", w.hit_count},
        {"blocked_count", w.blocked_count}
    };
}

inline void from_json(const nlohmann::json& j, WebsiteRule& w) {
    w.id = j.value("id", "");
    w.enabled = j.value("enabled", true);
    w.domain_pattern = j.value("domain_pattern", "");
    w.is_cidr = j.value("is_cidr", false);
    w.action = action_from_string(j.value("action", "VPN_ONLY"));
    if (j.contains("target_adapter")) w.target_adapter = j.at("target_adapter").get<AdapterSelector>();
    w.allow_lan = j.value("allow_lan", false);
    w.block_quic_fallback = j.value("block_quic_fallback", true);
    w.force_vpn_dns = j.value("force_vpn_dns", true);
    w.notes = j.value("notes", "");
    w.resolved_ips = j.value("resolved_ips", std::vector<std::string>{});
    w.hit_count = j.value("hit_count", uint64_t{0});
    w.blocked_count = j.value("blocked_count", uint64_t{0});
}

struct GlobalSettings {
    bool protection_enabled = true;
    bool global_kill_switch = false;
    std::string unknown_app_mode = "ALLOW_DEFAULT"; // ALLOW_DEFAULT | PROMPT | BLOCK_DEFAULT
    AdapterSelector primary_vpn;
    bool block_ipv6_globally_on_vpn = true;
    bool block_doh_bypass = true;
    bool allow_lan_globally = true;
    bool block_quic_for_website_rules = true;
    bool boot_time_kill_switch = false;
    bool start_with_windows = false;
    bool start_minimized = false;
    std::string vpn_dns_fallback = "1.1.1.1";
};

inline void to_json(nlohmann::json& j, const GlobalSettings& g) {
    j = nlohmann::json{
        {"protection_enabled", g.protection_enabled},
        {"global_kill_switch", g.global_kill_switch},
        {"unknown_app_mode", g.unknown_app_mode},
        {"primary_vpn", g.primary_vpn},
        {"block_ipv6_globally_on_vpn", g.block_ipv6_globally_on_vpn},
        {"block_doh_bypass", g.block_doh_bypass},
        {"allow_lan_globally", g.allow_lan_globally},
        {"block_quic_for_website_rules", g.block_quic_for_website_rules},
        {"boot_time_kill_switch", g.boot_time_kill_switch},
        {"start_with_windows", g.start_with_windows},
        {"start_minimized", g.start_minimized},
        {"vpn_dns_fallback", g.vpn_dns_fallback}
    };
}

inline void from_json(const nlohmann::json& j, GlobalSettings& g) {
    g.protection_enabled = j.value("protection_enabled", true);
    g.global_kill_switch = j.value("global_kill_switch", false);
    g.unknown_app_mode = j.value("unknown_app_mode", "ALLOW_DEFAULT");
    if (j.contains("primary_vpn")) g.primary_vpn = j.at("primary_vpn").get<AdapterSelector>();
    g.block_ipv6_globally_on_vpn = j.value("block_ipv6_globally_on_vpn", true);
    g.block_doh_bypass = j.value("block_doh_bypass", true);
    g.allow_lan_globally = j.value("allow_lan_globally", true);
    g.block_quic_for_website_rules = j.value("block_quic_for_website_rules", true);
    g.boot_time_kill_switch = j.value("boot_time_kill_switch", false);
    g.start_with_windows = j.value("start_with_windows", false);
    g.start_minimized = j.value("start_minimized", false);
    g.vpn_dns_fallback = j.value("vpn_dns_fallback", "1.1.1.1");
}

struct ZenithConfig {
    uint32_t schema_version = 1;
    GlobalSettings settings;
    std::vector<AppRule> app_rules;
    std::vector<WebsiteRule> website_rules;
};

inline void to_json(nlohmann::json& j, const ZenithConfig& c) {
    j = nlohmann::json{
        {"schema_version", c.schema_version},
        {"settings", c.settings},
        {"app_rules", c.app_rules},
        {"website_rules", c.website_rules}
    };
}

inline void from_json(const nlohmann::json& j, ZenithConfig& c) {
    c.schema_version = j.value("schema_version", uint32_t{1});
    if (j.contains("settings")) c.settings = j.at("settings").get<GlobalSettings>();
    c.app_rules = j.value("app_rules", std::vector<AppRule>{});
    c.website_rules = j.value("website_rules", std::vector<WebsiteRule>{});
}

struct DiscoveredApp {
    std::string display_name;
    std::string exe_path;
    std::string portable_pattern;
    std::string process_name;
    std::string source; // "RUNNING" | "INSTALLED" | "UWP"
    uint32_t pid = 0;
    bool is_running = false;
    std::string uwp_family;
};

inline void to_json(nlohmann::json& j, const DiscoveredApp& d) {
    j = nlohmann::json{
        {"display_name", d.display_name},
        {"exe_path", d.exe_path},
        {"portable_pattern", d.portable_pattern},
        {"process_name", d.process_name},
        {"source", d.source},
        {"pid", d.pid},
        {"is_running", d.is_running},
        {"uwp_family", d.uwp_family}
    };
}

struct FlowEvent {
    uint64_t id = 0;
    int64_t timestamp_ms = 0;
    uint32_t pid = 0;
    std::string app_name;
    std::string exe_path;
    std::string protocol;     // "TCP" | "UDP" | "DNS"
    std::string local_addr;
    uint16_t local_port = 0;
    std::string remote_addr;
    uint16_t remote_port = 0;
    std::string domain_sni;   // SNI / HTTP Host / DNS QNAME
    std::string target_adapter_name;
    std::string action_taken; // "VPN_ROUTED" | "DIRECT_BYPASS" | "BLOCKED_KILLSWITCH" | "BLOCKED_FIREWALL" | "ALLOWED" | "DNS_VPN" | "DNS_BLOCKED"
    std::string matched_rule_id;
    uint64_t bytes_tx = 0;
    uint64_t bytes_rx = 0;
};

inline void to_json(nlohmann::json& j, const FlowEvent& f) {
    j = nlohmann::json{
        {"id", f.id},
        {"timestamp_ms", f.timestamp_ms},
        {"pid", f.pid},
        {"app_name", f.app_name},
        {"exe_path", f.exe_path},
        {"protocol", f.protocol},
        {"local_addr", f.local_addr},
        {"local_port", f.local_port},
        {"remote_addr", f.remote_addr},
        {"remote_port", f.remote_port},
        {"domain_sni", f.domain_sni},
        {"target_adapter_name", f.target_adapter_name},
        {"action_taken", f.action_taken},
        {"matched_rule_id", f.matched_rule_id},
        {"bytes_tx", f.bytes_tx},
        {"bytes_rx", f.bytes_rx}
    };
}

struct PromptRequest {
    std::string prompt_id;
    uint32_t pid = 0;
    std::string app_name;
    std::string exe_path;
    std::string portable_pattern;
    std::string protocol;
    std::string remote_addr;
    uint16_t remote_port = 0;
    std::string domain_sni;
    int64_t created_ms = 0;
};

inline void to_json(nlohmann::json& j, const PromptRequest& p) {
    j = nlohmann::json{
        {"prompt_id", p.prompt_id},
        {"pid", p.pid},
        {"app_name", p.app_name},
        {"exe_path", p.exe_path},
        {"portable_pattern", p.portable_pattern},
        {"protocol", p.protocol},
        {"remote_addr", p.remote_addr},
        {"remote_port", p.remote_port},
        {"domain_sni", p.domain_sni},
        {"created_ms", p.created_ms}
    };
}

struct EngineStatus {
    bool engine_connected = false;
    bool is_elevated = false;
    bool is_service_installed = false;
    bool is_service_running = false;
    bool portable_mode = true;
    bool wfp_active = false;
    bool divert_active = false;
    bool kill_switch_engaged = false;
    uint32_t wfp_filter_count = 0;
    uint64_t active_proxied_tcp = 0;
    uint64_t active_proxied_udp = 0;
    uint64_t total_blocked_packets = 0;
    uint64_t total_vpn_routed_packets = 0;
    uint64_t total_bytes_tx = 0;
    uint64_t total_bytes_rx = 0;
    uint64_t tx_bps = 0;
    uint64_t rx_bps = 0;
    std::string active_primary_vpn_name;
    bool active_primary_vpn_up = false;
    std::string last_error;
};

inline void to_json(nlohmann::json& j, const EngineStatus& s) {
    j = nlohmann::json{
        {"engine_connected", s.engine_connected},
        {"is_elevated", s.is_elevated},
        {"is_service_installed", s.is_service_installed},
        {"is_service_running", s.is_service_running},
        {"portable_mode", s.portable_mode},
        {"wfp_active", s.wfp_active},
        {"divert_active", s.divert_active},
        {"kill_switch_engaged", s.kill_switch_engaged},
        {"wfp_filter_count", s.wfp_filter_count},
        {"active_proxied_tcp", s.active_proxied_tcp},
        {"active_proxied_udp", s.active_proxied_udp},
        {"total_blocked_packets", s.total_blocked_packets},
        {"total_vpn_routed_packets", s.total_vpn_routed_packets},
        {"total_bytes_tx", s.total_bytes_tx},
        {"total_bytes_rx", s.total_bytes_rx},
        {"tx_bps", s.tx_bps},
        {"rx_bps", s.rx_bps},
        {"active_primary_vpn_name", s.active_primary_vpn_name},
        {"active_primary_vpn_up", s.active_primary_vpn_up},
        {"last_error", s.last_error}
    };
}

} // namespace zenith
