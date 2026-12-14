#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include <doctest/doctest.h>

#include "rule_engine.hpp"
#include "win_helpers.hpp"

using namespace zenith;

namespace {

uint32_t ip_net(const char* s) {
    IN_ADDR a{};
    inet_pton(AF_INET, s, &a);
    return a.s_addr;
}

AdapterInfo make_adapter(
    const std::string& vendor,
    const std::string& display,
    const std::string& desc,
    AdapterCategory cat,
    uint32_t if_idx,
    bool up,
    const std::string& ip = "10.10.0.2") {

    AdapterInfo a;
    a.id = vendor + ":" + std::to_string(if_idx);
    a.vendor_tag = vendor;
    a.display_name = display;
    a.description = desc;
    a.category = cat;
    a.if_index = if_idx;
    a.luid = 1000 + if_idx;
    a.is_up = up;
    a.is_connected = up;
    a.has_ipv4 = up && !ip.empty();
    if (a.has_ipv4) a.ipv4_addresses.push_back(ip);
    return a;
}

} // namespace

TEST_CASE("Portable path normalization and expansion") {
    std::string local = util::get_env_utf8(L"LOCALAPPDATA");
    REQUIRE(!local.empty());
    std::string raw = local + "\\Discord\\app-1.0\\Discord.exe";
    std::string portable = util::normalize_portable_path(raw);
    CHECK(portable == "%LOCALAPPDATA%\\Discord\\app-1.0\\Discord.exe");

    std::string expanded = util::expand_portable_path(portable);
    CHECK(util::to_lower_ascii(expanded) == util::to_lower_ascii(raw));
}

TEST_CASE("RuleEngine Kill Switch blocks VPN_ONLY app when target VPN is offline") {
    RuleEngine eng;
    ZenithConfig cfg;
    cfg.settings.protection_enabled = true;
    cfg.settings.primary_vpn.vendor_tag = "expressvpn";

    AppRule r;
    r.id = "r1";
    r.enabled = true;
    r.display_name = "qBittorrent";
    r.match_type = AppMatchType::PROCESS_NAME;
    r.pattern = "qbittorrent.exe";
    r.action = RuleAction::VPN_ONLY;
    r.target_adapter.mode = SelectorMode::SPECIFIC_ADAPTER;
    r.target_adapter.vendor_tag = "expressvpn";
    r.allow_lan = true;
    cfg.app_rules.push_back(r);
    eng.update_config(cfg);

    // ExpressVPN is OFFLINE, Wi-Fi is ONLINE
    eng.update_adapters({
        make_adapter("expressvpn", "ExpressVPN", "OpenVPN DCO for ExpressVPN", AdapterCategory::VPN_COMMERCIAL, 21, false),
        make_adapter("wifi", "Wi-Fi", "TP-Link Wireless", AdapterCategory::PHYSICAL_WAN, 9, true, "192.168.0.106")
    });

    auto ev_wan = eng.evaluate("C:\\Program Files\\qBittorrent\\qbittorrent.exe", "qbittorrent.exe", ip_net("1.1.1.1"), 443);
    CHECK(ev_wan.action == RuleAction::VPN_ONLY);
    CHECK(ev_wan.target_adapter_online == false);
    CHECK(ev_wan.should_block_now == true); // Strict Kill Switch!

    // Local LAN remains allowed when allow_lan = true
    auto ev_lan = eng.evaluate("C:\\Program Files\\qBittorrent\\qbittorrent.exe", "qbittorrent.exe", ip_net("192.168.0.50"), 8080);
    CHECK(ev_lan.should_block_now == false);

    // Once ExpressVPN comes UP, traffic is permitted and bound strictly to ExpressVPN
    eng.update_adapters({
        make_adapter("expressvpn", "ExpressVPN", "OpenVPN DCO for ExpressVPN", AdapterCategory::VPN_COMMERCIAL, 21, true, "10.163.0.25"),
        make_adapter("wifi", "Wi-Fi", "TP-Link Wireless", AdapterCategory::PHYSICAL_WAN, 9, true, "192.168.0.106")
    });
    auto ev_up = eng.evaluate("C:\\Program Files\\qBittorrent\\qbittorrent.exe", "qbittorrent.exe", ip_net("1.1.1.1"), 443);
    CHECK(ev_up.target_adapter_online == true);
    CHECK(ev_up.should_block_now == false);
    REQUIRE(ev_up.resolved_adapter.has_value());
    CHECK(ev_up.resolved_adapter->if_index == 21);
}

TEST_CASE("Multi-VPN per-rule routing and Direct WAN bypass") {
    RuleEngine eng;
    ZenithConfig cfg;
    cfg.settings.protection_enabled = true;

    AppRule r_chrome;
    r_chrome.id = "chrome_ws";
    r_chrome.match_type = AppMatchType::PROCESS_NAME;
    r_chrome.pattern = "chrome.exe";
    r_chrome.action = RuleAction::VPN_ONLY;
    r_chrome.target_adapter.mode = SelectorMode::SPECIFIC_ADAPTER;
    r_chrome.target_adapter.vendor_tag = "windscribe";

    AppRule r_curl;
    r_curl.id = "curl_direct";
    r_curl.match_type = AppMatchType::PROCESS_NAME;
    r_curl.pattern = "curl.exe";
    r_curl.action = RuleAction::DIRECT_ONLY;
    r_curl.target_adapter.mode = SelectorMode::DIRECT_WAN;

    WebsiteRule w_openai;
    w_openai.id = "web_openai";
    w_openai.domain_pattern = "*.openai.com";
    w_openai.action = RuleAction::VPN_ONLY;
    w_openai.target_adapter.mode = SelectorMode::SPECIFIC_ADAPTER;
    w_openai.target_adapter.vendor_tag = "hideme";

    cfg.app_rules = {r_chrome, r_curl};
    cfg.website_rules = {w_openai};
    eng.update_config(cfg);

    eng.update_adapters({
        make_adapter("windscribe", "Windscribe", "WindscribeWireguard", AdapterCategory::VPN_COMMERCIAL, 30, true, "10.88.0.5"),
        make_adapter("hideme", "Hide.me", "Hide.me WireGuard", AdapterCategory::VPN_COMMERCIAL, 31, true, "10.99.0.5"),
        make_adapter("wifi", "Wi-Fi", "TP-Link Wireless", AdapterCategory::PHYSICAL_WAN, 9, true, "192.168.0.106")
    });

    auto ev_chrome = eng.evaluate("C:\\Program Files\\Google\\Chrome\\chrome.exe", "chrome.exe", ip_net("8.8.8.8"), 443, "google.com");
    REQUIRE(ev_chrome.resolved_adapter.has_value());
    CHECK(ev_chrome.resolved_adapter->if_index == 30);

    auto ev_curl = eng.evaluate("C:\\Windows\\System32\\curl.exe", "curl.exe", ip_net("8.8.8.8"), 443);
    REQUIRE(ev_curl.resolved_adapter.has_value());
    CHECK(ev_curl.resolved_adapter->if_index == 9);
    CHECK(ev_curl.action == RuleAction::DIRECT_ONLY);

    auto ev_openai = eng.evaluate("C:\\Program Files\\Google\\Chrome\\chrome.exe", "chrome.exe", ip_net("104.18.2.3"), 443, "chat.openai.com");
    REQUIRE(ev_openai.resolved_adapter.has_value());
    CHECK(ev_openai.from_website_rule == true);
    CHECK(ev_openai.resolved_adapter->if_index == 31);
}

TEST_CASE("Protected VPN infrastructure never gets locked out by GlobalKillSwitch") {
    RuleEngine eng;
    ZenithConfig cfg;
    cfg.settings.protection_enabled = true;
    cfg.settings.global_kill_switch = true;
    eng.update_config(cfg);
    eng.update_adapters({});

    auto ev_vpn = eng.evaluate("C:\\Program Files\\ExpressVPN\\expressvpnd.exe", "expressvpnd.exe", ip_net("193.68.92.148"), 1194);
    CHECK(ev_vpn.action == RuleAction::ALLOW);
    CHECK(ev_vpn.should_block_now == false);

    auto ev_user_app = eng.evaluate("C:\\Tools\\test.exe", "test.exe", ip_net("1.1.1.1"), 443);
    CHECK(ev_user_app.action == RuleAction::VPN_ONLY);
    CHECK(ev_user_app.should_block_now == true);
}

TEST_CASE("Folder tree and wildcard matching") {
    RuleEngine eng;
    ZenithConfig cfg;
    AppRule folder_rule;
    folder_rule.id = "steam_folder";
    folder_rule.match_type = AppMatchType::FOLDER_TREE;
    folder_rule.pattern = "C:\\Program Files (x86)\\Steam\\*";
    folder_rule.action = RuleAction::BLOCK;
    cfg.app_rules.push_back(folder_rule);
    eng.update_config(cfg);

    auto ev_sub = eng.evaluate("C:\\Program Files (x86)\\Steam\\bin\\cef\\steamwebhelper.exe", "steamwebhelper.exe", ip_net("1.1.1.1"), 443);
    CHECK(ev_sub.action == RuleAction::BLOCK);
    CHECK(ev_sub.should_block_now == true);

    auto ev_other = eng.evaluate("C:\\Program Files (x86)\\SteamOther\\app.exe", "app.exe", ip_net("1.1.1.1"), 443);
    CHECK(ev_other.action == RuleAction::ALLOW);
}
