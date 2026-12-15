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

TEST_CASE("Kernel and packet folder matches require a directory boundary") {
    CHECK(RuleEngine::in_folder("c:\\ide\\bin\\helper.exe", "c:\\ide"));
    CHECK_FALSE(RuleEngine::in_folder("c:\\ide-backup\\app.exe", "c:\\ide"));
    CHECK_FALSE(RuleEngine::in_folder("c:\\ide.exe", ""));
}

TEST_CASE("Renamed programs outside install folders are not treated as VPN clients") {
    RuleEngine eng;
    ZenithConfig cfg;
    cfg.settings.protection_enabled = true;
    cfg.settings.global_kill_switch = true;
    eng.update_config(cfg);
    eng.update_adapters({});

    std::string user_dir = util::get_env_utf8(L"LOCALAPPDATA");
    REQUIRE(!user_dir.empty());

    // A program renamed to a VPN client name in a user-writable folder must stay locked
    auto ev_fake = eng.evaluate(user_dir + "\\Temp\\wireguard.exe", "wireguard.exe", ip_net("1.1.1.1"), 443);
    CHECK(ev_fake.action == RuleAction::VPN_ONLY);
    CHECK(ev_fake.should_block_now == true);

    auto ev_folder = eng.evaluate(user_dir + "\\wireguard\\evil.exe", "evil.exe", ip_net("1.1.1.1"), 443);
    CHECK(ev_folder.should_block_now == true);

    // Process name alone (unknown path) is not enough either
    CHECK_FALSE(RuleEngine::is_protected_vpn_infrastructure("", "openvpn.exe"));

    // The real install location still works
    std::string pf = util::get_env_utf8(L"ProgramFiles");
    REQUIRE(!pf.empty());
    CHECK(RuleEngine::is_protected_vpn_infrastructure(pf + "\\WireGuard\\wireguard.exe", "wireguard.exe"));
}

TEST_CASE("App BLOCK rule beats website and LAN exemptions") {
    RuleEngine eng;
    ZenithConfig cfg;
    cfg.settings.protection_enabled = true;

    AppRule blk;
    blk.id = "blk";
    blk.match_type = AppMatchType::PROCESS_NAME;
    blk.pattern = "spy.exe";
    blk.action = RuleAction::BLOCK;
    blk.allow_lan = true;

    WebsiteRule allow_site;
    allow_site.id = "w";
    allow_site.domain_pattern = "example.com";
    allow_site.action = RuleAction::ALLOW;

    cfg.app_rules = {blk};
    cfg.website_rules = {allow_site};
    eng.update_config(cfg);

    auto ev_web = eng.evaluate("C:\\x\\spy.exe", "spy.exe", ip_net("93.184.216.34"), 443, "example.com");
    CHECK(ev_web.should_block_now == true);
    auto ev_lan = eng.evaluate("C:\\x\\spy.exe", "spy.exe", ip_net("192.168.1.10"), 445);
    CHECK(ev_lan.should_block_now == true);
}

TEST_CASE("PROMPT and BLOCK_DEFAULT modes hold unknown apps") {
    RuleEngine eng;
    ZenithConfig cfg;
    cfg.settings.protection_enabled = true;
    cfg.settings.unknown_app_mode = "PROMPT";
    eng.update_config(cfg);
    auto ev = eng.evaluate("C:\\Tools\\new.exe", "new.exe", ip_net("1.1.1.1"), 443);
    CHECK(ev.action == RuleAction::PROMPT);
    CHECK(ev.should_block_now == true);

    eng.set_temp_decision("c:\\tools\\new.exe", RuleAction::ALLOW, 60);
    auto ev2 = eng.evaluate("C:\\Tools\\new.exe", "new.exe", ip_net("1.1.1.1"), 443);
    CHECK(ev2.action == RuleAction::ALLOW);
    CHECK(ev2.should_block_now == false);

    cfg.settings.unknown_app_mode = "BLOCK_DEFAULT";
    eng.update_config(cfg);
    auto ev3 = eng.evaluate("C:\\Tools\\other.exe", "other.exe", ip_net("1.1.1.1"), 443);
    CHECK(ev3.action == RuleAction::BLOCK_WAN);
    CHECK(ev3.should_block_now == true);
}

TEST_CASE("Programs started by a locked app inherit its VPN lock") {
    RuleEngine eng;
    ZenithConfig cfg;
    cfg.settings.protection_enabled = true;

    AppRule ide;
    ide.id = "ide";
    ide.display_name = "Antigravity";
    ide.match_type = AppMatchType::FOLDER_TREE;
    ide.pattern = "C:\\Users\\me\\AppData\\Local\\Programs\\Antigravity\\*";
    ide.action = RuleAction::VPN_ONLY;
    ide.target_adapter.mode = SelectorMode::PRIMARY_VPN;
    ide.include_children = true;
    cfg.app_rules = {ide};
    eng.update_config(cfg);

    // Parent chain: curl.exe (pid 300) <- powershell.exe (pid 200) <- Antigravity.exe
    eng.set_ancestry_provider([](uint32_t pid) -> std::vector<std::string> {
        if (pid == 300) return {"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                                "C:\\Users\\me\\AppData\\Local\\Programs\\Antigravity\\Antigravity.exe"};
        return {};
    });

    // VPN is down, Wi-Fi is up
    eng.update_adapters({
        make_adapter("windscribe", "Windscribe", "Windscribe", AdapterCategory::VPN_COMMERCIAL, 30, false),
        make_adapter("wifi", "Wi-Fi", "Wireless", AdapterCategory::PHYSICAL_WAN, 9, true, "192.168.0.106")
    });

    auto child = eng.evaluate("C:\\Windows\\System32\\curl.exe", "curl.exe", ip_net("34.117.59.81"), 443, "", 300);
    CHECK(child.action == RuleAction::VPN_ONLY);
    CHECK(child.should_block_now == true);

    // The same curl.exe started by the user (no locked parent) is not affected
    auto mine = eng.evaluate("C:\\Windows\\System32\\curl.exe", "curl.exe", ip_net("34.117.59.81"), 443, "", 999);
    CHECK(mine.should_block_now == false);

    // Turning include_children off stops the inheritance
    cfg.app_rules[0].include_children = false;
    eng.update_config(cfg);
    auto child2 = eng.evaluate("C:\\Windows\\System32\\curl.exe", "curl.exe", ip_net("34.117.59.81"), 443, "", 300);
    CHECK(child2.should_block_now == false);
}

TEST_CASE("Website ALLOW or DIRECT rules never loosen a VPN-locked app") {
    RuleEngine eng;
    ZenithConfig cfg;
    cfg.settings.protection_enabled = true;

    AppRule ide;
    ide.id = "ide";
    ide.match_type = AppMatchType::PROCESS_NAME;
    ide.pattern = "antigravity.exe";
    ide.action = RuleAction::VPN_ONLY;

    WebsiteRule site_allow;
    site_allow.id = "w1";
    site_allow.domain_pattern = "*.google.com";
    site_allow.action = RuleAction::ALLOW;

    WebsiteRule site_direct;
    site_direct.id = "w2";
    site_direct.domain_pattern = "ifconfig.me";
    site_direct.action = RuleAction::DIRECT_ONLY;
    site_direct.target_adapter.mode = SelectorMode::DIRECT_WAN;

    cfg.app_rules = {ide};
    cfg.website_rules = {site_allow, site_direct};
    eng.update_config(cfg);
    eng.update_adapters({
        make_adapter("expressvpn", "ExpressVPN", "ExpressVPN", AdapterCategory::VPN_COMMERCIAL, 21, false),
        make_adapter("wifi", "Wi-Fi", "Wireless", AdapterCategory::PHYSICAL_WAN, 9, true, "192.168.0.106")
    });

    auto a = eng.evaluate("C:\\x\\antigravity.exe", "antigravity.exe", ip_net("142.250.1.1"), 443, "apis.google.com");
    CHECK(a.action == RuleAction::VPN_ONLY);
    CHECK(a.should_block_now == true);

    auto b = eng.evaluate("C:\\x\\antigravity.exe", "antigravity.exe", ip_net("34.117.59.81"), 443, "ifconfig.me");
    CHECK(b.action == RuleAction::VPN_ONLY);
    CHECK(b.should_block_now == true);

    // Other apps still follow the website rule
    auto c = eng.evaluate("C:\\x\\chrome.exe", "chrome.exe", ip_net("34.117.59.81"), 443, "ifconfig.me");
    CHECK(c.action == RuleAction::DIRECT_ONLY);
}

TEST_CASE("Rules saved before include_children existed lock children by default") {
    nlohmann::json j = {{"id", "old"}, {"pattern", "x.exe"}, {"action", "VPN_ONLY"}};
    AppRule r = j.get<AppRule>();
    CHECK(r.include_children == true);
    nlohmann::json back = r;
    CHECK(back.value("include_children", false) == true);
}
