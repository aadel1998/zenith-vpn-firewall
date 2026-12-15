#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include "adapter_inventory.hpp"
#include "divert_engine.hpp"
#include "process_resolver.hpp"
#include "route_manager.hpp"
#include "rule_engine.hpp"
#include "wfp_firewall.hpp"
#include "win_helpers.hpp"

using namespace zenith;

TEST_CASE("WsaStartup, RouteManager, and ProcessResolver live sanity") {
    WSADATA wsa{};
    REQUIRE(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    RouteManager rm;
    IN_ADDR dst{};
    inet_pton(AF_INET, "1.1.1.1", &dst);
    uint32_t best_if = rm.get_best_if_v4(dst.s_addr);
    CHECK(best_if != 0);

    ProcessResolver pr;
    auto self_id = pr.resolve_pid(GetCurrentProcessId());
    REQUIRE(self_id.has_value());
    CHECK(self_id->process_name.find("zenith_live_tests") != std::string::npos);

    auto apps = pr.discover_apps(false);
    CHECK(apps.size() > 0);

    // Verify IP_UNICAST_IF setsockopt works on active adapter
    AdapterInventory inv;
    auto adapters = inv.scan();
    for (const auto& a : adapters) {
        if (a.is_up && a.has_ipv4 && !a.ipv4_addresses.empty() && a.category != AdapterCategory::VIRTUAL_OTHER) {
            SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            REQUIRE(s != INVALID_SOCKET);
            DWORD if_net = htonl(a.if_index);
            CHECK(setsockopt(s, IPPROTO_IP, IP_UNICAST_IF, reinterpret_cast<const char*>(&if_net), sizeof(if_net)) == 0);
            SOCKADDR_IN la{};
            la.sin_family = AF_INET;
            inet_pton(AF_INET, a.ipv4_addresses[0].c_str(), &la.sin_addr);
            CHECK(bind(s, reinterpret_cast<const SOCKADDR*>(&la), sizeof(la)) == 0);
            closesocket(s);
            break;
        }
    }

    WSACleanup();
}

TEST_CASE("Elevated WFP filter lifecycle and WinDivert driver load") {
    if (!util::is_process_elevated()) {
        MESSAGE("Skipping kernel WFP/WinDivert test because process is not elevated.");
        return;
    }

    WSADATA wsa{};
    REQUIRE(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    WfpFirewall wfp;
    std::string err;
    REQUIRE_MESSAGE(wfp.initialize(err), err);

    AdapterInventory inv;
    auto adapters = inv.scan();

    ZenithConfig cfg;
    cfg.settings.protection_enabled = true;
    AppRule r;
    r.id = "live_test_notepad";
    r.enabled = true;
    r.display_name = "Notepad Test";
    r.match_type = AppMatchType::PORTABLE_PATH;
    r.pattern = "%WINDIR%\\System32\\notepad.exe";
    r.action = RuleAction::BLOCK_WAN;
    r.allow_lan = true;
    cfg.app_rules.push_back(r);

    REQUIRE_MESSAGE(wfp.sync_rules(cfg, adapters, {}, {}, false, err), err);
    CHECK(wfp.active_filter_count() > 0);
    auto audit = wfp.audit_active_filters();
    CHECK(audit.size() == wfp.active_filter_count());

    // Start and cleanly stop WinDivertEngine
    RuleEngine re;
    re.update_config(cfg);
    re.update_adapters(adapters);
    ProcessResolver pr;
    RouteManager rm;
    DomainIpCache cache;
    DivertEngine div(re, pr, rm, cache, nullptr);
    REQUIRE_MESSAGE(div.start(err), err);
    CHECK(div.is_running());
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    div.stop();
    CHECK_FALSE(div.is_running());

    wfp.shutdown(false);
    CHECK_FALSE(wfp.is_initialized());
    WSACleanup();
}

TEST_CASE("Elevated: VPN_ONLY sync with the VPN up does not freeze (two-session WFP writes)") {
    if (!util::is_process_elevated()) {
        MESSAGE("Skipping: not elevated.");
        return;
    }
    WSADATA wsa{};
    REQUIRE(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    WfpFirewall wfp;
    std::string err;
    REQUIRE_MESSAGE(wfp.initialize(err), err);

    AdapterInventory inv;
    auto adapters = inv.scan();
    // Use any connected adapter as the stand-in "VPN" so dynamic permit filters are created.
    // Only notepad.exe is locked, so nothing else on the PC is affected.
    const AdapterInfo* up = nullptr;
    for (const auto& a : adapters) {
        if (a.is_up && a.has_ipv4 && a.luid != 0 && !a.guid.empty()) { up = &a; break; }
    }
    if (!up) {
        MESSAGE("Skipping: no connected adapter.");
        wfp.shutdown(false);
        WSACleanup();
        return;
    }

    ZenithConfig cfg;
    cfg.settings.protection_enabled = true;
    AppRule r;
    r.id = "live_test_notepad_vpn";
    r.display_name = "Notepad VPN Test";
    r.match_type = AppMatchType::PORTABLE_PATH;
    r.pattern = "%WINDIR%\\System32\\notepad.exe";
    r.action = RuleAction::VPN_ONLY;
    r.target_adapter.mode = SelectorMode::SPECIFIC_ADAPTER;
    r.target_adapter.preferred_guid = up->guid;
    cfg.app_rules.push_back(r);

    for (int round = 0; round < 3; ++round) {
        const auto t0 = std::chrono::steady_clock::now();
        REQUIRE_MESSAGE(wfp.sync_rules(cfg, adapters, {}, {}, false, err), err);
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        CHECK_MESSAGE(ms < 4000, "sync_rules took " << ms << " ms");
    }
    auto audit = wfp.audit_active_filters();
    size_t permits = 0;
    for (const auto& e : audit) permits += (e.action == "PERMIT");
    CHECK(permits > 0);                     // dynamic VPN-interface permits exist
    CHECK(audit.size() == wfp.active_filter_count());

    wfp.shutdown(false);
    WfpFirewall again;
    REQUIRE_MESSAGE(again.initialize(err), err);
    CHECK(again.audit_active_filters().empty()); // nothing left behind after shutdown
    again.shutdown(false);
    WSACleanup();
}
