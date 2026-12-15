#include <doctest/doctest.h>

#include "adapter_inventory.hpp"

using namespace zenith;

TEST_CASE("Classify ExpressVPN, Windscribe, Hide.me, Hotspot, Tailscale, WireSock, Wi-Fi") {
    std::string tag, display;
    AdapterCategory cat;

    AdapterInventory::classify_adapter("Local Area Connection 2",
                                       "OpenVPN Data Channel Offload for ExpressVPN",
                                       IF_TYPE_ETHERNET_CSMACD, tag, display, cat);
    CHECK(tag == "expressvpn");
    CHECK(cat == AdapterCategory::VPN_COMMERCIAL);
    CHECK(display.find("ExpressVPN") != std::string::npos);

    AdapterInventory::classify_adapter("WindscribeWireguard", "Windscribe WireGuard Tunnel",
                                       IF_TYPE_PROP_VIRTUAL, tag, display, cat);
    CHECK(tag == "windscribe");
    CHECK(cat == AdapterCategory::VPN_COMMERCIAL);

    AdapterInventory::classify_adapter("Hide.me", "Hide.me IKEv2 Tunnel",
                                       IF_TYPE_PROP_VIRTUAL, tag, display, cat);
    CHECK(tag == "hideme");
    CHECK(cat == AdapterCategory::VPN_COMMERCIAL);

    AdapterInventory::classify_adapter("Local Area Connection* 10", "Hotspot Shield Hydra Adapter",
                                       IF_TYPE_PROP_VIRTUAL, tag, display, cat);
    CHECK(tag == "hotspot_shield");
    CHECK(cat == AdapterCategory::VPN_COMMERCIAL);

    AdapterInventory::classify_adapter("Local Area Connection* 9", "Microsoft Wi-Fi Direct Virtual Adapter",
                                       IF_TYPE_IEEE80211, tag, display, cat);
    CHECK(tag == "mobile_hotspot");
    CHECK(cat == AdapterCategory::HOTSPOT_TETHER);

    AdapterInventory::classify_adapter("Tailscale", "Tailscale Tunnel",
                                       IF_TYPE_PROP_VIRTUAL, tag, display, cat);
    CHECK(tag == "tailscale");
    CHECK(cat == AdapterCategory::VPN_TUNNEL);

    AdapterInventory::classify_adapter("Wi-Fi", "TP-Link Wireless USB Adapter",
                                       IF_TYPE_IEEE80211, tag, display, cat);
    CHECK(tag == "wifi");
    CHECK(cat == AdapterCategory::PHYSICAL_WAN);
}

TEST_CASE("Live AdapterInventory::scan discovers adapters on host machine") {
    AdapterInventory inv;
    auto list = inv.scan();
    CHECK(list.size() > 0);

    bool found_any_physical_or_vpn = false;
    for (const auto& a : list) {
        CHECK(a.description.find("QoS Packet Scheduler") == std::string::npos);
        CHECK(a.description.find("Packet Filter Driver") == std::string::npos);
        CHECK(a.description.find("LightWeight Filter") == std::string::npos);
        if (a.category == AdapterCategory::PHYSICAL_WAN ||
            a.category == AdapterCategory::VPN_COMMERCIAL ||
            a.category == AdapterCategory::VPN_TUNNEL) {
            found_any_physical_or_vpn = true;
        }
    }
    CHECK(found_any_physical_or_vpn);
}

TEST_CASE("Auto-picked Primary VPN skips mesh networks without an exit node") {
    auto mk = [](const std::string& tag, AdapterCategory cat, uint32_t idx, bool up, bool def_route) {
        AdapterInfo a;
        a.vendor_tag = tag;
        a.display_name = tag;
        a.category = cat;
        a.if_index = idx;
        a.is_up = up;
        a.has_ipv4 = up;
        a.has_default_v4_route = def_route;
        return a;
    };
    AdapterSelector unset; // PRIMARY_VPN with nothing chosen

    // Only Tailscale up (no exit node): there is no internet VPN
    std::vector<AdapterInfo> list = {
        mk("tailscale", AdapterCategory::VPN_TUNNEL, 58, true, false),
        mk("expressvpn", AdapterCategory::VPN_COMMERCIAL, 11, false, false),
        mk("wifi", AdapterCategory::PHYSICAL_WAN, 28, true, true),
    };
    CHECK_FALSE(AdapterInventory::resolve_selector(unset, unset, list).has_value());

    // ExpressVPN connects: it is chosen, not Tailscale
    list[1] = mk("expressvpn", AdapterCategory::VPN_COMMERCIAL, 11, true, true);
    auto pick = AdapterInventory::resolve_selector(unset, unset, list);
    REQUIRE(pick.has_value());
    CHECK(pick->if_index == 11);

    // Tailscale with an exit node counts as an internet VPN
    std::vector<AdapterInfo> exit_node = {mk("tailscale", AdapterCategory::VPN_TUNNEL, 58, true, true)};
    auto pick2 = AdapterInventory::resolve_selector(unset, unset, exit_node);
    REQUIRE(pick2.has_value());
    CHECK(pick2->if_index == 58);
}
