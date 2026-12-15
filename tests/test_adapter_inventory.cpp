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

TEST_CASE("Hyper-V Ethernet stays virtual on hosted Windows runners") {
    std::string tag, display;
    AdapterCategory cat;
    AdapterInventory::classify_adapter("Ethernet", "Microsoft Hyper-V Network Adapter",
                                       IF_TYPE_ETHERNET_CSMACD, tag, display, cat);
    CHECK(tag == "hyperv");
    CHECK(cat == AdapterCategory::VIRTUAL_OTHER);
}

TEST_CASE("Live AdapterInventory::scan discovers adapters on host machine") {
    AdapterInventory inv;
    auto list = inv.scan();
    CHECK(list.size() > 0);

    bool found_host_interface = false;
    for (const auto& a : list) {
        CHECK(a.description.find("QoS Packet Scheduler") == std::string::npos);
        CHECK(a.description.find("Packet Filter Driver") == std::string::npos);
        CHECK(a.description.find("LightWeight Filter") == std::string::npos);
        // A VM may have only a virtual NIC. An offline vendor placeholder
        // or the loopback adapter must not satisfy the discovery check.
        if (!a.is_installed_only && a.if_index != 0 && a.vendor_tag != "loopback" &&
            (a.category == AdapterCategory::PHYSICAL_WAN ||
             a.category == AdapterCategory::VPN_COMMERCIAL ||
             a.category == AdapterCategory::VPN_TUNNEL ||
             (a.is_up && (a.has_ipv4 || a.has_ipv6)))) {
            found_host_interface = true;
        }
    }
    CHECK(found_host_interface);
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

TEST_CASE("Plain OpenVPN/WireGuard adapters are labeled with the VPN app that runs them") {
    CHECK(AdapterInventory::vendor_from_process_path("C:\\Program Files (x86)\\hide.me VPN\\OpenVPN\\openvpn.exe") == "hideme");
    CHECK(AdapterInventory::vendor_from_process_path("C:\\Program Files\\ExpressVPN\\openvpn.exe") == "expressvpn");
    CHECK(AdapterInventory::vendor_from_process_path("C:\\Program Files\\OpenVPN\\bin\\openvpn.exe").empty());
    CHECK(AdapterInventory::vendor_from_process_path("C:\\Program Files\\WireGuard\\wireguard.exe").empty());

    auto mk = [](const std::string& tag, const std::string& name, AdapterCategory cat, uint32_t idx, bool up) {
        AdapterInfo a;
        a.vendor_tag = tag; a.friendly_name = name; a.display_name = name; a.description = name;
        a.category = cat; a.if_index = idx; a.is_up = up; a.has_ipv4 = up;
        return a;
    };
    // What this PC showed with Hide.me connected
    std::vector<AdapterInfo> list = {
        mk("wifi", "Wi-Fi", AdapterCategory::PHYSICAL_WAN, 31, true),
        mk("openvpn", "OpenVPN Data Channel Offload", AdapterCategory::VPN_TUNNEL, 10, true),
        mk("tailscale", "Tailscale", AdapterCategory::VPN_TUNNEL, 63, true),
        mk("hideme", "Hide.me VPN (Offline)", AdapterCategory::VPN_COMMERCIAL, 0, false),
    };
    CHECK(AdapterInventory::attribute_generic_tunnels(list, {"hideme"}) == 1);
    CHECK(list[1].vendor_tag == "hideme");
    CHECK(list[1].category == AdapterCategory::VPN_COMMERCIAL);
    CHECK(list[0].vendor_tag == "wifi");
    CHECK(list[2].vendor_tag == "tailscale");

    // The Primary VPN the user picked (the offline Hide.me entry) now finds the live adapter
    AdapterSelector sel;
    sel.mode = SelectorMode::SPECIFIC_ADAPTER;
    sel.vendor_tag = "hideme";
    sel.description_pattern = "Hide.me VPN Client";
    sel.alias_pattern = "Hide.me VPN (Offline)";
    auto pick = AdapterInventory::resolve_selector(sel, sel, list);
    REQUIRE(pick.has_value());
    CHECK(pick->if_index == 10);
    CHECK(pick->is_up);

    // Two VPN apps tunnelling at once: no guessing
    std::vector<AdapterInfo> two = {mk("openvpn", "OpenVPN Data Channel Offload", AdapterCategory::VPN_TUNNEL, 10, true)};
    CHECK(AdapterInventory::attribute_generic_tunnels(two, {"hideme", "windscribe"}) == 0);
    CHECK(two[0].vendor_tag == "openvpn");

    // A VPN app whose own named adapter is up keeps it; the generic one is not taken
    std::vector<AdapterInfo> own = {
        mk("expressvpn", "ExpressVPN", AdapterCategory::VPN_COMMERCIAL, 13, true),
        mk("openvpn", "OpenVPN Data Channel Offload", AdapterCategory::VPN_TUNNEL, 10, true),
    };
    CHECK(AdapterInventory::attribute_generic_tunnels(own, {"expressvpn"}) == 0);
}
