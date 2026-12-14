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
