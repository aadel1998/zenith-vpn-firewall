#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>

#include <doctest/doctest.h>

#include <vector>

#include "dns_sni_inspector.hpp"

using namespace zenith;

namespace {

std::vector<uint8_t> build_dns_query_bytes(uint16_t tx_id, const std::string& domain, uint16_t qtype = 1) {
    std::vector<uint8_t> pkt = {
        static_cast<uint8_t>(tx_id >> 8), static_cast<uint8_t>(tx_id & 0xFF),
        0x01, 0x00, // RD=1
        0x00, 0x01, // QDCOUNT=1
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    size_t start = 0;
    while (start < domain.size()) {
        auto dot = domain.find('.', start);
        if (dot == std::string::npos) dot = domain.size();
        size_t len = dot - start;
        pkt.push_back(static_cast<uint8_t>(len));
        pkt.insert(pkt.end(), domain.begin() + start, domain.begin() + dot);
        start = dot + 1;
    }
    pkt.push_back(0);
    pkt.push_back(static_cast<uint8_t>(qtype >> 8));
    pkt.push_back(static_cast<uint8_t>(qtype & 0xFF));
    pkt.push_back(0x00);
    pkt.push_back(0x01); // IN
    return pkt;
}

std::vector<uint8_t> build_tls_client_hello(const std::string& sni) {
    // Minimal valid TLS ClientHello with server_name extension
    std::vector<uint8_t> sni_entry;
    sni_entry.push_back(0x00); // host_name
    sni_entry.push_back(static_cast<uint8_t>((sni.size() >> 8) & 0xFF));
    sni_entry.push_back(static_cast<uint8_t>(sni.size() & 0xFF));
    sni_entry.insert(sni_entry.end(), sni.begin(), sni.end());

    std::vector<uint8_t> sni_ext;
    sni_ext.push_back(0x00); sni_ext.push_back(0x00); // type = 0x0000
    uint16_t ext_payload_len = static_cast<uint16_t>(2 + sni_entry.size());
    sni_ext.push_back(static_cast<uint8_t>(ext_payload_len >> 8));
    sni_ext.push_back(static_cast<uint8_t>(ext_payload_len & 0xFF));
    uint16_t list_len = static_cast<uint16_t>(sni_entry.size());
    sni_ext.push_back(static_cast<uint8_t>(list_len >> 8));
    sni_ext.push_back(static_cast<uint8_t>(list_len & 0xFF));
    sni_ext.insert(sni_ext.end(), sni_entry.begin(), sni_entry.end());

    std::vector<uint8_t> body;
    body.push_back(0x03); body.push_back(0x03); // TLS 1.2 legacy
    for (int i = 0; i < 32; ++i) body.push_back(static_cast<uint8_t>(i)); // Random
    body.push_back(0x00); // Session ID len = 0
    body.push_back(0x00); body.push_back(0x02); body.push_back(0x13); body.push_back(0x01); // 1 cipher suite
    body.push_back(0x01); body.push_back(0x00); // 1 compression method
    uint16_t exts_len = static_cast<uint16_t>(sni_ext.size());
    body.push_back(static_cast<uint8_t>(exts_len >> 8));
    body.push_back(static_cast<uint8_t>(exts_len & 0xFF));
    body.insert(body.end(), sni_ext.begin(), sni_ext.end());

    std::vector<uint8_t> hs;
    hs.push_back(0x01); // ClientHello
    uint32_t hs_len = static_cast<uint32_t>(body.size());
    hs.push_back(static_cast<uint8_t>((hs_len >> 16) & 0xFF));
    hs.push_back(static_cast<uint8_t>((hs_len >> 8) & 0xFF));
    hs.push_back(static_cast<uint8_t>(hs_len & 0xFF));
    hs.insert(hs.end(), body.begin(), body.end());

    std::vector<uint8_t> rec = {0x16, 0x03, 0x01, static_cast<uint8_t>(hs.size() >> 8), static_cast<uint8_t>(hs.size() & 0xFF)};
    rec.insert(rec.end(), hs.begin(), hs.end());
    return rec;
}

} // namespace

TEST_CASE("DNS query parsing and REFUSED synthesis") {
    auto q = build_dns_query_bytes(0xABCD, "Chat.OpenAI.COM", 1);
    auto parsed = DnsSniInspector::parse_dns_query(q.data(), q.size());
    REQUIRE(parsed.has_value());
    CHECK(parsed->tx_id == 0xABCD);
    CHECK(parsed->qname == "chat.openai.com");
    CHECK(parsed->qtype == 1);

    auto refused = DnsSniInspector::build_dns_refused_response(q.data(), q.size());
    REQUIRE(refused.size() == q.size());
    CHECK(refused[0] == 0xAB);
    CHECK(refused[1] == 0xCD);
    CHECK((refused[2] & 0x80) == 0x80); // QR = 1
    CHECK((refused[3] & 0x0F) == 0x05); // RCODE = 5 (REFUSED)
}

TEST_CASE("DNS response parsing with pointer compression and DomainIpCache") {
    auto pkt = build_dns_query_bytes(0x1234, "ifconfig.me", 1);
    pkt[2] = 0x81; pkt[3] = 0x80; // QR=1, RD=1, RA=1
    pkt[7] = 0x01;                // ANCOUNT = 1

    // Answer RR using compressed pointer 0xC00C -> offset 12
    const uint8_t ans[] = {
        0xC0, 0x0C,             // Name ptr
        0x00, 0x01,             // Type A
        0x00, 0x01,             // Class IN
        0x00, 0x00, 0x00, 0x78, // TTL 120
        0x00, 0x04,             // RDLENGTH 4
        34, 160, 111, 145       // 34.160.111.145
    };
    pkt.insert(pkt.end(), ans, ans + sizeof(ans));

    auto resp = DnsSniInspector::parse_dns_response(pkt.data(), pkt.size());
    REQUIRE(resp.has_value());
    CHECK(resp->qname == "ifconfig.me");
    REQUIRE(resp->records.size() == 1);
    CHECK(resp->records[0].ip_str == "34.160.111.145");
    CHECK(resp->records[0].ttl_sec == 120);

    DomainIpCache cache;
    cache.record_domain_ips(resp->qname, resp->records);
    auto looked_up = cache.lookup_v4(resp->records[0].ipv4_net);
    REQUIRE(looked_up.has_value());
    CHECK(*looked_up == "ifconfig.me");

    // Reject cyclic pointer attack safely
    std::vector<uint8_t> malicious(20, 0);
    malicious[2] = 0x01; malicious[5] = 0x01;
    malicious[12] = 0xC0; malicious[13] = 0x0C; // self-loop pointer
    CHECK_FALSE(DnsSniInspector::parse_dns_query(malicious.data(), malicious.size()).has_value());
}

TEST_CASE("TLS ClientHello SNI and HTTP Host extraction") {
    auto ch = build_tls_client_hello("API.GitHub.com");
    auto sni = DnsSniInspector::extract_tls_sni(ch.data(), ch.size());
    REQUIRE(sni.has_value());
    CHECK(*sni == "api.github.com");

    // Truncated packet must fail safely without crash
    CHECK_FALSE(DnsSniInspector::extract_tls_sni(ch.data(), 18).has_value());

    const std::string http_req = "GET /ip HTTP/1.1\r\nHost: WhatIsMyIP.com:80\r\nUser-Agent: test\r\n\r\n";
    auto h = DnsSniInspector::extract_http_host(reinterpret_cast<const uint8_t*>(http_req.data()), http_req.size());
    REQUIRE(h.has_value());
    CHECK(*h == "whatismyip.com");

    const std::string conn_req = "CONNECT api.openai.com:443 HTTP/1.1\r\n\r\n";
    auto chost = DnsSniInspector::extract_http_host(reinterpret_cast<const uint8_t*>(conn_req.data()), conn_req.size());
    REQUIRE(chost.has_value());
    CHECK(*chost == "api.openai.com");
}

TEST_CASE("Domain wildcard and CIDR matching") {
    CHECK(DnsSniInspector::domain_matches("*.openai.com", "chat.openai.com"));
    CHECK(DnsSniInspector::domain_matches("*.openai.com", "openai.com"));
    CHECK(DnsSniInspector::domain_matches("*.openai.com", "a.b.openai.com"));
    CHECK_FALSE(DnsSniInspector::domain_matches("*.openai.com", "notopenai.com"));
    CHECK(DnsSniInspector::domain_matches("ifconfig.me", "IFCONFIG.ME."));
    CHECK_FALSE(DnsSniInspector::domain_matches("ifconfig.me", "www.ifconfig.me"));

    auto cidr = CidrBlockV4::parse("104.16.0.0/12");
    REQUIRE(cidr.has_value());
    IN_ADDR inside{}, outside{};
    inet_pton(AF_INET, "104.24.10.5", &inside);
    inet_pton(AF_INET, "104.32.0.1", &outside);
    CHECK(cidr->contains_net(inside.s_addr));
    CHECK_FALSE(cidr->contains_net(outside.s_addr));
}

TEST_CASE("CIDR parser rejects bad prefixes without throwing") {
    CHECK_NOTHROW(CidrBlockV4::parse("1.2.3.4/99999999999999"));
    CHECK_FALSE(CidrBlockV4::parse("1.2.3.4/99999999999999").has_value());
    CHECK_FALSE(CidrBlockV4::parse("1.2.3.4/33").has_value());
    CHECK_FALSE(CidrBlockV4::parse("1.2.3.4/").has_value());
    CHECK_FALSE(CidrBlockV4::parse("1.2.3.4/-1").has_value());
    REQUIRE(CidrBlockV4::parse("10.0.0.0/8").has_value());
    CHECK(CidrBlockV4::parse("10.0.0.0/8")->prefix_len == 8);
}

TEST_CASE("Parsers survive truncated and hostile packets") {
    // DNS name whose compression pointer points at itself must not loop forever
    std::vector<uint8_t> loop = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01};
    CHECK_FALSE(DnsSniInspector::parse_dns_query(loop.data(), loop.size()).has_value());

    // Every truncation of a valid query must parse or fail cleanly
    auto q = build_dns_query_bytes(0x4242, "www.example.com");
    for (size_t n = 0; n <= q.size(); ++n) {
        CHECK_NOTHROW(DnsSniInspector::parse_dns_query(q.data(), n));
        CHECK_NOTHROW(DnsSniInspector::build_dns_refused_response(q.data(), n));
    }

    // TLS record claiming huge lengths everywhere
    std::vector<uint8_t> tls(64, 0xFF);
    tls[0] = 0x16; tls[5] = 0x01;
    CHECK_FALSE(DnsSniInspector::extract_tls_sni(tls.data(), tls.size()).has_value());
    CHECK_FALSE(DnsSniInspector::extract_tls_sni(nullptr, 0).has_value());
    CHECK_FALSE(DnsSniInspector::extract_http_host(nullptr, 0).has_value());
}
