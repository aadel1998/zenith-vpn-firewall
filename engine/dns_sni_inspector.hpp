#pragma once

#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "rule_model.hpp"

namespace zenith {

struct DnsQueryInfo {
    uint16_t tx_id = 0;
    std::string qname;
    uint16_t qtype = 0;
    uint16_t qclass = 0;
    size_t question_end_offset = 0;
};

struct DnsResolvedRecord {
    bool is_ipv6 = false;
    uint32_t ipv4_net = 0;       // network byte order
    uint8_t ipv6_bytes[16]{};
    std::string ip_str;
    uint32_t ttl_sec = 60;
};

struct DnsResponseInfo {
    uint16_t tx_id = 0;
    std::string qname;
    std::vector<DnsResolvedRecord> records;
};

struct CidrBlockV4 {
    uint32_t network_host = 0; // host byte order, masked
    uint32_t mask_host = 0;    // host byte order
    uint8_t prefix_len = 32;

    static std::optional<CidrBlockV4> parse(const std::string& s);
    bool contains_net(uint32_t ip_net) const;
};

class DnsSniInspector {
public:
    static std::optional<DnsQueryInfo> parse_dns_query(const uint8_t* data, size_t len);
    static std::optional<DnsResponseInfo> parse_dns_response(const uint8_t* data, size_t len);
    static std::vector<uint8_t> build_dns_refused_response(const uint8_t* query, size_t query_len);

    // Extracts SNI from a TLS ClientHello (handles partial/full TCP first-packet payload).
    static std::optional<std::string> extract_tls_sni(const uint8_t* data, size_t len);

    // Extracts Host header or CONNECT authority from an initial HTTP payload.
    static std::optional<std::string> extract_http_host(const uint8_t* data, size_t len);

    // Matches hostname against exact ("api.openai.com") or wildcard ("*.openai.com", matches apex + subdomains).
    static bool domain_matches(const std::string& pattern, const std::string& hostname);
};

class DomainIpCache {
public:
    struct CachedEntry {
        std::string domain;
        std::string ip_str;
        std::chrono::steady_clock::time_point expires_at;
    };

    void record_domain_ips(const std::string& domain, const std::vector<DnsResolvedRecord>& records);
    void record_single_ip_v4(const std::string& domain, uint32_t ip_net, const std::string& ip_str, uint32_t ttl_sec = 300);

    // Returns associated domain if ip_net was resolved for a domain recently.
    std::optional<std::string> lookup_v4(uint32_t ip_net) const;

    // Returns all active cached IP strings for domains matching a pattern.
    std::vector<std::string> get_ips_for_pattern(const std::string& domain_pattern) const;

    void prune_expired();
    void clear();

private:
    mutable std::mutex mu_;
    // Key: IPv4 in network byte order
    std::unordered_map<uint32_t, CachedEntry> v4_map_;
};

} // namespace zenith
