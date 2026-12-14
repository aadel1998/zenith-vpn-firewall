#pragma once

#include <string>
#include <vector>
#include <nlohmann/json.hpp>

#include "adapter_inventory.hpp"
#include "rule_model.hpp"
#include "wfp_firewall.hpp"

namespace zenith {

struct AdapterEgressProbe {
    std::string adapter_name;
    uint32_t if_index = 0;
    std::string local_ip;
    std::string dns_server_tested;
    std::string resolved_probe_ip;
    std::string public_egress_ip;
    bool reachable = false;
    std::string error;
};

struct DiagnosticsReport {
    int64_t timestamp_ms = 0;
    bool wfp_initialized = false;
    uint32_t wfp_filter_count = 0;
    bool divert_running = false;
    std::vector<AdapterEgressProbe> adapter_probes;
    std::vector<WfpFirewall::FilterAuditEntry> wfp_filters;
    std::string summary;
};

NLOHMANN_DEFINE_TYPE_NON_INTRUSIVE(
    AdapterEgressProbe,
    adapter_name, if_index, local_ip, dns_server_tested, resolved_probe_ip, public_egress_ip, reachable, error)

inline void to_json(nlohmann::json& j, const WfpFirewall::FilterAuditEntry& f) {
    j = nlohmann::json{
        {"filter_id", f.filter_id},
        {"name", f.name},
        {"layer", f.layer},
        {"action", f.action},
        {"persistent", f.persistent}
    };
}

inline void to_json(nlohmann::json& j, const DiagnosticsReport& r) {
    j = nlohmann::json{
        {"timestamp_ms", r.timestamp_ms},
        {"wfp_initialized", r.wfp_initialized},
        {"wfp_filter_count", r.wfp_filter_count},
        {"divert_running", r.divert_running},
        {"adapter_probes", r.adapter_probes},
        {"wfp_filters", r.wfp_filters},
        {"summary", r.summary}
    };
}

class LeakDiagnostics {
public:
    static DiagnosticsReport run(
        const std::vector<AdapterInfo>& adapters,
        const WfpFirewall& wfp,
        bool divert_running,
        const std::string& dns_fallback);
};

} // namespace zenith
