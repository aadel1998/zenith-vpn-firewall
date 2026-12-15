#include "config_store.hpp"

#include <filesystem>
#include <fstream>

#include "win_helpers.hpp"

namespace zenith {

ConfigStore::ConfigStore(bool portable_mode) : portable_mode_(portable_mode) {
    if (portable_mode_) {
        std::filesystem::path dir = std::filesystem::path(util::utf8_to_wide(util::get_executable_dir())) / L"data";
        std::error_code ec;
        std::filesystem::create_directories(dir, ec);
        config_path_ = util::wide_to_utf8((dir / L"config.json").wstring());
    } else {
        std::string progdata = util::expand_portable_path("%ProgramData%\\ZenithStudio");
        std::error_code ec;
        std::filesystem::create_directories(util::utf8_to_wide(progdata), ec);
        config_path_ = progdata + "\\config.json";
    }
}

ZenithConfig ConfigStore::default_config() {
    ZenithConfig cfg;
    cfg.schema_version = 1;
    cfg.settings.protection_enabled = true;
    cfg.settings.global_kill_switch = false;
    cfg.settings.unknown_app_mode = "ALLOW_DEFAULT";
    cfg.settings.primary_vpn.mode = SelectorMode::PRIMARY_VPN;
    cfg.settings.block_ipv6_globally_on_vpn = true;
    cfg.settings.block_doh_bypass = true;
    cfg.settings.allow_lan_globally = true;
    cfg.settings.block_quic_for_website_rules = true;
    cfg.settings.boot_time_kill_switch = false;
    cfg.settings.vpn_dns_fallback = "1.1.1.1";
    return cfg;
}

ZenithConfig ConfigStore::load() {
    std::lock_guard<std::mutex> lock(mu_);
    std::wstring wpath = util::utf8_to_wide(config_path_);
    std::error_code ec;
    if (!std::filesystem::exists(wpath, ec)) {
        ZenithConfig def = default_config();
        std::string err;
        // Persist initial file
        std::ofstream ofs(wpath, std::ios::binary | std::ios::trunc);
        if (ofs) {
            nlohmann::json j = def;
            ofs << j.dump(2);
        }
        return def;
    }

    std::ifstream ifs(wpath, std::ios::binary);
    if (!ifs) return default_config();

    try {
        nlohmann::json j = nlohmann::json::parse(ifs);
        return j.get<ZenithConfig>();
    } catch (...) {
        // Keep the unreadable file: the next save() would otherwise overwrite the user's rules
        // with defaults and they would be lost for good.
        ifs.close();
        std::wstring backup = wpath + L".corrupt-" + std::to_wstring(GetTickCount64());
        MoveFileExW(wpath.c_str(), backup.c_str(), MOVEFILE_REPLACE_EXISTING);
        return default_config();
    }
}

bool ConfigStore::save(const ZenithConfig& cfg, std::string& out_error) {
    std::lock_guard<std::mutex> lock(mu_);
    std::wstring wpath = util::utf8_to_wide(config_path_);
    std::wstring wtmp = wpath + L".tmp";

    try {
        nlohmann::json j = cfg;
        std::string dumped = j.dump(2);
        {
            std::ofstream ofs(wtmp, std::ios::binary | std::ios::trunc);
            if (!ofs) {
                out_error = "Unable to open temp config file for writing: " + config_path_;
                return false;
            }
            ofs.write(dumped.data(), static_cast<std::streamsize>(dumped.size()));
            ofs.flush();
            if (!ofs) {
                out_error = "Failed flushing config file";
                return false;
            }
        }
        if (!MoveFileExW(wtmp.c_str(), wpath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            out_error = "MoveFileExW failed (" + std::to_string(GetLastError()) + ")";
            return false;
        }
        return true;
    } catch (const std::exception& ex) {
        out_error = ex.what();
        return false;
    }
}

} // namespace zenith
