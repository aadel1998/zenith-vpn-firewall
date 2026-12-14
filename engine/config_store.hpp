#pragma once

#include <mutex>
#include <string>

#include "rule_model.hpp"

namespace zenith {

class ConfigStore {
public:
    explicit ConfigStore(bool portable_mode);

    std::string config_file_path() const { return config_path_; }
    bool is_portable() const { return portable_mode_; }

    ZenithConfig load();
    bool save(const ZenithConfig& cfg, std::string& out_error);

    static ZenithConfig default_config();

private:
    bool portable_mode_ = true;
    std::string config_path_;
    mutable std::mutex mu_;
};

} // namespace zenith
