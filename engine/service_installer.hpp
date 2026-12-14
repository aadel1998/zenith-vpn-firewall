#pragma once

#include <string>

namespace zenith {

struct ServiceStateInfo {
    bool installed = false;
    bool running = false;
};

class ServiceInstaller {
public:
    static ServiceStateInfo query_state();
    static bool install_and_start(const std::wstring& exe_path, std::string& out_error);
    static bool stop_and_uninstall(std::string& out_error);
};

} // namespace zenith
