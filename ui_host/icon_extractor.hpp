#pragma once

#include <mutex>
#include <string>
#include <unordered_map>

namespace zenith::ui {

class IconExtractor {
public:
    // Extracts the associated shell icon for an .exe path as a PNG data URI ("data:image/png;base64,...").
    // Returns empty string on failure. Thread-safe with in-memory LRU/map caching.
    std::string get_icon_data_uri(const std::string& exe_path);

private:
    std::mutex mu_;
    std::unordered_map<std::string, std::string> cache_;
};

} // namespace zenith::ui
