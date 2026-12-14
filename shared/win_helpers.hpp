#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <sstream>
#include <string>
#include <vector>

namespace zenith::util {

inline std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (len <= 0) return {};
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), len);
    return out;
}

inline std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), len, nullptr, nullptr);
    return out;
}

inline std::string to_lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

inline std::wstring to_lower_wide(std::wstring s) {
    if (!s.empty()) {
        CharLowerBuffW(s.data(), static_cast<DWORD>(s.size()));
    }
    return s;
}

inline std::string trim_ascii(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

inline std::string guid_to_string(const GUID& g) {
    char buf[64]{};
    snprintf(buf, sizeof(buf), "{%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
             g.Data1, g.Data2, g.Data3,
             g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3],
             g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
    return to_lower_ascii(buf);
}

inline std::string get_env_utf8(const wchar_t* name) {
    DWORD needed = GetEnvironmentVariableW(name, nullptr, 0);
    if (needed == 0) return {};
    std::wstring buf(needed, L'\0');
    DWORD written = GetEnvironmentVariableW(name, buf.data(), needed);
    if (written == 0) return {};
    buf.resize(written);
    return wide_to_utf8(buf);
}

// Normalizes a concrete local path into a portable pattern using standard Windows env vars
// (e.g. "C:\Users\alice\AppData\Local\Discord\Discord.exe" -> "%LOCALAPPDATA%\Discord\Discord.exe")
inline std::string normalize_portable_path(const std::string& raw_path) {
    if (raw_path.empty()) return {};
    std::string normalized = raw_path;
    std::replace(normalized.begin(), normalized.end(), '/', '\\');
    std::string lower = to_lower_ascii(normalized);

    struct EnvVarMap {
        const wchar_t* wide_name;
        const char* token;
    };
    // Order from most specific to least specific!
    static constexpr EnvVarMap kMappings[] = {
        {L"LOCALAPPDATA", "%LOCALAPPDATA%"},
        {L"APPDATA", "%APPDATA%"},
        {L"ProgramFiles(x86)", "%PROGRAMFILES(X86)%"},
        {L"ProgramW6432", "%PROGRAMFILES%"},
        {L"ProgramFiles", "%PROGRAMFILES%"},
        {L"ProgramData", "%PROGRAMDATA%"},
        {L"USERPROFILE", "%USERPROFILE%"},
        {L"SystemRoot", "%WINDIR%"},
    };

    for (const auto& m : kMappings) {
        std::string val = get_env_utf8(m.wide_name);
        if (val.empty()) continue;
        std::replace(val.begin(), val.end(), '/', '\\');
        std::string val_lower = to_lower_ascii(val);
        if (!val_lower.empty() && lower.rfind(val_lower, 0) == 0) {
            if (lower.size() == val_lower.size() || lower[val_lower.size()] == '\\') {
                return std::string(m.token) + normalized.substr(val.size());
            }
        }
    }
    return normalized;
}

// Expands portable %VAR% tokens back to concrete paths on the current machine.
inline std::string expand_portable_path(const std::string& pattern) {
    if (pattern.empty()) return {};
    std::wstring wpat = utf8_to_wide(pattern);
    DWORD needed = ExpandEnvironmentStringsW(wpat.c_str(), nullptr, 0);
    if (needed == 0) return pattern;
    std::wstring out(needed, L'\0');
    DWORD written = ExpandEnvironmentStringsW(wpat.c_str(), out.data(), needed);
    if (written == 0) return pattern;
    if (!out.empty() && out.back() == L'\0') out.pop_back();
    std::string res = wide_to_utf8(out);
    std::replace(res.begin(), res.end(), '/', '\\');
    return res;
}

inline std::string basename_lower(const std::string& path) {
    if (path.empty()) return {};
    size_t pos = path.find_last_of("\\/");
    std::string base = (pos == std::string::npos) ? path : path.substr(pos + 1);
    return to_lower_ascii(base);
}

inline std::string get_executable_dir() {
    wchar_t buf[MAX_PATH * 2]{};
    DWORD len = GetModuleFileNameW(nullptr, buf, MAX_PATH * 2);
    if (len == 0) return ".";
    std::filesystem::path p(std::wstring(buf, len));
    return wide_to_utf8(p.parent_path().wstring());
}

inline bool is_process_elevated() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev{};
    DWORD size = sizeof(elev);
    bool elevated = false;
    if (GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &size)) {
        elevated = (elev.TokenIsElevated != 0);
    }
    CloseHandle(token);
    return elevated;
}

} // namespace zenith::util
