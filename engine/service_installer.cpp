#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "service_installer.hpp"
#include "ipc_protocol.hpp"

#include <chrono>
#include <thread>

namespace zenith {

ServiceStateInfo ServiceInstaller::query_state() {
    ServiceStateInfo info;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return info;

    SC_HANDLE svc = OpenServiceW(scm, ipc::kServiceName, SERVICE_QUERY_STATUS);
    if (svc) {
        info.installed = true;
        SERVICE_STATUS_PROCESS ssp{};
        DWORD bytes = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &bytes)) {
            info.running = (ssp.dwCurrentState == SERVICE_RUNNING);
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return info;
}

bool ServiceInstaller::install_and_start(const std::wstring& exe_path, std::string& out_error) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm) {
        out_error = "OpenSCManagerW failed (" + std::to_string(GetLastError()) + "). Administrator privileges required.";
        return false;
    }

    std::wstring cmd = L"\"" + exe_path + L"\" --service";
    SC_HANDLE svc = OpenServiceW(scm, ipc::kServiceName, SERVICE_ALL_ACCESS);
    if (!svc) {
        svc = CreateServiceW(
            scm,
            ipc::kServiceName,
            ipc::kServiceDisplayName,
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            cmd.c_str(),
            nullptr,
            nullptr,
            L"BFE\0Tcpip\0\0", // Wait for Base Filtering Engine & TCP/IP stack!
            nullptr,           // LocalSystem
            nullptr);
        if (!svc) {
            out_error = "CreateServiceW failed (" + std::to_string(GetLastError()) + ")";
            CloseServiceHandle(scm);
            return false;
        }
    } else {
        ChangeServiceConfigW(
            svc,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            cmd.c_str(),
            nullptr, nullptr, L"BFE\0Tcpip\0\0", nullptr, nullptr, ipc::kServiceDisplayName);
    }

    SERVICE_DESCRIPTIONW desc{};
    desc.lpDescription = const_cast<wchar_t*>(
        L"Provides kernel WFP kill-switch and per-app/per-website VPN routing for Zenith VPN.");
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);

    // Auto-restart if terminated unexpectedly
    SC_ACTION actions[3]{
        {SC_ACTION_RESTART, 1000},
        {SC_ACTION_RESTART, 2000},
        {SC_ACTION_RESTART, 5000}
    };
    SERVICE_FAILURE_ACTIONSW sfa{};
    sfa.dwResetPeriod = 60;
    sfa.cActions = 3;
    sfa.lpsaActions = actions;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &sfa);

    if (!StartServiceW(svc, 0, nullptr)) {
        DWORD err = GetLastError();
        if (err != ERROR_SERVICE_ALREADY_RUNNING) {
            out_error = "StartServiceW failed (" + std::to_string(err) + ")";
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return false;
        }
    }

    // Wait briefly until SERVICE_RUNNING
    for (int i = 0; i < 30; ++i) {
        SERVICE_STATUS_PROCESS ssp{};
        DWORD bytes = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &bytes)) {
            if (ssp.dwCurrentState == SERVICE_RUNNING) break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return true;
}

bool ServiceInstaller::stop_and_uninstall(std::string& out_error) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        out_error = "OpenSCManagerW failed (" + std::to_string(GetLastError()) + ")";
        return false;
    }

    SC_HANDLE svc = OpenServiceW(scm, ipc::kServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!svc) {
        DWORD err = GetLastError();
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) return true;
        out_error = "OpenServiceW failed (" + std::to_string(err) + ")";
        return false;
    }

    // Mark for deletion BEFORE stopping. When this runs inside the service itself (Uninstall from
    // the app's Settings), the process ends as soon as the service stops, so a DeleteService
    // after the stop never ran and the service stayed installed.
    BOOL ok = DeleteService(svc);
    DWORD err = GetLastError();

    SERVICE_STATUS status{};
    ControlService(svc, SERVICE_CONTROL_STOP, &status);
    for (int i = 0; i < 40; ++i) {
        SERVICE_STATUS_PROCESS ssp{};
        DWORD bytes = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &bytes)) {
            if (ssp.dwCurrentState == SERVICE_STOPPED) break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(150));
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!ok && err != ERROR_SERVICE_MARKED_FOR_DELETE) {
        out_error = "DeleteService failed (" + std::to_string(err) + ")";
        return false;
    }
    return true;
}

} // namespace zenith
