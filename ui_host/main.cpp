#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <dwmapi.h>
#include <objbase.h>
#include <shellapi.h>

#include <memory>
#include <string>
#include <thread>

#include "icon_extractor.hpp"
#include "pipe_client.hpp"
#include "webview_bridge.hpp"

namespace {

constexpr wchar_t kWindowClass[] = L"ZenithVpnFirewallMainWnd";
constexpr wchar_t kWindowTitle[] = L"Zenith VPN Firewall";
constexpr UINT WM_TRAY_ICON = WM_APP + 100;
constexpr UINT ID_TRAY_SHOW = 2001;
constexpr UINT ID_TRAY_EXIT = 2002;

struct AppShellState {
    zenith::ui::PipeClient pipe;
    zenith::ui::IconExtractor icons;
    std::unique_ptr<zenith::ui::WebViewBridge> bridge;
    NOTIFYICONDATAW nid{};
    bool tray_added = false;
    bool exit_requested = false;
};

void add_tray_icon(HWND hwnd, AppShellState* state) {
    state->nid.cbSize = sizeof(NOTIFYICONDATAW);
    state->nid.hWnd = hwnd;
    state->nid.uID = 101;
    state->nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    state->nid.uCallbackMessage = WM_TRAY_ICON;
    state->nid.hIcon = LoadIconW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(101));
    wcscpy_s(state->nid.szTip, L"Zenith VPN Firewall");
    state->tray_added = Shell_NotifyIconW(NIM_ADD, &state->nid) == TRUE;
}

void remove_tray_icon(AppShellState* state) {
    if (state->tray_added) {
        Shell_NotifyIconW(NIM_DELETE, &state->nid);
        state->tray_added = false;
    }
}

void show_tray_menu(HWND hwnd) {
    POINT pt{};
    GetCursorPos(&pt);
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, ID_TRAY_SHOW, L"Open Zenith VPN Firewall");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, L"Exit Zenith");
    SetForegroundWindow(hwnd);
    TrackPopupMenu(menu, TPM_BOTTOMALIGN | TPM_LEFTALIGN, pt.x, pt.y, 0, hwnd, nullptr);
    DestroyMenu(menu);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* state = reinterpret_cast<AppShellState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    switch (msg) {
        case WM_CREATE: {
            auto* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            state = reinterpret_cast<AppShellState*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));

            BOOL dark = TRUE;
            DwmSetWindowAttribute(hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));
            add_tray_icon(hwnd, state);
            return 0;
        }
        case WM_SIZE: {
            if (state && state->bridge) {
                RECT rc{};
                GetClientRect(hwnd, &rc);
                state->bridge->resize(rc);
            }
            return 0;
        }
        case zenith::ui::WM_APP_DELIVER_JS: {
            if (state && state->bridge) {
                state->bridge->flush_js_queue();
            }
            return 0;
        }
        case WM_TRAY_ICON: {
            if (lParam == WM_LBUTTONDBLCLK || lParam == WM_LBUTTONUP) {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            } else if (lParam == WM_RBUTTONUP || lParam == WM_CONTEXTMENU) {
                show_tray_menu(hwnd);
            }
            return 0;
        }
        case WM_COMMAND: {
            UINT id = LOWORD(wParam);
            if (id == ID_TRAY_SHOW) {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            } else if (id == ID_TRAY_EXIT && state) {
                state->exit_requested = true;
                DestroyWindow(hwnd);
            }
            return 0;
        }
        case WM_CLOSE: {
            if (state && !state->exit_requested) {
                // Check if user wanted full exit vs tray; allow direct close to cleanly exit portable engine
                // while providing "Minimize to Tray" inside UI header.
                DestroyWindow(hwnd);
                return 0;
            }
            DestroyWindow(hwnd);
            return 0;
        }
        case WM_DESTROY: {
            if (state) {
                remove_tray_icon(state);
                if (state->bridge) {
                    state->bridge->shutdown();
                }
            }
            PostQuitMessage(0);
            return 0;
        }
        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR lpCmdLine, int nCmdShow) {
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    HANDLE mutex = CreateMutexW(nullptr, FALSE, L"Local\\ZenithVpnFirewallStudioMutex");
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(kWindowClass, kWindowTitle);
        if (existing) {
            ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
        }
        CloseHandle(mutex);
        CoUninitialize();
        return 0;
    }

    std::wstring cmd(lpCmdLine ? lpCmdLine : L"");
    std::wstring dev_url;
    bool no_auto_elevate = (cmd.find(L"--no-auto-elevate") != std::wstring::npos);

    auto dev_pos = cmd.find(L"--dev-url=");
    if (dev_pos != std::wstring::npos) {
        size_t start = dev_pos + 10;
        size_t end = cmd.find(L' ', start);
        dev_url = cmd.substr(start, end == std::wstring::npos ? std::wstring::npos : end - start);
        // Development pages receive native privileges. Accept only a loopback Vite origin.
        const auto port = dev_url.find_last_of(L':');
        if (dev_url.ends_with(L"/")) dev_url.pop_back();
        if ((!dev_url.starts_with(L"http://localhost:") && !dev_url.starts_with(L"http://127.0.0.1:")) ||
            port != dev_url.find(L':', 5) || port + 1 >= dev_url.size() ||
            dev_url.find_first_not_of(L"0123456789", port + 1) != std::wstring::npos) {
            dev_url.clear();
        } else {
            dev_url += L"/";
        }
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hIcon = LoadIconW(hInstance, MAKEINTRESOURCEW(101));
    wc.hIconSm = wc.hIcon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(RGB(11, 15, 25));
    wc.lpszClassName = kWindowClass;
    RegisterClassExW(&wc);

    AppShellState state;

    int width = 1280;
    int height = 820;
    int screen_w = GetSystemMetrics(SM_CXSCREEN);
    int screen_h = GetSystemMetrics(SM_CYSCREEN);
    int x = (screen_w - width) / 2;
    int y = (screen_h - height) / 2;

    HWND hwnd = CreateWindowExW(
        0,
        kWindowClass,
        kWindowTitle,
        WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        x, y, width, height,
        nullptr, nullptr, hInstance, &state);
    if (!hwnd) {
        if (mutex) CloseHandle(mutex);
        CoUninitialize();
        return 1;
    }

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    state.bridge = std::make_unique<zenith::ui::WebViewBridge>(hwnd, state.pipe, state.icons);
    state.bridge->initialize(dev_url);

    // Connect or auto-launch elevated engine in background
    std::thread startup;
    if (!no_auto_elevate) {
        startup = std::thread([&state]() {
            if (!state.pipe.is_engine_reachable()) {
                std::string err;
                state.pipe.launch_elevated_engine(err);
            }
        });
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    if (startup.joinable()) startup.join();
    // If running portable engine spawned by us, request clean shutdown on UI close
    // (Installed Windows Service ignores shutdown or stays active as background firewall)
    auto st = state.pipe.call("get_snapshot");
    if (st.ok && st.result.contains("status") && st.result["status"].value("portable_mode", true)) {
        state.pipe.call("shutdown_engine");
    }
    state.pipe.disconnect();

    if (mutex) CloseHandle(mutex);
    CoUninitialize();
    return static_cast<int>(msg.wParam);
}
