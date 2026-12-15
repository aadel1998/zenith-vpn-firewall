#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <objbase.h>
#include <unknwn.h>
#include <WebView2.h>

#include <atomic>
#include <deque>
#include <future>
#include <vector>
#include <mutex>
#include <string>

#include "icon_extractor.hpp"
#include "pipe_client.hpp"

namespace zenith::ui {

inline constexpr UINT WM_APP_DELIVER_JS = WM_APP + 42;

class WebViewBridge {
public:
    WebViewBridge(HWND hwnd, PipeClient& pipe, IconExtractor& icons);
    ~WebViewBridge();

    WebViewBridge(const WebViewBridge&) = delete;
    WebViewBridge& operator=(const WebViewBridge&) = delete;

    // Initializes Edge WebView2 inside hwnd and loads either dev_url or local ./ui/ bundle.
    bool initialize(const std::wstring& dev_url);
    void resize(RECT bounds);
    void shutdown();

    // Called on UI thread when WM_APP_DELIVER_JS arrives.
    void flush_js_queue();

    // Enqueues a JSON message to be posted to WebView2 on the UI thread.
    void post_json_to_ui(const std::string& json_text);

    bool is_ready() const { return ready_.load(); }

private:
    void on_web_message(const std::wstring& json_msg);
    std::string handle_host_command(const std::string& method, const nlohmann::json& params);

    HWND hwnd_ = nullptr;
    PipeClient& pipe_;
    IconExtractor& icons_;
    std::wstring dev_url_;

    ICoreWebView2Controller* controller_ = nullptr;
    ICoreWebView2* webview_ = nullptr;
    std::atomic<bool> ready_{false};
    std::atomic<bool> closing_{false};

    std::vector<std::future<void>> workers_;
    std::mutex queue_mu_;
    std::deque<std::string> pending_js_msgs_;
};

} // namespace zenith::ui
