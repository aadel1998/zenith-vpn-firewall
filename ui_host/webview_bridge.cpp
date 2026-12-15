#include "webview_bridge.hpp"

#include <commdlg.h>
#include <shlobj.h>
#include <shobjidl.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <chrono>

#include "win_helpers.hpp"

namespace zenith::ui {

namespace {

template <typename Iface, typename... Args>
class ComHandler final : public Iface {
public:
    using Fn = std::function<HRESULT(Args...)>;
    explicit ComHandler(Fn fn) : fn_(std::move(fn)) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == __uuidof(Iface)) {
            *ppv = static_cast<Iface*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return ++ref_;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG r = --ref_;
        if (r == 0) delete this;
        return r;
    }

    HRESULT STDMETHODCALLTYPE Invoke(Args... args) override {
        return fn_(args...);
    }

private:
    std::atomic<ULONG> ref_{1};
    Fn fn_;
};

std::wstring choose_webview_user_data_dir() {
    std::filesystem::path exe_dir = util::utf8_to_wide(util::get_executable_dir());
    std::filesystem::path portable_wv = exe_dir / L"data" / L"webview2";
    std::error_code ec;
    std::filesystem::create_directories(portable_wv, ec);
    if (!ec) {
        // Test writability
        std::filesystem::path probe = portable_wv / L".write_probe";
        std::ofstream ofs(probe);
        if (ofs) {
            ofs.close();
            std::filesystem::remove(probe, ec);
            return portable_wv.wstring();
        }
    }
    return util::utf8_to_wide(util::expand_portable_path("%LOCALAPPDATA%\\ZenithStudio\\WebView2"));
}

std::string open_exe_file_dialog(HWND owner) {
    wchar_t file_buf[MAX_PATH * 2]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = L"Executables (*.exe)\0*.exe\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = MAX_PATH * 2;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    ofn.lpstrTitle = L"Select Application Executable";
    if (GetOpenFileNameW(&ofn)) {
        return util::wide_to_utf8(file_buf);
    }
    return {};
}

std::string pick_folder_dialog(HWND owner) {
    std::string chosen;
    IFileDialog* pfd = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&pfd))) && pfd) {
        DWORD opts = 0;
        pfd->GetOptions(&opts);
        pfd->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
        pfd->SetTitle(L"Select Application Folder");
        if (SUCCEEDED(pfd->Show(owner))) {
            IShellItem* psi = nullptr;
            if (SUCCEEDED(pfd->GetResult(&psi)) && psi) {
                PWSTR path = nullptr;
                if (SUCCEEDED(psi->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
                    chosen = util::wide_to_utf8(path);
                    CoTaskMemFree(path);
                }
                psi->Release();
            }
        }
        pfd->Release();
    }
    return chosen;
}

bool save_json_dialog(HWND owner, const std::string& content, std::string& out_path) {
    wchar_t file_buf[MAX_PATH * 2] = L"zenith-vpn-profile.json";
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = L"Zenith Profile (*.json)\0*.json\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = MAX_PATH * 2;
    ofn.lpstrDefExt = L"json";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;
    ofn.lpstrTitle = L"Export Portable Zenith Profile";
    if (!GetSaveFileNameW(&ofn)) return false;
    std::ofstream ofs(file_buf, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs << content;
    out_path = util::wide_to_utf8(file_buf);
    return true;
}

bool open_json_dialog(HWND owner, std::string& out_content, std::string& out_path) {
    wchar_t file_buf[MAX_PATH * 2]{};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = owner;
    ofn.lpstrFilter = L"Zenith Profile (*.json)\0*.json\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = MAX_PATH * 2;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    ofn.lpstrTitle = L"Import Portable Zenith Profile";
    if (!GetOpenFileNameW(&ofn)) return false;
    std::ifstream ifs(file_buf, std::ios::binary);
    if (!ifs) return false;
    out_content.assign((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    out_path = util::wide_to_utf8(file_buf);
    return true;
}

} // namespace

WebViewBridge::WebViewBridge(HWND hwnd, PipeClient& pipe, IconExtractor& icons)
    : hwnd_(hwnd), pipe_(pipe), icons_(icons) {}

WebViewBridge::~WebViewBridge() {
    shutdown();
}

void WebViewBridge::shutdown() {
    closing_.store(true);
    ready_.store(false);
    // Join before releasing the objects captured by outstanding host requests.
    workers_.clear();
    if (webview_) {
        webview_->Release();
        webview_ = nullptr;
    }
    if (controller_) {
        controller_->Close();
        controller_->Release();
        controller_ = nullptr;
    }
}

bool WebViewBridge::initialize(const std::wstring& dev_url) {
    dev_url_ = dev_url;
    std::wstring user_data = choose_webview_user_data_dir();

    auto* env_handler = new ComHandler<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler,
                                       HRESULT, ICoreWebView2Environment*>(
        [this](HRESULT result, ICoreWebView2Environment* env) -> HRESULT {
            if (FAILED(result) || !env || closing_.load()) return result;

            auto* ctrl_handler = new ComHandler<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler,
                                                HRESULT, ICoreWebView2Controller*>(
                [this](HRESULT ctrl_res, ICoreWebView2Controller* controller) -> HRESULT {
                    if (FAILED(ctrl_res) || !controller || closing_.load()) return ctrl_res;

                    controller_ = controller;
                    controller_->AddRef();

                    if (FAILED(controller_->get_CoreWebView2(&webview_)) || !webview_) {
                        return E_FAIL;
                    }

                    ICoreWebView2Settings* settings = nullptr;
                    if (SUCCEEDED(webview_->get_Settings(&settings)) && settings) {
                        settings->put_AreDefaultContextMenusEnabled(FALSE);
                        settings->put_IsStatusBarEnabled(FALSE);
                        settings->put_AreDevToolsEnabled(TRUE);
                        settings->Release();
                    }

                    // Set dark background color immediately to avoid white flash
                    ICoreWebView2Controller2* ctrl2 = nullptr;
                    if (SUCCEEDED(controller_->QueryInterface(IID_PPV_ARGS(&ctrl2))) && ctrl2) {
                        COREWEBVIEW2_COLOR bg{255, 11, 15, 25};
                        ctrl2->put_DefaultBackgroundColor(bg);
                        ctrl2->Release();
                    }

                    RECT bounds{};
                    GetClientRect(hwnd_, &bounds);
                    controller_->put_Bounds(bounds);
                    controller_->put_IsVisible(TRUE);

                    EventRegistrationToken msg_token{};
                    auto* msg_handler = new ComHandler<ICoreWebView2WebMessageReceivedEventHandler,
                                                       ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs*>(
                        [this](ICoreWebView2* /*sender*/, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
                            LPWSTR json_raw = nullptr;
                            LPWSTR source = nullptr;
                            if (FAILED(args->get_Source(&source)) || !source) return S_OK;
                            const std::wstring page(source);
                            CoTaskMemFree(source);
                            const auto expected = dev_url_.empty() ? L"https://zenith.local/index.html" : dev_url_;
                            if (page != expected) return S_OK;
                            if (SUCCEEDED(args->get_WebMessageAsJson(&json_raw)) && json_raw) {
                                on_web_message(json_raw);
                                CoTaskMemFree(json_raw);
                            }
                            return S_OK;
                        });
                    webview_->add_WebMessageReceived(msg_handler, &msg_token);
                    msg_handler->Release();

                    if (dev_url_.empty()) {
                        std::filesystem::path ui_dir =
                            std::filesystem::path(util::utf8_to_wide(util::get_executable_dir())) / L"ui";
                        ICoreWebView2_3* wv3 = nullptr;
                        if (SUCCEEDED(webview_->QueryInterface(IID_PPV_ARGS(&wv3))) && wv3) {
                            wv3->SetVirtualHostNameToFolderMapping(
                                L"zenith.local",
                                ui_dir.wstring().c_str(),
                                COREWEBVIEW2_HOST_RESOURCE_ACCESS_KIND_ALLOW);
                            wv3->Release();
                        }
                        ready_.store(true);
                        webview_->Navigate(L"https://zenith.local/index.html");
                    } else {
                        ready_.store(true);
                        webview_->Navigate(dev_url_.c_str());
                    }

                    return S_OK;
                });

            env->CreateCoreWebView2Controller(hwnd_, ctrl_handler);
            ctrl_handler->Release();
            return S_OK;
        });

    HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(nullptr, user_data.c_str(), nullptr, env_handler);
    env_handler->Release();
    return SUCCEEDED(hr);
}

void WebViewBridge::resize(RECT bounds) {
    if (controller_) {
        controller_->put_Bounds(bounds);
    }
}

void WebViewBridge::post_json_to_ui(const std::string& json_text) {
    if (closing_.load()) return;
    {
        std::lock_guard<std::mutex> lock(queue_mu_);
        pending_js_msgs_.push_back(json_text);
    }
    PostMessageW(hwnd_, WM_APP_DELIVER_JS, 0, 0);
}

void WebViewBridge::flush_js_queue() {
    if (!webview_ || closing_.load()) return;
    std::deque<std::string> batch;
    {
        std::lock_guard<std::mutex> lock(queue_mu_);
        batch.swap(pending_js_msgs_);
    }
    for (const auto& msg : batch) {
        std::wstring w = util::utf8_to_wide(msg);
        webview_->PostWebMessageAsJson(w.c_str());
    }
}

std::string WebViewBridge::handle_host_command(const std::string& method, const nlohmann::json& params) {
    nlohmann::json res;
    res["ok"] = true;

    if (method == "launch_engine") {
        std::string err;
        bool ok = pipe_.launch_elevated_engine(err);
        res["ok"] = ok;
        res["error"] = err;
    } else if (method == "get_app_icon") {
        std::string exe = params.value("exe_path", "");
        res["result"] = nlohmann::json{{"data_uri", icons_.get_icon_data_uri(exe)}};
    } else if (method == "pick_exe_file") {
        // Must run modal file dialog on UI thread? Actually Win32 common dialog runs cleanly from UI thread;
        // dispatch synchronously or via SendMessage if needed. Calling directly with hwnd_ works from STA thread.
        std::string path = open_exe_file_dialog(hwnd_);
        res["result"] = nlohmann::json{
            {"path", path},
            {"portable_pattern", util::normalize_portable_path(path)},
            {"process_name", util::basename_lower(path)}
        };
    } else if (method == "pick_folder") {
        std::string folder = pick_folder_dialog(hwnd_);
        res["result"] = nlohmann::json{
            {"path", folder},
            {"portable_pattern", folder.empty() ? "" : (util::normalize_portable_path(folder) + "\\*")}
        };
    } else if (method == "save_json_file") {
        std::string content = params.value("content", "");
        std::string out_path;
        bool ok = save_json_dialog(hwnd_, content, out_path);
        res["ok"] = ok;
        res["result"] = nlohmann::json{{"path", out_path}};
    } else if (method == "open_json_file") {
        std::string content, out_path;
        bool ok = open_json_dialog(hwnd_, content, out_path);
        res["ok"] = ok;
        res["result"] = nlohmann::json{{"path", out_path}, {"content", content}};
    } else if (method == "hide_to_tray") {
        ShowWindow(hwnd_, SW_HIDE);
        res["result"] = nlohmann::json::object();
    } else {
        res["ok"] = false;
        res["error"] = "Unknown host command: " + method;
    }
    return res.dump();
}

void WebViewBridge::on_web_message(const std::wstring& json_msg) try {
    std::string utf8 = util::wide_to_utf8(json_msg);
    nlohmann::json req;
    try {
        req = nlohmann::json::parse(utf8);
        // WebView2 wraps string messages; handle object directly
        if (req.is_string()) {
            req = nlohmann::json::parse(req.get<std::string>());
        }
    } catch (...) {
        return;
    }

    if (!req.is_object() || !req.contains("id") || !req.at("id").is_string() ||
        !req.contains("method") || !req.at("method").is_string() ||
        (req.contains("type") && !req.at("type").is_string()) ||
        (req.contains("params") && !req.at("params").is_object())) return;
    const std::string msg_id = req.value("id", "");
    const std::string kind = req.value("type", "rpc");
    const std::string method = req.value("method", "");
    const nlohmann::json params = req.value("params", nlohmann::json::object());

    // Dialog-showing host commands must run on the UI STA thread directly!
    if (kind == "host" && (method == "pick_exe_file" || method == "pick_folder" ||
                           method == "save_json_file" || method == "open_json_file" ||
                           method == "hide_to_tray")) {
        nlohmann::json reply = nlohmann::json::parse(handle_host_command(method, params));
        reply["id"] = msg_id;
        post_json_to_ui(reply.dump());
        return;
    }

    // Offload IPC / Diagnostics / Icon extraction / Elevation wait to worker thread so UI stays 60fps
    if (closing_.load()) return;
    std::erase_if(workers_, [](auto& job) {
        return job.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
    });
    workers_.push_back(std::async(std::launch::async, [this, msg_id, kind, method, params]() {
        try {
        nlohmann::json reply;
        reply["id"] = msg_id;
        if (kind == "host") {
            auto r = nlohmann::json::parse(handle_host_command(method, params));
            reply["ok"] = r.value("ok", false);
            reply["result"] = r.value("result", nlohmann::json::object());
            reply["error"] = r.value("error", "");
        } else {
            auto rpc_resp = pipe_.call(method, params);
            reply["ok"] = rpc_resp.ok;
            reply["result"] = rpc_resp.result;
            reply["error"] = rpc_resp.error;
        }
        post_json_to_ui(reply.dump());
        } catch (const std::exception&) {
            post_json_to_ui(nlohmann::json{{"id", msg_id}, {"ok", false}, {"error", "Request failed"}}.dump());
        }
    }));
} catch (const std::exception&) {
    OutputDebugStringW(L"Zenith: rejected invalid WebView request");
}

} // namespace zenith::ui
