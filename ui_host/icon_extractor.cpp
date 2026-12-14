#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <wincodec.h>
#include <wincrypt.h>

#include "icon_extractor.hpp"
#include "win_helpers.hpp"

#include <vector>

namespace zenith::ui {

namespace {

template <typename T>
struct ComPtr {
    T* ptr = nullptr;
    ~ComPtr() { reset(); }
    void reset(T* p = nullptr) {
        if (ptr) ptr->Release();
        ptr = p;
    }
    T** put() {
        reset();
        return &ptr;
    }
    T* operator->() const { return ptr; }
    explicit operator bool() const { return ptr != nullptr; }
};

std::string hicon_to_png_data_uri(HICON hicon) {
    if (!hicon) return {};

    HRESULT hr_init = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    bool should_uninit = SUCCEEDED(hr_init);

    std::string result;
    {
        ComPtr<IWICImagingFactory> factory;
        if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_PPV_ARGS(factory.put())))) {
            if (should_uninit) CoUninitialize();
            return {};
        }

        ComPtr<IWICBitmap> bitmap;
        if (FAILED(factory->CreateBitmapFromHICON(hicon, bitmap.put()))) {
            if (should_uninit) CoUninitialize();
            return {};
        }

        ComPtr<IStream> mem_stream;
        if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, mem_stream.put()))) {
            if (should_uninit) CoUninitialize();
            return {};
        }

        ComPtr<IWICBitmapEncoder> encoder;
        if (FAILED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, encoder.put()))) {
            if (should_uninit) CoUninitialize();
            return {};
        }

        if (FAILED(encoder->Initialize(mem_stream.ptr, WICBitmapEncoderNoCache))) {
            if (should_uninit) CoUninitialize();
            return {};
        }

        ComPtr<IWICBitmapFrameEncode> frame;
        if (FAILED(encoder->CreateNewFrame(frame.put(), nullptr))) {
            if (should_uninit) CoUninitialize();
            return {};
        }
        if (FAILED(frame->Initialize(nullptr)) ||
            FAILED(frame->WriteSource(bitmap.ptr, nullptr)) ||
            FAILED(frame->Commit()) ||
            FAILED(encoder->Commit())) {
            if (should_uninit) CoUninitialize();
            return {};
        }

        HGLOBAL hg = nullptr;
        if (SUCCEEDED(GetHGlobalFromStream(mem_stream.ptr, &hg)) && hg) {
            SIZE_T png_size = GlobalSize(hg);
            void* png_data = GlobalLock(hg);
            if (png_data && png_size > 0) {
                DWORD b64_len = 0;
                if (CryptBinaryToStringA(static_cast<const BYTE*>(png_data),
                                         static_cast<DWORD>(png_size),
                                         CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                                         nullptr, &b64_len) && b64_len > 0) {
                    std::string b64(b64_len, '\0');
                    if (CryptBinaryToStringA(static_cast<const BYTE*>(png_data),
                                             static_cast<DWORD>(png_size),
                                             CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                                             b64.data(), &b64_len)) {
                        while (!b64.empty() && b64.back() == '\0') b64.pop_back();
                        result = "data:image/png;base64," + b64;
                    }
                }
                GlobalUnlock(hg);
            }
        }
    }

    if (should_uninit) CoUninitialize();
    return result;
}

} // namespace

std::string IconExtractor::get_icon_data_uri(const std::string& exe_path) {
    if (exe_path.empty()) return {};
    std::string key = util::to_lower_ascii(util::expand_portable_path(exe_path));

    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = cache_.find(key);
        if (it != cache_.end()) return it->second;
    }

    std::wstring wpath = util::utf8_to_wide(util::expand_portable_path(exe_path));
    SHFILEINFOW shfi{};
    DWORD_PTR ok = SHGetFileInfoW(wpath.c_str(), FILE_ATTRIBUTE_NORMAL, &shfi, sizeof(shfi),
                                  SHGFI_ICON | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES);
    std::string uri;
    if (ok && shfi.hIcon) {
        uri = hicon_to_png_data_uri(shfi.hIcon);
        DestroyIcon(shfi.hIcon);
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (cache_.size() > 512) cache_.clear();
    cache_[key] = uri;
    return uri;
}

} // namespace zenith::ui
