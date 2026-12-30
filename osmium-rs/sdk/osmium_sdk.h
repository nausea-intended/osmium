/*
 * osmium_sdk.h — Single-File Embedder SDK for the Osmium Browser Engine (ABI v15)
 * Zero-Chromium, zero-DRM, multi-tab headless browser engine.
 *
 * STB-STYLE SINGLE-HEADER USAGE:
 *   In one C or C++ source file:
 *     #define OSMIUM_SDK_IMPLEMENTATION
 *     #include "osmium_sdk.h"
 *
 *   In all other translation units:
 *     #include "osmium_sdk.h"
 *
 * QUICK START:
 *   1. Build the shared/static Rust engine library:
 *        cd osmium-rs && cargo build -p osmium-embed --release
 *   2. Link your app against libosmium_embed:
 *        cc main.c -I. -Losmium-rs/target/release -losmium_embed -lpthread -ldl -lm -o mybrowser
 */

#ifndef OSMIUM_SDK_H
#define OSMIUM_SDK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define OSMIUM_SDK_ABI_VERSION 15u

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque handle owning a headless, multi-tab Osmium browser engine instance. */
typedef struct OsmiumBrowserHandle OsmiumBrowserHandle;

/** Universal OS driver vtable (implement in C/C++/Zig/Assembly to run Osmium on any OS). */
typedef struct OsmiumHostVTable {
    uint32_t abi_version;
    void* ctx;
    const char* os_name;
    uint64_t (*monotonic_us)(void* ctx);
    uint64_t (*unix_time_sec)(void* ctx);
    void (*present_argb)(void* ctx, const uint32_t* argb, uint32_t width, uint32_t height);
    void (*push_audio_pcm)(void* ctx, const float* samples, size_t count, uint32_t sample_rate, uint16_t channels);
    int32_t (*http_get)(void* ctx, const char* url, uint8_t* out_body, size_t out_cap, size_t* out_len);
    void (*log)(void* ctx, uint8_t level, const char* message);
} OsmiumHostVTable;

/* =========================================================================
 * Core C ABI (exported by libosmium_embed)
 * ========================================================================= */

/** Create a new embedded browser instance. product_name and custom_scheme are nullable. */
OsmiumBrowserHandle* osmium_browser_new(
    const char* product_name,
    const char* custom_scheme,
    uint32_t width,
    uint32_t height,
    bool incognito
);

/** Create a browser bound to a custom OS driver (works on bare-metal or scratch OS kernels). */
OsmiumBrowserHandle* osmium_browser_new_with_host(
    const char* product_name,
    const char* custom_scheme,
    uint32_t width,
    uint32_t height,
    bool incognito,
    const OsmiumHostVTable* host
);

/** Blit the tab's rendered pixels straight into host->present_argb. */
bool osmium_tab_present(OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Return static NUL-terminated Osmium engine version string (e.g. "3.5.0"). Do NOT pass to osmium_string_free(). */
const char* osmium_engine_version(void);

/** Return the numeric C ABI version exported by libosmium_embed. */
uint32_t osmium_abi_version(void);

/** Switch the browser theme between light (false, default) and dark (true), rerendering open tabs. */
bool osmium_browser_set_dark_mode(OsmiumBrowserHandle* handle, bool dark);

/** Query whether the browser is currently using dark mode (false = light default). */
bool osmium_browser_is_dark_mode(const OsmiumBrowserHandle* handle);

/** Query whether the tab can navigate backward in history. */
bool osmium_tab_can_go_back(const OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Query whether the tab can navigate forward in history. */
bool osmium_tab_can_go_forward(const OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Return the number of tracker/ad requests blocked by Shark on the specified tab. */
uint64_t osmium_tab_blocked_count(const OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Return the vertical scroll offset (in CSS pixels) of the specified tab. */
int32_t osmium_tab_scroll_y(const OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Return the duration (in microseconds) of the last completed render pass on the specified tab. */
uint64_t osmium_tab_last_render_us(const OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Return the viewport width (in CSS pixels) of the specified tab. */
uint32_t osmium_tab_width(const OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Return the viewport height (in CSS pixels) of the specified tab. */
uint32_t osmium_tab_height(const OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Return the count of active audio/video media planes attached to the specified tab. */
size_t osmium_tab_media_planes(const OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Return whether the specified tab is currently blocked by a Shark security interstitial. */
bool osmium_tab_is_security_blocked(const OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Query whether this browser instance is running in incognito/ephemeral mode. */
bool osmium_browser_is_incognito(const OsmiumBrowserHandle* handle);

/** Query whether this browser instance enforces HTTPS-Only navigation upgrades. */
bool osmium_browser_is_https_only(const OsmiumBrowserHandle* handle);

/** Return heap-allocated UTF-8 name of the active Osmo host OS driver. Caller must call osmium_string_free(). */
char* osmium_browser_os_name(const OsmiumBrowserHandle* handle);

/** Destroy an OsmiumBrowserHandle allocated by osmium_browser_new. */
void osmium_browser_free(OsmiumBrowserHandle* handle);

/** Return the number of currently open tabs (0 if handle is NULL). */
size_t osmium_browser_tab_count(const OsmiumBrowserHandle* handle);

/** Create a new isolated tab. Returns non-zero TabId on success, 0 on error. */
uint64_t osmium_tab_create(OsmiumBrowserHandle* handle);

/** Close a tab and release its DOM, stylesheet, and framebuffer memory. */
bool osmium_tab_close(OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Navigate a tab to an HTTP(S), about:, or custom-scheme URL. */
bool osmium_tab_navigate(OsmiumBrowserHandle* handle, uint64_t tab_id, const char* url);

/** Load raw UTF-8 HTML directly into a tab for custom browser UI or offline pages. */
bool osmium_tab_load_html(
    OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    const char* url,
    const char* html
);

/** Navigate backward, forward, or reload in tab history. */
bool osmium_tab_back(OsmiumBrowserHandle* handle, uint64_t tab_id);
bool osmium_tab_forward(OsmiumBrowserHandle* handle, uint64_t tab_id);
bool osmium_tab_reload(OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Resize a tab viewport (>= 64px) and re-layout its DOM. */
bool osmium_tab_resize(
    OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    uint32_t width,
    uint32_t height
);

/** Scroll a tab vertically. Returns the clamped scroll offset in pixels. */
int32_t osmium_tab_scroll(OsmiumBrowserHandle* handle, uint64_t tab_id, int32_t scroll_y);

/** Dispatch a pointer click at viewport (x, y); returns true if a link was hit and navigated. */
bool osmium_tab_click(OsmiumBrowserHandle* handle, uint64_t tab_id, int32_t x, int32_t y);

/**
 * Copy tightly-packed RGBA8 framebuffer bytes into out_buf (width * height * 4 bytes).
 * Pass out_buf = NULL to query the required byte length.
 */
size_t osmium_tab_frame_rgba(
    OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    uint8_t* out_buf,
    size_t out_capacity
);

/** Return heap-allocated UTF-8 title string. Caller must call osmium_string_free(). */
char* osmium_tab_title(const OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Return heap-allocated UTF-8 URL string. Caller must call osmium_string_free(). */
char* osmium_tab_url(const OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Count case-insensitive occurrences of query across visible tab text. */
size_t osmium_tab_find_count(
    const OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    const char* query
);

/** Free a UTF-8 string returned by osmium_tab_title or osmium_tab_url. */
void osmium_string_free(char* s);

/* =========================================================================
 * Single-File SDK Ergonomic Helpers (define OSMIUM_SDK_IMPLEMENTATION once)
 * ========================================================================= */

typedef struct OsmiumConfig {
    const char* product_name;
    const char* custom_scheme;
    uint32_t width;
    uint32_t height;
    bool incognito;
} OsmiumConfig;

OsmiumConfig osmium_sdk_default_config(const char* product_name, const char* custom_scheme);
OsmiumBrowserHandle* osmium_sdk_open(const OsmiumConfig* config);
size_t osmium_sdk_copy_title(
    const OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    char* out_buf,
    size_t out_cap
);
size_t osmium_sdk_copy_url(
    const OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    char* out_buf,
    size_t out_cap
);
uint8_t* osmium_sdk_alloc_frame(
    OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    size_t* out_byte_len
);
bool osmium_sdk_save_ppm(
    OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    uint32_t width,
    uint32_t height,
    const char* file_path
);

#ifdef __cplusplus
}
#endif

/* =========================================================================
 * Optional C++17 Header-Only RAII Wrapper
 * ========================================================================= */
#ifdef __cplusplus
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace osmium {

class Browser {
public:
    Browser(
        const char* product_name = "MyBrowser",
        const char* custom_scheme = "app",
        uint32_t width = 1280,
        uint32_t height = 720,
        bool incognito = false
    ) : handle_(::osmium_browser_new(product_name, custom_scheme, width, height, incognito)) {}

    ~Browser() { reset(); }

    Browser(const Browser&) = delete;
    Browser& operator=(const Browser&) = delete;

    Browser(Browser&& other) noexcept : handle_(other.handle_) { other.handle_ = nullptr; }
    Browser& operator=(Browser&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = other.handle_;
            other.handle_ = nullptr;
        }
        return *this;
    }

    void reset() noexcept {
        if (handle_) {
            ::osmium_browser_free(handle_);
            handle_ = nullptr;
        }
    }

    explicit operator bool() const noexcept { return handle_ != nullptr; }
    OsmiumBrowserHandle* raw() const noexcept { return handle_; }

    std::size_t tab_count() const { return ::osmium_browser_tab_count(handle_); }
    uint64_t create_tab() { return ::osmium_tab_create(handle_); }
    bool close_tab(uint64_t tab_id) { return ::osmium_tab_close(handle_, tab_id); }
    bool navigate(uint64_t tab_id, const std::string& url) {
        return ::osmium_tab_navigate(handle_, tab_id, url.c_str());
    }
    bool load_html(uint64_t tab_id, const std::string& url, const std::string& html) {
        return ::osmium_tab_load_html(handle_, tab_id, url.c_str(), html.c_str());
    }
    bool back(uint64_t tab_id) { return ::osmium_tab_back(handle_, tab_id); }
    bool forward(uint64_t tab_id) { return ::osmium_tab_forward(handle_, tab_id); }
    bool resize(uint64_t tab_id, uint32_t w, uint32_t h) {
        return ::osmium_tab_resize(handle_, tab_id, w, h);
    }
    int32_t scroll(uint64_t tab_id, int32_t y) { return ::osmium_tab_scroll(handle_, tab_id, y); }
    bool click(uint64_t tab_id, int32_t x, int32_t y) { return ::osmium_tab_click(handle_, tab_id, x, y); }
    std::size_t find_count(uint64_t tab_id, const std::string& q) const {
        return ::osmium_tab_find_count(handle_, tab_id, q.c_str());
    }

    std::string title(uint64_t tab_id) const {
        return take_owned(::osmium_tab_title(handle_, tab_id));
    }

    std::string url(uint64_t tab_id) const {
        return take_owned(::osmium_tab_url(handle_, tab_id));
    }

    std::vector<uint8_t> frame_rgba(uint64_t tab_id) {
        const std::size_t needed = ::osmium_tab_frame_rgba(handle_, tab_id, nullptr, 0);
        std::vector<uint8_t> buf(needed);
        if (needed > 0) {
            const std::size_t written = ::osmium_tab_frame_rgba(handle_, tab_id, buf.data(), buf.size());
            buf.resize(written);
        }
        return buf;
    }

private:
    static std::string take_owned(char* s) {
        if (!s) return {};
        std::string out(s);
        ::osmium_string_free(s);
        return out;
    }

    OsmiumBrowserHandle* handle_ = nullptr;
};

} // namespace osmium
#endif /* __cplusplus */

#endif /* OSMIUM_SDK_H */

/* =========================================================================
 * Implementation Section
 * ========================================================================= */
#ifdef OSMIUM_SDK_IMPLEMENTATION
#ifndef OSMIUM_SDK_IMPLEMENTATION_DEFINED
#define OSMIUM_SDK_IMPLEMENTATION_DEFINED

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t osmium_sdk_take_cstr_(char* owned, char* out_buf, size_t out_cap) {
    if (!owned) {
        if (out_buf && out_cap > 0) out_buf[0] = '\0';
        return 0;
    }
    size_t len = strlen(owned);
    if (out_buf && out_cap > 0) {
        size_t copy_len = len < (out_cap - 1) ? len : (out_cap - 1);
        memcpy(out_buf, owned, copy_len);
        out_buf[copy_len] = '\0';
    }
    osmium_string_free(owned);
    return len;
}

OsmiumConfig osmium_sdk_default_config(const char* product_name, const char* custom_scheme) {
    OsmiumConfig cfg;
    cfg.product_name = (product_name && product_name[0]) ? product_name : "OsmiumHost";
    cfg.custom_scheme = (custom_scheme && custom_scheme[0]) ? custom_scheme : "osmium";
    cfg.width = 1280u;
    cfg.height = 720u;
    cfg.incognito = false;
    return cfg;
}

OsmiumBrowserHandle* osmium_sdk_open(const OsmiumConfig* config) {
    OsmiumConfig fallback = osmium_sdk_default_config("OsmiumHost", "osmium");
    const OsmiumConfig* cfg = config ? config : &fallback;
    uint32_t w = cfg->width < 64u ? 64u : cfg->width;
    uint32_t h = cfg->height < 64u ? 64u : cfg->height;
    return osmium_browser_new(cfg->product_name, cfg->custom_scheme, w, h, cfg->incognito);
}

size_t osmium_sdk_copy_title(
    const OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    char* out_buf,
    size_t out_cap
) {
    return osmium_sdk_take_cstr_(osmium_tab_title(handle, tab_id), out_buf, out_cap);
}

size_t osmium_sdk_copy_url(
    const OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    char* out_buf,
    size_t out_cap
) {
    return osmium_sdk_take_cstr_(osmium_tab_url(handle, tab_id), out_buf, out_cap);
}

uint8_t* osmium_sdk_alloc_frame(
    OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    size_t* out_byte_len
) {
    if (out_byte_len) *out_byte_len = 0;
    size_t needed = osmium_tab_frame_rgba(handle, tab_id, NULL, 0);
    if (needed == 0) return NULL;
    uint8_t* buf = (uint8_t*)malloc(needed);
    if (!buf) return NULL;
    size_t written = osmium_tab_frame_rgba(handle, tab_id, buf, needed);
    if (written == 0) {
        free(buf);
        return NULL;
    }
    if (out_byte_len) *out_byte_len = written;
    return buf;
}

bool osmium_sdk_save_ppm(
    OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    uint32_t width,
    uint32_t height,
    const char* file_path
) {
    if (!handle || !file_path || width == 0 || height == 0) return false;
    size_t expected = (size_t)width * (size_t)height * 4u;
    size_t byte_len = 0;
    uint8_t* rgba = osmium_sdk_alloc_frame(handle, tab_id, &byte_len);
    if (!rgba || byte_len < expected) {
        free(rgba);
        return false;
    }
    FILE* fp = fopen(file_path, "wb");
    if (!fp) {
        free(rgba);
        return false;
    }
    fprintf(fp, "P6\n%u %u\n255\n", width, height);
    size_t pixels = (size_t)width * (size_t)height;
    for (size_t i = 0; i < pixels; ++i) {
        uint8_t rgb[3] = { rgba[i * 4u + 0u], rgba[i * 4u + 1u], rgba[i * 4u + 2u] };
        if (fwrite(rgb, 1, 3, fp) != 3) {
            fclose(fp);
            free(rgba);
            return false;
        }
    }
    fclose(fp);
    free(rgba);
    return true;
}

#endif /* OSMIUM_SDK_IMPLEMENTATION_DEFINED */
#endif /* OSMIUM_SDK_IMPLEMENTATION */
