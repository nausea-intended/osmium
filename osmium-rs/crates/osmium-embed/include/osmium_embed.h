#ifndef OSMIUM_EMBED_H
#define OSMIUM_EMBED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque handle owning a headless, multi-tab Osmium browser engine instance. */
typedef struct OsmiumBrowserHandle OsmiumBrowserHandle;

/**
 * Create a new embedded browser instance.
 *
 * @param product_name   Null-terminated UTF-8 name of your browser (nullable).
 * @param custom_scheme  Custom URL scheme without "://" e.g. "nova" (nullable).
 * @param width          Initial tab viewport width in pixels (>= 64).
 * @param height         Initial tab viewport height in pixels (>= 64).
 * @param incognito      When true, cookies never persist.
 */
OsmiumBrowserHandle* osmium_browser_new(
    const char* product_name,
    const char* custom_scheme,
    uint32_t width,
    uint32_t height,
    bool incognito
);

/** Destroy an OsmiumBrowserHandle allocated by osmium_browser_new. */
void osmium_browser_free(OsmiumBrowserHandle* handle);

/** Return the number of currently open tabs. */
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

/** History navigation controls. */
bool osmium_tab_back(OsmiumBrowserHandle* handle, uint64_t tab_id);
bool osmium_tab_forward(OsmiumBrowserHandle* handle, uint64_t tab_id);

/** Resize a tab viewport and re-layout its DOM. */
bool osmium_tab_resize(
    OsmiumBrowserHandle* handle,
    uint64_t tab_id,
    uint32_t width,
    uint32_t height
);

/** Scroll a tab vertically. Returns the clamped scroll offset in pixels. */
int32_t osmium_tab_scroll(OsmiumBrowserHandle* handle, uint64_t tab_id, int32_t scroll_y);

/** Dispatch a click at viewport (x, y); returns true if a link was hit and navigated. */
bool osmium_tab_click(OsmiumBrowserHandle* handle, uint64_t tab_id, int32_t x, int32_t y);

/**
 * Copy RGBA8 framebuffer bytes into out_buf (width * height * 4 bytes).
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

#ifdef __cplusplus
}
#endif

#endif /* OSMIUM_EMBED_H */
