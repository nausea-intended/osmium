//! Stable `extern "C"` ABI for embedding Osmium in C, C++, Python (`ctypes`), Go (`cgo`), Swift, or Zig.
//!
//! Matches `include/osmium_embed.h`. All strings returned by `osmium_tab_title` and
//! `osmium_tab_url` are heap-allocated UTF-8 C strings and must be freed via `osmium_string_free`.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;

use osmo::{OsmiumHostVTable, VTablePlatform};

use crate::{BrowserConfig, NoopDelegate, OsmiumBrowser, TabId};

/// Opaque C handle owning an [`OsmiumBrowser`] instance.
pub struct OsmiumBrowserHandle {
    inner: OsmiumBrowser,
    delegate: NoopDelegate,
}

unsafe fn read_c_str(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    CStr::from_ptr(ptr).to_str().ok().map(str::to_string)
}

fn alloc_c_string(s: &str) -> *mut c_char {
    CString::new(s.replace('\0', ""))
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

/// Create a new embedded browser instance with custom branding, URL scheme, and viewport size.
///
/// # Safety
/// `product_name` and `custom_scheme` may be null (defaults apply) or valid null-terminated UTF-8 strings.
#[no_mangle]
pub unsafe extern "C" fn osmium_browser_new(
    product_name: *const c_char,
    custom_scheme: *const c_char,
    width: u32,
    height: u32,
    incognito: bool,
) -> *mut OsmiumBrowserHandle {
    let name = read_c_str(product_name).unwrap_or_else(|| "CustomBrowser".to_string());
    let scheme = read_c_str(custom_scheme).unwrap_or_else(|| "osmium".to_string());
    let cfg = BrowserConfig::for_browser(name, scheme)
        .with_viewport(width.max(64), height.max(64))
        .with_incognito(incognito);
    Box::into_raw(Box::new(OsmiumBrowserHandle {
        inner: OsmiumBrowser::new(cfg),
        delegate: NoopDelegate,
    }))
}

/// Create an Osmium browser bound to any custom OS kernel via an [`OsmiumHostVTable`] driver.
///
/// # Safety
/// `host` may be null (falls back to default platform) or point to a valid [`OsmiumHostVTable`].
#[no_mangle]
pub unsafe extern "C" fn osmium_browser_new_with_host(
    product_name: *const c_char,
    custom_scheme: *const c_char,
    width: u32,
    height: u32,
    incognito: bool,
    host: *const OsmiumHostVTable,
) -> *mut OsmiumBrowserHandle {
    let name = read_c_str(product_name).unwrap_or_else(|| "CustomOSBrowser".to_string());
    let scheme = read_c_str(custom_scheme).unwrap_or_else(|| "osmium".to_string());
    let cfg = BrowserConfig::for_browser(name, scheme)
        .with_viewport(width.max(64), height.max(64))
        .with_incognito(incognito);
    let browser = if let Some(vt) = host.as_ref() {
        OsmiumBrowser::with_platform(cfg, Box::new(VTablePlatform::from_vtable(*vt)))
    } else {
        OsmiumBrowser::new(cfg)
    };
    Box::into_raw(Box::new(OsmiumBrowserHandle {
        inner: browser,
        delegate: NoopDelegate,
    }))
}

/// Present a tab's rendered pixels directly into the host OS `OsmiumHostVTable::present_argb` callback.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_present(handle: *mut OsmiumBrowserHandle, tab_id: u64) -> bool {
    let Some(h) = handle.as_mut() else {
        return false;
    };
    h.inner.present_tab(TabId(tab_id)).is_ok()
}

/// Destroy an [`OsmiumBrowserHandle`] created by `osmium_browser_new`.
///
/// # Safety
/// Must be called at most once per handle returned by `osmium_browser_new`.
#[no_mangle]
pub unsafe extern "C" fn osmium_browser_free(handle: *mut OsmiumBrowserHandle) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Return the number of currently open tabs (0 if `handle` is null).
#[no_mangle]
pub unsafe extern "C" fn osmium_browser_tab_count(handle: *const OsmiumBrowserHandle) -> usize {
    match handle.as_ref() {
        Some(h) => h.inner.stats().open_tabs,
        None => 0,
    }
}

/// Create a new tab and return its numeric ID (`0` on error or null handle).
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_create(handle: *mut OsmiumBrowserHandle) -> u64 {
    let Some(h) = handle.as_mut() else {
        return 0;
    };
    h.inner.create_tab(&mut h.delegate).map(|id| id.0).unwrap_or(0)
}

/// Close a tab by ID. Returns `true` on success.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_close(handle: *mut OsmiumBrowserHandle, tab_id: u64) -> bool {
    let Some(h) = handle.as_mut() else {
        return false;
    };
    h.inner.close_tab(TabId(tab_id), &mut h.delegate).is_ok()
}

/// Navigate a tab to a UTF-8 URL. Returns `true` if navigation succeeded.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_navigate(
    handle: *mut OsmiumBrowserHandle,
    tab_id: u64,
    url: *const c_char,
) -> bool {
    let (Some(h), Some(url_str)) = (handle.as_mut(), read_c_str(url)) else {
        return false;
    };
    h.inner
        .navigate(TabId(tab_id), &url_str, &mut h.delegate)
        .is_ok()
}

/// Load raw UTF-8 HTML directly into a tab (useful for custom new-tab pages or embedded app UIs).
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_load_html(
    handle: *mut OsmiumBrowserHandle,
    tab_id: u64,
    url: *const c_char,
    html: *const c_char,
) -> bool {
    let (Some(h), Some(url_str), Some(html_str)) =
        (handle.as_mut(), read_c_str(url), read_c_str(html))
    else {
        return false;
    };
    h.inner
        .load_html(TabId(tab_id), &url_str, &html_str, Vec::new(), &mut h.delegate)
        .is_ok()
}

#[no_mangle]
pub unsafe extern "C" fn osmium_tab_back(handle: *mut OsmiumBrowserHandle, tab_id: u64) -> bool {
    let Some(h) = handle.as_mut() else {
        return false;
    };
    h.inner.go_back(TabId(tab_id), &mut h.delegate).is_ok()
}

#[no_mangle]
pub unsafe extern "C" fn osmium_tab_forward(handle: *mut OsmiumBrowserHandle, tab_id: u64) -> bool {
    let Some(h) = handle.as_mut() else {
        return false;
    };
    h.inner.go_forward(TabId(tab_id), &mut h.delegate).is_ok()
}

#[no_mangle]
pub unsafe extern "C" fn osmium_tab_resize(
    handle: *mut OsmiumBrowserHandle,
    tab_id: u64,
    width: u32,
    height: u32,
) -> bool {
    let Some(h) = handle.as_mut() else {
        return false;
    };
    h.inner.resize_tab(TabId(tab_id), width, height).is_ok()
}

#[no_mangle]
pub unsafe extern "C" fn osmium_tab_scroll(
    handle: *mut OsmiumBrowserHandle,
    tab_id: u64,
    scroll_y: i32,
) -> i32 {
    let Some(h) = handle.as_mut() else {
        return 0;
    };
    h.inner.scroll_tab(TabId(tab_id), scroll_y).unwrap_or(0)
}

/// Dispatch a click at viewport `(x, y)` and navigate the tab if an `<a href>` link was hit.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_click(
    handle: *mut OsmiumBrowserHandle,
    tab_id: u64,
    x: i32,
    y: i32,
) -> bool {
    let Some(h) = handle.as_mut() else {
        return false;
    };
    h.inner
        .click_at(TabId(tab_id), x, y, &mut h.delegate)
        .unwrap_or(false)
}

/// Copy tightly-packed RGBA8 pixels into a caller-provided buffer.
/// Returns the number of bytes written (or required size if `out_buf` is null).
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_frame_rgba(
    handle: *mut OsmiumBrowserHandle,
    tab_id: u64,
    out_buf: *mut u8,
    out_capacity: usize,
) -> usize {
    let Some(h) = handle.as_mut() else {
        return 0;
    };
    let Ok(bytes) = h.inner.frame_rgba(TabId(tab_id)) else {
        return 0;
    };
    if out_buf.is_null() {
        return bytes.len();
    }
    let count = bytes.len().min(out_capacity);
    ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, count);
    count
}

/// Allocate and return the current tab title as a UTF-8 C string. Free with `osmium_string_free`.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_title(
    handle: *const OsmiumBrowserHandle,
    tab_id: u64,
) -> *mut c_char {
    let Some(h) = handle.as_ref() else {
        return ptr::null_mut();
    };
    h.inner
        .snapshot(TabId(tab_id))
        .map(|s| alloc_c_string(&s.title))
        .unwrap_or(ptr::null_mut())
}

/// Allocate and return the current tab URL as a UTF-8 C string. Free with `osmium_string_free`.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_url(
    handle: *const OsmiumBrowserHandle,
    tab_id: u64,
) -> *mut c_char {
    let Some(h) = handle.as_ref() else {
        return ptr::null_mut();
    };
    h.inner
        .snapshot(TabId(tab_id))
        .map(|s| alloc_c_string(&s.url))
        .unwrap_or(ptr::null_mut())
}

/// Count case-insensitive occurrences of `query` in visible text nodes of a tab.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_find_count(
    handle: *const OsmiumBrowserHandle,
    tab_id: u64,
    query: *const c_char,
) -> usize {
    let (Some(h), Some(q)) = (handle.as_ref(), read_c_str(query)) else {
        return 0;
    };
    h.inner.find_in_page(TabId(tab_id), &q).unwrap_or(0)
}

/// Free a string previously returned by `osmium_tab_title`, `osmium_tab_url`, or `osmium_browser_os_name`.
#[no_mangle]
pub unsafe extern "C" fn osmium_string_free(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}

/// Allocate and return the active Osmo host OS driver name (`osmium_string_free` to release).
#[no_mangle]
pub unsafe extern "C" fn osmium_browser_os_name(handle: *const OsmiumBrowserHandle) -> *mut c_char {
    let Some(h) = handle.as_ref() else {
        return ptr::null_mut();
    };
    alloc_c_string(h.inner.os_name())
}

/// Return static NUL-terminated Osmium engine version string (`"3.5.0"`). Do NOT pass to `osmium_string_free`.
#[no_mangle]
pub unsafe extern "C" fn osmium_engine_version() -> *const c_char {
    b"3.5.0\0".as_ptr() as *const c_char
}

/// Return the numeric C ABI version exported by this `libosmium_embed` build (`15`).
#[no_mangle]
pub extern "C" fn osmium_abi_version() -> u32 {
    15
}

/// Reload the active document inside a tab through full Aegis/Bridge fetch + layout.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_reload(handle: *mut OsmiumBrowserHandle, tab_id: u64) -> bool {
    let Some(h) = handle.as_mut() else {
        return false;
    };
    h.inner.reload(TabId(tab_id), &mut h.delegate).is_ok()
}

/// Switch the browser theme between light (`false`, default) and dark (`true`), rerendering open tabs.
#[no_mangle]
pub unsafe extern "C" fn osmium_browser_set_dark_mode(
    handle: *mut OsmiumBrowserHandle,
    dark: bool,
) -> bool {
    let Some(h) = handle.as_mut() else {
        return false;
    };
    h.inner.set_dark_mode(dark);
    true
}

/// Query whether the browser is currently in dark mode (`false` = light default).
#[no_mangle]
pub unsafe extern "C" fn osmium_browser_is_dark_mode(handle: *const OsmiumBrowserHandle) -> bool {
    let Some(h) = handle.as_ref() else {
        return false;
    };
    h.inner.config().dark_mode
}

/// Return whether the specified tab has backward navigation history.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_can_go_back(
    handle: *const OsmiumBrowserHandle,
    tab_id: u64,
) -> bool {
    let Some(h) = handle.as_ref() else {
        return false;
    };
    h.inner.snapshot(TabId(tab_id)).map(|s| s.can_go_back).unwrap_or(false)
}

/// Return whether the specified tab has forward navigation history.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_can_go_forward(
    handle: *const OsmiumBrowserHandle,
    tab_id: u64,
) -> bool {
    let Some(h) = handle.as_ref() else {
        return false;
    };
    h.inner.snapshot(TabId(tab_id)).map(|s| s.can_go_forward).unwrap_or(false)
}

/// Return the count of tracker/ad requests blocked by Shark on the specified tab.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_blocked_count(
    handle: *const OsmiumBrowserHandle,
    tab_id: u64,
) -> u64 {
    let Some(h) = handle.as_ref() else {
        return 0;
    };
    h.inner.snapshot(TabId(tab_id)).map(|s| s.blocked_requests).unwrap_or(0)
}

/// Return the vertical scroll offset (in CSS pixels) of the specified tab.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_scroll_y(
    handle: *const OsmiumBrowserHandle,
    tab_id: u64,
) -> i32 {
    let Some(h) = handle.as_ref() else {
        return 0;
    };
    h.inner.snapshot(TabId(tab_id)).map(|s| s.scroll_y).unwrap_or(0)
}

/// Return the duration (in microseconds) of the last completed render pass on the specified tab.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_last_render_us(
    handle: *const OsmiumBrowserHandle,
    tab_id: u64,
) -> u64 {
    let Some(h) = handle.as_ref() else {
        return 0;
    };
    h.inner.snapshot(TabId(tab_id)).map(|s| s.last_render_us).unwrap_or(0)
}

/// Return the viewport width (in CSS pixels) of the specified tab.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_width(
    handle: *const OsmiumBrowserHandle,
    tab_id: u64,
) -> u32 {
    let Some(h) = handle.as_ref() else {
        return 0;
    };
    h.inner.snapshot(TabId(tab_id)).map(|s| s.width).unwrap_or(0)
}

/// Return the viewport height (in CSS pixels) of the specified tab.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_height(
    handle: *const OsmiumBrowserHandle,
    tab_id: u64,
) -> u32 {
    let Some(h) = handle.as_ref() else {
        return 0;
    };
    h.inner.snapshot(TabId(tab_id)).map(|s| s.height).unwrap_or(0)
}

/// Return the count of active audio/video media planes attached to the specified tab.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_media_planes(
    handle: *const OsmiumBrowserHandle,
    tab_id: u64,
) -> usize {
    let Some(h) = handle.as_ref() else {
        return 0;
    };
    h.inner.snapshot(TabId(tab_id)).map(|s| s.media_planes).unwrap_or(0)
}

/// Return whether the specified tab is currently blocked by a Shark security interstitial.
#[no_mangle]
pub unsafe extern "C" fn osmium_tab_is_security_blocked(
    handle: *const OsmiumBrowserHandle,
    tab_id: u64,
) -> bool {
    let Some(h) = handle.as_ref() else {
        return false;
    };
    h.inner.snapshot(TabId(tab_id)).map(|s| s.security_blocked).unwrap_or(false)
}

/// Query whether this browser instance is running in incognito/ephemeral mode.
#[no_mangle]
pub unsafe extern "C" fn osmium_browser_is_incognito(handle: *const OsmiumBrowserHandle) -> bool {
    let Some(h) = handle.as_ref() else {
        return false;
    };
    h.inner.config().incognito
}

/// Query whether this browser instance enforces HTTPS-Only navigation upgrades.
#[no_mangle]
pub unsafe extern "C" fn osmium_browser_is_https_only(handle: *const OsmiumBrowserHandle) -> bool {
    let Some(h) = handle.as_ref() else {
        return false;
    };
    h.inner.config().https_only
}
