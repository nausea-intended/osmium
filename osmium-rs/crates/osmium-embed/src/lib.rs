//! `osmium-embed` — Headless, UI-agnostic multi-tab browser engine SDK.
//!
//! Designed so third-party developers can build their own browsers on top of Osmium
//! with any UI toolkit (winit, GTK, Qt, egui, SwiftUI, AppKit, Win32, or custom WebGPU),
//! analogous to embedding Chromium/CEF — but 100% open-source, zero-Chromium, and zero-DRM.
//!
//! ## Core Concepts
//! - [`BrowserConfig`] configures branding, custom URL scheme (e.g. `nova://`), privacy, and security defaults.
//! - [`BrowserDelegate`] lets host UIs intercept navigation, serve custom scheme HTML, and receive lifecycle events.
//! - [`OsmiumBrowser`] owns isolated tabs, history stacks, Aegis ThreatGuard/AdBlocker, Forge layout/canvas,
//!   Spark Web API host, and Prism media controller.
//! - [`c_api`] exports a stable `extern "C"` ABI matching `include/osmium_embed.h` for C/C++/Python/Go/Swift/Zig.

pub mod c_api;

use std::collections::BTreeMap;

use osmo::{default_platform, OsCapabilities, OsPlatform, PalHttpRequest, PalInputEvent};

use osmium_aegis::{
    strip_tracking_params, AdBlocker, Cookie, CookieJar, DownloadScanReport, GlobalCookieMode,
    ThreatGuard, ThreatReport,
};
use osmium_bridge::net::{HttpCache, NetClient};
use osmium_bridge::{Canvas, Manifest, Permission, Rect};
use osmium_forge::{
    extract_stylesheets, hit_test_link, parse_html, render_document_with_styles, resolve_url,
    Document, PageLayout, RenderOptions,
};
use osmium_prism::PrismPlayer;
use osmium_spark::web_apis::WebApiHost;

/// Opaque tab identifier issued monotonically by [`OsmiumBrowser`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TabId(pub u64);

/// Host configuration passed when constructing an [`OsmiumBrowser`] instance.
#[derive(Clone, Debug)]
pub struct BrowserConfig {
    pub product_name: String,
    pub product_version: String,
    pub user_agent: String,
    /// Optional custom internal URL scheme prefix without `://` (e.g. `"nova"` handles `nova://...`).
    pub custom_scheme: String,
    pub homepage: String,
    pub default_width: u32,
    pub default_height: u32,
    pub incognito: bool,
    pub dark_mode: bool,
    pub adblock_enabled: bool,
    pub threat_guard_enabled: bool,
    pub https_only: bool,
    pub max_tabs: usize,
    pub http_cache_bytes: usize,
}

impl Default for BrowserConfig {
    fn default() -> Self {
        Self {
            product_name: "OsmiumBrowser".to_string(),
            product_version: "3.5.0".to_string(),
            user_agent: "Osmium/3.5 (osmo; +open-web)".to_string(),
            custom_scheme: "osmium".to_string(),
            homepage: "osmium://newtab".to_string(),
            default_width: 1280,
            default_height: 720,
            incognito: false,
            dark_mode: false,
            adblock_enabled: true,
            threat_guard_enabled: true,
            https_only: true,
            max_tabs: 64,
            http_cache_bytes: 8 * 1024 * 1024,
        }
    }
}

impl BrowserConfig {
    /// Start a custom browser config with your own product name and URL scheme.
    pub fn for_browser(product_name: impl Into<String>, custom_scheme: impl Into<String>) -> Self {
        let name = product_name.into();
        let scheme = custom_scheme
            .into()
            .trim()
            .trim_end_matches(':')
            .trim_end_matches('/')
            .to_ascii_lowercase();
        let safe_scheme = if scheme.is_empty() {
            "osmium".to_string()
        } else {
            scheme
        };
        Self {
            user_agent: format!("{}/3.5 Osmium/3.5 (+open-web)", name.replace(' ', "")),
            homepage: format!("{}://home", safe_scheme),
            custom_scheme: safe_scheme,
            product_name: name,
            ..Self::default()
        }
    }

    pub fn with_viewport(mut self, width: u32, height: u32) -> Self {
        self.default_width = width.max(64);
        self.default_height = height.max(64);
        self
    }

    pub fn with_incognito(mut self, incognito: bool) -> Self {
        self.incognito = incognito;
        self
    }

    pub fn with_dark_mode(mut self, dark: bool) -> Self {
        self.dark_mode = dark;
        self
    }

    pub fn with_security(mut self, threat_guard: bool, adblock: bool, https_only: bool) -> Self {
        self.threat_guard_enabled = threat_guard;
        self.adblock_enabled = adblock;
        self.https_only = https_only;
        self
    }

    pub fn with_homepage(mut self, homepage: impl Into<String>) -> Self {
        self.homepage = homepage.into();
        self
    }
}

/// Lifecycle & security events emitted by the engine for the host UI to render.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrowserEvent {
    TabCreated { tab: TabId },
    TabClosed { tab: TabId },
    UrlChanged { tab: TabId, url: String },
    TitleChanged { tab: TabId, title: String },
    LoadFinished { tab: TabId, url: String, render_us: u64 },
    NavigationBlocked { tab: TabId, report: ThreatReport },
    DrmUnsupported { tab: TabId, key_system: String },
    ConsoleMessage { tab: TabId, message: String },
}

/// Callback interface implemented by custom browser UIs embedded on top of Osmium.
pub trait BrowserDelegate {
    /// Return `false` to cancel a top-level navigation (e.g. parental controls or custom routing).
    fn on_should_navigate(&mut self, _tab: TabId, _url: &str) -> bool {
        true
    }

    /// Return HTML markup for URLs matching [`BrowserConfig::custom_scheme`] (e.g. `nova://home`).
    fn on_custom_scheme(&mut self, _url: &str) -> Option<String> {
        None
    }

    /// Receive engine lifecycle, title, URL, and security events.
    fn on_event(&mut self, _event: BrowserEvent) {}
}

/// Default no-op delegate for polling-based embedders (including the C ABI).
#[derive(Default)]
pub struct NoopDelegate;
impl BrowserDelegate for NoopDelegate {}

/// Lightweight read-only view of a single tab for rendering custom tab strips and omniboxes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabSnapshot {
    pub id: TabId,
    pub url: String,
    pub title: String,
    pub scroll_y: i32,
    pub width: u32,
    pub height: u32,
    pub can_go_back: bool,
    pub can_go_forward: bool,
    pub media_planes: usize,
    pub blocked_requests: u64,
    pub last_render_us: u64,
    pub security_blocked: bool,
}

/// Aggregate diagnostics across the running embedded browser engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineStats {
    pub open_tabs: usize,
    pub blocked_trackers: u64,
    pub threats_blocked: u64,
    pub cached_bytes: usize,
    pub total_navigations: u64,
    pub last_render_us: u64,
}

/// Errors returned by embedder operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmbedError {
    TabLimitReached { max_tabs: usize },
    TabNotFound(TabId),
    NavigationCanceled,
}

struct TabState {
    id: TabId,
    url: String,
    title: String,
    history: Vec<String>,
    history_index: usize,
    scroll_y: i32,
    width: u32,
    height: u32,
    document: Document,
    external_css: Vec<String>,
    layout: PageLayout,
    canvas: Canvas,
    rgba_cache: Vec<u8>,
    rgba_dirty: bool,
    blocked_requests: u64,
    last_render_us: u64,
    security_report: Option<ThreatReport>,
}

impl TabState {
    fn snapshot(&self) -> TabSnapshot {
        TabSnapshot {
            id: self.id,
            url: self.url.clone(),
            title: self.title.clone(),
            scroll_y: self.scroll_y,
            width: self.width,
            height: self.height,
            can_go_back: self.history_index > 0,
            can_go_forward: self.history_index + 1 < self.history.len(),
            media_planes: self.layout.media_planes.len(),
            blocked_requests: self.blocked_requests,
            last_render_us: self.last_render_us,
            security_blocked: self
                .security_report
                .as_ref()
                .map(|r| r.blocked)
                .unwrap_or(false),
        }
    }

    fn rerender(&mut self, render_opts: &RenderOptions, cosmetic_css: &str, platform: &dyn OsPlatform) {
        let start_us = platform.monotonic_us();
        if self.canvas.width != self.width || self.canvas.height != self.height {
            self.canvas = Canvas::new(self.width, self.height);
        }
        let mut refs: Vec<&str> = self.external_css.iter().map(String::as_str).collect();
        if !cosmetic_css.is_empty() {
            refs.push(cosmetic_css);
        }
        let viewport = Rect {
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
        };
        self.layout = render_document_with_styles(
            &mut self.canvas,
            &self.document,
            &refs,
            viewport,
            self.scroll_y,
            render_opts,
        );
        self.last_render_us = platform.monotonic_us().saturating_sub(start_us);
        self.rgba_dirty = true;
    }

    fn sync_rgba(&mut self) -> &[u8] {
        if self.rgba_dirty {
            let needed = self.canvas.pixels.len() * 4;
            self.rgba_cache.clear();
            self.rgba_cache.reserve(needed);
            for &argb in &self.canvas.pixels {
                self.rgba_cache.extend_from_slice(&[
                    ((argb >> 16) & 0xFF) as u8,
                    ((argb >> 8) & 0xFF) as u8,
                    (argb & 0xFF) as u8,
                    ((argb >> 24) & 0xFF) as u8,
                ]);
            }
            self.rgba_dirty = false;
        }
        &self.rgba_cache
    }
}

/// Multi-tab, zero-Chromium, zero-DRM browser engine ready to embed behind any custom UI or OS.
pub struct OsmiumBrowser {
    config: BrowserConfig,
    manifest: Manifest,
    platform: Box<dyn OsPlatform>,
    net: NetClient,
    cache: HttpCache,
    pub cookies: CookieJar,
    pub adblocker: AdBlocker,
    pub threat_guard: ThreatGuard,
    pub web_api: WebApiHost,
    pub prism: PrismPlayer,
    tabs: BTreeMap<TabId, TabState>,
    next_tab_id: u64,
    total_navigations: u64,
    last_render_us: u64,
    events: Vec<BrowserEvent>,
}

impl OsmiumBrowser {
    /// Construct a new embedded browser engine with default platform & offline-safe networking.
    pub fn new(config: BrowserConfig) -> Self {
        Self::with_platform(config, default_platform())
    }

    /// Construct a browser engine bound to a custom OS driver (`osmo::OsPlatform`),
    /// enabling execution on any OS — including bare-metal or scratch kernels.
    pub fn with_platform(config: BrowserConfig, platform: Box<dyn OsPlatform>) -> Self {
        let manifest = Manifest::new(&config.product_name, 1)
            .require(Permission::NetClient)
            .require(Permission::FsSharedRead)
            .require(Permission::FsSharedWrite)
            .require(Permission::AudioPlayback)
            .require(Permission::ClipboardRead)
            .require(Permission::SystemNotify);
        let net = NetClient::new(manifest.permission_set());
        Self::with_net_and_platform(config, manifest, net, platform)
    }

    /// Construct an embedded browser engine with a custom [`NetClient`] transport (e.g. live TLS/HTTP/2).
    pub fn with_net_client(config: BrowserConfig, manifest: Manifest, net: NetClient) -> Self {
        Self::with_net_and_platform(config, manifest, net, default_platform())
    }

    /// Full custom OS constructor wiring both a [`NetClient`] and an [`OsPlatform`] driver.
    pub fn with_net_and_platform(
        config: BrowserConfig,
        manifest: Manifest,
        net: NetClient,
        platform: Box<dyn OsPlatform>,
    ) -> Self {
        let mut adblocker = AdBlocker::with_defaults();
        adblocker.enabled = config.adblock_enabled;

        let mut threat_guard = ThreatGuard::default();
        threat_guard.enabled = config.threat_guard_enabled;
        threat_guard.https_only = config.https_only;

        Self {
            cache: HttpCache::new(config.http_cache_bytes),
            cookies: CookieJar::new(config.incognito, GlobalCookieMode::BlockThirdParty),
            adblocker,
            threat_guard,
            web_api: WebApiHost::new(&config.homepage, &config.product_name),
            prism: PrismPlayer::default(),
            tabs: BTreeMap::new(),
            next_tab_id: 1,
            total_navigations: 0,
            last_render_us: 0,
            events: Vec::new(),
            config,
            manifest,
            platform,
            net,
        }
    }

    pub fn os_name(&self) -> &str {
        self.platform.os_name()
    }

    pub fn os_capabilities(&self) -> OsCapabilities {
        self.platform.capabilities()
    }

    /// Present the rendered tab pixels directly through the host OS [`OsPlatform`] framebuffer driver.
    pub fn present_tab(&mut self, tab: TabId) -> Result<(), EmbedError> {
        let state = self.tabs.get(&tab).ok_or(EmbedError::TabNotFound(tab))?;
        self.platform
            .present_framebuffer(&state.canvas.pixels, state.canvas.width, state.canvas.height);
        Ok(())
    }

    /// Drain queued input events from the host OS driver (`OsPlatform::poll_input`) and route clicks/scrolls into `tab`.
    pub fn pump_os_events(
        &mut self,
        tab: TabId,
        delegate: &mut dyn BrowserDelegate,
    ) -> Result<usize, EmbedError> {
        let mut handled = 0usize;
        while let Some(ev) = self.platform.poll_input() {
            match ev {
                PalInputEvent::PointerDown { x, y, button: 1 } => {
                    let _ = self.click_at(tab, x, y, delegate)?;
                }
                PalInputEvent::Scroll { delta_y } => {
                    let cur = self
                        .tabs
                        .get(&tab)
                        .ok_or(EmbedError::TabNotFound(tab))?
                        .scroll_y;
                    let _ = self.scroll_tab(tab, cur.saturating_add(delta_y))?;
                }
                _ => {}
            }
            handled += 1;
        }
        Ok(handled)
    }

    pub fn os_clipboard_get(&self) -> Option<String> {
        self.platform.clipboard_get()
    }

    pub fn os_clipboard_set(&mut self, text: &str) {
        self.platform.clipboard_set(text);
    }

    pub fn config(&self) -> &BrowserConfig {
        &self.config
    }

    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    pub fn set_dark_mode(&mut self, dark: bool) {
        if self.config.dark_mode != dark {
            self.config.dark_mode = dark;
            let opts = self.render_options();
            let platform = &*self.platform;
            for tab in self.tabs.values_mut() {
                let host = extract_host(&tab.url);
                let css = self.adblocker.cosmetic_stylesheet_for(&host);
                tab.rerender(&opts, &css, platform);
                self.last_render_us = tab.last_render_us;
            }
        }
    }

    /// Open a new isolated tab. Returns its [`TabId`].
    pub fn create_tab(&mut self, delegate: &mut dyn BrowserDelegate) -> Result<TabId, EmbedError> {
        if self.tabs.len() >= self.config.max_tabs {
            return Err(EmbedError::TabLimitReached {
                max_tabs: self.config.max_tabs,
            });
        }
        let id = TabId(self.next_tab_id);
        self.next_tab_id += 1;
        let width = self.config.default_width;
        let height = self.config.default_height;
        let tab = TabState {
            id,
            url: "about:blank".to_string(),
            title: "New Tab".to_string(),
            history: vec!["about:blank".to_string()],
            history_index: 0,
            scroll_y: 0,
            width,
            height,
            document: Document::default(),
            external_css: Vec::new(),
            layout: PageLayout::default(),
            canvas: Canvas::new(width, height),
            rgba_cache: Vec::new(),
            rgba_dirty: true,
            blocked_requests: 0,
            last_render_us: 0,
            security_report: None,
        };
        self.tabs.insert(id, tab);
        let ev = BrowserEvent::TabCreated { tab: id };
        delegate.on_event(ev.clone());
        self.events.push(ev);
        Ok(id)
    }

    /// Close a tab and drop its DOM, CSS, and framebuffer memory immediately.
    pub fn close_tab(
        &mut self,
        tab: TabId,
        delegate: &mut dyn BrowserDelegate,
    ) -> Result<(), EmbedError> {
        if self.tabs.remove(&tab).is_none() {
            return Err(EmbedError::TabNotFound(tab));
        }
        let ev = BrowserEvent::TabClosed { tab };
        delegate.on_event(ev.clone());
        self.events.push(ev);
        Ok(())
    }

    /// Navigate a tab to an HTTP(S), `about:`, or custom-scheme URL.
    pub fn navigate(
        &mut self,
        tab: TabId,
        raw_url: &str,
        delegate: &mut dyn BrowserDelegate,
    ) -> Result<TabSnapshot, EmbedError> {
        self.navigate_internal(tab, raw_url, true, delegate)
    }

    /// Load host-supplied HTML directly into a tab (useful for custom new-tab pages, devtools, or offline readers).
    pub fn load_html(
        &mut self,
        tab: TabId,
        url: &str,
        html: &str,
        css: Vec<String>,
        delegate: &mut dyn BrowserDelegate,
    ) -> Result<TabSnapshot, EmbedError> {
        let render_opts = self.render_options();
        let host = extract_host(url);
        let cosmetic = self.adblocker.cosmetic_stylesheet_for(&host);
        let state = self.tabs.get_mut(&tab).ok_or(EmbedError::TabNotFound(tab))?;
        state.url = url.to_string();
        state.document = parse_html(html);
        state.external_css = css;
        let doc_title = state.document.title();
        state.title = if doc_title.is_empty() {
            url.to_string()
        } else {
            doc_title
        };
        state.scroll_y = 0;
        state.security_report = None;
        let platform = &*self.platform;
        state.rerender(&render_opts, &cosmetic, platform);
        self.last_render_us = state.last_render_us;
        let snap = state.snapshot();

        self.emit(
            delegate,
            BrowserEvent::UrlChanged {
                tab,
                url: snap.url.clone(),
            },
        );
        self.emit(
            delegate,
            BrowserEvent::TitleChanged {
                tab,
                title: snap.title.clone(),
            },
        );
        self.emit(
            delegate,
            BrowserEvent::LoadFinished {
                tab,
                url: snap.url.clone(),
                render_us: snap.last_render_us,
            },
        );
        Ok(snap)
    }

    pub fn go_back(
        &mut self,
        tab: TabId,
        delegate: &mut dyn BrowserDelegate,
    ) -> Result<TabSnapshot, EmbedError> {
        let target = {
            let state = self.tabs.get_mut(&tab).ok_or(EmbedError::TabNotFound(tab))?;
            if state.history_index == 0 {
                return Ok(state.snapshot());
            }
            state.history_index -= 1;
            state.history[state.history_index].clone()
        };
        self.navigate_internal(tab, &target, false, delegate)
    }

    pub fn go_forward(
        &mut self,
        tab: TabId,
        delegate: &mut dyn BrowserDelegate,
    ) -> Result<TabSnapshot, EmbedError> {
        let target = {
            let state = self.tabs.get_mut(&tab).ok_or(EmbedError::TabNotFound(tab))?;
            if state.history_index + 1 >= state.history.len() {
                return Ok(state.snapshot());
            }
            state.history_index += 1;
            state.history[state.history_index].clone()
        };
        self.navigate_internal(tab, &target, false, delegate)
    }

    pub fn reload(
        &mut self,
        tab: TabId,
        delegate: &mut dyn BrowserDelegate,
    ) -> Result<TabSnapshot, EmbedError> {
        let url = self
            .tabs
            .get(&tab)
            .ok_or(EmbedError::TabNotFound(tab))?
            .url
            .clone();
        self.navigate_internal(tab, &url, false, delegate)
    }

    pub fn resize_tab(&mut self, tab: TabId, width: u32, height: u32) -> Result<(), EmbedError> {
        let w = width.max(64);
        let h = height.max(64);
        let render_opts = self.render_options();
        let state = self.tabs.get_mut(&tab).ok_or(EmbedError::TabNotFound(tab))?;
        if state.width == w && state.height == h {
            return Ok(());
        }
        state.width = w;
        state.height = h;
        let host = extract_host(&state.url);
        let cosmetic = self.adblocker.cosmetic_stylesheet_for(&host);
        let platform = &*self.platform;
        state.rerender(&render_opts, &cosmetic, platform);
        self.last_render_us = state.last_render_us;
        Ok(())
    }

    pub fn scroll_tab(&mut self, tab: TabId, scroll_y: i32) -> Result<i32, EmbedError> {
        let render_opts = self.render_options();
        let state = self.tabs.get_mut(&tab).ok_or(EmbedError::TabNotFound(tab))?;
        let max_scroll = state.layout.height.saturating_sub(state.height) as i32;
        let clamped = scroll_y.clamp(0, max_scroll);
        if state.scroll_y != clamped {
            state.scroll_y = clamped;
            let host = extract_host(&state.url);
            let cosmetic = self.adblocker.cosmetic_stylesheet_for(&host);
            let platform = &*self.platform;
            state.rerender(&render_opts, &cosmetic, platform);
            self.last_render_us = state.last_render_us;
        }
        Ok(clamped)
    }

    /// Return the tab's cached tightly-packed RGBA8 framebuffer (`width * height * 4` bytes).
    /// Zero allocations occur on repeat calls when the frame has not changed.
    pub fn frame_rgba(&mut self, tab: TabId) -> Result<&[u8], EmbedError> {
        let state = self.tabs.get_mut(&tab).ok_or(EmbedError::TabNotFound(tab))?;
        Ok(state.sync_rgba())
    }

    /// Hit-test rendered `<a href>` bounds inside a tab's viewport.
    pub fn link_at(&self, tab: TabId, x: i32, y: i32) -> Result<Option<String>, EmbedError> {
        let state = self.tabs.get(&tab).ok_or(EmbedError::TabNotFound(tab))?;
        Ok(hit_test_link(&state.layout, x, y).map(str::to_string))
    }

    /// Dispatch a click at viewport `(x, y)` and navigate the tab if an `<a href>` link was hit.
    /// Returns `Ok(true)` when navigation occurred, `Ok(false)` when no link matched.
    pub fn click_at(
        &mut self,
        tab: TabId,
        x: i32,
        y: i32,
        delegate: &mut dyn BrowserDelegate,
    ) -> Result<bool, EmbedError> {
        let target_opt = {
            let state = self.tabs.get(&tab).ok_or(EmbedError::TabNotFound(tab))?;
            hit_test_link(&state.layout, x, y).map(|href| resolve_url(&state.url, href))
        };
        if let Some(target) = target_opt {
            self.navigate(tab, &target, delegate)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Count case-insensitive occurrences of `query` across visible DOM text nodes in `tab`
    /// (excluding `<head>`, `<script>`, `<style>`, and `<template>` blocks).
    pub fn find_in_page(&self, tab: TabId, query: &str) -> Result<usize, EmbedError> {
        let state = self.tabs.get(&tab).ok_or(EmbedError::TabNotFound(tab))?;
        let needle = query.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return Ok(0);
        }
        let mut total = 0usize;
        for node in &state.document.nodes {
            if !node.is_text() {
                continue;
            }
            let Some(ref raw_text) = node.text else {
                continue;
            };
            let mut hidden = false;
            let mut cur = node.parent;
            let mut hops = 0usize;
            while let Some(pid) = cur {
                if hops > 128 {
                    break;
                }
                hops += 1;
                if let Some(pnode) = state.document.nodes.get(pid) {
                    if pnode.tag.eq_ignore_ascii_case("script")
                        || pnode.tag.eq_ignore_ascii_case("style")
                        || pnode.tag.eq_ignore_ascii_case("head")
                        || pnode.tag.eq_ignore_ascii_case("template")
                    {
                        hidden = true;
                        break;
                    }
                    cur = pnode.parent;
                } else {
                    break;
                }
            }
            if hidden {
                continue;
            }
            let hay = raw_text.to_ascii_lowercase();
            total += hay.match_indices(&needle).count();
        }
        Ok(total)
    }

    pub fn snapshot(&self, tab: TabId) -> Result<TabSnapshot, EmbedError> {
        self.tabs
            .get(&tab)
            .map(TabState::snapshot)
            .ok_or(EmbedError::TabNotFound(tab))
    }

    pub fn list_tabs(&self) -> Vec<TabSnapshot> {
        self.tabs.values().map(TabState::snapshot).collect()
    }

    pub fn drain_events(&mut self) -> Vec<BrowserEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn stats(&self) -> EngineStats {
        EngineStats {
            open_tabs: self.tabs.len(),
            blocked_trackers: self.adblocker.total_hits(),
            threats_blocked: self.threat_guard.threats_blocked,
            cached_bytes: self.cache.used_bytes(),
            total_navigations: self.total_navigations,
            last_render_us: self.last_render_us,
        }
    }

    pub fn scan_url(&mut self, url: &str) -> ThreatReport {
        self.threat_guard.inspect_navigation(url)
    }

    pub fn scan_download(&mut self, filename: &str, bytes: &[u8]) -> DownloadScanReport {
        self.threat_guard.scan_download(filename, bytes)
    }

    /// Explicitly reject proprietary DRM key systems (`Widevine`, `PlayReady`, `FairPlay`)
    /// so custom browsers preserve Osmium's zero-DRM guarantee.
    pub fn check_key_system_supported(
        &mut self,
        tab: TabId,
        key_system: &str,
        delegate: &mut dyn BrowserDelegate,
    ) -> bool {
        let lower = key_system.trim().to_ascii_lowercase();
        let is_clearkey = lower == "org.w3.clearkey";
        if !is_clearkey {
            self.emit(
                delegate,
                BrowserEvent::DrmUnsupported {
                    tab,
                    key_system: key_system.to_string(),
                },
            );
        }
        is_clearkey
    }

    fn render_options(&self) -> RenderOptions {
        if self.config.dark_mode {
            RenderOptions::dark()
        } else {
            RenderOptions::light()
        }
    }

    fn emit(&mut self, delegate: &mut dyn BrowserDelegate, event: BrowserEvent) {
        delegate.on_event(event.clone());
        self.events.push(event);
    }

    fn navigate_internal(
        &mut self,
        tab: TabId,
        raw_url: &str,
        push_history: bool,
        delegate: &mut dyn BrowserDelegate,
    ) -> Result<TabSnapshot, EmbedError> {
        if !self.tabs.contains_key(&tab) {
            return Err(EmbedError::TabNotFound(tab));
        }
        let cleaned = strip_tracking_params(raw_url.trim());
        if !delegate.on_should_navigate(tab, &cleaned) {
            return Err(EmbedError::NavigationCanceled);
        }

        self.total_navigations += 1;

        // 1. Custom browser scheme (e.g. nova://home) handled by host delegate.
        let scheme_prefix = format!("{}://", self.config.custom_scheme);
        if cleaned.to_ascii_lowercase().starts_with(&scheme_prefix) {
            let html = delegate.on_custom_scheme(&cleaned).unwrap_or_else(|| {
                format!(
                    "<!doctype html><html><head><title>{}</title></head><body><h1>{}</h1><p>Internal page: {}</p></body></html>",
                    self.config.product_name, self.config.product_name, cleaned
                )
            });
            if push_history {
                self.push_history(tab, &cleaned);
            }
            return self.load_html(tab, &cleaned, &html, Vec::new(), delegate);
        }

        // 2. Built-in empty page.
        if cleaned == "about:blank" || cleaned.is_empty() {
            if push_history {
                self.push_history(tab, "about:blank");
            }
            return self.load_html(
                tab,
                "about:blank",
                "<!doctype html><html><head><title>New Tab</title></head><body></body></html>",
                Vec::new(),
                delegate,
            );
        }

        // 3. Shark ThreatGuard inspection before any network call.
        let report = self.threat_guard.inspect_navigation(&cleaned);
        if report.blocked {
            let reasons_html: String = report
                .reasons
                .iter()
                .map(|r| format!("<li>{}</li>", escape_html(r)))
                .collect::<Vec<_>>()
                .join("");
            let warning_html = format!(
                "<!doctype html><html><head><title>Blocked by Shark</title></head><body><h1>Navigation Blocked</h1><p>{}</p><ul>{}</ul></body></html>",
                escape_html(&report.url),
                reasons_html
            );
            let render_opts = self.render_options();
            let state = self.tabs.get_mut(&tab).ok_or(EmbedError::TabNotFound(tab))?;
            state.url = cleaned.clone();
            state.document = parse_html(&warning_html);
            state.external_css.clear();
            state.title = "Blocked by Shark".to_string();
            state.scroll_y = 0;
            state.security_report = Some(report.clone());
            let platform = &*self.platform;
            state.rerender(&render_opts, "", platform);
            self.last_render_us = state.last_render_us;
            let snap = state.snapshot();
            self.emit(
                delegate,
                BrowserEvent::NavigationBlocked { tab, report },
            );
            return Ok(snap);
        }

        let effective_url = report.upgraded_https_url.unwrap_or_else(|| cleaned.clone());
        let host = extract_host(&effective_url);

        // 4. Shark AdBlocker top-level check.
        if self.adblocker.should_block(&effective_url, &host) {
            if let Some(state) = self.tabs.get_mut(&tab) {
                state.blocked_requests += 1;
            }
            if push_history {
                self.push_history(tab, &effective_url);
            }
            return self.load_html(
                tab,
                &effective_url,
                "<!doctype html><html><head><title>Blocked Tracker</title></head><body><h1>Blocked by Shark AdBlocker</h1></body></html>",
                Vec::new(),
                delegate,
            );
        }

        if push_history {
            self.push_history(tab, &effective_url);
        }

        // 5. Fetch through Bridge NetClient (or host Osmo driver if NetClient has no native transport).
        let now_sec = self.platform.unix_time_sec();
        let mut current_url = effective_url.clone();
        let mut final_url = effective_url.clone();
        let mut html = String::new();
        let mut last_err = None;

        for hop in 0..=3 {
            let req_host = extract_host(&current_url);
            let cookie_hdr = self.cookies.header_for(&req_host, current_url.starts_with("https://"));
            let mut headers = vec![
                ("User-Agent", self.config.user_agent.as_str()),
                ("Sec-GPC", "1"),
                ("DNT", "1"),
            ];
            if let Some(ref c) = cookie_hdr {
                headers.push(("Cookie", c.as_str()));
            }
            let fetched = match self
                .net
                .fetch_with_pipeline_headers(&current_url, &headers, now_sec, &mut self.cache, 6)
            {
                Ok(resp) => Ok(resp),
                Err(osmium_bridge::net::NetError::Unsupported) => {
                    let pal_req = PalHttpRequest {
                        method: "GET".to_string(),
                        url: current_url.clone(),
                        headers: headers.iter().map(|(k, v)| ((*k).to_string(), (*v).to_string())).collect(),
                        body: None,
                    };
                    self.platform
                        .http_fetch(&pal_req)
                        .map(|pr| osmium_bridge::net::Response {
                            url: pr.final_url,
                            status: pr.status,
                            reason: pr.reason,
                            headers: pr.headers,
                            body: pr.body,
                            truncated: false,
                        })
                        .map_err(|e| osmium_bridge::net::NetError::Io(format!("{:?}", e)))
                }
                Err(other) => Err(other),
            };
            match fetched {
                Ok(resp) => {
                    final_url = if resp.url.is_empty() {
                        current_url.clone()
                    } else {
                        resp.url.clone()
                    };
                    let store_host = extract_host(&final_url);
                    if !store_host.is_empty() {
                        for (hn, hv) in &resp.headers {
                            if hn.eq_ignore_ascii_case("set-cookie") {
                                if let Some(cookie) = Cookie::parse_set_cookie(hv, &store_host) {
                                    let third_party = !cookie.matches_domain(&store_host);
                                    self.cookies.store(cookie, third_party);
                                }
                            }
                        }
                    }
                    html = resp.text();
                    if hop < 3 {
                        let tmp_doc = parse_html(&html);
                        if let Some(next_meta) = extract_meta_refresh(&tmp_doc, &final_url) {
                            let clean_next = strip_tracking_params(&next_meta);
                            if clean_next != final_url && !self.threat_guard.inspect_navigation(&clean_next).blocked {
                                current_url = clean_next;
                                continue;
                            }
                        }
                    }
                    last_err = None;
                    break;
                }
                Err(err) => {
                    last_err = Some(err);
                    break;
                }
            }
        }

        if let Some(err) = last_err {
            let fallback = format!(
                "<!doctype html><html><head><title>{}</title></head><body><h1>Unable to load page</h1><p>{}</p><p>{:?}</p></body></html>",
                escape_html(&host),
                escape_html(&effective_url),
                err
            );
            return self.load_html(tab, &effective_url, &fallback, Vec::new(), delegate);
        }

        // 6. Fetch up to 16 external <link rel="stylesheet"> sheets (filtered by Aegis AdBlocker).
        let page_doc = parse_html(&html);
        let page_host = extract_host(&final_url);
        let mut external_css = Vec::new();
        for href in extract_stylesheets(&page_doc).into_iter().take(16) {
            let resolved = resolve_url(&final_url, &href);
            if self.adblocker.should_block(&resolved, &page_host) {
                if let Some(state) = self.tabs.get_mut(&tab) {
                    state.blocked_requests += 1;
                }
                continue;
            }
            let css_host = extract_host(&resolved);
            let css_cookie = self.cookies.header_for(&css_host, resolved.starts_with("https://"));
            let mut css_headers = vec![
                ("User-Agent", self.config.user_agent.as_str()),
                ("Sec-GPC", "1"),
                ("DNT", "1"),
            ];
            if let Some(ref c) = css_cookie {
                css_headers.push(("Cookie", c.as_str()));
            }
            if let Ok(css_resp) =
                self.net
                    .fetch_with_pipeline_headers(&resolved, &css_headers, now_sec, &mut self.cache, 4)
            {
                let is_html_err = css_resp.status >= 400
                    || css_resp
                        .header("content-type")
                        .map(|ct| ct.to_ascii_lowercase().contains("text/html"))
                        .unwrap_or(false);
                if !is_html_err {
                    let css_text = css_resp.text();
                    if !css_text.trim().is_empty() {
                        external_css.push(css_text);
                    }
                }
            }
        }

        self.load_html(tab, &final_url, &html, external_css, delegate)
    }

    fn push_history(&mut self, tab: TabId, url: &str) {
        if let Some(state) = self.tabs.get_mut(&tab) {
            if state.history_index + 1 < state.history.len() {
                state.history.truncate(state.history_index + 1);
            }
            if state.history.last().map(String::as_str) != Some(url) {
                state.history.push(url.to_string());
                state.history_index = state.history.len() - 1;
            }
        }
    }
}

fn extract_meta_refresh(doc: &Document, base_url: &str) -> Option<String> {
    for id in doc.find_all("meta") {
        let node = &doc.nodes[id];
        if !node
            .attr("http-equiv")
            .map_or(false, |v| v.eq_ignore_ascii_case("refresh"))
        {
            continue;
        }
        let Some(content) = node.attr("content") else { continue };
        for part in content.split(';') {
            let trimmed = part.trim();
            let rest = trimmed
                .strip_prefix("url=")
                .or_else(|| trimmed.strip_prefix("URL="))
                .or_else(|| trimmed.strip_prefix("Url="));
            if let Some(raw_target) = rest {
                let clean = raw_target.trim().trim_matches('"').trim_matches('\'');
                if !clean.is_empty() {
                    return Some(resolve_url(base_url, clean));
                }
            }
        }
    }
    None
}

fn extract_host(url: &str) -> String {
    let after = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDelegate {
        custom_hits: Vec<String>,
        events: Vec<BrowserEvent>,
    }

    impl BrowserDelegate for TestDelegate {
        fn on_custom_scheme(&mut self, url: &str) -> Option<String> {
            self.custom_hits.push(url.to_string());
            Some("<!doctype html><html><head><title>Nova Home</title></head><body><h1>Welcome to Nova</h1><a href=\"nova://about\">About</a></body></html>".into())
        }

        fn on_event(&mut self, event: BrowserEvent) {
            self.events.push(event);
        }
    }

    #[test]
    fn custom_browser_scheme_history_and_rgba_framebuffer_work() {
        let cfg = BrowserConfig::for_browser("NovaBrowser", "nova").with_viewport(320, 200);
        let mut browser = OsmiumBrowser::new(cfg);
        let mut delegate = TestDelegate {
            custom_hits: Vec::new(),
            events: Vec::new(),
        };

        let tab = browser.create_tab(&mut delegate).unwrap();
        let snap = browser.navigate(tab, "nova://home", &mut delegate).unwrap();
        assert_eq!(snap.title, "Nova Home");
        assert_eq!(delegate.custom_hits, vec!["nova://home"]);

        let snap2 = browser
            .navigate(tab, "nova://settings", &mut delegate)
            .unwrap();
        assert!(snap2.can_go_back);

        let back = browser.go_back(tab, &mut delegate).unwrap();
        assert_eq!(back.url, "nova://home");
        assert!(back.can_go_forward);

        let fwd = browser.go_forward(tab, &mut delegate).unwrap();
        assert_eq!(fwd.url, "nova://settings");

        let rgba = browser.frame_rgba(tab).unwrap();
        assert_eq!(rgba.len(), 320 * 200 * 4);
    }

    #[test]
    fn threat_guard_blocks_phishing_and_drm_is_rejected() {
        let mut browser = OsmiumBrowser::new(BrowserConfig::for_browser("ShieldBrowser", "shield"));
        let mut delegate = NoopDelegate;
        let tab = browser.create_tab(&mut delegate).unwrap();

        let blocked = browser
            .navigate(tab, "https://google.com@evil.example/login", &mut delegate)
            .unwrap();
        assert!(blocked.security_blocked);
        assert!(browser.stats().threats_blocked >= 1);

        assert!(browser.check_key_system_supported(tab, "org.w3.clearkey", &mut delegate));
        assert!(!browser.check_key_system_supported(tab, "com.widevine.alpha", &mut delegate));
    }

    #[test]
    fn resize_scroll_and_close_tab_manage_state_cleanly() {
        let mut browser = OsmiumBrowser::new(BrowserConfig::default().with_viewport(240, 160));
        let mut delegate = NoopDelegate;
        let tab = browser.create_tab(&mut delegate).unwrap();
        browser
            .load_html(
                tab,
                "osmium://doc",
                "<!doctype html><html><head><title>Doc</title></head><body><h1>Hello</h1></body></html>",
                Vec::new(),
                &mut delegate,
            )
            .unwrap();

        browser.resize_tab(tab, 400, 300).unwrap();
        let rgba = browser.frame_rgba(tab).unwrap();
        assert_eq!(rgba.len(), 400 * 300 * 4);
        assert_eq!(browser.scroll_tab(tab, 0).unwrap(), 0);

        browser.close_tab(tab, &mut delegate).unwrap();
        assert_eq!(browser.stats().open_tabs, 0);
    }

    #[test]
    fn external_css_cookies_meta_refresh_and_click_at_work() {
        use osmium_bridge::net::{NetTransport, Request, Response};

        struct MockSiteTransport;
        impl NetTransport for MockSiteTransport {
            fn fetch(&self, req: &Request) -> Result<Response, String> {
                if req.url.ends_with("/start") {
                    Ok(Response {
                        url: req.url.clone(),
                        status: 200,
                        reason: "OK".into(),
                        headers: vec![("Set-Cookie".into(), "os_embed=v2; Path=/; Secure".into())],
                        body: b"<head><meta http-equiv=\"refresh\" content=\"0;url=/home\"></head>".to_vec(),
                        truncated: false,
                    })
                } else if req.url.ends_with("/site.css") {
                    Ok(Response {
                        url: req.url.clone(),
                        status: 200,
                        reason: "OK".into(),
                        headers: vec![("Content-Type".into(), "text/css".into())],
                        body: b".banner { background: #1e293b; padding: 8px; }".to_vec(),
                        truncated: false,
                    })
                } else if req.url.ends_with("/next") {
                    Ok(Response {
                        url: req.url.clone(),
                        status: 200,
                        reason: "OK".into(),
                        headers: Vec::new(),
                        body: b"<!doctype html><html><head><title>Next Page</title></head><body><h1>Reached</h1></body></html>".to_vec(),
                        truncated: false,
                    })
                } else {
                    Ok(Response {
                        url: req.url.clone(),
                        status: 200,
                        reason: "OK".into(),
                        headers: Vec::new(),
                        body: b"<!doctype html><html><head><title>Embed Home</title><link rel=\"stylesheet\" href=\"/site.css\"></head><body><a href=\"/next\">Go Next</a></body></html>".to_vec(),
                        truncated: false,
                    })
                }
            }
        }

        let cfg = BrowserConfig::default().with_viewport(480, 320);
        let manifest = Manifest::osmium_default();
        let net = NetClient::with_transport(manifest.permission_set(), Box::new(MockSiteTransport));
        let mut browser = OsmiumBrowser::with_net_client(cfg, manifest, net);
        let mut delegate = NoopDelegate;
        let tab = browser.create_tab(&mut delegate).unwrap();

        let snap = browser.navigate(tab, "https://example.org/start", &mut delegate).unwrap();
        assert_eq!(snap.url, "https://example.org/home");
        assert_eq!(snap.title, "Embed Home");
        assert_eq!(
            browser.cookies.header_for("example.org", true).as_deref(),
            Some("os_embed=v2")
        );

        let link_rect = browser.tabs.get(&tab).unwrap().layout.links[0].rect;
        let navigated = browser
            .click_at(tab, link_rect.x + 4, link_rect.y + 4, &mut delegate)
            .unwrap();
        assert!(navigated);
        assert_eq!(browser.snapshot(tab).unwrap().title, "Next Page");
    }

    #[test]
    fn find_in_page_counts_visible_matches_case_insensitively() {
        let mut browser = OsmiumBrowser::new(BrowserConfig::default());
        let mut delegate = NoopDelegate;
        let tab = browser.create_tab(&mut delegate).unwrap();
        browser
            .load_html(
                tab,
                "osmium://find",
                "<!doctype html><html><head><title>Osmium</title><style>.osmium{color:red;}</style></head><body><h1>Osmium Engine</h1><p>Open osmium web runtime with OSMIUM media.</p><script>var x='osmium';</script></body></html>",
                Vec::new(),
                &mut delegate,
            )
            .unwrap();

        assert_eq!(browser.find_in_page(tab, "osmium").unwrap(), 3);
        assert_eq!(browser.find_in_page(tab, "   ").unwrap(), 0);
        assert_eq!(browser.find_in_page(tab, "chromium").unwrap(), 0);
    }

    #[test]
    fn custom_scratch_os_platform_drives_browser_and_framebuffer() {
        let mut scratch = osmo::ScratchOsPlatform::new("HobbyOS-0.1");
        scratch.advance_ticks_us(12_345);
        let mut browser = OsmiumBrowser::with_platform(
            BrowserConfig::for_browser("ScratchBrowser", "scratch").with_viewport(320, 180),
            Box::new(scratch),
        );
        assert_eq!(browser.os_name(), "HobbyOS-0.1");
        assert!(browser.os_capabilities().no_std_compatible);

        let mut delegate = NoopDelegate;
        let tab = browser.create_tab(&mut delegate).unwrap();
        browser
            .load_html(
                tab,
                "scratch://home",
                "<!doctype html><html><head><title>HobbyOS</title></head><body><h1>Running on Scratch OS</h1></body></html>",
                Vec::new(),
                &mut delegate,
            )
            .unwrap();
        browser.present_tab(tab).unwrap();
        assert_eq!(browser.snapshot(tab).unwrap().title, "HobbyOS");

        browser.os_clipboard_set("hello-kernel");
        assert_eq!(browser.os_clipboard_get().as_deref(), Some("hello-kernel"));
    }
}
