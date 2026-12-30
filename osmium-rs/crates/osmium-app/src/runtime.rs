//! End-to-end open-web browser coordinator connecting Bridge → Aegis → Forge → Spark → Prism.
//!
//! Opens real heavy web pages (HTML + external CSS cascade + inline/external JS + DOM + Timers +
//! Fetch/XHR + MSE `<video>`) with ThreatGuard virus/phishing/homograph/download scanning,
//! zero mobile extractor bypasses, and zero proprietary DRM blobs.

use osmium_aegis::{
    strip_tracking_params, AdBlocker, Cookie, CookieJar, DownloadScanReport, GlobalCookieMode,
    ThreatGuard, ThreatReport,
};
#[cfg(feature = "v8-jit")]
use osmium_bridge::net::{Method, Request};
use osmium_bridge::net::{HttpCache, NetClient};
use osmium_bridge::{Canvas, Manifest, Rect};
use osmium_forge::{
    extract_scripts, extract_stylesheets, hit_test_link, parse_html, render_document_with_styles,
    resolve_url, Document, PageLayout, RenderOptions,
};
#[cfg(feature = "v8-jit")]
use osmium_forge::ScriptTag;
use osmium_prism::media_backends::{AudioDecoderBackend, ClearKeySession, VideoDecoderBackend};
use osmium_prism::yt_stream::{
    extract_player_response_json, parse_player_response, OpenPlaybackPlan, YtPlayerResponse,
};
use osmium_prism::PrismPlayer;
#[cfg(feature = "v8-jit")]
use osmium_spark::js_engine::{JsEngineBackend, JsValue};
#[cfg(feature = "v8-jit")]
use osmium_spark::v8_backend::escape_js_string;
use osmium_spark::web_apis::WebApiHost;

use crate::media_pump::{MediaPump, PumpStats};

/// Rendered webpage, security verdict, stylesheet cache, and script execution snapshot.
#[derive(Clone, Debug)]
pub struct PageSession {
    pub final_url: String,
    pub title: String,
    pub security_report: ThreatReport,
    pub stylesheets_found: usize,
    pub stylesheets_applied: usize,
    pub scripts_found: usize,
    pub scripts_blocked: usize,
    pub timers_fired: usize,
    pub js_fetches_served: usize,
    pub mse_chunks_queued: usize,
    pub media_planes: Vec<Rect>,
    pub scroll_y: i32,
    pub document: Document,
    pub external_css: Vec<String>,
    pub layout: PageLayout,
    pub canvas: Canvas,
    pub clearkey_ready: bool,
    pub yt_player: Option<YtPlayerResponse>,
    pub playback_plan: Option<OpenPlaybackPlan>,
}

impl PageSession {
    /// Write the rendered webpage `Canvas` (`0xAARRGGBB` words) into a caller-owned RGBA8 buffer
    /// to avoid per-frame allocations during scrolling and 60fps presentation.
    pub fn write_rgba_into(&self, out: &mut Vec<u8>) {
        let needed = self.canvas.pixels.len() * 4;
        out.clear();
        out.reserve(needed);
        for &argb in &self.canvas.pixels {
            out.extend_from_slice(&[
                ((argb >> 16) & 0xFF) as u8,
                ((argb >> 8) & 0xFF) as u8,
                (argb & 0xFF) as u8,
                ((argb >> 24) & 0xFF) as u8,
            ]);
        }
    }

    /// Export the rendered webpage `Canvas` (`0xAARRGGBB` words) as tightly packed RGBA8 bytes.
    pub fn canvas_to_rgba(&self) -> Vec<u8> {
        let mut rgba = Vec::new();
        self.write_rgba_into(&mut rgba);
        rgba
    }

    /// Hit-test rendered `<a href>` link bounds at viewport `(x, y)`.
    pub fn link_at(&self, x: i32, y: i32) -> Option<&str> {
        hit_test_link(&self.layout, x, y)
    }
}

/// Snapshot summary compatible with compact telemetry checks.
#[derive(Clone, Debug)]
pub struct PageLoadSummary {
    pub final_url: String,
    pub title: String,
    pub media_planes: usize,
    pub clearkey_ready: bool,
}

/// Coordinates ThreatGuard security, privacy hygiene, live HTTP/2 fetching,
/// heavy CSS/DOM layout, persistent V8 JS + timers, and open-codec MSE media.
pub struct OsmiumRuntime {
    pub manifest: Manifest,
    pub jar: CookieJar,
    pub aegis: AdBlocker,
    pub threat_guard: ThreatGuard,
    pub cache: HttpCache,
    pub web_api: WebApiHost,
    pub prism: PrismPlayer,
    #[cfg(feature = "v8-jit")]
    pub v8: Option<osmium_spark::v8_backend::V8EngineBackend>,
}

impl OsmiumRuntime {
    pub fn new(incognito: bool) -> Self {
        Self {
            manifest: Manifest::osmium_default(),
            jar: CookieJar::new(incognito, GlobalCookieMode::BlockThirdParty),
            aegis: AdBlocker::with_defaults(),
            threat_guard: ThreatGuard::default(),
            cache: HttpCache::new(4 * 1024 * 1024),
            web_api: WebApiHost::new("about:blank", "Osmium"),
            prism: PrismPlayer::default(),
            #[cfg(feature = "v8-jit")]
            v8: None,
        }
    }

    pub fn load_url_with_client(&mut self, net: &NetClient, raw_url: &str) -> Result<PageLoadSummary, String> {
        let session = self.open_page(net, raw_url, Rect { x: 0, y: 0, width: 1280, height: 720 })?;
        Ok(PageLoadSummary {
            final_url: session.final_url,
            title: session.title,
            media_planes: session.media_planes.len(),
            clearkey_ready: session.clearkey_ready,
        })
    }

    /// Scan any downloaded payload with Aegis ThreatGuard before writing to disk.
    pub fn scan_download_bytes(&mut self, filename: &str, bytes: &[u8]) -> DownloadScanReport {
        self.threat_guard.scan_download(filename, bytes)
    }

    /// Parse `<meta http-equiv="refresh" content="0;url=...">` redirects into a resolved target URL.
    pub fn extract_meta_refresh_url(doc: &Document, base_url: &str) -> Option<String> {
        for id in doc.find_all("meta") {
            let node = &doc.nodes[id];
            if !node.attr("http-equiv").map_or(false, |v| v.eq_ignore_ascii_case("refresh")) {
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

    fn host_from_url(url: &str) -> String {
        let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
        rest.split(['/', '?', '#']).next().unwrap_or("").split(':').next().unwrap_or("").to_ascii_lowercase()
    }

    fn path_from_url(url: &str) -> &str {
        let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
        match rest.find('/') {
            Some(idx) => rest[idx..].split(['?', '#']).next().unwrap_or("/"),
            None => "/",
        }
    }

    #[cfg(feature = "v8-jit")]
    fn is_binary_content_type(content_type: Option<&str>) -> bool {
        let Some(ct) = content_type else { return false };
        let lower = ct.to_ascii_lowercase();
        lower.starts_with("video/")
            || lower.starts_with("audio/")
            || lower.starts_with("application/octet-stream")
            || lower.starts_with("image/")
    }

    fn now_unix_sec() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn is_same_site_host(host_a: &str, host_b: &str) -> bool {
        let a = host_a.to_ascii_lowercase();
        let b = host_b.to_ascii_lowercase();
        if a == b {
            return true;
        }
        let tail = |h: &str| {
            let parts: Vec<&str> = h.split('.').collect();
            if parts.len() >= 2 {
                format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
            } else {
                h.to_string()
            }
        };
        let ta = tail(&a);
        ta.contains('.') && ta == tail(&b)
    }

    #[cfg(feature = "v8-jit")]
    fn is_allowed_js_header(name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "accept"
                | "accept-language"
                | "content-type"
                | "range"
                | "if-none-match"
                | "if-modified-since"
                | "x-requested-with"
                | "x-csrf-token"
                | "x-xsrf-token"
                | "x-youtube-client-name"
                | "x-youtube-client-version"
                | "x-goog-visitor-id"
                | "x-goog-api-format-version"
        )
    }

    /// Store HTTP `Set-Cookie` response headers into `self.jar` honoring `GlobalCookieMode` & Incognito.
    pub fn store_response_cookies(&mut self, headers: &[(String, String)], origin_url: &str) -> usize {
        let host = Self::host_from_url(origin_url);
        if host.is_empty() {
            return 0;
        }
        let mut stored = 0usize;
        for (name, val) in headers {
            if name.eq_ignore_ascii_case("set-cookie") {
                if let Some(cookie) = Cookie::parse_set_cookie(val, &host) {
                    let third_party = !cookie.matches_domain(&host);
                    if self.jar.store(cookie, third_party) {
                        stored += 1;
                    }
                }
            }
        }
        stored
    }

    /// Navigate to a real heavy webpage URL like a standard browser:
    /// 1. Run Aegis ThreatGuard phishing / malware / homograph / HTTPS-Only checks
    /// 2. Fetch HTML (respecting tracking parameter stripping, HTTP/2 cache, & redirects)
    /// 3. Follow bounded HTML `<meta http-equiv="refresh">` redirects & ingest `Set-Cookie` headers
    /// 4. Parse DOM, fetch external `<link rel="stylesheet">` stylesheets + Aegis cosmetic CSS
    /// 5. Paint initial webpage + `<video>` planes with `render_document_with_styles`
    /// 6. Safety-scan and execute page JS in persistent V8 realm, sync `document.title`, Fetch & MSE
    pub fn open_page(
        &mut self,
        net: &NetClient,
        raw_url: &str,
        viewport: Rect,
    ) -> Result<PageSession, String> {
        let mut current_url = strip_tracking_params(raw_url);
        let mut security_report;
        let mut resp;
        let mut doc;
        let mut hops = 0usize;

        loop {
            security_report = self.threat_guard.inspect_navigation(&current_url);
            if security_report.blocked {
                return Err(format!(
                    "Blocked {:?} threat ({}): {}",
                    security_report.level,
                    security_report.host,
                    security_report.reasons.join("; ")
                ));
            }
            let target_url = security_report
                .upgraded_https_url
                .clone()
                .unwrap_or_else(|| current_url.clone());

            let nav_host = Self::host_from_url(&target_url);
            let nav_path = Self::path_from_url(&target_url);
            let nav_cookie = self.jar.header_for_request(&nav_host, nav_path, target_url.starts_with("https://"), true, true);
            let mut nav_headers = vec![("Sec-GPC", "1"), ("DNT", "1")];
            if let Some(ref c) = nav_cookie {
                nav_headers.push(("Cookie", c.as_str()));
            }
            let now_sec = Self::now_unix_sec();
            resp = net
                .fetch_with_pipeline_headers(&target_url, &nav_headers, now_sec, &mut self.cache, 8)
                .map_err(|e| format!("{:?}", e))?;
            self.store_response_cookies(&resp.headers, &resp.url);
            let html = resp.text();
            doc = parse_html(&html);

            if hops < 3 {
                if let Some(meta_next) = Self::extract_meta_refresh_url(&doc, &resp.url) {
                    let clean_next = strip_tracking_params(&meta_next);
                    if clean_next != resp.url {
                        current_url = clean_next;
                        hops += 1;
                        continue;
                    }
                }
            }
            break;
        }
        let raw_html = resp.text();
        let yt_player = extract_player_response_json(&raw_html).map(parse_player_response);
        let playback_plan = yt_player
            .as_ref()
            .and_then(|yp| OpenPlaybackPlan::select(yp, 12_000_000, 1080));
        let stylesheets = extract_stylesheets(&doc);
        let scripts = extract_scripts(&doc);

        // Fetch up to 16 external CSS stylesheets (filtered through Aegis) + append cosmetic ad-hiding rules
        let page_host = security_report.host.clone();
        let mut external_css = Vec::new();
        for href in stylesheets.iter().take(16) {
            let resolved = resolve_url(&resp.url, href);
            if self.aegis.should_block(&resolved, &page_host) {
                continue;
            }
            let css_host = Self::host_from_url(&resolved);
            let css_path = Self::path_from_url(&resolved);
            let same_site = Self::is_same_site_host(&css_host, &page_host);
            let css_cookie = self.jar.header_for_request(
                &css_host,
                css_path,
                resolved.starts_with("https://"),
                same_site,
                false,
            );
            let mut css_headers = vec![("Sec-GPC", "1"), ("DNT", "1")];
            if let Some(ref c) = css_cookie {
                css_headers.push(("Cookie", c.as_str()));
            }
            let now_sec = Self::now_unix_sec();
            if let Ok(css_resp) = net.fetch_with_pipeline_headers(&resolved, &css_headers, now_sec, &mut self.cache, 5) {
                let is_html_error = css_resp
                    .header("content-type")
                    .map(|ct| ct.to_ascii_lowercase().contains("text/html"))
                    .unwrap_or(false)
                    || css_resp.status >= 400;
                if is_html_error {
                    continue;
                }
                let text = css_resp.text();
                if !text.trim().is_empty() {
                    external_css.push(text);
                }
            }
        }
        let cosmetic_css = self.aegis.cosmetic_stylesheet_for(&security_report.host);
        if !cosmetic_css.trim().is_empty() {
            external_css.push(cosmetic_css);
        }
        let css_refs: Vec<&str> = external_css.iter().map(|s| s.as_str()).collect();
        let stylesheets_applied = css_refs.len();

        let mut canvas = Canvas::new(viewport.width.max(1), viewport.height.max(1));
        let layout = render_document_with_styles(
            &mut canvas,
            &doc,
            &css_refs,
            viewport,
            0,
            &RenderOptions::dark(),
        );

        self.web_api.location_href = resp.url.clone();
        self.web_api.set_title(&layout.title);
        self.web_api.media_source.open();

        #[allow(unused_mut)]
        let mut scripts_blocked = 0usize;
        #[allow(unused_mut)]
        let mut timers_fired = 0usize;
        #[allow(unused_mut)]
        let mut js_fetches_served = 0usize;
        #[allow(unused_mut)]
        let mut mse_chunks_queued = 0usize;

        #[cfg(feature = "v8-jit")]
        {
            let v8 = self
                .v8
                .get_or_insert_with(osmium_spark::v8_backend::V8EngineBackend::new);
            let _ = v8.bootstrap_osmium_globals(&resp.url);
            let _ = v8.seed_dom_html(&raw_html);
            if !layout.title.is_empty() {
                let esc_title = escape_js_string(&layout.title);
                let _ = v8.eval_script(&format!("globalThis.document.title = \"{}\";", esc_title));
            }
            if let Some(cookie_hdr) = self.jar.header_for_request(
                &Self::host_from_url(&resp.url),
                Self::path_from_url(&resp.url),
                resp.url.starts_with("https://"),
                true,
                true,
            ) {
                let esc_cookie = escape_js_string(&cookie_hdr);
                let _ = v8.eval_script(&format!("globalThis.document.cookie = \"{}\";", esc_cookie));
            }

            for tag in &scripts {
                let code_opt = match tag {
                    ScriptTag::Inline(src) => Some(src.clone()),
                    ScriptTag::External(src_url) => {
                        let resolved = resolve_url(&resp.url, src_url);
                        if self.aegis.should_block(&resolved, &page_host) {
                            scripts_blocked += 1;
                            None
                        } else {
                            let js_host = Self::host_from_url(&resolved);
                            let js_path = Self::path_from_url(&resolved);
                            let same_site = Self::is_same_site_host(&js_host, &page_host);
                            let js_cookie = self.jar.header_for_request(
                                &js_host,
                                js_path,
                                resolved.starts_with("https://"),
                                same_site,
                                false,
                            );
                            let mut js_headers = vec![("Sec-GPC", "1"), ("DNT", "1")];
                            if let Some(ref c) = js_cookie {
                                js_headers.push(("Cookie", c.as_str()));
                            }
                            let now_sec = Self::now_unix_sec();
                            net.fetch_with_pipeline_headers(&resolved, &js_headers, now_sec, &mut self.cache, 5)
                                .ok()
                                .map(|r| r.text())
                        }
                    }
                };
                if let Some(code) = code_opt {
                    if ThreatGuard::scan_script_safety(&code).is_some() {
                        scripts_blocked += 1;
                        continue;
                    }
                    let _ = v8.eval_script(&code);
                }
            }

            // Multi-pass heavy SPA event loop: flush due timers + resolve pending fetch()/XHR calls
            // (honoring POST bodies, Range/Content-Type headers, and corruption-free binary media bodies)
            for _ in 0..8 {
                let batch_timers = v8.tick_timers(64);
                timers_fired += batch_timers;
                let pending = v8.drain_pending_fetches_full();
                if pending.is_empty() && batch_timers == 0 {
                    break;
                }
                for pf in pending.into_iter().take(24) {
                    let resolved = resolve_url(&resp.url, &pf.url);
                    if self.aegis.should_block(&resolved, &page_host) {
                        let _ = v8.resolve_fetch(pf.id, 403, "");
                        continue;
                    }
                    let method = match pf.method.to_ascii_uppercase().as_str() {
                        "POST" => Method::Post,
                        "HEAD" => Method::Head,
                        _ => Method::Get,
                    };
                    let mut req = Request::with_method(method, &resolved)
                        .header("Sec-GPC", "1")
                        .header("DNT", "1");
                    for (hk, hv) in &pf.headers {
                        if Self::is_allowed_js_header(hk) {
                            req = req.header(hk, hv);
                        }
                    }
                    if let Some(b) = pf.body {
                        req = req.body(b.into_bytes());
                    }
                    let f_host = Self::host_from_url(&resolved);
                    let f_path = Self::path_from_url(&resolved);
                    let same_site = Self::is_same_site_host(&f_host, &page_host);
                    if let Some(cookie_hdr) = self.jar.header_for_request(
                        &f_host,
                        f_path,
                        resolved.starts_with("https://"),
                        same_site,
                        false,
                    ) {
                        req = req.header("Cookie", &cookie_hdr);
                    }
                    match net.fetch(&req) {
                        Ok(r) => {
                            js_fetches_served += 1;
                            self.store_response_cookies(&r.headers, &r.url);
                            if Self::is_binary_content_type(r.header("content-type")) {
                                let _ = v8.resolve_fetch_binary(pf.id, r.status, &r.headers, &r.body);
                            } else {
                                let _ = v8.resolve_fetch_with_headers(pf.id, r.status, &r.headers, &r.text());
                            }
                        }
                        Err(_) => {
                            let _ = v8.resolve_fetch(pf.id, 502, "");
                        }
                    }
                }
            }

            if let Ok(JsValue::String(live_title)) = v8.eval_script("globalThis.document.title") {
                let trimmed = live_title.trim();
                if !trimmed.is_empty() && trimmed != "Osmium" {
                    layout.title = trimmed.to_string();
                    self.web_api.set_title(trimmed);
                }
            }

            if let Some(mutated_html) = v8.take_dirty_dom_html() {
                doc = parse_html(&mutated_html);
                layout = render_document_with_styles(
                    &mut canvas,
                    &doc,
                    &css_refs,
                    viewport,
                    0,
                    &RenderOptions::dark(),
                );
            }

            // Move any binary WebM/fMP4 buffers passed to MSE SourceBuffer.appendBuffer() into Spark's MediaSourceHost
            for (mime, bytes) in v8.drain_mse_chunks() {
                let sb_idx = self
                    .web_api
                    .media_source
                    .source_buffers
                    .iter()
                    .position(|sb| sb.mime_type == mime)
                    .or_else(|| self.web_api.media_source.add_source_buffer(&mime).ok());
                if let Some(idx) = sb_idx {
                    if self.web_api.media_source.append_to(idx, &bytes).is_ok() {
                        mse_chunks_queued += 1;
                    }
                }
            }
        }

        let clearkey_ready = ClearKeySession::new("org.w3.clearkey").is_ok();
        let media_planes = layout.media_planes.clone();
        let title = layout.title.clone();

        Ok(PageSession {
            final_url: resp.url,
            title,
            security_report,
            stylesheets_found: stylesheets.len(),
            stylesheets_applied,
            scripts_found: scripts.len(),
            scripts_blocked,
            timers_fired,
            js_fetches_served,
            mse_chunks_queued,
            media_planes,
            scroll_y: 0,
            document: doc,
            external_css,
            layout,
            canvas,
            clearkey_ready,
            yt_player,
            playback_plan,
        })
    }

    /// Explicitly allow a flagged domain for this session and navigate.
    pub fn open_page_bypass_threat(
        &mut self,
        net: &NetClient,
        raw_url: &str,
        viewport: Rect,
    ) -> Result<PageSession, String> {
        let host = self.threat_guard.inspect_navigation(raw_url).host;
        if !host.is_empty() {
            self.threat_guard.allow_domain(&host);
        }
        self.open_page(net, raw_url, viewport)
    }

    /// Re-render an active `PageSession` at a new vertical scroll offset without re-fetching network assets.
    pub fn rerender_scroll(
        &self,
        session: &mut PageSession,
        delta_y: i32,
        opts: &RenderOptions,
    ) {
        let max_scroll = (session.layout.height as i32 - session.canvas.height as i32).max(0);
        session.scroll_y = (session.scroll_y + delta_y).clamp(0, max_scroll);
        let css_refs: Vec<&str> = session.external_css.iter().map(|s| s.as_str()).collect();
        let viewport = Rect {
            x: 0,
            y: 0,
            width: session.canvas.width,
            height: session.canvas.height,
        };
        session.layout = render_document_with_styles(
            &mut session.canvas,
            &session.document,
            &css_refs,
            viewport,
            session.scroll_y,
            opts,
        );
        session.media_planes = session.layout.media_planes.clone();
    }

    /// Resize the webpage canvas, notify V8 `window.resize`, and reflow layout cleanly.
    pub fn resize_session(
        &mut self,
        session: &mut PageSession,
        width: u32,
        height: u32,
        opts: &RenderOptions,
    ) {
        let w = width.max(64);
        let h = height.max(64);
        if session.canvas.width != w || session.canvas.height != h {
            session.canvas = Canvas::new(w, h);
        }
        #[cfg(feature = "v8-jit")]
        if let Some(v8) = self.v8.as_mut() {
            let _ = v8.sync_viewport(w, h);
        }
        self.rerender_scroll(session, 0, opts);
    }

    /// Pull any JS-mutated DOM changes back into Forge `Document`, re-layout, and repaint.
    pub fn sync_dom_if_dirty(&mut self, session: &mut PageSession, opts: &RenderOptions) -> bool {
        #[cfg(feature = "v8-jit")]
        {
            let updated = self
                .v8
                .as_mut()
                .and_then(|v8| v8.take_dirty_dom_html());
            if let Some(html) = updated {
                session.document = parse_html(&html);
                self.rerender_scroll(session, 0, opts);
                return true;
            }
        }
        #[cfg(not(feature = "v8-jit"))]
        let _ = (session, opts);
        false
    }

    /// Handle a real mouse click at viewport `(x, y)`: navigates if an `<a href>` link was hit,
    /// otherwise dispatches pointer/mouse click events into active V8 DOM listeners and repaints if dirty.
    pub fn dispatch_click(
        &mut self,
        session: &mut PageSession,
        net: &NetClient,
        x: i32,
        y: i32,
        opts: &RenderOptions,
    ) -> Result<bool, String> {
        if let Some(href) = session.link_at(x, y).map(|s| s.to_string()) {
            let target = resolve_url(&session.final_url, &href);
            let viewport = Rect {
                x: 0,
                y: 0,
                width: session.canvas.width,
                height: session.canvas.height,
            };
            let next = self.open_page(net, &target, viewport)?;
            *session = next;
            return Ok(true);
        }
        #[cfg(feature = "v8-jit")]
        if let Some(v8) = self.v8.as_mut() {
            let _ = v8.dispatch_pointer_event("pointerdown", x, y, 0);
            let _ = v8.dispatch_pointer_event("pointerup", x, y, 0);
        }
        self.sync_dom_if_dirty(session, opts);
        Ok(false)
    }

    /// Dispatch a keyboard key event into the active V8 document/input focus.
    pub fn dispatch_key(&mut self, key: &str) {
        #[cfg(feature = "v8-jit")]
        if let Some(v8) = self.v8.as_mut() {
            let _ = v8.dispatch_key_event("keydown", key, key);
        }
        #[cfg(not(feature = "v8-jit"))]
        let _ = key;
    }

    /// Dispatch a keyboard key event into V8 and repaint `session` immediately if JS mutated the DOM.
    pub fn dispatch_key_in_session(
        &mut self,
        session: &mut PageSession,
        key: &str,
        opts: &RenderOptions,
    ) -> bool {
        self.dispatch_key(key);
        self.sync_dom_if_dirty(session, opts)
    }

    /// Advance one interactive frame tick (~16ms/33ms): flush due V8 timers + `requestAnimationFrame`,
    /// fulfill newly queued `fetch()`/`XHR` calls, drain MSE chunks, and decode next media frame.
    pub fn tick_frame<'v, 'a>(
        &mut self,
        session: &mut PageSession,
        net: &NetClient,
        pump: &mut MediaPump,
        video_dec: Option<&mut (dyn VideoDecoderBackend + 'v)>,
        audio_dec: Option<&mut (dyn AudioDecoderBackend + 'a)>,
    ) -> PumpStats {
        #[cfg(feature = "v8-jit")]
        {
            let current_url = session.final_url.clone();
            if let Some(v8) = self.v8.as_mut() {
                session.timers_fired += v8.tick_timers(32);
                let _ = v8.tick_animation_frame();
                let pending = v8.drain_pending_fetches_full();
                let page_host = Self::host_from_url(&current_url);
                for pf in pending.into_iter().take(8) {
                    let resolved = resolve_url(&current_url, &pf.url);
                    if self.aegis.should_block(&resolved, &page_host) {
                        let _ = v8.resolve_fetch(pf.id, 403, "");
                        continue;
                    }
                    let method = match pf.method.to_ascii_uppercase().as_str() {
                        "POST" => Method::Post,
                        "HEAD" => Method::Head,
                        _ => Method::Get,
                    };
                    let mut req = Request::with_method(method, &resolved)
                        .header("Sec-GPC", "1")
                        .header("DNT", "1");
                    for (hk, hv) in &pf.headers {
                        if Self::is_allowed_js_header(hk) {
                            req = req.header(hk, hv);
                        }
                    }
                    if let Some(b) = pf.body {
                        req = req.body(b.into_bytes());
                    }
                    let f_host = Self::host_from_url(&resolved);
                    let f_path = Self::path_from_url(&resolved);
                    let same_site = f_host == page_host || f_host.ends_with(&format!(".{}", page_host));
                    if let Some(cookie_hdr) = self.jar.header_for_request(
                        &f_host,
                        f_path,
                        resolved.starts_with("https://"),
                        same_site,
                        false,
                    ) {
                        req = req.header("Cookie", &cookie_hdr);
                    }
                    match net.fetch(&req) {
                        Ok(r) => {
                            session.js_fetches_served += 1;
                            self.store_response_cookies(&r.headers, &r.url);
                            if Self::is_binary_content_type(r.header("content-type")) {
                                let _ = v8.resolve_fetch_binary(pf.id, r.status, &r.headers, &r.body);
                            } else {
                                let _ = v8.resolve_fetch_with_headers(pf.id, r.status, &r.headers, &r.text());
                            }
                        }
                        Err(_) => {
                            let _ = v8.resolve_fetch(pf.id, 502, "");
                        }
                    }
                }
                for (mime, bytes) in v8.drain_mse_chunks() {
                    let sb_idx = self
                        .web_api
                        .media_source
                        .source_buffers
                        .iter()
                        .position(|sb| sb.mime_type == mime)
                        .or_else(|| self.web_api.media_source.add_source_buffer(&mime).ok());
                    if let Some(idx) = sb_idx {
                        if self.web_api.media_source.append_to(idx, &bytes).is_ok() {
                            session.mse_chunks_queued += 1;
                        }
                    }
                }
                if let Ok(JsValue::String(live_title)) = v8.eval_script("globalThis.document.title") {
                    let trimmed = live_title.trim();
                    if !trimmed.is_empty() && trimmed != "Osmium" && trimmed != session.title {
                        session.title = trimmed.to_string();
                        session.layout.title = trimmed.to_string();
                    }
                }
            }
            self.sync_dom_if_dirty(session, &RenderOptions::dark());
        }
        #[cfg(not(feature = "v8-jit"))]
        let _ = net;

        self.pump_media_to_page(session, pump, video_dec, audio_dec)
    }

    /// Pump any active MSE `SourceBuffer` media chunks into decoders and composite the
    /// latest decoded video frame directly onto the webpage's `<video>` plane.
    pub fn pump_media_to_page<'v, 'a>(
        &mut self,
        session: &mut PageSession,
        pump: &mut MediaPump,
        mut video_dec: Option<&mut (dyn VideoDecoderBackend + 'v)>,
        mut audio_dec: Option<&mut (dyn AudioDecoderBackend + 'a)>,
    ) -> PumpStats {
        let mut combined = PumpStats {
            blocks_seen: 0,
            bmff_boxes_seen: 0,
            video_frames_rgba: 0,
            audio_samples_queued: 0,
            last_sync: osmium_prism::FrameAction::Present,
        };
        let sb_count = self.web_api.media_source.source_buffers.len();
        for sb_idx in 0..sb_count {
            let s = pump.pump_media_source(
                &mut self.web_api.media_source,
                sb_idx,
                video_dec.as_deref_mut(),
                audio_dec.as_deref_mut(),
            );
            combined.blocks_seen += s.blocks_seen;
            combined.bmff_boxes_seen += s.bmff_boxes_seen;
            combined.video_frames_rgba += s.video_frames_rgba;
            combined.audio_samples_queued += s.audio_samples_queued;
            combined.last_sync = s.last_sync;
        }
        if let (Some(target_rect), Some((fw, fh, rgba))) =
            (session.media_planes.first().copied(), pump.last_rgba_frame.as_ref())
        {
            session.canvas.blit_rgba_rect(target_rect, rgba, *fw, *fh);
            let composited = session.canvas_to_rgba();
            if let Ok(mut sink) = pump.frame_sink.lock() {
                *sink = Some((session.canvas.width, session.canvas.height, composited));
            }
        }
        combined
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use osmium_bridge::net::{NetTransport, Request, Response};

    struct MockWebTransport;
    impl NetTransport for MockWebTransport {
        fn fetch(&self, req: &Request) -> Result<Response, String> {
            let body = if req.url.ends_with(".css") {
                "h1 { color: #FF4F4F; }".to_string()
            } else {
                r#"<!doctype html><html><head><title>YouTube Mock</title><link rel="stylesheet" href="/watch.css"></head><body><h1>Watch</h1><a href="/next">Next Video</a><video></video><script src="/player.js"></script><script>window.ok = true;</script></body></html>"#.to_string()
            };
            Ok(Response {
                url: req.url.clone(),
                status: 200,
                reason: "OK".into(),
                headers: Vec::new(),
                body: body.into_bytes(),
                truncated: false,
            })
        }
    }

    #[test]
    fn runtime_opens_webpage_applies_css_and_blocks_phishing_and_malicious_scripts() {
        let perms = Manifest::osmium_default().permission_set();
        let net = NetClient::with_transport(perms, Box::new(MockWebTransport));
        let mut rt = OsmiumRuntime::new(false);

        // Phishing lookalike blocked before network fetch
        let blocked = rt.open_page(
            &net,
            "https://y0utube.com/login",
            Rect { x: 0, y: 0, width: 640, height: 360 },
        );
        assert!(blocked.is_err());

        // Safe navigation loads HTML + external CSS + Aegis cosmetic CSS
        let mut session = rt
            .open_page(
                &net,
                "https://www.youtube.com/watch?v=abc123&utm_source=test",
                Rect { x: 0, y: 0, width: 640, height: 360 },
            )
            .unwrap();
        assert_eq!(session.final_url, "https://www.youtube.com/watch?v=abc123");
        assert_eq!(session.title, "YouTube Mock");
        assert_eq!(session.stylesheets_found, 1);
        assert!(session.stylesheets_applied >= 1);
        assert_eq!(session.scripts_found, 2);
        assert_eq!(session.media_planes.len(), 1);
        assert_eq!(session.canvas_to_rgba().len(), 640 * 360 * 4);

        rt.rerender_scroll(&mut session, 40, &RenderOptions::dark());
        rt.resize_session(&mut session, 960, 540, &RenderOptions::dark());
        assert_eq!(session.canvas.width, 960);

        if let Some(first_link) = session.layout.links.first().cloned() {
            let navigated = rt
                .dispatch_click(
                    &mut session,
                    &net,
                    first_link.rect.x + 4,
                    first_link.rect.y + 4,
                    &RenderOptions::dark(),
                )
                .unwrap();
            assert!(navigated);
            assert!(session.final_url.ends_with("/next"));
        }
        assert!(ThreatGuard::scan_script_safety("import('coinhive');").is_some());
    }

    #[test]
    fn runtime_parses_set_cookie_meta_refresh_and_attaches_cookies() {
        struct RedirectAndCookieTransport;
        impl NetTransport for RedirectAndCookieTransport {
            fn fetch(&self, req: &Request) -> Result<Response, String> {
                if req.url.ends_with("/start") {
                    Ok(Response {
                        url: req.url.clone(),
                        status: 200,
                        reason: "OK".into(),
                        headers: vec![("Set-Cookie".into(), "os_sid=v17; Path=/; Secure".into())],
                        body: b"<head><meta http-equiv=\"refresh\" content=\"0;url=/landing\"></head><body>Redirecting</body>".to_vec(),
                        truncated: false,
                    })
                } else {
                    Ok(Response {
                        url: req.url.clone(),
                        status: 200,
                        reason: "OK".into(),
                        headers: Vec::new(),
                        body: b"<html><head><title>Landed</title></head><body><h1>Done</h1></body></html>".to_vec(),
                        truncated: false,
                    })
                }
            }
        }
        let perms = Manifest::osmium_default().permission_set();
        let net = NetClient::with_transport(perms, Box::new(RedirectAndCookieTransport));
        let mut rt = OsmiumRuntime::new(false);
        let session = rt
            .open_page(&net, "https://example.org/start", Rect { x: 0, y: 0, width: 640, height: 360 })
            .unwrap();
        assert_eq!(session.final_url, "https://example.org/landing");
        assert_eq!(session.title, "Landed");
        assert_eq!(rt.jar.header_for("example.org", true).as_deref(), Some("os_sid=v17"));
    }

    #[test]
    fn runtime_uses_wall_clock_and_isolates_samesite_cookies_on_stylesheets() {
        assert!(OsmiumRuntime::now_unix_sec() > 1_700_000_000);
        assert!(OsmiumRuntime::is_same_site_host("cdn.example.org", "www.example.org"));
        assert!(!OsmiumRuntime::is_same_site_host("cdn.other.net", "www.example.org"));
    }
}
