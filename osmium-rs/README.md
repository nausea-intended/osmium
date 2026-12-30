# Osmium Engine (`osmium-rs`)

Modular, 100% open-source, zero-Chromium, **zero-DRM** Rust browser workspace. See the [root README](../README.md) for the full overview, no-DRM design policy, and Cargo feature table.

## Crates

- **`crates/osmo`** — Zero-dependency `#![no_std]` + `alloc` Universal OS Abstraction Layer (`OsPlatform`, clocks, framebuffer, audio DAC, input events, clipboard capability, touch support, HiDPI milli-scale, power/thermal states, network type, and `#[repr(C)] OsmiumHostVTable`).
- **`crates/osmium-bridge`** — Host bridge, sandbox permissions, `Canvas::blit_rgba_rect` video-to-page compositor, `fetch_with_pipeline_headers` with relative `Location` redirect resolution, LRU `HttpCache`, optional **`live_transport::LiveNetTransport`**, HTTP/2 frames, RFC 7541 HPACK table, `WsFrame`, CORS, and byte-range helpers.
- **`crates/osmium-aegis`** — **`ThreatGuard`** (virus/malware URL feeds, brand typosquatting with multi-part public suffix matching, punycode/Unicode homograph guard, `user@host` trap protection, URL-path executable screening ignoring query strings, HTTPS-Only auto-upgrade, cryptominer/mining-pool/`wasmminer`/`jsecoin`/`new Function(atob())` JS scanner, and EICAR/PE/ELF/double-extension download quarantine), Cookie Jar (RFC 6265 `Domain` suffix guard, `Max-Age<=0` deletion, `header_for_request` enforcing `SameSite`, `Secure`, and path matching), expanded tracking-param stripping, `CspPolicy` (`data:`/`blob:`/`http:`/`ws:`/`wss:`), `PermissionsPolicy`, `ReferrerPolicy`, `PRIVACY_HEADERS` (`Sec-GPC`/`DNT`), EasyList host/separator boundary matching, cosmetic CSS, and zero-on-drop Incognito.
- **`crates/osmium-forge`** — HTML5 entity-decoding parser with implicit tag auto-closing (`<p>`, `<li>`, `<td>`, `<tr>`, `<option>`) and full void elements, `render_document_with_styles` with rightmost-selector `StyleSheetIndex` (`by_id`/`by_class`/`by_tag`/`universal`), `@media` & `@layer` unwrapping, `+`/`~` sibling combinators, `!important` cascade priority, compound/nested `var(--token, fallback)`, full recursive-descent `calc()`, `hsl()`, gradient color-stop extraction & named colors, `margin`/`padding`/`border` edges (`margin: auto` centering), `position: sticky`, `font-weight: bold`, `text-decoration: underline`, `white-space: nowrap`, `width`/`max-width`/`min-height`, `justify-content`, `flex-direction: column` gap + `flex-wrap`, multi-row CSS Grid track advancing (`grid-template-columns: repeat(...)`), `text-align`, `-webkit-line-clamp` + greedy word wrapping, `overflow: hidden` canvas clipping, direct container text painting, linear-time exact container box measurement, recursive `ShadowRoot` painting, `TextMeasureCache(1024)`, viewport culling, `hit_test_link`, and optional **`native_backends`** (`taffy-layout`, `cosmic-text`, `gpu-wgpu`).
- **`crates/osmium-spark`** — Persistent standalone **`v8_backend::V8EngineBackend`** (`v8::Global<v8::Context>` + `v8::TryCatch` + `escape_js_string` + `drain_pending_fetches_full` + base64 `resolve_fetch_binary` + `seed_dom_html` / `take_dirty_dom_html`), real MSE `SourceBuffer.buffered` `TimeRanges`/`remove()`/`MediaSource.duration`, heavy-SPA `OSMIUM_JS_BOOTSTRAP` (`Osmium/1.7`) with `POST`/headers/binary `fetch()`, live DOM tree mutations + live `dataset` Proxy + `toggleAttribute`/`getAttributeNames`/`replaceChildren` + dirty serialization, overflow-safe `FrameScheduler`, full JSON escape & UTF-16 surrogate-pair decoding, `Intl`, Streams, `Blob`/`File`, `URL.canParse`, circular/typed `structuredClone`, `AbortSignal.timeout`/`any`, `CSS.supports`/`escape`, `navigator.sendBeacon`, `AudioContext`, `MediaSession`, `indexedDB`, `serviceWorker` + `caches`, `DOMParser`, `ShadowRoot`, ClearKey-only EME, step-limited **`BytecodeVm`**, and **`web_apis::WebApiHost`**.
- **`crates/osmium-prism`** — Adaptive media engine with pure-Rust **`fmp4`** fragmented MP4 demuxer with overflow-safe box & NAL bounds (`moov`/`avcC`→Annex-B/`mp4a`+`esds` AAC config/`mvex`/`moof`/`trun`/`mdat`), **`yt_stream`** desktop `ytInitialPlayerResponse` parser with zero-alloc key scanning & UTF-16 surrogate decoding (strict DRM filtering), **recursive WebM/EBML stream demuxer** (`TimecodeScale`-scaled block timestamps with `i128` math), `MseSourceBuffer` (exact-range dedup, `buffered_ranges`/`remove_range`), quote-aware HLS `CODECS` parser, boundary-aware DASH MPD parser, WebVTT (`MM:SS.mmm` + `NOTE`/`STYLE` skip + `plain_text()` + sorted lookup), **branch-free BT.709 `I420`-to-`RGBA8` + bilinear scaler** (`yuv`), EWMA ABR, captions, ClearKey EME (`org.w3.clearkey` only; zero Widevine/PlayReady/FairPlay), and optional **`native_decoders`** (`SymphoniaAudioDecoder::from_aac_config`).
- **`crates/osmium-embed`** — Headless multi-tab embedder SDK (`rlib`, `cdylib`, `staticlib`) with `OsmiumBrowser`, `find_in_page` / `osmium_tab_find_count` visible-text search, `BrowserConfig`, `BrowserDelegate` custom URL schemes, cached zero-alloc RGBA framebuffers, and `include/osmium_embed.h` C ABI for building custom browsers on Osmium with any UI toolkit.
- **`crates/osmium-app`** — End-to-end native YouTube & heavy-page browser pipeline with **`runtime::OsmiumRuntime`** (wall-clock `HttpCache` timestamps, `SameSite`-isolated stylesheet/script/fetch cookies, `POST`/headers/binary `fetch()`), **`youtube_runner::NativeYoutubeRunner`** (DASH byte-range streaming with `index_range`-safe seeking, WebVTT caption loader, `Space`/`K` play/pause, `M` mute, `J`/`L`/`←`/`→` ±5s seek), **`MediaPump`** (WebM + stateful fMP4 demuxing with video-only clock safety), codec-matched decoder selection (`AV1`/`H.264`/`VP9`/`Opus`/`AAC` auto-init), **`--open <url>`** & **`--scan <url>`** CLI modes, and bilinear 60fps **`desktop`** host (`run_desktop_window_interactive`, `F`/`F11` fullscreen, lazy `cpal` speakers).
- **`sdk/osmium_sdk.h`** — Single-header C99/C++17 embedder SDK bundling full C ABI v15 declarations and `OsmiumHostVTable`.

Workspace `[profile.release]` enables `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, and `strip = "symbols"`.

## Build & Test

```bash
cd osmium-rs

# Offline default build & tests (zero extra crates required)
cargo test --workspace
cargo run -p osmium-app
cargo run -p osmium-app -- --scan https://y0utube.com/login

# Open real YouTube in Osmium (TLS 1.3 + persistent V8 + DOM/Fetch/MSE + open codecs + window + speakers)
cargo run -p osmium-app --features full-open -- --open https://www.youtube.com/watch?v=dQw4w9WgXcQ --window

# Or pass a URL positionally with live-media codecs + speakers
cargo run -p osmium-app --features open-media -- https://www.youtube.com/watch?v=dQw4w9WgXcQ

# Open standalone native desktop window (F11 toggles borderless fullscreen)
cargo run -p osmium-app --features desktop-shell -- --window

# Experimental HTTP/3 QUIC
RUSTFLAGS='--cfg reqwest_unstable' cargo run -p osmium-app --features http3
```
