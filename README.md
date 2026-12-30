<div align="center">
  <img src="osmium-rs/assets/osmium-icon.svg" alt="Osmium Logo" width="84" height="84" />
  <h1>Osmium</h1>
  <p><strong>A 100% open-source, zero-Chromium, zero-DRM browser engine and standalone browser written in Rust.</strong></p>
  <p>
    <img src="https://img.shields.io/badge/Rust-2021%20Edition-000000?style=flat-square&logo=rust" alt="Rust 2021" />
    <img src="https://img.shields.io/badge/Chromium-0%25-10b981?style=flat-square" alt="Zero Chromium" />
    <img src="https://img.shields.io/badge/DRM-None%20(Open--Web%20Only)-0ea5e9?style=flat-square" alt="Zero Proprietary DRM" />
    <img src="https://img.shields.io/badge/YouTube-VP9%20%7C%20AV1%20%7C%20Opus-ef4444?style=flat-square" alt="YouTube Open Codecs" />
    <img src="https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux-6366f1?style=flat-square" alt="Cross Platform" />
    <img src="https://img.shields.io/badge/License-Apache%202.0-64748b?style=flat-square" alt="Apache 2.0" />
  </p>
</div>

---

Osmium (`Os`, Element 76) is an independent, modular Rust browser engine (`osmium-rs/`) paired with a single-header C/C++ Embedder SDK (`osmium-rs/sdk/osmium_sdk.h`), a `#![no_std]` OS portability layer (`osmo`), and an optional companion web workbench (`website/`).

**Built without proprietary DRM or extractor bypasses by choice:** We intentionally chose **not** to include commercial DRM systems (Widevine, PlayReady, or FairPlay) or mobile API scraping/extractor spoofing (`Android`/`iOS` player bypasses). Most users stream commercial OTT catalogs (Netflix, Hotstar, Prime) in dedicated apps—keeping Osmium completely free of closed-source CDM blobs lets the entire stack stay 100% open-source while browsing standard web pages and playing standard YouTube videos, Shorts, livestreams, and ClearKey open-web media like a real desktop browser.

## Why Osmium Has Zero Proprietary DRM

- **No Widevine, PlayReady, or FairPlay:** Osmium contains zero proprietary CDM binaries or commercial license wrappers.
- **Real Open-Web Browser (No Extractor Hacks):** `OsmiumRuntime::open_page` fetches real desktop HTML, discovers external stylesheets and `<script>` tags, runs page bundles in a persistent V8 realm (`window`, DOM, `EventTarget`, `MutationObserver`, `ResizeObserver`, `IntersectionObserver`, `customElements`, `fetch()`, `MediaSource`/`SourceBuffer`), and composites decoded `<video>` frames directly onto the webpage `Canvas`.
- **Standard YouTube over Open Codecs:** Creator uploads, music/tech channels, Shorts, livestreams, captions, and HTML5 video play unencrypted over VP9, AV1, H.264, Opus, and AAC.
- **ClearKey EME supported:** W3C `org.w3.clearkey` open-web session negotiation works out of the box.
- **Clean handling on locked content:** If a page requests a proprietary key system (`com.widevine.alpha`, etc.), Osmium returns a clear, polite notice (`"Protected playback (DRM) isn't enabled in this open-source browser."`) instead of crashing.

## Architecture

| Crate | Role | Key Capabilities |
| :--- | :--- | :--- |
| **`osmo`** | Universal OS abstraction | Zero-dependency `#![no_std]` + `alloc` OS driver (`OsPlatform`, clocks, framebuffer, audio DAC, input events, clipboard, touch, HiDPI milli-scale, power/thermal states, and `#[repr(C)] OsmiumHostVTable`) |
| **`osmium-bridge`** | Host & network layer | Host transport contract (`ABI_VERSION = 3`), sandbox permissions, `Canvas::blit_rgba_rect` video-to-page compositor, LRU `HttpCache`, `fetch_with_pipeline_headers`, RFC 9113 HTTP/2 frames, RFC 7541 HPACK table, `WsFrame`, optional TLS 1.3 + HTTP/2 / HTTP/3 |
| **`osmium-aegis`** | Security, privacy & blocking | **`ThreatGuard`** (phishing typosquatting with multi-part public suffix matching, punycode/Unicode homograph guard, `user@host` trap block, URL-path executable screening, HTTPS-Only auto-upgrade, cryptominer JS scanner, and EICAR/PE/ELF/double-extension download quarantine), Cookie Jar (RFC 6265 `Domain` suffix guard, `SameSite`, `Secure`), `CspPolicy`, `PermissionsPolicy`, EasyList + CNAME-cloak blocking, cosmetic CSS, zero-on-drop Incognito |
| **`osmium-forge`** | HTML, CSS & layout | HTML5 entity-decoding parser with implicit optional tag auto-closing and void elements, `render_document_with_styles` with rightmost-selector `StyleSheetIndex`, `@media` & `@layer` unwrapping, `+`/`~` sibling combinators, `!important` cascade priority, compound/nested `var()`, recursive-descent `calc()`, `clamp()`, `hsl()`, `margin: auto`, `position: sticky`, Flexbox & CSS Grid, `ShadowRoot` painting, viewport culling, `hit_test_link`, optional `taffy`, `cosmic-text`, and `wgpu` |
| **`osmium-spark`** | JavaScript & Web APIs | Persistent standalone `v8` realm (`v8::Global<v8::Context>` + `v8::TryCatch`), step-limited `BytecodeVm`, overflow-safe `FrameScheduler`, binary-safe `fetch()` bridge, live DOM subtree parser & dirty serializer (`dataset` Proxy, `innerHTML`, `style` proxy), real MSE `SourceBuffer`, `OSMIUM_JS_BOOTSTRAP` (`Osmium/3.5`) with `Intl`, Streams, `Blob`/`File`, `structuredClone`, `AbortSignal`, ClearKey-only EME |
| **`osmium-prism`** | Adaptive media | Pure-Rust **`fmp4`** demuxer, **`yt_stream`** desktop `ytInitialPlayerResponse` parser (strict DRM filter), recursive WebM/EBML demuxer, `MseSourceBuffer`, quote-aware HLS & boundary-aware DASH MPD parsers, WebVTT captions, branch-free BT.709 `I420`-to-`RGBA8` + bilinear scaler, EWMA ABR, ClearKey EME, linear RMS meter & DSP, optional `rusty_vp9`, `dav1d`, `openh264`, `audiopus`, `symphonia` |
| **`osmium-embed`** | Embedder SDK & C ABI v15 | Headless multi-tab `OsmiumBrowser` (`rlib`, `cdylib`, `staticlib`), `HttpCache`, `CookieJar`, `click_at`, `find_in_page`, `BrowserConfig`, `BrowserDelegate` custom URL schemes (`osmium://`), zero-alloc RGBA framebuffers, and `include/osmium_embed.h` / `sdk/osmium_sdk.h` C ABI |
| **`osmium-app`** | Desktop shell & runtime | `OsmiumRuntime` (`open_page`, live V8-to-Forge DOM re-rendering, scroll/click/key/resize), `NativeYoutubeRunner`, `MediaPump` WebM + fMP4 demuxing, codec-matched decoder auto-init (`AV1`/`H.264`/`VP9`/`Opus`/`AAC`), bilinear `winit` + `softbuffer` desktop window (`F`/`F11` fullscreen) + lazy `cpal` speakers |

## Quick Start

### 1. Rust Engine (`osmium-rs`)

The default build is **offline and dependency-free** so unit tests run cleanly on any machine or GitHub Actions runner:

```bash
cd osmium-rs
cargo test --workspace
cargo run -p osmium-app

# Inspect any URL for phishing, homograph lookalikes, or malware before opening
cargo run -p osmium-app -- --scan https://y0utube.com/login
```

Enable live webpage navigation, persistent V8 execution, open-source codecs, audio speakers, and the native desktop window via Cargo features:

```bash
# Open real YouTube in Osmium with full open-web engine (live TLS 1.3 + ThreatGuard + persistent V8 + VP9/AV1/H.264/Opus/AAC + interactive 60fps window + speakers)
cargo run -p osmium-app --features full-open -- --open https://www.youtube.com/watch?v=dQw4w9WgXcQ --window

# Or pass any URL directly after --open (or positionally)
cargo run -p osmium-app --features full-open -- https://www.youtube.com --window

# Live open-media codecs + speakers without V8/window overhead
cargo run -p osmium-app --features open-media -- --open https://www.youtube.com/watch?v=dQw4w9WgXcQ

# Real host TLS 1.3 + HTTP/2 + Brotli/Gzip sockets only
cargo run -p osmium-app --features live-net

# Open the native desktop window shell (F11 toggles borderless fullscreen)
cargo run -p osmium-app --features desktop-shell -- --window

# Experimental HTTP/3 QUIC transport
RUSTFLAGS='--cfg reqwest_unstable' cargo run -p osmium-app --features http3
```

| Feature Flag | Underlying Open-Source Crate | Subsystem |
| :--- | :--- | :--- |
| `live-net` | `reqwest` 0.12 + `rustls` | TLS 1.3, HTTP/2, Brotli/Gzip networking |
| `http3` | `reqwest/http3` | Experimental HTTP/3 QUIC transport |
| `taffy-layout` | `taffy` 0.7 | CSS Flexbox & Grid layout tree solver |
| `text-shaping` | `cosmic-text` 0.12 | HarfBuzz-class complex script & bidi shaping |
| `gpu-wgpu` | `wgpu` 24 | Cross-platform GPU layer compositing adapter |
| `v8-jit` | `v8` 130 (`rusty_v8`) | Persistent standalone ES2024+ optimizing JIT realm (zero Chromium) |
| `openh264-video` | `openh264` 0.6 | Software H.264 Annex-B video decoding (`I420`) |
| `dav1d-av1` | `dav1d` 0.10 | Software AV1 OBU video decoding (`I420`) |
| `vp9-video` | `rusty_vp9` 0.4 | Pure-Rust VP9 video decoding (`I420`, zero C/FFI) |
| `symphonia-audio` | `symphonia` 0.5 | Pure-Rust AAC, MP3, Vorbis & FLAC decoding |
| `opus-audio` | `audiopus` 0.2 | 48kHz stereo Opus audio decoding (`f32` PCM) |
| `desktop-shell` | `winit` 0.30 + `softbuffer` 0.4 | Native OS window, RGBA frame presenter, 60fps tick, mouse/key input & `F11` fullscreen |
| `audio-out` | `cpal` 0.15 | Cross-platform `f32` speaker output stream |
| `open-media` | `live-net` + `vp9-video` + `opus-audio` + `openh264-video` + `symphonia-audio` + `audio-out` | Live networking + open video/audio codecs + speakers |
| `full-open` | All flags above except experimental `http3` | Complete open-source standalone browser stack (`V8` + codecs + layout + window + speakers) |

### 2. Single-Header C / C++ Embedder SDK (`osmium-rs/sdk/osmium_sdk.h`)

Build `osmium-embed` (`cargo build --release -p osmium-embed`) and drop `osmium-rs/sdk/osmium_sdk.h` into any C99 or C++17 project to embed headless multi-tab browsing, custom URL schemes, or a bare-metal `OsmiumHostVTable` backend.

### 3. Companion Web Workbench (`website/`)

All website pages, static downloads (`download.html`, `docs.html`), and the Vite + React + Tailwind workbench live inside `website/` so they can be removed cleanly without affecting `osmium-rs/`: open real websites in `Live Frame`, load any YouTube URL or local/open media stream in Prism, design custom embedder browsers with live preview and starter code export in **Engine Status → Build a Browser** (`osmium://engine`), customize typography, accent colors, startup tab restoration, and privacy/clear-on-exit rules in Settings (`osmium://settings`), and run with isolated clock ticks, debounced persistence, and vendor chunk splitting.

```bash
npm install
npm run dev      # Starts on http://localhost:3000
npm run build    # Production bundle
npm run lint     # TypeScript type check
```

## Layout & Rendering Guarantees (Midoa)

1. **Accurate Scroll Math:** Offset calculation (`self.y - self.scroll`) ensures downward scrolling advances page content smoothly with aligned link hit-testing.
2. **Painted `<pre>` Code Panels:** Renders rounded code background panels with crisp borders behind `<pre>` blocks.
3. **Full Descendant Combinators:** Walks ancestor chains accurately so scoped rules like `#main p` match only descendants inside `#main`.
4. **CSS Variables & Box Properties:** Full `--var` / `var()`, `calc()`, `clamp()`, `margin`, `padding`, `border`, and `border-radius` support.

## Continuous Integration & Honest Scope

Cross-platform checks run automatically via [`.github/workflows/osmium-ci.yml`](.github/workflows/osmium-ci.yml) on **Linux**, **Windows**, and **macOS** (`cargo fmt --check`, `cargo test --workspace`, and `cargo build --workspace --release`).

> **Note:** Default CI builds run the dependency-free offline workspace so GitHub Actions stays fast and deterministic. To browse real websites and play standard YouTube locally (`--open https://www.youtube.com/watch?v=... --window`), compile with `--features full-open` so live TLS, persistent V8 JavaScript, open media codecs, window presentation, and audio output are all enabled.

## License

Licensed under the [Apache-2.0](osmium-rs/Cargo.toml) license.
