# `osmium-embed` — Build Your Own Browser on Osmium

`osmium-embed` is the headless, UI-agnostic multi-tab engine SDK for **Osmium** (analogous to embedding Chromium/CEF — but 100% open-source, zero-Chromium, and zero-DRM).

Build your own browser UI with **winit, egui, GTK, Qt, SwiftUI, AppKit, Win32, or a custom GPU compositor** while reusing Osmium's Aegis ThreatGuard, AdBlocker, Forge HTML/CSS layout engine, Spark Web APIs, and Prism media stack.

## Rust Quick Start

```toml
[dependencies]
osmium-embed = { path = "crates/osmium-embed" }
# Optional: enable live HTTP/2 networking, V8 JIT, and open codecs:
# osmium-embed = { path = "crates/osmium-embed", features = ["open-media", "v8-jit"] }
```

```rust
use osmium_embed::{BrowserConfig, BrowserDelegate, OsmiumBrowser};

struct MyDelegate;
impl BrowserDelegate for MyDelegate {
    fn on_custom_scheme(&mut self, url: &str) -> Option<String> {
        (url == "nova://home").then(|| "<h1>Nova Browser</h1>".into())
    }
}

let mut browser = OsmiumBrowser::new(BrowserConfig::for_browser("NovaBrowser", "nova"));
let mut delegate = MyDelegate;
let tab = browser.create_tab(&mut delegate).unwrap();
browser.navigate(tab, "nova://home", &mut delegate).unwrap();
let rgba = browser.frame_rgba(tab).unwrap(); // width * height * 4 cached RGBA8 bytes
```

Run the example:

```bash
cargo run -p osmium-embed --example minimal_browser
```

## C / C++ / Python / Go / Swift / Zig Embedding

Build the shared or static library (`cdylib` / `staticlib`):

```bash
cargo build --release -p osmium-embed
```

Include `crates/osmium-embed/include/osmium_embed.h` and link against `libosmium_embed.so` / `libosmium_embed.dylib` / `osmium_embed.dll`.

- Every navigation automatically enforces Aegis `ThreatGuard` + `AdBlocker`, reuses `HttpCache`, manages `CookieJar` cookies, follows `<meta http-equiv="refresh">` redirects, and loads external `<link rel="stylesheet">` stylesheets.
- Call `browser.click_at(tab, x, y, &mut delegate)` (or `osmium_tab_click` in C) to hit-test and navigate `<a href>` links directly from pointer coordinates.
- Call `browser.find_in_page(tab, query)` (or `osmium_tab_find_count` in C) to count case-insensitive matches across visible page text while ignoring `<head>`, `<script>`, and `<style>` blocks.
- All strings returned by `osmium_tab_title` and `osmium_tab_url` must be freed with `osmium_string_free`.
- `osmium_tab_frame_rgba` copies tightly-packed RGBA8 bytes into a caller-owned buffer (pass `NULL` to query the required length).
