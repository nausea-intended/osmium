//! Minimal example demonstrating how to build a custom browser on top of `osmium-embed`
//! with your own product name, custom `nova://` URL scheme, and event delegate.
//!
//! Run with: `cargo run -p osmium-embed --example minimal_browser`

use osmium_embed::{BrowserConfig, BrowserDelegate, BrowserEvent, OsmiumBrowser, TabId};

struct NovaDelegate;

impl BrowserDelegate for NovaDelegate {
    fn on_custom_scheme(&mut self, url: &str) -> Option<String> {
        match url {
            "nova://home" => Some(
                "<!doctype html><html><head><title>Nova Home</title></head>\
                 <body><h1>Nova Browser</h1><p>Custom UI powered by the zero-Chromium Osmium engine.</p></body></html>"
                    .to_string(),
            ),
            _ => None,
        }
    }

    fn on_event(&mut self, event: BrowserEvent) {
        match event {
            BrowserEvent::TitleChanged { tab, title } => {
                println!("[tab {}] title -> {}", tab.0, title);
            }
            BrowserEvent::NavigationBlocked { tab, report } => {
                println!("[tab {}] BLOCKED {}: {:?}", tab.0, report.url, report.reasons);
            }
            _ => {}
        }
    }
}

fn main() {
    let config = BrowserConfig::for_browser("NovaBrowser", "nova")
        .with_viewport(1280, 720)
        .with_security(true, true, true);

    let mut browser = OsmiumBrowser::new(config);
    let mut delegate = NovaDelegate;

    let tab: TabId = browser.create_tab(&mut delegate).expect("create tab");
    let snap = browser.navigate(tab, "nova://home", &mut delegate).expect("navigate");
    let rgba_bytes = browser.frame_rgba(tab).expect("framebuffer").len();

    println!(
        "{} ready | tab={} | title='{}' | framebuffer={} bytes | render={}us",
        browser.config().product_name,
        snap.id.0,
        snap.title,
        rgba_bytes,
        snap.last_render_us
    );
}
