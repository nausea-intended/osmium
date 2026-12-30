//! Optional feature-gated V8 ES2024+ optimizing JIT backend (`--features v8-jit`).
//!
//! Uses standalone `v8` (`rusty_v8`) with a persistent `Global<v8::Context>` per page
//! so multiple `<script>` tags, `fetch()`, `MediaSource`, and DOM globals share one realm
//! without Chromium. Disabled by default so offline CI builds cleanly without V8 binaries.

#[cfg(feature = "v8-jit")]
use crate::js_engine::{JsCompileTier, JsEngineBackend, JsError, JsValue};

/// Returns the active Spark engine backends compiled into this binary.
pub fn compiled_js_backends() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut list = vec!["spark-bytecode-vm"];
    #[cfg(feature = "v8-jit")]
    list.push("v8-jit");
    list
}

#[cfg(feature = "v8-jit")]
static V8_INIT: std::sync::Once = std::sync::Once::new();

/// Escape an arbitrary UTF-8 string safely for embedding inside a double-quoted JS literal.
pub fn escape_js_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\u0000"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

/// Encode raw binary media bytes as RFC 4648 base64 for corruption-free JS `Response.arrayBuffer()`.
pub fn base64_encode_bytes(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = if chunk.len() > 1 { chunk[1] as usize } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as usize } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) & 63] as char);
        out.push(TABLE[(n >> 12) & 63] as char);
        out.push(if chunk.len() > 1 { TABLE[(n >> 6) & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[n & 63] as char } else { '=' });
    }
    out
}

/// Structured HTTP request emitted by page JS `fetch()` / `XMLHttpRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingFetch {
    pub id: u64,
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

/// Standalone V8 Isolate with a persistent `Global<v8::Context>` (`--features v8-jit`).
/// Note field order: `context` MUST precede `isolate` so `Global<Context>` drops first.
#[cfg(feature = "v8-jit")]
pub struct V8EngineBackend {
    context: v8::Global<v8::Context>,
    isolate: v8::OwnedIsolate,
}

#[cfg(feature = "v8-jit")]
impl V8EngineBackend {
    pub fn new() -> Self {
        V8_INIT.call_once(|| {
            let platform = v8::new_default_platform(0, false).make_shared();
            v8::V8::initialize_platform(platform);
            v8::V8::initialize();
        });
        let mut isolate = v8::Isolate::new(Default::default());
        let context = {
            let pinned = std::pin::pin!(v8::HandleScope::new(&mut isolate));
            let scope = &mut pinned.init();
            let ctx = v8::Context::new(scope, Default::default());
            v8::Global::new(scope, ctx)
        };
        Self { context, isolate }
    }

    pub fn bootstrap_osmium_globals(&mut self, location_href: &str) -> Result<JsValue, JsError> {
        let escaped = escape_js_string(location_href);
        self.eval_script(&format!(
            "{}\nglobalThis.location = new globalThis.URL(\"{}\");\nglobalThis.document.URL = \"{}\";",
            crate::web_apis::OSMIUM_JS_BOOTSTRAP,
            escaped,
            escaped
        ))
    }

    /// Flush due `setTimeout` / `setInterval` callbacks in the persistent V8 realm.
    pub fn tick_timers(&mut self, max_batch: usize) -> usize {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        match self.eval_script(&format!(
            "globalThis.__osmium_tick_timers({}, {})",
            now_ms.saturating_add(32),
            max_batch
        )) {
            Ok(JsValue::Number(n)) => n.max(0.0) as usize,
            _ => 0,
        }
    }

    /// Flush queued `requestAnimationFrame` callbacks in sync with the 60fps window pump.
    pub fn tick_animation_frame(&mut self) -> usize {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        match self.eval_script(&format!("globalThis.__osmium_tick_raf({})", now_ms)) {
            Ok(JsValue::Number(n)) => n.max(0.0) as usize,
            _ => 0,
        }
    }

    /// Dispatch a real OS pointer/mouse event into V8 DOM listeners.
    pub fn dispatch_pointer_event(&mut self, kind: &str, x: i32, y: i32, button: u8) -> bool {
        let k = escape_js_string(kind);
        self.eval_script(&format!(
            "globalThis.__osmium_dispatch_pointer(\"{}\", {}, {}, {})",
            k, x, y, button
        ))
        .is_ok()
    }

    /// Dispatch a real OS keyboard event into the focused V8 element / `document.body`.
    pub fn dispatch_key_event(&mut self, kind: &str, key: &str, code: &str) -> bool {
        let t = escape_js_string(kind);
        let k = escape_js_string(key);
        let c = escape_js_string(code);
        self.eval_script(&format!(
            "globalThis.__osmium_dispatch_key(\"{}\", \"{}\", \"{}\")",
            t, k, c
        ))
        .is_ok()
    }

    /// Synchronize `window.innerWidth` / `innerHeight` after an OS window resize and fire `resize`.
    pub fn sync_viewport(&mut self, width: u32, height: u32) -> bool {
        self.eval_script(&format!(
            "globalThis.__osmium_resize_viewport({}, {})",
            width, height
        ))
        .is_ok()
    }

    /// Seed the V8 live DOM tree from initial parsed page HTML without marking it dirty.
    pub fn seed_dom_html(&mut self, html: &str) -> bool {
        let mut end = html.len().min(512 * 1024);
        while end > 0 && !html.is_char_boundary(end) {
            end -= 1;
        }
        let escaped = escape_js_string(&html[..end]);
        self.eval_script(&format!("globalThis.__osmium_seed_dom(\"{}\")", escaped))
            .is_ok()
    }

    /// If page JS mutated the DOM (`innerHTML`, `appendChild`, `style`, attributes), drain and serialize updated HTML.
    pub fn take_dirty_dom_html(&mut self) -> Option<String> {
        match self.eval_script("globalThis.__osmium_take_dirty_dom()") {
            Ok(JsValue::String(html)) if !html.is_empty() => Some(html),
            _ => None,
        }
    }

    /// Drain queued JS `fetch()` requests `(id, method, url)` emitted by page scripts.
    pub fn drain_pending_fetches(&mut self) -> Vec<(u64, String, String)> {
        let Ok(JsValue::String(raw)) = self.eval_script("globalThis.__osmium_drain_fetches()") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for chunk in raw.split("},{") {
            let clean = chunk.trim_matches(|c| c == '[' || c == ']' || c == '{' || c == '}');
            let id = clean
                .split(',')
                .find_map(|p| p.trim().strip_prefix("\"id\":"))
                .and_then(|v| v.trim().parse::<u64>().ok());
            let method = crate::extract_json_string_field(&format!("{{{}}}", clean), "method")
                .unwrap_or_else(|| "GET".into());
            let url = crate::extract_json_string_field(&format!("{{{}}}", clean), "url");
            if let (Some(fid), Some(u)) = (id, url) {
                out.push((fid, method, u));
            }
        }
        out
    }

    /// Drain queued JS `fetch()` requests with full `method`, `headers`, and `body`.
    pub fn drain_pending_fetches_full(&mut self) -> Vec<PendingFetch> {
        let Ok(JsValue::Number(count_f)) = self.eval_script("globalThis.__osmium_take_fetch_batch()") else {
            return Vec::new();
        };
        let count = count_f.max(0.0) as usize;
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let id = match self.eval_script(&format!("globalThis.__osmium_fetch_batch[{}].id", i)) {
                Ok(JsValue::Number(n)) => n.max(0.0) as u64,
                _ => continue,
            };
            let method = match self.eval_script(&format!("globalThis.__osmium_fetch_batch[{}].method", i)) {
                Ok(JsValue::String(s)) => s,
                _ => "GET".to_string(),
            };
            let url = match self.eval_script(&format!("globalThis.__osmium_fetch_batch[{}].url", i)) {
                Ok(JsValue::String(s)) => s,
                _ => continue,
            };
            let body = match self.eval_script(&format!("globalThis.__osmium_fetch_batch[{}].body", i)) {
                Ok(JsValue::String(s)) => Some(s),
                _ => None,
            };
            let mut headers = Vec::new();
            if let Ok(JsValue::Number(h_len)) = self.eval_script(&format!(
                "Object.keys(globalThis.__osmium_fetch_batch[{}].headers || {{}}).length",
                i
            )) {
                for hi in 0..(h_len.max(0.0) as usize).min(32) {
                    if let Ok(JsValue::String(k)) = self.eval_script(&format!(
                        "Object.keys(globalThis.__osmium_fetch_batch[{}].headers)[{}]",
                        i, hi
                    )) {
                        let esc_k = escape_js_string(&k);
                        if let Ok(JsValue::String(v)) = self.eval_script(&format!(
                            "String(globalThis.__osmium_fetch_batch[{}].headers[\"{}\"] ?? \"\")",
                            i, esc_k
                        )) {
                            headers.push((k, v));
                        }
                    }
                }
            }
            out.push(PendingFetch { id, method, url, headers, body });
        }
        let _ = self.eval_script("globalThis.__osmium_fetch_batch = [];");
        out
    }

    fn headers_to_json(headers: &[(String, String)]) -> String {
        let mut s = String::from("{");
        for (idx, (k, v)) in headers.iter().enumerate() {
            if idx > 0 {
                s.push(',');
            }
            s.push('"');
            s.push_str(&escape_js_string(&k.to_ascii_lowercase()));
            s.push_str("\":\"");
            s.push_str(&escape_js_string(v));
            s.push('"');
        }
        s.push('}');
        s
    }

    /// Resolve a previously queued JS `fetch()` call back into the active V8 Promise.
    pub fn resolve_fetch(&mut self, id: u64, status: u16, body: &str) -> Result<(), JsError> {
        self.resolve_fetch_with_headers(id, status, &[], body)
    }

    /// Resolve a text JS `fetch()` call with real HTTP response headers.
    pub fn resolve_fetch_with_headers(
        &mut self,
        id: u64,
        status: u16,
        headers: &[(String, String)],
        body: &str,
    ) -> Result<(), JsError> {
        let escaped = escape_js_string(body);
        let hdr_json = escape_js_string(&Self::headers_to_json(headers));
        let call = format!(
            "globalThis.__osmium_resolve_fetch({}, {}, \"{}\", \"{}\")",
            id, status, escaped, hdr_json
        );
        self.eval_script(&call).map(|_| ())
    }

    /// Resolve a binary JS `fetch()` call (VP9/AV1/fMP4/WebM media chunks) without UTF-8 loss.
    pub fn resolve_fetch_binary(
        &mut self,
        id: u64,
        status: u16,
        headers: &[(String, String)],
        bytes: &[u8],
    ) -> Result<(), JsError> {
        let b64 = base64_encode_bytes(bytes);
        let hdr_json = escape_js_string(&Self::headers_to_json(headers));
        let call = format!(
            "globalThis.__osmium_resolve_fetch_binary({}, {}, \"{}\", \"{}\")",
            id, status, hdr_json, b64
        );
        self.eval_script(&call).map(|_| ())
    }

    /// Drain MSE `SourceBuffer.appendBuffer()` binary chunks queued by player JS.
    pub fn drain_mse_chunks(&mut self) -> Vec<(String, Vec<u8>)> {
        let Ok(JsValue::String(raw)) = self.eval_script("globalThis.__osmium_drain_mse()") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for chunk in raw.split("},{") {
            let obj = format!("{{{}}}", chunk.trim_matches(|c| c == '[' || c == ']' || c == '{' || c == '}'));
            let Some(mime) = crate::extract_json_string_field(&obj, "mime") else {
                continue;
            };
            let Some(hex) = crate::extract_json_string_field(&obj, "hex") else {
                continue;
            };
            let mut bytes = Vec::with_capacity(hex.len() / 2);
            let h = hex.as_bytes();
            let mut i = 0;
            while i + 1 < h.len() {
                if let Ok(s) = std::str::from_utf8(&h[i..i + 2]) {
                    if let Ok(b) = u8::from_str_radix(s, 16) {
                        bytes.push(b);
                    }
                }
                i += 2;
            }
            if !bytes.is_empty() {
                out.push((mime, bytes));
            }
        }
        out
    }

    fn local_to_js_value(scope: &mut v8::HandleScope, value: v8::Local<v8::Value>) -> JsValue {
        if value.is_undefined() {
            JsValue::Undefined
        } else if value.is_null() {
            JsValue::Null
        } else if value.is_boolean() {
            JsValue::Bool(value.boolean_value(scope))
        } else if value.is_number() {
            JsValue::Number(value.number_value(scope).unwrap_or(f64::NAN))
        } else {
            let s = value
                .to_string(scope)
                .map(|v| v.to_rust_string_lossy(scope))
                .unwrap_or_default();
            JsValue::String(s)
        }
    }
}

#[cfg(feature = "v8-jit")]
impl JsEngineBackend for V8EngineBackend {
    fn engine_name(&self) -> &'static str {
        "V8 (standalone rusty_v8 persistent realm)"
    }

    fn compile_tier(&self) -> JsCompileTier {
        JsCompileTier::OptimizingJit
    }

    fn eval_script(&mut self, source: &str) -> Result<JsValue, JsError> {
        let pinned = std::pin::pin!(v8::HandleScope::new(&mut self.isolate));
        let scope = &mut pinned.init();
        let ctx = v8::Local::new(scope, &self.context);
        let scope = &mut v8::ContextScope::new(scope, ctx);
        let tc = std::pin::pin!(v8::TryCatch::new(scope));
        let tc = &mut tc.init();
        let code = v8::String::new(tc, source)
            .ok_or_else(|| JsError::Runtime("failed to allocate V8 string".into()))?;
        let Some(script) = v8::Script::compile(tc, code, None) else {
            let msg = tc
                .exception()
                .and_then(|e| e.to_string(tc))
                .map(|s| s.to_rust_string_lossy(tc))
                .unwrap_or_else(|| "syntax error compiling script".into());
            return Err(JsError::Runtime(msg));
        };
        let Some(result) = script.run(tc) else {
            let msg = tc
                .exception()
                .and_then(|e| e.to_string(tc))
                .map(|s| s.to_rust_string_lossy(tc))
                .unwrap_or_else(|| "uncaught exception in script".into());
            return Err(JsError::Runtime(msg));
        };
        Ok(Self::local_to_js_value(tc, result))
    }

    fn eval_module(&mut self, _specifier: &str, source: &str) -> Result<(), JsError> {
        self.eval_script(source).map(|_| ())
    }

    fn call_global(&mut self, fn_name: &str, _args: &[JsValue]) -> Result<JsValue, JsError> {
        let call_expr = format!("typeof {} === 'function' ? {}() : undefined", fn_name, fn_name);
        self.eval_script(&call_expr)
    }

    fn collect_garbage(&mut self) {
        self.isolate.low_memory_notification();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spark_always_includes_bytecode_vm() {
        assert!(compiled_js_backends().contains(&"spark-bytecode-vm"));
    }

    #[test]
    fn base64_and_escape_js_string_handle_binary_and_control_chars() {
        assert_eq!(base64_encode_bytes(b"Osmium"), "T3NtaXVt");
        assert_eq!(base64_encode_bytes(&[0x00, 0xFF, 0x80]), "AP+A");
        assert_eq!(escape_js_string("a\"b\nc\\d\u{2028}"), "a\\\"b\\nc\\\\d\\u2028");
    }
}
