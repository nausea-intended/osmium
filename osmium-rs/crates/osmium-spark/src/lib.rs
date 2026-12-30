//! Spark — Sandboxed JS runtime + Event Loop, Promise state machine,
//! Base64 (`btoa`/`atob`), `ClassList`, 3-phase `EventTarget` dispatch,
//! arithmetic evaluator, URLSearchParams, ShortcutRegistry, and StorageQuota.

use std::collections::{BTreeMap, HashMap, VecDeque};

use osmium_aegis::{Cookie, CookieJar};

pub mod js_engine;
pub mod v8_backend;
pub mod web_apis;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomEvent {
    pub kind: String,
    pub target: String,
    pub bubbles: bool,
    pub default_prevented: bool,
}

impl DomEvent {
    pub fn new(kind: &str, target: &str, bubbles: bool) -> Self {
        Self { kind: kind.to_string(), target: target.to_string(), bubbles, default_prevented: false }
    }
}

/// Ordered task queues mirroring the HTML Event Loop required by modern SPAs.
#[derive(Clone, Debug, Default)]
pub struct EventLoop {
    pub microtasks: VecDeque<String>,
    pub timers: VecDeque<(u64, String)>,
    pub executed: Vec<String>,
}

impl EventLoop {
    pub fn enqueue_microtask(&mut self, script: impl Into<String>) {
        self.microtasks.push_back(script.into());
    }

    pub fn set_timeout(&mut self, delay_ms: u64, script: impl Into<String>) {
        self.timers.push_back((delay_ms, script.into()));
    }

    /// Drain ALL microtasks before running the next macrotask timer (Promises before setTimeout).
    pub fn tick(&mut self, jar: &mut CookieJar, host: &str, is_https: bool, runtime: &mut SparkRuntime) {
        while let Some(task) = self.microtasks.pop_front() {
            self.executed.push(format!("micro:{}", task));
            let _ = runtime.eval(&task, jar, host, is_https);
        }
        if let Some((_, timer)) = self.timers.pop_front() {
            self.executed.push(format!("timer:{}", timer));
            let _ = runtime.eval(&timer, jar, host, is_https);
            while let Some(task) = self.microtasks.pop_front() {
                self.executed.push(format!("micro:{}", task));
                let _ = runtime.eval(&task, jar, host, is_https);
            }
        }
    }
}

/// DOM mutation record queued for reactive UI observers (e.g. YouTube Polymer trees).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutationRecord {
    pub target_tag: String,
    pub attribute: Option<String>,
    pub child_changed: bool,
}

#[derive(Clone, Debug, Default)]
pub struct MutationQueue {
    pub pending: VecDeque<MutationRecord>,
}

impl MutationQueue {
    pub fn record_attr(&mut self, tag: &str, attr: &str) {
        self.pending.push_back(MutationRecord {
            target_tag: tag.to_string(),
            attribute: Some(attr.to_string()),
            child_changed: false,
        });
    }

    pub fn record_child_list(&mut self, tag: &str) {
        self.pending.push_back(MutationRecord {
            target_tag: tag.to_string(),
            attribute: None,
            child_changed: true,
        });
    }

    pub fn take_records(&mut self) -> Vec<MutationRecord> {
        self.pending.drain(..).collect()
    }
}

/// Minimal `fetch()` response object surfaced to scripts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchResponse {
    pub status: u16,
    pub ok: bool,
    pub body: String,
}

impl FetchResponse {
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self { status, ok: (200..300).contains(&status), body: body.into() }
    }
}

/// Cooperative task slice queued on the main thread with an estimated cost in microseconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledTask {
    pub id: u64,
    pub cost_us: u32,
    pub script: String,
}

/// Time-sliced scheduler keeping main-thread JS within a 16.6ms (60fps) frame budget
/// so heavy apps remain responsive during scrolling and video playback.
#[derive(Clone, Debug, Default)]
pub struct FrameScheduler {
    next_id: u64,
    pub queue: VecDeque<ScheduledTask>,
    pub completed: Vec<u64>,
}

impl FrameScheduler {
    pub const FRAME_BUDGET_60FPS_US: u32 = 16_600;

    pub fn enqueue(&mut self, cost_us: u32, script: impl Into<String>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.queue.push_back(ScheduledTask { id, cost_us, script: script.into() });
        id
    }

    pub fn run_within_budget(&mut self, budget_us: u32) -> usize {
        let mut spent = 0u32;
        let mut ran = 0usize;
        while let Some(front) = self.queue.front() {
            if ran > 0 && spent.saturating_add(front.cost_us) > budget_us {
                break;
            }
            let task = self.queue.pop_front().unwrap();
            spent = spent.saturating_add(task.cost_us);
            self.completed.push(task.id);
            ran += 1;
        }
        ran
    }
}

/// Message queue modeling a Web Worker channel off the UI thread.
#[derive(Clone, Debug, Default)]
pub struct WorkerChannel {
    pub to_worker: VecDeque<String>,
    pub to_main: VecDeque<String>,
}

impl WorkerChannel {
    pub fn post_to_worker(&mut self, payload: impl Into<String>) {
        self.to_worker.push_back(payload.into());
    }

    pub fn post_to_main(&mut self, payload: impl Into<String>) {
        self.to_main.push_back(payload.into());
    }
}

/// Tracks element visibility ratios for `IntersectionObserver` (lazy thumbnails & infinite scroll).
#[derive(Clone, Debug, Default)]
pub struct IntersectionTracker {
    pub observed: BTreeMap<String, bool>,
}

impl IntersectionTracker {
    pub fn update(&mut self, element_id: &str, top_y: i32, bottom_y: i32, vp_height: i32) -> Option<bool> {
        let now_visible = bottom_y >= 0 && top_y <= vp_height;
        let prev = self.observed.insert(element_id.to_string(), now_visible);
        if prev != Some(now_visible) {
            Some(now_visible)
        } else {
            None
        }
    }
}

/// Browser `history.pushState` / `replaceState` stack powering YouTube SPA navigation.
#[derive(Clone, Debug, Default)]
pub struct HistoryApi {
    entries: Vec<String>,
    index: usize,
}

impl HistoryApi {
    pub fn new(initial_url: impl Into<String>) -> Self {
        Self { entries: vec![initial_url.into()], index: 0 }
    }

    pub fn push_state(&mut self, url: impl Into<String>) {
        self.entries.truncate(self.index + 1);
        self.entries.push(url.into());
        self.index = self.entries.len() - 1;
    }

    pub fn replace_state(&mut self, url: impl Into<String>) {
        if let Some(cur) = self.entries.get_mut(self.index) {
            *cur = url.into();
        } else {
            self.entries.push(url.into());
            self.index = 0;
        }
    }

    pub fn go(&mut self, delta: isize) -> Option<&str> {
        let next = self.index as isize + delta;
        if next < 0 || next as usize >= self.entries.len() {
            return None;
        }
        self.index = next as usize;
        self.entries.get(self.index).map(|s| s.as_str())
    }

    pub fn current(&self) -> Option<&str> {
        self.entries.get(self.index).map(|s| s.as_str())
    }
}

/// Cooperative `AbortController` signal canceling stale video/API fetches during fast navigation.
#[derive(Clone, Debug, Default)]
pub struct AbortSignal {
    pub aborted: bool,
    pub reason: Option<String>,
}

impl AbortSignal {
    pub fn abort(&mut self, reason: impl Into<String>) {
        if !self.aborted {
            self.aborted = true;
            self.reason = Some(reason.into());
        }
    }
}

/// Tracks element dimensions for `ResizeObserver` callbacks on responsive video players.
#[derive(Clone, Debug, Default)]
pub struct ResizeTracker {
    sizes: BTreeMap<String, (u32, u32)>,
}

impl ResizeTracker {
    pub fn update(&mut self, id: &str, width: u32, height: u32) -> bool {
        let prev = self.sizes.insert(id.to_string(), (width, height));
        prev != Some((width, height))
    }
}

/// Lightweight zero-dependency JSON string field reader for `ytcfg` / `ytInitialData` payloads.
pub fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let after_key = json[idx + needle.len()..].trim_start();
    let after_colon = after_key.strip_prefix(':')?.trim_start();
    let inner = after_colon.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars().peekable();
    let parse_hex4 = |iter: &mut std::iter::Peekable<std::str::Chars<'_>>| -> Option<u16> {
        let mut val = 0u16;
        for _ in 0..4 {
            let d = iter.next()?.to_digit(16)?;
            val = (val << 4) | (d as u16);
        }
        Some(val)
    };
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000C}'),
                'u' => {
                    let hi = parse_hex4(&mut chars)?;
                    if (0xD800..=0xDBFF).contains(&hi) {
                        if chars.next() == Some('\\') && chars.next() == Some('u') {
                            let lo = parse_hex4(&mut chars)?;
                            if (0xDC00..=0xDFFF).contains(&lo) {
                                let code = 0x1_0000
                                    + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                                if let Some(ch) = char::from_u32(code) {
                                    out.push(ch);
                                }
                            }
                        }
                    } else if let Some(ch) = char::from_u32(hi as u32) {
                        out.push(ch);
                    }
                }
                other => out.push(other),
            },
            '"' => return Some(out),
            other => out.push(other),
        }
    }
    None
}

/// Extract the balanced JSON object literal assigned to `var ytInitialPlayerResponse = {...};`
/// from a raw YouTube watch HTML response without loading a full JS engine.
pub fn extract_yt_initial_player_response(html: &str) -> Option<&str> {
    let marker = "ytInitialPlayerResponse";
    let start_idx = html.find(marker)?;
    let after_eq = html[start_idx + marker.len()..].split_once('=')?.1;
    let brace_rel = after_eq.find('{')?;
    let json = &after_eq[brace_rel..];
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for (i, ch) in json.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&json[..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Parse YouTube chapter timestamps (`00:00 Intro`, `1:04:10 Q&A`) from a video description.
pub fn parse_yt_chapter_timestamps(description: &str) -> Vec<(u32, String)> {
    let mut chapters = Vec::new();
    for line in description.lines() {
        let trimmed = line.trim();
        let Some((ts, title)) = trimmed.split_once(' ') else { continue };
        let parts: Result<Vec<u32>, _> = ts.split(':').map(|p| p.parse::<u32>()).collect();
        let Ok(nums) = parts else { continue };
        let sec = match nums.as_slice() {
            [m, s] if *s < 60 => m * 60 + s,
            [h, m, s] if *m < 60 && *s < 60 => h * 3600 + m * 60 + s,
            _ => continue,
        };
        let label = title.trim().trim_start_matches('-').trim();
        if !label.is_empty() {
            chapters.push((sec, label.to_string()));
        }
    }
    chapters
}

/// Minimal `TrustedTypesPolicy` registry satisfying YouTube's `require-trusted-types-for 'script'` CSP.
#[derive(Clone, Debug, Default)]
pub struct TrustedTypesPolicy {
    pub allowlist: Vec<String>,
}

impl TrustedTypesPolicy {
    pub fn allow(&mut self, policy_name: impl Into<String>) {
        self.allowlist.push(policy_name.into());
    }

    pub fn create_html(&self, policy_name: &str, raw_html: &str) -> Result<String, &'static str> {
        if !self.allowlist.iter().any(|p| p == policy_name) {
            return Err("Untrusted policy rejected by CSP");
        }
        // Strip inline <script> tags defensively even for allowed policies.
        let lowered = raw_html.to_ascii_lowercase();
        if lowered.contains("<script") {
            return Err("Inline script tags disallowed in TrustedHTML");
        }
        Ok(raw_html.to_string())
    }
}

/// Structured `URLSearchParams` helper for SPA routing (`?v=...&t=...&list=...`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UrlSearchParams {
    pairs: Vec<(String, String)>,
}

impl UrlSearchParams {
    pub fn parse(query: &str) -> Self {
        let q = query.trim().trim_start_matches('?');
        let mut pairs = Vec::new();
        for part in q.split('&') {
            if part.is_empty() {
                continue;
            }
            let (k, v) = part.split_once('=').unwrap_or((part, ""));
            pairs.push((k.to_string(), v.to_string()));
        }
        Self { pairs }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        let k = key.into();
        let v = value.into();
        if let Some((_, existing)) = self.pairs.iter_mut().find(|(ek, _)| *ek == k) {
            *existing = v;
        } else {
            self.pairs.push((k, v));
        }
    }

    pub fn remove(&mut self, key: &str) {
        self.pairs.retain(|(k, _)| k != key);
    }

    pub fn to_query_string(&self) -> String {
        self.pairs.iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join("&")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyChord {
    pub key: String,
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
}

/// Keyboard shortcut registry mapping chords to player/browser actions (`k`, `f`, `t`, `m`, `Ctrl+L`).
#[derive(Clone, Debug, Default)]
pub struct ShortcutRegistry {
    bindings: HashMap<KeyChord, String>,
}

impl ShortcutRegistry {
    pub fn with_youtube_defaults() -> Self {
        let mut reg = Self::default();
        reg.bind("k", false, false, false, "toggle_play");
        reg.bind("f", false, false, false, "toggle_fullscreen");
        reg.bind("t", false, false, false, "toggle_theater");
        reg.bind("m", false, false, false, "toggle_mute");
        reg.bind("j", false, false, false, "seek_back_10s");
        reg.bind("l", false, false, false, "seek_fwd_10s");
        reg
    }

    pub fn bind(&mut self, key: &str, ctrl: bool, shift: bool, alt: bool, action: impl Into<String>) {
        self.bindings.insert(
            KeyChord { key: key.to_ascii_lowercase(), ctrl, shift, alt },
            action.into(),
        );
    }

    pub fn resolve(&self, key: &str, ctrl: bool, shift: bool, alt: bool) -> Option<&str> {
        let chord = KeyChord { key: key.to_ascii_lowercase(), ctrl, shift, alt };
        self.bindings.get(&chord).map(|s| s.as_str())
    }
}

/// Enforce strict origin checking before delivering cross-window `postMessage` payloads.
pub fn verify_post_message_origin(sender_origin: &str, expected_origin: &str) -> bool {
    if expected_origin == "*" {
        return true;
    }
    sender_origin.trim().eq_ignore_ascii_case(expected_origin.trim())
}

/// Bounded per-origin `localStorage` enforcing the standard 5 MiB quota.
#[derive(Clone, Debug)]
pub struct StorageQuota {
    pub max_bytes: usize,
    entries: BTreeMap<String, String>,
    used_bytes: usize,
}

impl Default for StorageQuota {
    fn default() -> Self {
        Self::new(5 * 1024 * 1024)
    }
}

impl StorageQuota {
    pub fn new(max_bytes: usize) -> Self {
        Self { max_bytes, entries: BTreeMap::new(), used_bytes: 0 }
    }

    pub fn set_item(&mut self, key: &str, value: &str) -> Result<(), &'static str> {
        let prev_cost = self.entries.get(key).map(|v| key.len() + v.len()).unwrap_or(0);
        let next_cost = key.len() + value.len();
        let projected = self.used_bytes.saturating_sub(prev_cost).saturating_add(next_cost);
        if projected > self.max_bytes {
            return Err("QuotaExceededError");
        }
        self.used_bytes = projected;
        self.entries.insert(key.to_string(), value.to_string());
        Ok(())
    }

    pub fn get_item(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(|s| s.as_str())
    }

    pub fn remove_item(&mut self, key: &str) {
        if let Some(old) = self.entries.remove(key) {
            self.used_bytes = self.used_bytes.saturating_sub(key.len() + old.len());
        }
    }

    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YtPlayerMeta {
    pub video_id: String,
    pub title: String,
    pub author: String,
    pub length_seconds: u32,
}

/// Extract core playback metadata from a `ytInitialPlayerResponse` JSON payload.
pub fn extract_yt_player_metadata(json: &str) -> Option<YtPlayerMeta> {
    let video_id = extract_json_string_field(json, "videoId")?;
    let title = extract_json_string_field(json, "title").unwrap_or_default();
    let author = extract_json_string_field(json, "author").unwrap_or_default();
    let length_seconds = extract_json_string_field(json, "lengthSeconds")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    Some(YtPlayerMeta { video_id, title, author, length_seconds })
}

/// Core Promise state machine powering async `fetch()` and MediaSource flows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromiseState<T> {
    Pending,
    Fulfilled(T),
    Rejected(String),
}

impl<T> PromiseState<T> {
    pub fn resolve(&mut self, value: T) {
        if matches!(self, Self::Pending) {
            *self = Self::Fulfilled(value);
        }
    }

    pub fn reject(&mut self, reason: impl Into<String>) {
        if matches!(self, Self::Pending) {
            *self = Self::Rejected(reason.into());
        }
    }

    pub fn is_settled(&self) -> bool {
        !matches!(self, Self::Pending)
    }
}

/// Standard RFC 4648 Base64 encoder (`window.btoa`).
pub fn btoa(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

/// Standard RFC 4648 Base64 decoder (`window.atob`).
pub fn atob(input: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return None;
    }
    let val_of = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks(4) {
        let a = val_of(chunk[0])?;
        let b = val_of(chunk[1])?;
        let c_pad = chunk[2] == b'=';
        let d_pad = chunk[3] == b'=';
        let c = if c_pad { 0 } else { val_of(chunk[2])? };
        let d = if d_pad { 0 } else { val_of(chunk[3])? };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xFF) as u8);
        if !c_pad {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !d_pad {
            out.push((n & 0xFF) as u8);
        }
    }
    Some(out)
}

/// `DOMTokenList` implementation backing `element.classList` toggles (`.theater`, `.fullscreen`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClassList {
    tokens: Vec<String>,
}

impl ClassList {
    pub fn from_attr(attr: &str) -> Self {
        let mut list = Self::default();
        for tok in attr.split_whitespace() {
            list.add(tok);
        }
        list
    }

    pub fn contains(&self, token: &str) -> bool {
        self.tokens.iter().any(|t| t == token)
    }

    pub fn add(&mut self, token: &str) {
        let t = token.trim();
        if !t.is_empty() && !self.contains(t) {
            self.tokens.push(t.to_string());
        }
    }

    pub fn remove(&mut self, token: &str) {
        self.tokens.retain(|t| t != token);
    }

    pub fn toggle(&mut self, token: &str) -> bool {
        if self.contains(token) {
            self.remove(token);
            false
        } else {
            self.add(token);
            true
        }
    }

    pub fn to_attr_value(&self) -> String {
        self.tokens.join(" ")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventPhase {
    Capturing,
    AtTarget,
    Bubbling,
}

/// Execute 3-phase DOM event propagation (capture → target → bubble) honoring `stop_propagation`.
pub fn dispatch_event_path<F>(path_root_to_target: &[&str], bubbles: bool, mut handler: F) -> usize
where
    F: FnMut(&str, EventPhase) -> bool, // return `false` to call stopPropagation()
{
    if path_root_to_target.is_empty() {
        return 0;
    }
    let mut fired = 0usize;
    let last = path_root_to_target.len() - 1;
    for node in &path_root_to_target[..last] {
        fired += 1;
        if !handler(node, EventPhase::Capturing) {
            return fired;
        }
    }
    fired += 1;
    if !handler(path_root_to_target[last], EventPhase::AtTarget) || !bubbles {
        return fired;
    }
    for node in path_root_to_target[..last].iter().rev() {
        fired += 1;
        if !handler(node, EventPhase::Bubbling) {
            return fired;
        }
    }
    fired
}

/// Evaluate basic `+`, `-`, `*`, `/` arithmetic with operator precedence & parentheses.
pub fn eval_simple_math(expr: &str) -> Option<f64> {
    fn parse_expr(s: &[u8], pos: &mut usize) -> Option<f64> {
        let mut lhs = parse_term(s, pos)?;
        loop {
            skip_ws(s, pos);
            match s.get(*pos) {
                Some(b'+') => {
                    *pos += 1;
                    lhs += parse_term(s, pos)?;
                }
                Some(b'-') => {
                    *pos += 1;
                    lhs -= parse_term(s, pos)?;
                }
                _ => return Some(lhs),
            }
        }
    }
    fn parse_term(s: &[u8], pos: &mut usize) -> Option<f64> {
        let mut lhs = parse_factor(s, pos)?;
        loop {
            skip_ws(s, pos);
            match s.get(*pos) {
                Some(b'*') => {
                    *pos += 1;
                    lhs *= parse_factor(s, pos)?;
                }
                Some(b'/') => {
                    *pos += 1;
                    let rhs = parse_factor(s, pos)?;
                    if rhs == 0.0 {
                        return None;
                    }
                    lhs /= rhs;
                }
                _ => return Some(lhs),
            }
        }
    }
    fn parse_factor(s: &[u8], pos: &mut usize) -> Option<f64> {
        skip_ws(s, pos);
        if s.get(*pos) == Some(&b'(') {
            *pos += 1;
            let v = parse_expr(s, pos)?;
            skip_ws(s, pos);
            if s.get(*pos) != Some(&b')') {
                return None;
            }
            *pos += 1;
            return Some(v);
        }
        let start = *pos;
        if s.get(*pos) == Some(&b'-') {
            *pos += 1;
        }
        while let Some(&b) = s.get(*pos) {
            if b.is_ascii_digit() || b == b'.' {
                *pos += 1;
            } else {
                break;
            }
        }
        if *pos == start {
            return None;
        }
        std::str::from_utf8(&s[start..*pos]).ok()?.parse::<f64>().ok()
    }
    fn skip_ws(s: &[u8], pos: &mut usize) {
        while s.get(*pos).map_or(false, |b| b.is_ascii_whitespace()) {
            *pos += 1;
        }
    }
    let bytes = expr.as_bytes();
    let mut pos = 0;
    let v = parse_expr(bytes, &mut pos)?;
    skip_ws(bytes, &mut pos);
    if pos == bytes.len() { Some(v) } else { None }
}

#[derive(Clone, Debug, Default)]
pub struct SparkRuntime {
    pub env: HashMap<String, String>,
    pub document_title: String,
    pub console_logs: Vec<String>,
    pub custom_elements: BTreeMap<String, String>,
    pub listeners: HashMap<String, Vec<String>>,
    pub local_storage: BTreeMap<String, String>,
    pub mutations: MutationQueue,
}

impl SparkRuntime {
    pub fn new(initial_title: &str) -> Self {
        Self {
            document_title: initial_title.to_string(),
            ..Default::default()
        }
    }

    pub fn define_custom_element(&mut self, tag_name: &str, class_name: &str) -> Result<(), &'static str> {
        if !tag_name.contains('-') {
            return Err("Custom element names must contain a hyphen per HTML spec");
        }
        self.custom_elements.insert(tag_name.to_ascii_lowercase(), class_name.to_string());
        Ok(())
    }

    pub fn add_event_listener(&mut self, event_kind: &str, handler_script: &str) {
        self.listeners.entry(event_kind.to_string()).or_default().push(handler_script.to_string());
    }

    pub fn dispatch_event(&mut self, ev: &DomEvent, jar: &mut CookieJar, host: &str, is_https: bool) {
        if let Some(handlers) = self.listeners.get(&ev.kind).cloned() {
            for h in handlers {
                let _ = self.eval(&h, jar, host, is_https);
            }
        }
    }

    pub fn eval(&mut self, script: &str, jar: &mut CookieJar, host: &str, is_https: bool) -> Result<(), String> {
        for raw_line in script.split(';') {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if let Some(rest) = line.strip_prefix("console.log(").and_then(|s| s.strip_suffix(')')) {
                let value = self.resolve_expr(rest.trim(), jar, host, is_https);
                self.console_logs.push(value);
            } else if let Some(rest) = line.strip_prefix("customElements.define(").and_then(|s| s.strip_suffix(')')) {
                if let Some((tag, cls)) = rest.split_once(',') {
                    let t = self.resolve_expr(tag.trim(), jar, host, is_https);
                    let c = self.resolve_expr(cls.trim(), jar, host, is_https);
                    self.define_custom_element(&t, &c).map_err(|e| e.to_string())?;
                }
            } else if let Some(rest) = line.strip_prefix("document.title") {
                if let Some(rhs) = rest.trim().strip_prefix('=') {
                    self.document_title = self.resolve_expr(rhs.trim(), jar, host, is_https);
                }
            } else if let Some(rest) = line.strip_prefix("document.cookie") {
                if let Some(rhs) = rest.trim().strip_prefix('=') {
                    let raw_cookie = self.resolve_expr(rhs.trim(), jar, host, is_https);
                    if let Some(cookie) = Cookie::parse_set_cookie(&raw_cookie, host) {
                        if !cookie.http_only {
                            jar.store(cookie, false);
                        }
                    }
                }
            } else if let Some(decl) = line.strip_prefix("let ").or_else(|| line.strip_prefix("const ")) {
                if let Some((name, rhs)) = decl.split_once('=') {
                    let val = self.resolve_expr(rhs.trim(), jar, host, is_https);
                    self.env.insert(name.trim().to_string(), val);
                }
            }
        }
        Ok(())
    }

    pub fn eval_bytecode(&mut self, script: &str) -> Result<js_engine::JsValue, js_engine::JsError> {
        let chunk = js_engine::compile_script(script)?;
        let mut vm = js_engine::BytecodeVm::new(0);
        vm.execute(&chunk)
    }

    fn resolve_expr(&self, expr: &str, jar: &CookieJar, host: &str, is_https: bool) -> String {
        if (expr.starts_with('"') && expr.ends_with('"')) || (expr.starts_with('\'') && expr.ends_with('\'')) {
            return expr[1..expr.len().saturating_sub(1)].to_string();
        }
        if expr == "document.title" {
            return self.document_title.clone();
        }
        if expr == "document.cookie" {
            return jar.header_for(host, is_https).unwrap_or_default();
        }
        self.env.get(expr).cloned().unwrap_or_else(|| expr.to_string())
    }
}

/// Parse JavaScript decimal, `0x` hex, `0b` binary, or `0o` octal integer literals with ES2021 `_` separators (Spark v2.6).
pub fn parse_js_radix_int(raw: &str) -> Option<i64> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let neg = if let Some(rest) = s.strip_prefix('-') {
        s = rest.trim_start();
        true
    } else if let Some(rest) = s.strip_prefix('+') {
        s = rest.trim_start();
        false
    } else {
        false
    };
    let (radix, digits) = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (16, h)
    } else if let Some(b) = s.strip_prefix("0b").or_else(|| s.strip_prefix("0B")) {
        (2, b)
    } else if let Some(o) = s.strip_prefix("0o").or_else(|| s.strip_prefix("0O")) {
        (8, o)
    } else {
        (10, s)
    };
    if digits.is_empty() || digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return None;
    }
    let cleaned: String = digits.chars().filter(|&c| c != '_').collect();
    if cleaned.is_empty() {
        return None;
    }
    let val = i64::from_str_radix(&cleaned, radix).ok()?;
    Some(if neg { -val } else { val })
}

/// Decode UTF-8 percent-encoded sequences matching `decodeURIComponent` semantics (Spark v2.7).
pub fn decode_url_component(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    let hex = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Encode UTF-8 string matching JS `encodeURIComponent` unreserved character rules (Spark v2.8).
pub fn encode_url_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')');
        if keep {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use osmium_aegis::GlobalCookieMode;

    #[test]
    fn event_loop_drains_microtasks_before_timers() {
        let mut jar = CookieJar::new(false, GlobalCookieMode::BlockThirdParty);
        let mut vm = SparkRuntime::new("Init");
        let mut evloop = EventLoop::default();
        evloop.set_timeout(0, r#"console.log("timeout")"#);
        evloop.enqueue_microtask(r#"console.log("promise-1")"#);
        evloop.enqueue_microtask(r#"console.log("promise-2")"#);
        evloop.tick(&mut jar, "youtube.com", true, &mut vm);
        assert_eq!(vm.console_logs, vec!["promise-1", "promise-2", "timeout"]);
    }

    #[test]
    fn custom_elements_require_hyphen_per_spec() {
        let mut jar = CookieJar::new(false, GlobalCookieMode::BlockThirdParty);
        let mut vm = SparkRuntime::new("YT");
        assert!(vm.define_custom_element("ytdapp", "YtdApp").is_err());
        vm.eval(r#"customElements.define("ytd-app", "YtdApp");"#, &mut jar, "youtube.com", true).unwrap();
        assert_eq!(vm.custom_elements.get("ytd-app").map(|s| s.as_str()), Some("YtdApp"));
    }

    #[test]
    fn mutation_queue_and_fetch_response_work() {
        let mut vm = SparkRuntime::new("Watch");
        vm.mutations.record_attr("ytd-watch-flexy", "theater");
        vm.mutations.record_child_list("ytd-comments");
        let drained = vm.mutations.take_records();
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].attribute.as_deref(), Some("theater"));
        assert!(drained[1].child_changed);
        assert!(FetchResponse::new(200, "{}").ok);
        assert!(!FetchResponse::new(404, "missing").ok);
    }

    #[test]
    fn scheduler_slices_tasks_within_60fps_budget() {
        let mut sched = FrameScheduler::default();
        sched.enqueue(9_000, "render-feed");
        sched.enqueue(6_000, "hydrate-comments");
        sched.enqueue(8_000, "analytics-batch");
        assert_eq!(sched.run_within_budget(FrameScheduler::FRAME_BUDGET_60FPS_US), 2);
        assert_eq!(sched.queue.len(), 1);

        let mut ch = WorkerChannel::default();
        ch.post_to_worker("parse-json");
        ch.post_to_main("parsed-ok");
        assert_eq!(ch.to_worker.pop_front().as_deref(), Some("parse-json"));
        assert_eq!(ch.to_main.pop_front().as_deref(), Some("parsed-ok"));
    }

    #[test]
    fn intersection_tracker_fires_on_visibility_changes() {
        let mut t = IntersectionTracker::default();
        assert_eq!(t.update("thumb-1", 1000, 1200, 720), Some(false));
        assert_eq!(t.update("thumb-1", 1050, 1250, 720), None);
        assert_eq!(t.update("thumb-1", 400, 600, 720), Some(true));
    }

    #[test]
    fn history_abort_resize_and_yt_json_extractor_work() {
        let mut hist = HistoryApi::new("https://youtube.com/");
        hist.push_state("https://youtube.com/watch?v=abc");
        hist.push_state("https://youtube.com/watch?v=xyz");
        assert_eq!(hist.go(-1), Some("https://youtube.com/watch?v=abc"));
        hist.replace_state("https://youtube.com/watch?v=def");
        assert_eq!(hist.current(), Some("https://youtube.com/watch?v=def"));

        let mut sig = AbortSignal::default();
        assert!(!sig.aborted);
        sig.abort("navigated away");
        assert!(sig.aborted);

        let mut rt = ResizeTracker::default();
        assert!(rt.update("ytd-player", 1280, 720));
        assert!(!rt.update("ytd-player", 1280, 720));
        assert!(rt.update("ytd-player", 1920, 1080));

        let sample = r#"{"videoId":"osmium_76","title":"Zero Chromium Engine"}"#;
        assert_eq!(extract_json_string_field(sample, "videoId").as_deref(), Some("osmium_76"));
        assert_eq!(extract_json_string_field(sample, "title").as_deref(), Some("Zero Chromium Engine"));
    }

    #[test]
    fn yt_player_response_chapters_and_trusted_types_work() {
        let html = r#"<script>var ytInitialPlayerResponse = {"videoDetails":{"videoId":"yt76","meta":"a}b"}};</script>"#;
        let json = extract_yt_initial_player_response(html).unwrap();
        assert_eq!(extract_json_string_field(json, "videoId").as_deref(), Some("yt76"));

        let desc = "00:00 Intro\n02:15 - Engine layout\n1:04:10 Q&A\nNot a chapter";
        let chapters = parse_yt_chapter_timestamps(desc);
        assert_eq!(chapters, vec![
            (0, "Intro".into()),
            (135, "Engine layout".into()),
            (3850, "Q&A".into()),
        ]);

        let mut tt = TrustedTypesPolicy::default();
        tt.allow("youtube#base");
        assert!(tt.create_html("youtube#base", "<div>ok</div>").is_ok());
        assert!(tt.create_html("evil", "<div>no</div>").is_err());
        assert!(tt.create_html("youtube#base", "<script>alert(1)</script>").is_err());
    }

    #[test]
    fn v07_params_shortcuts_postmessage_quota_and_meta_work() {
        let mut params = UrlSearchParams::parse("?v=osmium76&t=90s");
        assert_eq!(params.get("v"), Some("osmium76"));
        params.set("t", "120s");
        params.set("list", "PL42");
        params.remove("v");
        assert_eq!(params.to_query_string(), "t=120s&list=PL42");

        let shortcuts = ShortcutRegistry::with_youtube_defaults();
        assert_eq!(shortcuts.resolve("K", false, false, false), Some("toggle_play"));
        assert_eq!(shortcuts.resolve("f", false, false, false), Some("toggle_fullscreen"));

        assert!(verify_post_message_origin("https://www.youtube.com", "https://www.youtube.com"));
        assert!(!verify_post_message_origin("https://evil.example", "https://www.youtube.com"));

        let mut store = StorageQuota::new(16);
        assert!(store.set_item("key", "value").is_ok());
        assert!(store.set_item("big", "123456789012345").is_err());
        store.remove_item("key");
        assert_eq!(store.used_bytes(), 0);

        let payload = r#"{"videoDetails":{"videoId":"yt76","title":"Osmium v0.7","author":"Osmium","lengthSeconds":"425"}}"#;
        let meta = extract_yt_player_metadata(payload).unwrap();
        assert_eq!(meta.video_id, "yt76");
        assert_eq!(meta.length_seconds, 425);
    }

    #[test]
    fn v08_promise_base64_classlist_phases_and_math_work() {
        let mut p: PromiseState<u32> = PromiseState::Pending;
        assert!(!p.is_settled());
        p.resolve(200);
        p.reject("ignored");
        assert_eq!(p, PromiseState::Fulfilled(200));

        let encoded = btoa(b"Osmium v0.8");
        assert_eq!(atob(&encoded).unwrap(), b"Osmium v0.8");

        let mut cl = ClassList::from_attr("ytp-player");
        assert!(cl.toggle("theater"));
        assert!(cl.contains("theater"));
        assert!(!cl.toggle("theater"));
        assert_eq!(cl.to_attr_value(), "ytp-player");

        let mut trace = Vec::new();
        let fired = dispatch_event_path(&["document", "ytd-app", "button"], true, |node, phase| {
            trace.push((node.to_string(), phase));
            !(node == "button" && phase == EventPhase::AtTarget) // stopPropagation at target
        });
        assert_eq!(fired, 3);
        assert_eq!(trace[0].1, EventPhase::Capturing);
        assert_eq!(trace[2].1, EventPhase::AtTarget);

        assert_eq!(eval_simple_math("(1280 - 360) / 2 + 16 * 2"), Some(492.0));
    }

    #[test]
    fn v23_json_escape_decoding_and_scheduler_saturation() {
        let json = r#"{"title":"Line 1\nLine 2\t\"Os\" \u003c76\u003e \uD83D\uDE80"}"#;
        assert_eq!(
            extract_json_string_field(json, "title").as_deref(),
            Some("Line 1\nLine 2\t\"Os\" <76> 🚀")
        );

        let mut sched = FrameScheduler::default();
        sched.enqueue(u32::MAX - 5, "first()");
        sched.enqueue(100, "second()");
        assert_eq!(sched.run_within_budget(FrameScheduler::FRAME_BUDGET_60FPS_US), 1);
    }

    #[test]
    fn v40_radix_numeric_separators_work() {
        assert_eq!(parse_js_radix_int("1_000_000"), Some(1_000_000));
        assert_eq!(parse_js_radix_int("0xFF_EC"), Some(0xFFEC));
        assert_eq!(parse_js_radix_int("0b1010_0101"), Some(0b1010_0101));
        assert_eq!(parse_js_radix_int("-0o7_55"), Some(-0o755));
        assert_eq!(parse_js_radix_int("0x__1"), None);
    }

    #[test]
    fn v41_decode_url_component_works() {
        assert_eq!(decode_url_component("hello%20world%21"), "hello world!");
        assert_eq!(decode_url_component("C%2B%2B%20%F0%9F%9A%80"), "C++ 🚀");
        assert_eq!(decode_url_component("100%zz_keep"), "100%zz_keep");
    }

    #[test]
    fn v42_encode_url_component_roundtrips_utf8() {
        assert_eq!(encode_url_component("C++ 🚀!"), "C%2B%2B%20%F0%9F%9A%80!");
        assert_eq!(decode_url_component(&encode_url_component("q=hello & more/100%")), "q=hello & more/100%");
    }

    #[test]
    fn v43_collapse_html_whitespace_matches_normal_flow() {
        assert_eq!(collapse_html_whitespace("  Osmium \n\t  Engine   v2.9 \r\n "), "Osmium Engine v2.9");
        assert_eq!(collapse_html_whitespace("\t\n   "), "");
    }
}

/// Collapse runs of ASCII HTML whitespace into single spaces and trim edges (`white-space: normal`, Spark v2.9).
pub fn collapse_html_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pending_space = false;
    for ch in input.chars() {
        if matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0C') {
            if !out.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
}

/// Validate an ASCII JavaScript identifier (`[_$A-Za-z][_$A-Za-z0-9]*`) for safe DOM/binding lookups (Spark v3.0).
pub fn is_valid_js_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == '$') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

#[cfg(test)]
mod v44_spark_tests {
    use super::*;

    #[test]
    fn v44_js_identifier_validator_rejects_bad_tokens() {
        assert!(is_valid_js_identifier("osmium_v3"));
        assert!(is_valid_js_identifier("$root"));
        assert!(!is_valid_js_identifier(""));
        assert!(!is_valid_js_identifier("3bad"));
        assert!(!is_valid_js_identifier("a-b"));
    }
}

/// Reject dangerous navigation schemes (`javascript:`, `vbscript:`, `data:text/html`) and control-char obfuscation (Spark v3.1).
pub fn is_safe_url_scheme(raw_url: &str) -> bool {
    let cleaned: String = raw_url
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r' | ' '))
        .collect();
    if cleaned.is_empty() || cleaned.starts_with('/') || cleaned.starts_with('#') || cleaned.starts_with('?') {
        return true;
    }
    let Some((scheme, rest)) = cleaned.split_once(':') else {
        return true;
    };
    let s = scheme.to_ascii_lowercase();
    if matches!(s.as_str(), "https" | "http" | "osmium" | "about" | "blob") {
        return true;
    }
    if s == "data" {
        let lower_rest = rest.to_ascii_lowercase();
        return !lower_rest.starts_with("text/html") && !lower_rest.starts_with("image/svg+xml");
    }
    false
}

#[cfg(test)]
mod v45_spark_tests {
    use super::*;

    #[test]
    fn v45_safe_url_scheme_blocks_script_injection() {
        assert!(is_safe_url_scheme("https://example.org/"));
        assert!(is_safe_url_scheme("osmium://settings"));
        assert!(is_safe_url_scheme("/relative/path"));
        assert!(is_safe_url_scheme("data:image/png;base64,AAAA"));
        assert!(!is_safe_url_scheme("java\tscript:alert(1)"));
        assert!(!is_safe_url_scheme("vbscript:msgbox(1)"));
        assert!(!is_safe_url_scheme("data:text/html,<script>alert(1)</script>"));
    }
}

/// Escape arbitrary text for safe embedding inside double-quoted JS string literals, preventing `</script>` breakout (Spark v3.2).
pub fn escape_js_string_literal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' => out.push_str("\\u003C"),
            '>' => out.push_str("\\u003E"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod v46_spark_tests {
    use super::*;

    #[test]
    fn v46_escape_js_string_prevents_script_breakout() {
        assert_eq!(
            escape_js_string_literal("a\"b</script>\n"),
            "a\\\"b\\u003C/script\\u003E\\n"
        );
    }
}

/// Validate a CSS custom property identifier (`--token-name`, Spark v3.3).
pub fn is_valid_css_custom_property(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("--") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    rest.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[cfg(test)]
mod v47_spark_tests {
    use super::*;

    #[test]
    fn v47_css_custom_property_validator_checks_prefix_and_chars() {
        assert!(is_valid_css_custom_property("--os-bg-2"));
        assert!(is_valid_css_custom_property("--_accent"));
        assert!(!is_valid_css_custom_property("os-bg"));
        assert!(!is_valid_css_custom_property("--"));
        assert!(!is_valid_css_custom_property("--bad name"));
    }
}

/// Validate an HTML5 `id` attribute (non-empty and containing no ASCII whitespace, Spark v3.4).
#[inline]
pub fn is_safe_html_id(id: &str) -> bool {
    !id.is_empty() && !id.bytes().any(|b| b.is_ascii_whitespace())
}

#[cfg(test)]
mod v48_spark_tests {
    use super::*;

    #[test]
    fn v48_html_id_validator_rejects_empty_and_whitespace() {
        assert!(is_safe_html_id("gyro-horizon"));
        assert!(!is_safe_html_id(""));
        assert!(!is_safe_html_id("bad id"));
    }
}

/// Validate an HTML5 custom `data-*` attribute name (Spark v3.5).
pub fn is_valid_data_attr_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("data-") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    rest.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod v49_spark_tests {
    use super::*;

    #[test]
    fn v49_data_attr_validator_enforces_lowercase_suffix() {
        assert!(is_valid_data_attr_name("data-theme"));
        assert!(is_valid_data_attr_name("data-wp-id.1"));
        assert!(!is_valid_data_attr_name("data-"));
        assert!(!is_valid_data_attr_name("data-Theme"));
        assert!(!is_valid_data_attr_name("aria-label"));
    }
}




