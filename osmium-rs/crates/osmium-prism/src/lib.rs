//! Surf — Adaptive media & YouTube streaming engine for Osmium.
//! v0.8 adds ISO BMFF (`ftyp`/`moov`/`sidx`/`moof`/`mdat`) box walking, codec profile
//! parsing (`av01`/`vp09`/`avc1`/`opus`), `TimeRanges` merging, and `MediaSourceState`.

use osmium_bridge::status::StatusUpdate;
use osmium_bridge::{Permission, PermissionSet};

pub mod fmp4;
pub mod media_backends;
pub mod native_decoders;
pub mod webm;
pub mod yt_stream;
pub mod yuv;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quality {
    P360,
    P720,
    P1080,
    P1440,
    P2160,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    H264,
    Vp9,
    Av1,
    Opus,
    Aac,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamVariant {
    pub height: u32,
    pub bandwidth_bps: u64,
    pub codec: String,
    pub uri: String,
}

fn split_hls_attrs(info: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    for (i, ch) in info.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                out.push(info[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < info.len() {
        out.push(info[start..].trim());
    }
    out
}

/// Parse an HLS `#EXTM3U` master playlist into adaptive video variants (quote-aware for `CODECS="a,b"`).
pub fn parse_hls_master(playlist: &str) -> Vec<StreamVariant> {
    let mut variants = Vec::new();
    let mut pending: Option<(u64, u32, String)> = None;
    for raw in playlist.lines() {
        let line = raw.trim();
        if let Some(info) = line.strip_prefix("#EXT-X-STREAM-INF:") {
            let mut bw = 0u64;
            let mut height = 0u32;
            let mut codec = String::new();
            for attr in split_hls_attrs(info) {
                if let Some(v) = attr.strip_prefix("BANDWIDTH=") {
                    bw = v.trim_matches('"').parse::<u64>().unwrap_or(0);
                } else if let Some(v) = attr.strip_prefix("RESOLUTION=") {
                    height = v
                        .trim_matches('"')
                        .split('x')
                        .nth(1)
                        .and_then(|h| h.parse::<u32>().ok())
                        .unwrap_or(0);
                } else if let Some(v) = attr.strip_prefix("CODECS=") {
                    codec = v.trim_matches('"').to_string();
                }
            }
            pending = Some((bw, height, codec));
        } else if !line.is_empty() && !line.starts_with('#') {
            if let Some((bw, height, codec)) = pending.take() {
                variants.push(StreamVariant { height, bandwidth_bps: bw, codec, uri: line.to_string() });
            }
        }
    }
    variants
}

fn xml_attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let bytes = tag.as_bytes();
    let name_bytes = name.as_bytes();
    let mut pos = 0usize;
    while pos + name_bytes.len() + 2 <= bytes.len() {
        let rel = tag[pos..].find(name)?;
        let idx = pos + rel;
        let boundary_ok = idx > 0 && bytes[idx - 1].is_ascii_whitespace();
        let after = idx + name_bytes.len();
        if boundary_ok && after + 2 <= bytes.len() && bytes[after] == b'=' {
            let quote = bytes[after + 1];
            if quote == b'"' || quote == b'\'' {
                let start = after + 2;
                let end = tag[start..].find(quote as char)?;
                return Some(&tag[start..start + end]);
            }
        }
        pos = idx + 1;
    }
    None
}

/// Parse MPEG-DASH MPD `<Representation>` entries (inheriting `<AdaptationSet>` codecs/height and `<BaseURL>`).
pub fn parse_dash_mpd(xml: &str) -> Vec<StreamVariant> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut set_codecs = String::new();
    let mut set_height = 0u32;
    let mut base_url = String::new();

    while pos < xml.len() {
        let rem = &xml[pos..];
        let next_adapt = rem.find("<AdaptationSet");
        let next_end_adapt = rem.find("</AdaptationSet>");
        let next_base = rem.find("<BaseURL>");
        let next_rep = rem.find("<Representation");

        let min_rel = [next_adapt, next_end_adapt, next_base, next_rep]
            .into_iter()
            .flatten()
            .min();
        let Some(rel) = min_rel else { break };
        let abs = pos + rel;

        if Some(rel) == next_adapt {
            let Some(end) = xml[abs..].find('>') else { break };
            let tag = &xml[abs..abs + end + 1];
            set_codecs = xml_attr(tag, "codecs").unwrap_or("").to_string();
            set_height = xml_attr(tag, "height").and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
            pos = abs + end + 1;
        } else if Some(rel) == next_end_adapt {
            set_codecs.clear();
            set_height = 0;
            base_url.clear();
            pos = abs + "</AdaptationSet>".len();
        } else if Some(rel) == next_base {
            let start = abs + "<BaseURL>".len();
            if let Some(close) = xml[start..].find("</BaseURL>") {
                base_url = xml[start..start + close].trim().to_string();
                pos = start + close + "</BaseURL>".len();
            } else {
                pos = start;
            }
        } else {
            let Some(end) = xml[abs..].find('>') else { break };
            let tag = &xml[abs..abs + end + 1];
            let bw = xml_attr(tag, "bandwidth").and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let height = xml_attr(tag, "height")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(set_height);
            let codec = xml_attr(tag, "codecs")
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .unwrap_or_else(|| if set_codecs.is_empty() { "unknown".to_string() } else { set_codecs.clone() });
            let id = xml_attr(tag, "id").unwrap_or("rep");
            let uri = if base_url.is_empty() {
                format!("dash://representation/{}", id)
            } else {
                base_url.clone()
            };
            if bw > 0 {
                out.push(StreamVariant {
                    height,
                    bandwidth_bps: bw,
                    codec,
                    uri,
                });
            }
            pos = abs + end + 1;
        }
    }
    out
}

/// Bounded lookahead prefetch queue for smooth segment transitions without stalls.
#[derive(Clone, Debug)]
pub struct SegmentPrefetchQueue {
    pub capacity: usize,
    pub queued_indices: Vec<u64>,
}

impl SegmentPrefetchQueue {
    pub fn new(capacity: usize) -> Self {
        Self { capacity: capacity.max(1), queued_indices: Vec::new() }
    }

    pub fn plan_ahead(&mut self, current_segment: u64) {
        self.queued_indices.clear();
        for offset in 1..=self.capacity as u64 {
            self.queued_indices.push(current_segment + offset);
        }
    }
}

/// Hard memory ceiling across decoded video frames and buffered media segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecoderMemoryBudget {
    pub limit_bytes: usize,
    pub used_bytes: usize,
}

impl DecoderMemoryBudget {
    pub fn new(limit_bytes: usize) -> Self {
        Self { limit_bytes, used_bytes: 0 }
    }

    pub fn try_alloc(&mut self, bytes: usize) -> bool {
        if self.used_bytes.saturating_add(bytes) > self.limit_bytes {
            return false;
        }
        self.used_bytes += bytes;
        true
    }

    pub fn release(&mut self, bytes: usize) {
        self.used_bytes = self.used_bytes.saturating_sub(bytes);
    }

    pub fn pressure_ratio(&self) -> f32 {
        if self.limit_bytes == 0 {
            return 1.0;
        }
        self.used_bytes as f32 / self.limit_bytes as f32
    }
}

/// Clamp playback speed into safe real-time audio time-stretch limits.
pub fn clamp_playback_rate(rate: f32) -> f32 {
    rate.clamp(0.25, 4.0)
}

/// Apply software volume gain (0.0..=1.5) and mute flag to a mono/interleaved sample slice.
pub fn apply_gain(samples: &mut [f32], volume: f32, muted: bool) {
    let gain = if muted { 0.0 } else { volume.clamp(0.0, 1.5) };
    for s in samples {
        *s = (*s * gain).clamp(-1.0, 1.0);
    }
}

/// Keep floating Picture-in-Picture overlays anchored strictly inside the viewport bounds.
pub fn clamp_pip_rect(x: i32, y: i32, w: u32, h: u32, vp_w: u32, vp_h: u32, margin: i32) -> (i32, i32) {
    let max_x = (vp_w as i32 - w as i32 - margin).max(margin);
    let max_y = (vp_h as i32 - h as i32 - margin).max(margin);
    (x.clamp(margin, max_x), y.clamp(margin, max_y))
}

/// Adaptive Bitrate (ABR) selector picking the highest sustainable variant with 15% headroom.
pub fn select_abr_variant(variants: &[StreamVariant], estimated_bps: u64, max_height: u32) -> Option<&StreamVariant> {
    let budget = (estimated_bps as f64 * 0.85) as u64;
    variants
        .iter()
        .filter(|v| v.height <= max_height && v.bandwidth_bps <= budget)
        .max_by_key(|v| (v.height, v.bandwidth_bps))
        .or_else(|| variants.iter().min_by_key(|v| v.bandwidth_bps))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentRange {
    pub start_ms: u64,
    pub end_ms: u64,
    pub bytes: usize,
}

/// Simplified Media Source Extensions (MSE) buffer queue with quota eviction.
#[derive(Clone, Debug)]
pub struct MseSourceBuffer {
    pub mime: String,
    pub max_bytes: usize,
    pub segments: Vec<SegmentRange>,
}

impl MseSourceBuffer {
    pub fn new(mime: &str, max_bytes: usize) -> Self {
        Self { mime: mime.to_string(), max_bytes, segments: Vec::new() }
    }

    pub fn used_bytes(&self) -> usize {
        self.segments.iter().map(|s| s.bytes).sum()
    }

    pub fn append_buffer(&mut self, seg: SegmentRange) {
        // Replace any previously buffered segment covering the exact same range (e.g. ABR switch).
        self.segments
            .retain(|s| !(s.start_ms == seg.start_ms && s.end_ms == seg.end_ms));
        self.segments.push(seg);
        // Evict oldest segments when exceeding MSE quota.
        while self.used_bytes() > self.max_bytes && self.segments.len() > 1 {
            self.segments.remove(0);
        }
    }

    pub fn buffered_end_ms(&self) -> u64 {
        self.segments.iter().map(|s| s.end_ms).max().unwrap_or(0)
    }

    /// Return merged, non-overlapping buffered playback ranges `[start_ms, end_ms]`.
    pub fn buffered_ranges(&self) -> Vec<(u64, u64)> {
        let raw: Vec<(u64, u64)> = self.segments.iter().map(|s| (s.start_ms, s.end_ms)).collect();
        merge_time_ranges(&raw)
    }

    /// Evict segments overlapping `[start_ms, end_ms)` (e.g. during seeking or quota trim).
    pub fn remove_range(&mut self, start_ms: u64, end_ms: u64) {
        if start_ms >= end_ms {
            return;
        }
        self.segments.retain(|s| s.end_ms <= start_ms || s.start_ms >= end_ms);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameAction {
    Present,
    HoldFrame,
    DropFrame,
}

/// Audio-master A/V sync decision keeping video within ±20ms of audio PTS.
pub fn av_sync_decision(video_pts_ms: i64, audio_clock_ms: i64) -> FrameAction {
    let delta = video_pts_ms - audio_clock_ms;
    if delta < -25 {
        FrameAction::DropFrame
    } else if delta > 20 {
        FrameAction::HoldFrame
    } else {
        FrameAction::Present
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VttCue {
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
}

impl VttCue {
    /// Return cue text stripped of inline WebVTT tags (`<b>`, `<i>`, `<c.color>`, timestamps).
    pub fn plain_text(&self) -> String {
        let mut out = String::with_capacity(self.text.len());
        let mut in_tag = false;
        for ch in self.text.chars() {
            match ch {
                '<' => in_tag = true,
                '>' => in_tag = false,
                _ if !in_tag => out.push(ch),
                _ => {}
            }
        }
        out
    }
}

fn parse_vtt_ts(ts: &str) -> Option<u64> {
    let token = ts.split_whitespace().next()?;
    let (hms, ms_str) = token.split_once('.')?;
    let parts: Vec<&str> = hms.split(':').collect();
    let (h, m, s) = match parts.as_slice() {
        [mm, ss] => (0u64, mm.parse::<u64>().ok()?, ss.parse::<u64>().ok()?),
        [hh, mm, ss] => (hh.parse::<u64>().ok()?, mm.parse::<u64>().ok()?, ss.parse::<u64>().ok()?),
        _ => return None,
    };
    let ms = match ms_str.len() {
        1 => ms_str.parse::<u64>().ok()? * 100,
        2 => ms_str.parse::<u64>().ok()? * 10,
        3 => ms_str.parse::<u64>().ok()?,
        _ => return None,
    };
    Some(((h * 3600 + m * 60 + s) * 1000) + ms)
}

/// Parse WebVTT subtitle tracks used by YouTube captions (supports `MM:SS.mmm` and `HH:MM:SS.mmm`,
/// skipping `NOTE` comment and `STYLE` blocks).
pub fn parse_vtt(input: &str) -> Vec<VttCue> {
    let mut cues = Vec::new();
    let mut lines = input.lines().peekable();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if trimmed == "STYLE" || trimmed.starts_with("NOTE") && (trimmed.len() == 4 || trimmed.as_bytes()[4].is_ascii_whitespace()) {
            while let Some(&next) = lines.peek() {
                lines.next();
                if next.trim().is_empty() {
                    break;
                }
            }
            continue;
        }
        if let Some((start_s, end_s)) = line.split_once("-->") {
            let (Some(start_ms), Some(end_ms)) = (parse_vtt_ts(start_s), parse_vtt_ts(end_s)) else { continue };
            let mut text_lines = Vec::new();
            while let Some(&next) = lines.peek() {
                if next.trim().is_empty() {
                    lines.next();
                    break;
                }
                text_lines.push(next.trim().to_string());
                lines.next();
            }
            if !text_lines.is_empty() {
                cues.push(VttCue { start_ms, end_ms, text: text_lines.join(" ") });
            }
        }
    }
    cues.sort_by_key(|c| (c.start_ms, c.end_ms));
    cues
}

fn parse_srt_ts(ts: &str) -> Option<u64> {
    let token = ts.split_whitespace().next()?;
    let (hms, ms_str) = token.split_once(',').or_else(|| token.split_once('.'))?;
    let parts: Vec<&str> = hms.split(':').collect();
    if parts.len() != 3 {
        return None;
    }
    let h = parts[0].parse::<u64>().ok()?;
    let m = parts[1].parse::<u64>().ok()?;
    let s = parts[2].parse::<u64>().ok()?;
    let ms = match ms_str.len() {
        1 => ms_str.parse::<u64>().ok()? * 100,
        2 => ms_str.parse::<u64>().ok()? * 10,
        3 => ms_str.parse::<u64>().ok()?,
        _ => return None,
    };
    Some(((h * 3600 + m * 60 + s) * 1000) + ms)
}

/// Parse SubRip (`.srt`) subtitle tracks into sorted `VttCue` records.
pub fn parse_srt(input: &str) -> Vec<VttCue> {
    let mut cues = Vec::new();
    let mut lines = input.lines().peekable();
    while let Some(line) = lines.next() {
        if let Some((start_s, end_s)) = line.split_once("-->") {
            let (Some(start_ms), Some(end_ms)) = (parse_srt_ts(start_s), parse_srt_ts(end_s)) else {
                continue;
            };
            let mut text_lines = Vec::new();
            while let Some(&next) = lines.peek() {
                if next.trim().is_empty() {
                    lines.next();
                    break;
                }
                text_lines.push(next.trim().to_string());
                lines.next();
            }
            if !text_lines.is_empty() {
                cues.push(VttCue { start_ms, end_ms, text: text_lines.join(" ") });
            }
        }
    }
    cues.sort_by_key(|c| (c.start_ms, c.end_ms));
    cues
}

/// Measured audio loudness levels for peak/clipping protection and VU meters.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AudioLevels {
    pub rms: f32,
    pub peak: f32,
    pub peak_dbfs: f32,
    pub clipping: bool,
}

/// Compute RMS, peak amplitude, peak dBFS, and clipping flag for normalized PCM `f32` samples.
pub fn analyze_audio_levels(samples: &[f32]) -> AudioLevels {
    if samples.is_empty() {
        return AudioLevels { rms: 0.0, peak: 0.0, peak_dbfs: f32::NEG_INFINITY, clipping: false };
    }
    let mut sum_sq = 0.0_f64;
    let mut peak = 0.0_f32;
    for &s in samples {
        let a = s.abs();
        if a > peak {
            peak = a;
        }
        sum_sq += (s as f64) * (s as f64);
    }
    let rms = (sum_sq / samples.len() as f64).sqrt() as f32;
    let peak_dbfs = if peak <= 1e-6 { f32::NEG_INFINITY } else { 20.0 * peak.log10() };
    AudioLevels { rms, peak, peak_dbfs, clipping: peak >= 1.0 }
}

/// Binary-search lookup returning the active WebVTT caption cue for a playback timestamp.
pub fn find_active_cue(cues: &[VttCue], position_ms: u64) -> Option<&VttCue> {
    let idx = cues.partition_point(|c| c.end_ms < position_ms);
    cues.get(idx).filter(|c| position_ms >= c.start_ms && position_ms <= c.end_ms)
}

/// Adaptive YouTube stream descriptor (`itag` / codec / frame-rate / byte-range init).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveFormat {
    pub itag: u32,
    pub mime: String,
    pub bitrate_bps: u64,
    pub height: u32,
    pub fps: u32,
    pub hdr: bool,
}

/// Select the highest quality YouTube `AdaptiveFormat` fitting bandwidth and display limits.
pub fn select_best_format(
    formats: &[AdaptiveFormat],
    estimated_bps: u64,
    max_height: u32,
    prefer_hdr: bool,
) -> Option<&AdaptiveFormat> {
    let budget = (estimated_bps as f64 * 0.85) as u64;
    formats
        .iter()
        .filter(|f| f.height <= max_height && f.bitrate_bps <= budget && (prefer_hdr || !f.hdr))
        .max_by_key(|f| (f.height, f.fps, f.bitrate_bps))
        .or_else(|| formats.iter().min_by_key(|f| f.bitrate_bps))
}

/// Fixed-capacity PCM sample ring buffer avoiding allocations on the audio output thread.
#[derive(Clone, Debug)]
pub struct AudioRingBuffer {
    buf: Vec<f32>,
    read_pos: usize,
    write_pos: usize,
    len: usize,
}

impl AudioRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self { buf: vec![0.0; capacity.max(1)], read_pos: 0, write_pos: 0, len: 0 }
    }

    pub fn push(&mut self, samples: &[f32]) -> usize {
        let mut written = 0usize;
        for &s in samples {
            if self.len == self.buf.len() {
                break;
            }
            self.buf[self.write_pos] = s;
            self.write_pos = (self.write_pos + 1) % self.buf.len();
            self.len += 1;
            written += 1;
        }
        written
    }

    pub fn pop(&mut self, out: &mut [f32]) -> usize {
        let mut read = 0usize;
        for slot in out.iter_mut() {
            if self.len == 0 {
                break;
            }
            *slot = self.buf[self.read_pos];
            self.read_pos = (self.read_pos + 1) % self.buf.len();
            self.len -= 1;
            read += 1;
        }
        read
    }

    pub fn available(&self) -> usize {
        self.len
    }
}

/// Tracks element/browser fullscreen state and restores previous chrome state on exit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FullscreenController {
    pub active: bool,
    pub target_id: Option<String>,
}

impl FullscreenController {
    pub fn enter(&mut self, target_id: impl Into<String>) {
        self.active = true;
        self.target_id = Some(target_id.into());
    }

    pub fn exit(&mut self) {
        self.active = false;
        self.target_id = None;
    }

    pub fn toggle(&mut self, target_id: impl Into<String>) -> bool {
        if self.active {
            self.exit();
        } else {
            self.enter(target_id);
        }
        self.active
    }
}

/// Byte-range entry parsed from MP4 `sidx` / WebM `Cues` for instant timeline scrubbing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentIndexEntry {
    pub start_ms: u64,
    pub end_ms: u64,
    pub byte_start: u64,
    pub byte_end: u64,
}

pub fn find_segment_for_ms(index: &[SegmentIndexEntry], target_ms: u64) -> Option<&SegmentIndexEntry> {
    let i = index.partition_point(|e| e.end_ms <= target_ms);
    index.get(i).filter(|e| target_ms >= e.start_ms && target_ms < e.end_ms)
}

/// Smooth exponentially weighted bandwidth estimator preventing ABR quality flicker.
pub fn estimate_bandwidth_ewma(prev_bps: f64, sample_bytes: usize, elapsed_ms: u64, alpha: f64) -> f64 {
    if elapsed_ms == 0 {
        return prev_bps;
    }
    let sample_bps = (sample_bytes as f64 * 8.0) / (elapsed_ms as f64 / 1000.0);
    let a = alpha.clamp(0.05, 0.95);
    if prev_bps <= 0.0 {
        sample_bps
    } else {
        a * sample_bps + (1.0 - a) * prev_bps
    }
}

/// YouTube scrubber hover-preview sprite sheet geometry (`storyboard`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoryboardSpec {
    pub cols: u32,
    pub rows: u32,
    pub frame_w: u32,
    pub frame_h: u32,
    pub interval_sec: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoryboardFrame {
    pub sheet_index: u32,
    pub rect_x: u32,
    pub rect_y: u32,
    pub width: u32,
    pub height: u32,
}

pub fn storyboard_frame_for_sec(spec: StoryboardSpec, second: u32) -> StoryboardFrame {
    let per_sheet = (spec.cols * spec.rows).max(1);
    let frame_idx = second / spec.interval_sec.max(1);
    let sheet_index = frame_idx / per_sheet;
    let local = frame_idx % per_sheet;
    let col = local % spec.cols.max(1);
    let row = local / spec.cols.max(1);
    StoryboardFrame {
        sheet_index,
        rect_x: col * spec.frame_w,
        rect_y: row * spec.frame_h,
        width: spec.frame_w,
        height: spec.frame_h,
    }
}

/// Compute linear volume multiplier for YouTube `loudnessDb` normalization (never boosts excessively).
pub fn loudness_gain_db(loudness_db: f32) -> f32 {
    if loudness_db <= 0.0 {
        1.0
    } else {
        10.0_f32.powf((-loudness_db).max(-24.0) / 20.0)
    }
}

/// Live "Stats for Nerds" snapshot surfaced by the Prism media pipeline.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PlaybackStats {
    pub total_frames: u64,
    pub dropped_frames: u64,
    pub buffer_health_sec: f32,
    pub throughput_mbps: f32,
    pub active_itag: u32,
}

impl PlaybackStats {
    pub fn drop_ratio(&self) -> f32 {
        if self.total_frames == 0 {
            0.0
        } else {
            self.dropped_frames as f32 / self.total_frames as f32
        }
    }
}

/// Parse YouTube URL timecode strings (`90`, `90s`, `1m30s`, `1h2m3s`) into seconds.
pub fn parse_time_param(raw: &str) -> Option<u32> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    if let Ok(plain) = s.parse::<u32>() {
        return Some(plain);
    }
    let mut total = 0u32;
    let mut buf = String::new();
    let mut matched_unit = false;
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            buf.push(ch);
        } else {
            let val = buf.parse::<u32>().ok()?;
            buf.clear();
            match ch {
                'h' => total = total.saturating_add(val.saturating_mul(3600)),
                'm' => total = total.saturating_add(val.saturating_mul(60)),
                's' => total = total.saturating_add(val),
                _ => return None,
            }
            matched_unit = true;
        }
    }
    if !buf.is_empty() {
        total = total.saturating_add(buf.parse::<u32>().ok()?);
        matched_unit = true;
    }
    if matched_unit { Some(total) } else { None }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthAction {
    Downshift,
    Hold,
    Upshift,
}

/// Monitors buffer health and frame-drop rate to emit stable ABR switching recommendations.
#[derive(Clone, Copy, Debug, Default)]
pub struct PlaybackHealthMonitor {
    pub consecutive_healthy_ticks: u32,
}

impl PlaybackHealthMonitor {
    pub fn evaluate(&mut self, buffer_health_sec: f32, drop_ratio: f32) -> HealthAction {
        if buffer_health_sec < 2.5 || drop_ratio > 0.08 {
            self.consecutive_healthy_ticks = 0;
            return HealthAction::Downshift;
        }
        if buffer_health_sec >= 12.0 && drop_ratio < 0.01 {
            self.consecutive_healthy_ticks += 1;
            if self.consecutive_healthy_ticks >= 3 {
                self.consecutive_healthy_ticks = 0;
                return HealthAction::Upshift;
            }
        } else {
            self.consecutive_healthy_ticks = 0;
        }
        HealthAction::Hold
    }
}

/// Return the active chapter title and normalized progress `(label, ratio)` at `position_sec`.
pub fn active_chapter_for_sec<'a>(
    chapters: &'a [(u32, String)],
    position_sec: u32,
    duration_sec: u32,
) -> Option<(&'a str, f32)> {
    if chapters.is_empty() {
        return None;
    }
    let idx = chapters.partition_point(|(start, _)| *start <= position_sec);
    let cur_idx = idx.saturating_sub(1);
    let (start, label) = &chapters[cur_idx];
    let end = chapters.get(cur_idx + 1).map(|(s, _)| *s).unwrap_or(duration_sec).max(*start + 1);
    let ratio = (position_sec.saturating_sub(*start) as f32 / (end - *start) as f32).clamp(0.0, 1.0);
    Some((label.as_str(), ratio))
}

/// Compute bottom-centered subtitle bounding box `(x, y, width, height)` cleared above controls.
pub fn caption_box_rect(vp_w: u32, vp_h: u32, text_w: u32, text_h: u32, controls_clearance: u32) -> (i32, i32, u32, u32) {
    let w = text_w.min(vp_w.saturating_sub(32)).max(1);
    let h = text_h.max(1);
    let x = ((vp_w.saturating_sub(w)) / 2) as i32;
    let y = vp_h.saturating_sub(controls_clearance + h + 16) as i32;
    (x, y, w, h)
}

/// Simple Reinhard tone-mapping compressing HDR relative luminance (`>= 0`) into SDR `[0, 1]`.
pub fn tonemap_pq_to_sdr(hdr_nits: f32, sdr_white_nits: f32) -> f32 {
    if hdr_nits <= 0.0 || sdr_white_nits <= 0.0 {
        return 0.0;
    }
    let l = hdr_nits / sdr_white_nits;
    (l / (1.0 + l)).clamp(0.0, 1.0)
}

/// Parsed ISO BMFF (fMP4) container box header from YouTube `videoplayback` segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BmffBox {
    pub kind: [u8; 4],
    pub offset: usize,
    pub total_size: u64,
    pub header_size: usize,
}

impl BmffBox {
    pub fn kind_str(&self) -> &str {
        std::str::from_utf8(&self.kind).unwrap_or("????")
    }
}

/// Walk top-level ISO BMFF boxes (`ftyp`, `moov`, `sidx`, `moof`, `mdat`, `emsg`).
pub fn parse_bmff_boxes(data: &[u8]) -> Vec<BmffBox> {
    let mut boxes = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= data.len() {
        let size32 = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]);
        let kind = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
        let (total_size, header_size) = if size32 == 1 {
            if pos + 16 > data.len() {
                break;
            }
            let large = u64::from_be_bytes([
                data[pos + 8], data[pos + 9], data[pos + 10], data[pos + 11],
                data[pos + 12], data[pos + 13], data[pos + 14], data[pos + 15],
            ]);
            (large, 16)
        } else if size32 == 0 {
            ((data.len() - pos) as u64, 8)
        } else {
            (size32 as u64, 8)
        };
        if total_size < header_size as u64 {
            break;
        }
        boxes.push(BmffBox { kind, offset: pos, total_size, header_size });
        let Some(next) = (pos as u64).checked_add(total_size).and_then(|v| usize::try_from(v).ok()) else {
            break;
        };
        if next > data.len() {
            break;
        }
        pos = next;
    }
    boxes
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodecProfile {
    pub codec: Codec,
    pub profile: Option<String>,
    pub raw: String,
}

/// Parse MSE/DASH codec strings (`av01.0.08M.08`, `vp09.00.40.08`, `avc1.640028`, `opus`, `mp4a.40.2`).
pub fn parse_codec_profile(raw: &str) -> Option<CodecProfile> {
    let t = raw.trim().to_ascii_lowercase();
    let codec = if t.starts_with("av01") {
        Codec::Av1
    } else if t.starts_with("vp9") || t.starts_with("vp09") {
        Codec::Vp9
    } else if t.starts_with("avc1") || t.starts_with("h264") {
        Codec::H264
    } else if t.starts_with("opus") {
        Codec::Opus
    } else if t.starts_with("mp4a") || t.starts_with("aac") {
        Codec::Aac
    } else {
        return None;
    };
    let profile = t.split_once('.').map(|(_, rest)| rest.to_string());
    Some(CodecProfile { codec, profile, raw: t })
}

/// Coalesce overlapping/adjacent `[start_ms, end_ms]` MSE buffered ranges into sorted `TimeRanges`.
pub fn merge_time_ranges(ranges: &[(u64, u64)]) -> Vec<(u64, u64)> {
    if ranges.is_empty() {
        return Vec::new();
    }
    let mut sorted: Vec<(u64, u64)> = ranges.iter().copied().filter(|(s, e)| e > s).collect();
    sorted.sort_by_key(|(s, _)| *s);
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (s, e) in sorted {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

pub fn buffered_ahead_ms(merged: &[(u64, u64)], position_ms: u64) -> u64 {
    merged
        .iter()
        .find(|(s, e)| position_ms >= *s && position_ms <= *e)
        .map(|(_, e)| e.saturating_sub(position_ms))
        .unwrap_or(0)
}

/// Return the timestamp `ms` where the next unbuffered gap begins from `position_ms`, if any.
pub fn next_buffer_gap_ms(merged: &[(u64, u64)], position_ms: u64) -> Option<u64> {
    let cur = merged.iter().find(|(s, e)| position_ms >= *s && position_ms <= *e)?;
    Some(cur.1)
}

/// Return `true` when contiguous buffered media covers at least `min_ahead_ms` ahead of `position_ms`.
pub fn can_play_through(merged: &[(u64, u64)], position_ms: u64, min_ahead_ms: u64) -> bool {
    buffered_ahead_ms(merged, position_ms) >= min_ahead_ms
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaSourceState {
    Closed,
    Open,
    Ended,
}

impl MediaSourceState {
    pub fn is_stalled(self, buffered_ahead: u64) -> bool {
        self == Self::Open && buffered_ahead == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VideoItem {
    pub id: String,
    pub title: String,
    pub channel: String,
    pub duration_sec: u32,
}

#[derive(Clone, Debug)]
pub struct PrismPlayer {
    pub active: Option<VideoItem>,
    pub playing: bool,
    pub position_sec: u32,
    pub quality: Quality,
    pub speed: f32,
    pub muted: bool,
    pub captions_enabled: bool,
}

impl Default for PrismPlayer {
    fn default() -> Self {
        Self {
            active: None,
            playing: false,
            position_sec: 0,
            quality: Quality::P1080,
            speed: 1.0,
            muted: false,
            captions_enabled: true,
        }
    }
}

impl PrismPlayer {
    pub fn load(&mut self, video: VideoItem, perms: PermissionSet) -> Result<(), &'static str> {
        if !perms.contains(Permission::NetClient) {
            return Err("net_client permission required for Surf stream loading");
        }
        self.active = Some(video);
        self.position_sec = 0;
        self.playing = perms.contains(Permission::AudioPlayback);
        Ok(())
    }

    pub fn seek(&mut self, seconds: u32) {
        if let Some(v) = &self.active {
            self.position_sec = seconds.min(v.duration_sec);
        }
    }

    pub fn tick(&mut self, dt_sec: u32) {
        if !self.playing {
            return;
        }
        if let Some(v) = &self.active {
            let next = self.position_sec + dt_sec;
            if next >= v.duration_sec {
                self.position_sec = v.duration_sec;
                self.playing = false;
            } else {
                self.position_sec = next;
            }
        }
    }

    pub fn status_pill(&self, perms: PermissionSet) -> Option<StatusUpdate> {
        if !perms.contains(Permission::StatusPill) {
            return None;
        }
        let v = self.active.as_ref()?;
        let pct = if v.duration_sec == 0 {
            0
        } else {
            ((self.position_sec as f32 / v.duration_sec as f32) * 100.0).round() as u8
        };
        Some(StatusUpdate::new("surf-media", &v.title).with_progress(pct))
    }
}

/// Detected open-web image, video, audio, or streaming manifest format from magic bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MediaContainer {
    Png,
    Jpeg,
    Gif,
    Webp,
    Avif,
    Svg,
    Bmp,
    Ico,
    Mp4,
    Webm,
    Mp3,
    Ogg,
    Wav,
    Flac,
    HlsPlaylist,
    DashManifest,
}

impl MediaContainer {
    pub fn mime_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Gif => "image/gif",
            Self::Webp => "image/webp",
            Self::Avif => "image/avif",
            Self::Svg => "image/svg+xml",
            Self::Bmp => "image/bmp",
            Self::Ico => "image/x-icon",
            Self::Mp4 => "video/mp4",
            Self::Webm => "video/webm",
            Self::Mp3 => "audio/mpeg",
            Self::Ogg => "audio/ogg",
            Self::Wav => "audio/wav",
            Self::Flac => "audio/flac",
            Self::HlsPlaylist => "application/vnd.apple.mpegurl",
            Self::DashManifest => "application/dash+xml",
        }
    }
}

/// Sniff image, video, audio, or adaptive manifest container from header bytes.
pub fn sniff_media_container(bytes: &[u8]) -> Option<MediaContainer> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some(MediaContainer::Png);
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some(MediaContainer::Jpeg);
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some(MediaContainer::Gif);
    }
    if bytes.starts_with(b"BM") && bytes.len() >= 26 {
        return Some(MediaContainer::Bmp);
    }
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) && bytes.len() >= 6 {
        return Some(MediaContainer::Ico);
    }
    if bytes.len() >= 12 && bytes.starts_with(b"RIFF") {
        if &bytes[8..12] == b"WEBP" {
            return Some(MediaContainer::Webp);
        }
        if &bytes[8..12] == b"WAVE" {
            return Some(MediaContainer::Wav);
        }
    }
    if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        return Some(MediaContainer::Webm);
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        if &bytes[8..12] == b"avif" || &bytes[8..12] == b"avis" {
            return Some(MediaContainer::Avif);
        }
        return Some(MediaContainer::Mp4);
    }
    if bytes.starts_with(b"OggS") {
        return Some(MediaContainer::Ogg);
    }
    if bytes.starts_with(b"fLaC") {
        return Some(MediaContainer::Flac);
    }
    if bytes.starts_with(b"ID3") || (bytes.len() >= 2 && bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0) {
        return Some(MediaContainer::Mp3);
    }
    if let Ok(text) = std::str::from_utf8(&bytes[..bytes.len().min(512)]) {
        let trimmed = text.trim_start();
        if trimmed.starts_with("#EXTM3U") {
            return Some(MediaContainer::HlsPlaylist);
        }
        if trimmed.contains("<MPD") {
            return Some(MediaContainer::DashManifest);
        }
        if trimmed.starts_with("<svg") || (trimmed.starts_with("<?xml") && trimmed.contains("<svg")) {
            return Some(MediaContainer::Svg);
        }
    }
    None
}

/// Probe intrinsic `(width, height)` pixel dimensions from PNG, GIF, BMP, JPEG, WebP, or SVG headers.
pub fn probe_image_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    match sniff_media_container(bytes)? {
        MediaContainer::Png if bytes.len() >= 24 && &bytes[12..16] == b"IHDR" => {
            let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            Some((w, h)).filter(|&(w, h)| w > 0 && h > 0)
        }
        MediaContainer::Gif if bytes.len() >= 10 => {
            let w = u16::from_le_bytes([bytes[6], bytes[7]]) as u32;
            let h = u16::from_le_bytes([bytes[8], bytes[9]]) as u32;
            Some((w, h)).filter(|&(w, h)| w > 0 && h > 0)
        }
        MediaContainer::Bmp if bytes.len() >= 26 => {
            let w = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]).unsigned_abs();
            let h = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]).unsigned_abs();
            Some((w, h)).filter(|&(w, h)| w > 0 && h > 0)
        }
        MediaContainer::Webp if bytes.len() >= 30 => match &bytes[12..16] {
            b"VP8 " if bytes[23..26] == [0x9D, 0x01, 0x2A] => {
                let w = (u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3FFF) as u32;
                let h = (u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3FFF) as u32;
                Some((w, h)).filter(|&(w, h)| w > 0 && h > 0)
            }
            b"VP8L" if bytes.len() >= 25 && bytes[20] == 0x2F => {
                let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
                let w = (bits & 0x3FFF) + 1;
                let h = ((bits >> 14) & 0x3FFF) + 1;
                Some((w, h))
            }
            b"VP8X" if bytes.len() >= 30 => {
                let w = 1 + u32::from_le_bytes([bytes[24], bytes[25], bytes[26], 0]);
                let h = 1 + u32::from_le_bytes([bytes[27], bytes[28], bytes[29], 0]);
                Some((w, h))
            }
            _ => None,
        },
        MediaContainer::Jpeg => {
            let mut i = 2usize;
            while i + 4 < bytes.len() {
                if bytes[i] != 0xFF {
                    i += 1;
                    continue;
                }
                while i < bytes.len() && bytes[i] == 0xFF {
                    i += 1;
                }
                if i >= bytes.len() {
                    break;
                }
                let marker = bytes[i];
                i += 1;
                if marker == 0xD9 || marker == 0xDA {
                    break;
                }
                if i + 2 > bytes.len() {
                    break;
                }
                let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
                if seg_len < 2 || i + seg_len > bytes.len() {
                    break;
                }
                let is_sof = matches!(marker, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF);
                if is_sof && seg_len >= 7 {
                    let h = u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]) as u32;
                    let w = u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]) as u32;
                    return Some((w, h)).filter(|&(w, h)| w > 0 && h > 0);
                }
                i += seg_len;
            }
            None
        }
        MediaContainer::Svg => {
            let head = std::str::from_utf8(&bytes[..bytes.len().min(1024)]).ok()?;
            let svg_pos = head.find("<svg")?;
            let end_pos = head[svg_pos..].find('>')?;
            let tag = &head[svg_pos..svg_pos + end_pos + 1];
            let parse_num = |s: &str| -> Option<u32> {
                let digits: String = s.trim().trim_end_matches("px").chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
                digits.parse::<f32>().ok().map(|v| v.round() as u32).filter(|&v| v > 0)
            };
            if let (Some(w), Some(h)) = (
                xml_attr(tag, "width").and_then(parse_num),
                xml_attr(tag, "height").and_then(parse_num),
            ) {
                return Some((w, h));
            }
            if let Some(vb) = xml_attr(tag, "viewBox") {
                let nums: Vec<f32> = vb
                    .split(|c: char| c.is_ascii_whitespace() || c == ',')
                    .filter(|s| !s.is_empty())
                    .filter_map(|s| s.parse::<f32>().ok())
                    .collect();
                if nums.len() == 4 && nums[2] > 0.0 && nums[3] > 0.0 {
                    return Some((nums[2].round() as u32, nums[3].round() as u32));
                }
            }
            None
        }
        _ => None,
    }
}

/// Convert signed 16-bit interleaved PCM bytes (little-endian) into normalized `f32` samples.
pub fn pcm_i16_to_f32(pcm_le: &[u8]) -> Vec<f32> {
    pcm_le
        .chunks_exact(2)
        .map(|b| (i16::from_le_bytes([b[0], b[1]]) as f32) / 32768.0)
        .collect()
}

/// Linear-interpolation audio resampler matching decoded stream sample rates to device output rate.
pub fn resample_interleaved_f32(
    input: &[f32],
    channels: usize,
    src_rate: u32,
    dst_rate: u32,
) -> Vec<f32> {
    if channels == 0 || src_rate == 0 || dst_rate == 0 || input.len() < channels {
        return Vec::new();
    }
    if src_rate == dst_rate {
        return input.to_vec();
    }
    let src_frames = input.len() / channels;
    let dst_frames = (((src_frames as u64) * (dst_rate as u64)) / (src_rate as u64)).max(1) as usize;
    let ratio = src_rate as f64 / dst_rate as f64;
    let mut out = Vec::with_capacity(dst_frames * channels);
    for df in 0..dst_frames {
        let pos = df as f64 * ratio;
        let f0 = (pos.floor() as usize).min(src_frames - 1);
        let f1 = (f0 + 1).min(src_frames - 1);
        let frac = (pos - f0 as f64) as f32;
        for ch in 0..channels {
            let s0 = input[f0 * channels + ch];
            let s1 = input[f1 * channels + ch];
            out.push((s0 + (s1 - s0) * frac).clamp(-1.0, 1.0));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hls_parser_and_abr_selector_pick_best_variant() {
        let m3u8 = "\
#EXTM3U
#EXT-X-STREAM-INF:BANDWIDTH=800000,RESOLUTION=640x360,CODECS=\"vp9\"
360p.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=4500000,RESOLUTION=1920x1080,CODECS=\"vp9\"
1080p.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=12000000,RESOLUTION=3840x2160,CODECS=\"av01\"
4k.m3u8";
        let vars = parse_hls_master(m3u8);
        assert_eq!(vars.len(), 3);
        let picked = select_abr_variant(&vars, 6_000_000, 2160).unwrap();
        assert_eq!(picked.height, 1080);
    }

    #[test]
    fn mse_buffer_evicts_old_segments_under_quota() {
        let mut buf = MseSourceBuffer::new("video/webm; codecs=vp9", 200);
        buf.append_buffer(SegmentRange { start_ms: 0, end_ms: 2000, bytes: 120 });
        buf.append_buffer(SegmentRange { start_ms: 2000, end_ms: 4000, bytes: 120 });
        assert_eq!(buf.segments.len(), 1);
        assert_eq!(buf.buffered_end_ms(), 4000);
    }

    #[test]
    fn vtt_parser_and_av_sync_work() {
        let cues = parse_vtt("WEBVTT\n\n00:00:01.000 --> 00:00:04.500\nHello Osmium\n");
        assert_eq!(cues.len(), 1);
        assert_eq!(cues[0].start_ms, 1000);
        assert_eq!(cues[0].text, "Hello Osmium");
        assert_eq!(av_sync_decision(100, 140), FrameAction::DropFrame);
        assert_eq!(av_sync_decision(140, 100), FrameAction::HoldFrame);
        assert_eq!(av_sync_decision(105, 100), FrameAction::Present);
    }

    #[test]
    fn dash_mpd_parser_and_prefetch_queue_work() {
        let xml = r#"<MPD>
          <AdaptationSet>
            <Representation id="248" bandwidth="2500000" height="1080" codecs="vp9" />
            <Representation id="313" bandwidth="9800000" height="2160" codecs="av01" />
          </AdaptationSet>
        </MPD>"#;
        let reps = parse_dash_mpd(xml);
        assert_eq!(reps.len(), 2);
        assert_eq!(reps[0].height, 1080);
        assert_eq!(reps[1].codec, "av01");
        let mut q = SegmentPrefetchQueue::new(3);
        q.plan_ahead(10);
        assert_eq!(q.queued_indices, vec![11, 12, 13]);
    }

    #[test]
    fn decoder_memory_budget_caps_allocations() {
        let mut budget = DecoderMemoryBudget::new(100);
        assert!(budget.try_alloc(60));
        assert!(!budget.try_alloc(50));
        budget.release(30);
        assert!(budget.try_alloc(50));
        assert_eq!(budget.used_bytes, 80);
    }

    #[test]
    fn gain_rate_and_pip_clamp_work() {
        assert_eq!(clamp_playback_rate(8.0), 4.0);
        assert_eq!(clamp_playback_rate(0.1), 0.25);
        let mut samples = [0.5_f32, -0.5_f32];
        apply_gain(&mut samples, 1.0, true);
        assert_eq!(samples, [0.0, 0.0]);
        assert_eq!(clamp_pip_rect(2000, 2000, 320, 180, 1280, 720, 16), (944, 524));
    }

    #[test]
    fn adaptive_formats_ring_buffer_cues_and_fullscreen_work() {
        let fmts = [
            AdaptiveFormat { itag: 247, mime: "video/webm; codecs=vp9".into(), bitrate_bps: 1_800_000, height: 720, fps: 30, hdr: false },
            AdaptiveFormat { itag: 248, mime: "video/webm; codecs=vp9".into(), bitrate_bps: 3_600_000, height: 1080, fps: 60, hdr: false },
            AdaptiveFormat { itag: 337, mime: "video/webm; codecs=vp9.2".into(), bitrate_bps: 18_000_000, height: 2160, fps: 60, hdr: true },
        ];
        assert_eq!(select_best_format(&fmts, 6_000_000, 1080, false).unwrap().itag, 248);

        let mut ring = AudioRingBuffer::new(4);
        assert_eq!(ring.push(&[0.1, 0.2, 0.3]), 3);
        let mut out = [0.0_f32; 2];
        assert_eq!(ring.pop(&mut out), 2);
        assert_eq!(out, [0.1, 0.2]);
        assert_eq!(ring.available(), 1);

        let cues = vec![
            VttCue { start_ms: 0, end_ms: 2000, text: "A".into() },
            VttCue { start_ms: 2500, end_ms: 5000, text: "B".into() },
        ];
        assert_eq!(find_active_cue(&cues, 3000).map(|c| c.text.as_str()), Some("B"));
        assert!(find_active_cue(&cues, 2200).is_none());

        let mut fs = FullscreenController::default();
        assert!(fs.toggle("ytd-player"));
        assert_eq!(fs.target_id.as_deref(), Some("ytd-player"));
        assert!(!fs.toggle("ytd-player"));
    }

    #[test]
    fn sidx_ewma_storyboard_loudness_and_stats_work() {
        let sidx = [
            SegmentIndexEntry { start_ms: 0, end_ms: 4000, byte_start: 0, byte_end: 99_999 },
            SegmentIndexEntry { start_ms: 4000, end_ms: 8000, byte_start: 100_000, byte_end: 210_000 },
        ];
        assert_eq!(find_segment_for_ms(&sidx, 5500).unwrap().byte_start, 100_000);
        assert!(find_segment_for_ms(&sidx, 9000).is_none());

        let bw = estimate_bandwidth_ewma(4_000_000.0, 1_000_000, 1000, 0.5);
        assert!((bw - 6_000_000.0).abs() < 1.0);

        let spec = StoryboardSpec { cols: 5, rows: 5, frame_w: 160, frame_h: 90, interval_sec: 5 };
        let frame = storyboard_frame_for_sec(spec, 130); // index 26 -> sheet 1, row 0, col 1
        assert_eq!(frame.sheet_index, 1);
        assert_eq!((frame.rect_x, frame.rect_y), (160, 0));

        assert!(loudness_gain_db(6.0) < 0.51 && loudness_gain_db(6.0) > 0.49);
        assert_eq!(loudness_gain_db(-3.0), 1.0);

        let stats = PlaybackStats { total_frames: 1000, dropped_frames: 5, buffer_health_sec: 18.4, throughput_mbps: 14.2, active_itag: 248 };
        assert!((stats.drop_ratio() - 0.005).abs() < 0.0001);
    }

    #[test]
    fn v07_timecode_health_chapter_caption_and_tonemap_work() {
        assert_eq!(parse_time_param("90"), Some(90));
        assert_eq!(parse_time_param("1m30s"), Some(90));
        assert_eq!(parse_time_param("1h2m3s"), Some(3723));
        assert_eq!(parse_time_param("bad"), None);

        let mut mon = PlaybackHealthMonitor::default();
        assert_eq!(mon.evaluate(1.5, 0.0), HealthAction::Downshift);
        assert_eq!(mon.evaluate(15.0, 0.0), HealthAction::Hold);
        assert_eq!(mon.evaluate(15.0, 0.0), HealthAction::Hold);
        assert_eq!(mon.evaluate(15.0, 0.0), HealthAction::Upshift);

        let chapters = vec![(0, "Intro".into()), (60, "Engine".into()), (180, "Demo".into())];
        let (lbl, ratio) = active_chapter_for_sec(&chapters, 120, 240).unwrap();
        assert_eq!(lbl, "Engine");
        assert!((ratio - 0.5).abs() < 0.001);

        let (cx, cy, cw, ch) = caption_box_rect(1280, 720, 400, 36, 56);
        assert_eq!((cx, cw, ch), (440, 400, 36));
        assert_eq!(cy, 720 - 56 - 36 - 16);

        assert!((tonemap_pq_to_sdr(203.0, 203.0) - 0.5).abs() < 0.001);
        assert!(tonemap_pq_to_sdr(1000.0, 203.0) < 1.0);
    }

    #[test]
    fn v08_bmff_codec_profile_time_ranges_and_mse_state_work() {
        let mut stream = Vec::new();
        stream.extend_from_slice(&12u32.to_be_bytes());
        stream.extend_from_slice(b"ftyp");
        stream.extend_from_slice(b"isom");
        stream.extend_from_slice(&16u32.to_be_bytes());
        stream.extend_from_slice(b"sidx");
        stream.extend_from_slice(&[0u8; 8]);
        let boxes = parse_bmff_boxes(&stream);
        assert_eq!(boxes.len(), 2);
        assert_eq!(boxes[0].kind_str(), "ftyp");
        assert_eq!(boxes[1].kind_str(), "sidx");

        let av1 = parse_codec_profile("av01.0.08M.08").unwrap();
        assert_eq!(av1.codec, Codec::Av1);
        assert_eq!(av1.profile.as_deref(), Some("0.08m.08"));
        assert_eq!(parse_codec_profile("vp09.00.40.08").unwrap().codec, Codec::Vp9);

        let merged = merge_time_ranges(&[(0, 4000), (3500, 8000), (10_000, 12_000)]);
        assert_eq!(merged, vec![(0, 8000), (10_000, 12_000)]);
        assert_eq!(buffered_ahead_ms(&merged, 5000), 3000);
        assert!(MediaSourceState::Open.is_stalled(buffered_ahead_ms(&merged, 9000)));
        assert!(!MediaSourceState::Ended.is_stalled(0));
    }

    #[test]
    fn v09_short_vtt_timestamps_settings_sorting_and_mse_ranges_work() {
        let vtt = "WEBVTT\n\n01:05.5 --> 01:08.000 align:start position:10%\nSecond\n\n00:02.250 --> 00:04.50\nFirst\n";
        let cues = parse_vtt(vtt);
        assert_eq!(cues.len(), 2);
        assert_eq!(cues[0].text, "First");
        assert_eq!(cues[0].start_ms, 2250);
        assert_eq!(cues[0].end_ms, 4500);
        assert_eq!(cues[1].start_ms, 65_500);
        assert_eq!(cues[1].end_ms, 68_000);
        assert_eq!(find_active_cue(&cues, 66_000).map(|c| c.text.as_str()), Some("Second"));

        let mut buf = MseSourceBuffer::new("video/webm", 1024);
        buf.append_buffer(SegmentRange { start_ms: 0, end_ms: 4000, bytes: 200 });
        buf.append_buffer(SegmentRange { start_ms: 3500, end_ms: 8000, bytes: 200 });
        buf.append_buffer(SegmentRange { start_ms: 12_000, end_ms: 16_000, bytes: 200 });
        assert_eq!(buf.buffered_ranges(), vec![(0, 8000), (12_000, 16_000)]);
        buf.remove_range(3000, 9000);
        assert_eq!(buf.buffered_ranges(), vec![(12_000, 16_000)]);
    }

    #[test]
    fn v22_hls_quoted_codecs_dash_xml_bounds_vtt_notes_and_mse_dedup() {
        let m3u8 = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=3200000,CODECS=\"avc1.640028,mp4a.40.2\",RESOLUTION=1280x720\n720p.m3u8\n";
        let vars = parse_hls_master(m3u8);
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].codec, "avc1.640028,mp4a.40.2");
        assert_eq!(vars[0].height, 720);

        let mpd = r#"<MPD><Representation bandwidth_id="fake" id='137' bandwidth='4000000' height='1080' codecs='avc1.640028'/></MPD>"#;
        let reps = parse_dash_mpd(mpd);
        assert_eq!(reps.len(), 1);
        assert_eq!(reps[0].uri, "dash://representation/137");
        assert_eq!(reps[0].bandwidth_bps, 4_000_000);

        let vtt = "WEBVTT\n\nNOTE 00:00.000 --> 00:01.000 ignored\n\nSTYLE\n::cue { color: white; }\n\n00:02.000 --> 00:04.000\n<b>Hello</b> <c.cyan>World</c>\n";
        let cues = parse_vtt(vtt);
        assert_eq!(cues.len(), 1);
        assert_eq!(cues[0].plain_text(), "Hello World");

        let mut buf = MseSourceBuffer::new("video/mp4", 1024);
        buf.append_buffer(SegmentRange { start_ms: 0, end_ms: 4000, bytes: 300 });
        buf.append_buffer(SegmentRange { start_ms: 0, end_ms: 4000, bytes: 450 });
        assert_eq!(buf.segments.len(), 1);
        assert_eq!(buf.used_bytes(), 450);
    }

    #[test]
    fn media_container_sniffer_image_probe_and_audio_resampler_work() {
        let mut png = Vec::from(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A][..]);
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&1920u32.to_be_bytes());
        png.extend_from_slice(&1080u32.to_be_bytes());
        assert_eq!(sniff_media_container(&png), Some(MediaContainer::Png));
        assert_eq!(probe_image_dimensions(&png), Some((1920, 1080)));

        let svg = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path/></svg>"#;
        assert_eq!(sniff_media_container(svg), Some(MediaContainer::Svg));
        assert_eq!(probe_image_dimensions(svg), Some((24, 24)));

        assert_eq!(sniff_media_container(b"OggS\x00\x02"), Some(MediaContainer::Ogg));
        assert_eq!(sniff_media_container(b"#EXTM3U\n#EXT-X-VERSION:3"), Some(MediaContainer::HlsPlaylist));

        let pcm = pcm_i16_to_f32(&[0x00, 0x40, 0x00, 0xC0]); // +0.5, -0.5
        assert!((pcm[0] - 0.5).abs() < 0.001 && (pcm[1] + 0.5).abs() < 0.001);
        let resampled = resample_interleaved_f32(&[0.0, 0.0, 1.0, 1.0], 2, 24_000, 48_000);
        assert_eq!(resampled.len(), 8);
    }

    #[test]
    fn v26_dash_adaptation_inheritance_and_gap_prediction_work() {
        let mpd = r#"<MPD>
          <AdaptationSet mimeType="video/webm" codecs="vp09.00.40.08" height="1080">
            <BaseURL>https://cdn.osmium.dev/video_1080.webm</BaseURL>
            <Representation id="248" bandwidth="2500000"/>
          </AdaptationSet>
          <AdaptationSet mimeType="audio/webm" codecs="opus">
            <Representation id="251" bandwidth="160000"/>
          </AdaptationSet>
        </MPD>"#;
        let vars = parse_dash_mpd(mpd);
        assert_eq!(vars.len(), 2);
        assert_eq!(vars[0].codec, "vp09.00.40.08");
        assert_eq!(vars[0].height, 1080);
        assert_eq!(vars[0].uri, "https://cdn.osmium.dev/video_1080.webm");
        assert_eq!(vars[1].codec, "opus");
        assert_eq!(vars[1].uri, "dash://representation/251");

        let ranges = merge_time_ranges(&[(0, 6000), (10_000, 18_000)]);
        assert_eq!(next_buffer_gap_ms(&ranges, 2500), Some(6000));
        assert!(can_play_through(&ranges, 2500, 3000));
        assert!(!can_play_through(&ranges, 2500, 4000));
    }

    #[test]
    fn v29_srt_parser_and_audio_level_meter_work() {
        let srt = "1\n00:01:02,500 --> 00:01:05,250\n<i>Hello</i> Osmium\n\n2\n00:00:01,000 --> 00:00:03,000\nIntro\n";
        let cues = parse_srt(srt);
        assert_eq!(cues.len(), 2);
        assert_eq!(cues[0].start_ms, 1000);
        assert_eq!(cues[1].start_ms, 62_500);
        assert_eq!(cues[1].end_ms, 65_250);
        assert_eq!(cues[1].plain_text(), "Hello Osmium");

        let lv = analyze_audio_levels(&[0.5, -0.5, 0.5, -0.5]);
        assert!((lv.rms - 0.5).abs() < 0.001);
        assert!((lv.peak - 0.5).abs() < 0.001);
        assert!((lv.peak_dbfs + 6.02).abs() < 0.05);
        assert!(!lv.clipping);

        let clip = analyze_audio_levels(&[0.2, 1.05]);
        assert!(clip.clipping);
    }

    #[test]
    fn v30_cue_lookup_crossfade_and_peak_normalize_work() {
        let cues = vec![
            VttCue { start_ms: 1000, end_ms: 3000, text: "First".into() },
            VttCue { start_ms: 4000, end_ms: 6000, text: "Second".into() },
        ];
        assert_eq!(active_cue_at(&cues, 500), None);
        assert_eq!(active_cue_at(&cues, 1500).map(|c| c.text.as_str()), Some("First"));
        assert_eq!(active_cue_at(&cues, 3500), None);
        assert_eq!(active_cue_at(&cues, 5999).map(|c| c.text.as_str()), Some("Second"));

        let (ga, gb) = crossfade_gains(0.5);
        assert!((ga * ga + gb * gb - 1.0).abs() < 0.001);
        assert!((crossfade_gains(0.0).0 - 1.0).abs() < 0.001);
        assert!((crossfade_gains(1.0).1 - 1.0).abs() < 0.001);

        let norm = normalize_audio_peak(&[0.25, -0.5, 0.0], 0.9);
        assert!((norm[0] - 0.45).abs() < 0.001);
        assert!((norm[1] + 0.9).abs() < 0.001);
        assert_eq!(norm[2], 0.0);
    }

    #[test]
    fn v31_buffer_aware_abr_track_selection_and_vtt_format_work() {
        let vars = vec![
            StreamVariant { bandwidth_bps: 800_000, width: 640, height: 360, codec: "vp9".into(), uri: "360".into() },
            StreamVariant { bandwidth_bps: 2_800_000, width: 1280, height: 720, codec: "vp9".into(), uri: "720".into() },
            StreamVariant { bandwidth_bps: 5_000_000, width: 1920, height: 1080, codec: "vp9".into(), uri: "1080".into() },
        ];
        // Low buffer (< 3s) applies safety margin and avoids 1080p rebuffer.
        assert_eq!(select_abr_with_buffer(&vars, 5_500_000, 2.0, 2160).unwrap().height, 720);
        // Healthy buffer (>= 12s) unlocks 1080p with 5.5 Mbps budget.
        assert_eq!(select_abr_with_buffer(&vars, 5_500_000, 15.0, 2160).unwrap().height, 1080);

        let tracks = vec![
            TextTrackSpec { lang: "es".into(), label: "Spanish".into(), kind: "subtitles".into(), default: false },
            TextTrackSpec { lang: "en-US".into(), label: "English".into(), kind: "captions".into(), default: true },
        ];
        assert_eq!(select_preferred_text_track(&tracks, "en").unwrap().label, "English");
        assert_eq!(format_vtt_timestamp_ms(3_723_456), "01:02:03.456");
    }

    #[test]
    fn v32_soft_limiter_stereo_downmix_keyframe_seek_and_hls_work() {
        let mut pcm = vec![0.4, 2.5, -3.0];
        apply_soft_limiter(&mut pcm, 0.9);
        assert!(pcm[0] > 0.35 && pcm[0] <= 0.41);
        assert!(pcm[1] <= 0.9);
        assert!(pcm[2] >= -0.9);

        let mono = downmix_stereo_to_mono(&[0.8, 0.2, -0.5, 0.5]);
        assert_eq!(mono.len(), 2);
        assert!((mono[0] - 0.5).abs() < 1e-5);
        assert!(mono[1].abs() < 1e-5);

        let mut pan = vec![1.0, 1.0];
        apply_stereo_balance(&mut pan, 1.0); // hard right
        assert!(pan[0].abs() < 1e-5 && (pan[1] - 1.0).abs() < 1e-5);

        let kfs = [0u64, 2000, 4000, 8000];
        assert_eq!(nearest_keyframe_ms(&kfs, 5500), Some(4000));
        assert_eq!(nearest_keyframe_ms(&kfs, 8000), Some(8000));

        let m3u8 = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=4500000,AVERAGE-BANDWIDTH=3800000,FRAME-RATE=60.000,RESOLUTION=1920x1080,CODECS=\"avc1.64002a,mp4a.40.2\"\nhd60.m3u8\n";
        let details = parse_hls_master_detailed(m3u8);
        assert_eq!(details.len(), 1);
        assert_eq!(details[0].average_bandwidth_bps, Some(3_800_000));
        assert!((details[0].frame_rate.unwrap() - 60.0).abs() < 0.01);
        assert_eq!(details[0].variant.height, 1080);
    }

    #[test]
    fn v33_lufs_resampler_fade_and_dash_template_work() {
        let silent_lufs = estimate_lufs(&[0.0, 0.0, 0.0, 0.0]);
        assert!((silent_lufs + 70.0).abs() < 0.01);
        let sine_like_lufs = estimate_lufs(&[0.5, -0.5, 0.5, -0.5]);
        assert!(sine_like_lufs > -10.0 && sine_like_lufs < 0.0);

        let mut samples = vec![1.0; 10];
        apply_fade_envelope(&mut samples, 2, 2);
        assert!(samples[0].abs() < 0.01);
        assert!((samples[5] - 1.0).abs() < 0.01);
        assert!(samples[9].abs() < 0.01);

        let url = resolve_dash_segment_url(
            "https://cdn.osmium.dev/seg/$RepresentationID$/chunk-$Number$-$Bandwidth$-$Time$.m4s",
            "video_248",
            42,
            2_500_000,
            84_000,
        );
        assert_eq!(url, "https://cdn.osmium.dev/seg/video_248/chunk-42-2500000-84000.m4s");

        let (mean_abs, peak_abs, needs_drop) = compute_av_jitter_stats(&[4, -8, 12, -52]);
        assert!((mean_abs - 19.0).abs() < 0.01);
        assert_eq!(peak_abs, 52);
        assert!(needs_drop);
    }

    #[test]
    fn v34_surf_ring_buffer_inplace_normalize_and_gain_ramp_work() {
        let mut rb = RingBufferF32::new(4);
        assert_eq!(rb.push_slice(&[1.0, 2.0, 3.0]), 3);
        let mut out = [0.0f32; 2];
        assert_eq!(rb.pop_slice(&mut out), 2);
        assert_eq!(out, [1.0, 2.0]);
        assert_eq!(rb.push_slice(&[4.0, 5.0, 6.0, 7.0]), 3); // caps cleanly at 4
        let mut rest = [0.0f32; 4];
        assert_eq!(rb.pop_slice(&mut rest), 4);
        assert_eq!(rest, [3.0, 4.0, 5.0, 6.0]);

        let mut buf = [0.25, -0.5, 0.125];
        let applied = normalize_audio_inplace(&mut buf, 1.0);
        assert!((applied - 2.0).abs() < 0.001);
        assert!((buf[1] + 1.0).abs() < 0.001);

        let mut ramp = [1.0f32; 5];
        apply_gain_ramp_inplace(&mut ramp, 0.0, 1.0);
        assert!((ramp[0] - 0.0).abs() < 0.001);
        assert!((ramp[2] - 0.5).abs() < 0.001);
        assert!((ramp[4] - 1.0).abs() < 0.001);
    }
}

/// Return the first caption cue active at `position_ms` (`start_ms <= position_ms < end_ms`).
pub fn active_cue_at(cues: &[VttCue], position_ms: u64) -> Option<&VttCue> {
    cues.iter().find(|c| position_ms >= c.start_ms && position_ms < c.end_ms)
}

/// Compute equal-power audio crossfade gains `(gain_out, gain_in)` for normalized `t` in `[0, 1]`.
pub fn crossfade_gains(t: f32) -> (f32, f32) {
    let clamped = t.clamp(0.0, 1.0);
    let angle = clamped * std::f32::consts::FRAC_PI_2;
    (angle.cos(), angle.sin())
}

/// Scale floating-point PCM samples uniformly so peak amplitude reaches `target_peak` (no-op on silence).
pub fn normalize_audio_peak(samples: &[f32], target_peak: f32) -> Vec<f32> {
    let peak = samples.iter().fold(0.0_f32, |m, s| m.max(s.abs()));
    if peak <= 1e-6 || target_peak <= 0.0 {
        return samples.to_vec();
    }
    let scale = target_peak.clamp(0.0, 1.0) / peak;
    samples.iter().map(|s| s * scale).collect()
}

/// Pick an ABR stream variant factoring both throughput EWMA and current playback buffer health.
pub fn select_abr_with_buffer<'a>(
    variants: &'a [StreamVariant],
    estimated_bps: u64,
    buffer_ahead_sec: f32,
    max_height: u32,
) -> Option<&'a StreamVariant> {
    let safety = if buffer_ahead_sec < 3.0 {
        0.55
    } else if buffer_ahead_sec < 8.0 {
        0.80
    } else if buffer_ahead_sec >= 12.0 {
        0.95
    } else {
        0.88
    };
    let effective_bps = ((estimated_bps as f64) * safety).round().max(0.0) as u64;
    select_abr_variant(variants, effective_bps, max_height)
        .or_else(|| variants.iter().min_by_key(|v| v.bandwidth_bps))
}

/// Metadata descriptor for a WebVTT/SRT subtitle or closed-caption track.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextTrackSpec {
    pub lang: String,
    pub label: String,
    pub kind: String,
    pub default: bool,
}

/// Select the best matching caption track by exact tag, primary language subtag, or `default`.
pub fn select_preferred_text_track<'a>(
    tracks: &'a [TextTrackSpec],
    preferred_lang: &str,
) -> Option<&'a TextTrackSpec> {
    let pref = preferred_lang.trim().to_ascii_lowercase();
    let pref_base = pref.split('-').next().unwrap_or(&pref);
    tracks
        .iter()
        .find(|t| t.lang.to_ascii_lowercase() == pref)
        .or_else(|| {
            tracks.iter().find(|t| {
                let tl = t.lang.to_ascii_lowercase();
                tl.split('-').next().unwrap_or(&tl) == pref_base
            })
        })
        .or_else(|| tracks.iter().find(|t| t.default))
        .or_else(|| tracks.first())
}

/// Format milliseconds into canonical WebVTT timestamp `HH:MM:SS.mmm`.
pub fn format_vtt_timestamp_ms(ms: u64) -> String {
    let millis = ms % 1000;
    let total_sec = ms / 1000;
    let sec = total_sec % 60;
    let total_min = total_sec / 60;
    let min = total_min % 60;
    let hrs = total_min / 60;
    format!("{:02}:{:02}:{:02}.{:03}", hrs, min, sec, millis)
}

/// Apply smooth soft-knee `tanh` limiting above `ceiling` (`0.1..=1.0`) to prevent digital clipping.
pub fn apply_soft_limiter(samples: &mut [f32], ceiling: f32) {
    let ceil = ceiling.clamp(0.05, 1.0);
    for s in samples {
        let abs = s.abs();
        if abs > ceil * 0.7 {
            let norm = *s / ceil;
            *s = ceil * norm.tanh();
        }
    }
}

/// Downmix interleaved stereo PCM (`L, R, L, R, ...`) into mono samples.
pub fn downmix_stereo_to_mono(interleaved: &[f32]) -> Vec<f32> {
    let mut mono = Vec::with_capacity(interleaved.len() / 2);
    for frame in interleaved.chunks_exact(2) {
        mono.push((frame[0] + frame[1]) * 0.5);
    }
    mono
}

/// Apply stereo left/right balance (`pan` in `[-1.0, 1.0]`: `-1.0` = hard left, `0.0` = center, `1.0` = hard right).
pub fn apply_stereo_balance(interleaved: &mut [f32], pan: f32) {
    let p = pan.clamp(-1.0, 1.0);
    let left_gain = if p > 0.0 { 1.0 - p } else { 1.0 };
    let right_gain = if p < 0.0 { 1.0 + p } else { 1.0 };
    for frame in interleaved.chunks_exact_mut(2) {
        frame[0] *= left_gain;
        frame[1] *= right_gain;
    }
}

/// Snap a seek timestamp `target_ms` to the nearest preceding sync/keyframe (`<= target_ms`).
pub fn nearest_keyframe_ms(keyframes_ms: &[u64], target_ms: u64) -> Option<u64> {
    if keyframes_ms.is_empty() {
        return None;
    }
    let idx = keyframes_ms.partition_point(|&ts| ts <= target_ms);
    if idx == 0 {
        keyframes_ms.first().copied()
    } else {
        Some(keyframes_ms[idx - 1])
    }
}

/// Extended HLS `#EXT-X-STREAM-INF` metadata with average bitrate & frame rate telemetry.
#[derive(Clone, Debug, PartialEq)]
pub struct HlsStreamDetails {
    pub variant: StreamVariant,
    pub average_bandwidth_bps: Option<u64>,
    pub frame_rate: Option<f32>,
}

/// Parse an HLS master playlist extracting `StreamVariant`, `AVERAGE-BANDWIDTH`, and `FRAME-RATE`.
pub fn parse_hls_master_detailed(manifest: &str) -> Vec<HlsStreamDetails> {
    let mut out = Vec::new();
    let lines: Vec<&str> = manifest.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    for i in 0..lines.len() {
        let line = lines[i];
        if !line.starts_with("#EXT-X-STREAM-INF:") {
            continue;
        }
        let attrs = &line["#EXT-X-STREAM-INF:".len()..];
        let mut bw = 0u64;
        let mut avg_bw = None;
        let mut fps = None;
        let mut width = 0u32;
        let mut height = 0u32;
        let mut codec = String::from("h264");
        for part in split_hls_attrs(attrs) {
            if let Some((k, v)) = part.split_once('=') {
                let key = k.trim();
                let val = v.trim().trim_matches('"');
                match key {
                    "BANDWIDTH" => bw = val.parse().unwrap_or(0),
                    "AVERAGE-BANDWIDTH" => avg_bw = val.parse().ok(),
                    "FRAME-RATE" => fps = val.parse().ok(),
                    "RESOLUTION" => {
                        if let Some((w, h)) = val.split_once('x') {
                            width = w.parse().unwrap_or(0);
                            height = h.parse().unwrap_or(0);
                        }
                    }
                    "CODECS" => codec = val.to_string(),
                    _ => {}
                }
            }
        }
        if let Some(uri) = lines.get(i + 1).filter(|u| !u.starts_with('#')) {
            out.push(HlsStreamDetails {
                variant: StreamVariant {
                    bandwidth_bps: bw,
                    width,
                    height,
                    codec,
                    uri: (*uri).to_string(),
                },
                average_bandwidth_bps: avg_bw,
                frame_rate: fps,
            });
        }
    }
    out
}

/// Estimate integrated loudness in LUFS (`-70.0` floor for silence, approximate EBU R128 scale).
pub fn estimate_lufs(samples: &[f32]) -> f32 {
    if samples.is_empty() {
        return -70.0;
    }
    let sum_sq: f64 = samples.iter().map(|&s| (s as f64) * (s as f64)).sum();
    let mean_sq = sum_sq / (samples.len() as f64);
    if mean_sq <= 1e-12 {
        return -70.0;
    }
    (-0.691 + 10.0 * mean_sq.log10()).clamp(-70.0, 0.0) as f32
}

/// Apply smooth linear fade-in (`fade_in_samples`) and fade-out (`fade_out_samples`) ramps in-place.
pub fn apply_fade_envelope(samples: &mut [f32], fade_in_samples: usize, fade_out_samples: usize) {
    let n = samples.len();
    if n == 0 {
        return;
    }
    let fi = fade_in_samples.min(n);
    if fi > 0 {
        for (i, s) in samples[..fi].iter_mut().enumerate() {
            let denom = (fi - 1).max(1) as f32;
            let gain = if fi == 1 { 0.0 } else { (i as f32) / denom };
            *s *= gain;
        }
    }
    let fo = fade_out_samples.min(n);
    if fo > 0 {
        let start = n - fo;
        for (offset, s) in samples[start..].iter_mut().enumerate() {
            let denom = (fo - 1).max(1) as f32;
            let gain = if fo == 1 { 0.0 } else { ((fo - 1 - offset) as f32) / denom };
            *s *= gain;
        }
    }
}

/// Resolve ISO/IEC 23009-1 DASH `SegmentTemplate` URL placeholders (`$RepresentationID$`, `$Number$`, `$Bandwidth$`, `$Time$`).
pub fn resolve_dash_segment_url(
    template: &str,
    rep_id: &str,
    number: u64,
    bandwidth: u64,
    time_ms: u64,
) -> String {
    template
        .replace("$RepresentationID$", rep_id)
        .replace("$Number$", &number.to_string())
        .replace("$Bandwidth$", &bandwidth.to_string())
        .replace("$Time$", &time_ms.to_string())
}

/// Compute `(mean_abs_jitter_ms, peak_abs_jitter_ms, needs_frame_correction)` across A/V sync deltas.
pub fn compute_av_jitter_stats(deltas_ms: &[i64]) -> (f32, i64, bool) {
    if deltas_ms.is_empty() {
        return (0.0, 0, false);
    }
    let mut sum = 0i64;
    let mut peak = 0i64;
    for &d in deltas_ms {
        let a = d.abs();
        sum += a;
        if a > peak {
            peak = a;
        }
    }
    let mean = (sum as f32) / (deltas_ms.len() as f32);
    (mean, peak, peak > 40)
}

/// Fixed-capacity circular `f32` audio buffer — zero heap allocations during playback.
#[derive(Clone, Debug)]
pub struct RingBufferF32 {
    buf: Box<[f32]>,
    read_pos: usize,
    write_pos: usize,
    len: usize,
}

impl RingBufferF32 {
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: vec![0.0f32; capacity].into_boxed_slice(),
            read_pos: 0,
            write_pos: 0,
            len: 0,
        }
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Push up to free capacity, returning the count written without allocating.
    pub fn push_slice(&mut self, src: &[f32]) -> usize {
        let cap = self.buf.len();
        if cap == 0 {
            return 0;
        }
        let count = src.len().min(cap - self.len);
        for &s in &src[..count] {
            self.buf[self.write_pos] = s;
            self.write_pos = (self.write_pos + 1) % cap;
        }
        self.len += count;
        count
    }

    /// Pop up to `dst.len()` samples into `dst`, returning the count read.
    pub fn pop_slice(&mut self, dst: &mut [f32]) -> usize {
        let cap = self.buf.len();
        if cap == 0 {
            return 0;
        }
        let count = dst.len().min(self.len);
        for out in &mut dst[..count] {
            *out = self.buf[self.read_pos];
            self.read_pos = (self.read_pos + 1) % cap;
        }
        self.len -= count;
        count
    }
}

/// Peak-normalize PCM samples in-place to `target_peak`, returning the gain multiplier applied.
pub fn normalize_audio_inplace(samples: &mut [f32], target_peak: f32) -> f32 {
    if samples.is_empty() || target_peak <= 0.0 {
        return 1.0;
    }
    let mut peak = 0.0f32;
    for &s in samples.iter() {
        let a = s.abs();
        if a > peak {
            peak = a;
        }
    }
    if peak <= 1e-6 {
        return 1.0;
    }
    let gain = target_peak / peak;
    for s in samples.iter_mut() {
        *s *= gain;
    }
    gain
}

/// Apply a linear gain ramp from `start_gain` to `end_gain` in-place (zero allocations).
pub fn apply_gain_ramp_inplace(samples: &mut [f32], start_gain: f32, end_gain: f32) {
    let n = samples.len();
    if n == 0 {
        return;
    }
    if n == 1 {
        samples[0] *= end_gain;
        return;
    }
    let step = (end_gain - start_gain) / ((n - 1) as f32);
    let mut g = start_gain;
    for s in samples.iter_mut() {
        *s *= g;
        g += step;
    }
}

/// Zero-alloc soft-clip limiter preventing harsh digital clipping after normalization (Surf v2.2).
pub fn soft_limit_inplace(samples: &mut [f32], ceiling: f32) {
    let lim = ceiling.max(1e-3);
    for s in samples.iter_mut() {
        let x = *s / lim;
        *s = (x / (1.0 + x.abs())) * lim;
    }
}

/// Drift-compensated monotonic frame presentation deadline in microseconds (Surf v2.2).
#[inline]
pub fn compute_frame_deadline_us(frame_idx: u64, fps: f32, drift_us: i64) -> u64 {
    let safe_fps = fps.max(1.0) as f64;
    let base = ((frame_idx as f64) * 1_000_000.0 / safe_fps).round() as i64;
    (base - drift_us).max(0) as u64
}

#[cfg(test)]
mod v36_surf_tests {
    use super::*;

    #[test]
    fn v36_surf_soft_limiter_and_frame_deadline_work() {
        let mut buf = vec![-4.0f32, 0.0, 1.0, 4.0];
        soft_limit_inplace(&mut buf, 1.0);
        assert!(buf[0] > -1.0 && buf[0] < 0.0);
        assert!((buf[1] - 0.0).abs() < 1e-6);
        assert!(buf[2] > 0.0 && buf[2] < 1.0);
        assert!(buf[3] < 1.0 && buf[3] > 0.75);

        assert_eq!(compute_frame_deadline_us(60, 60.0, 0), 1_000_000);
        assert_eq!(compute_frame_deadline_us(60, 60.0, 10_000), 990_000);
        assert_eq!(compute_frame_deadline_us(0, 60.0, 50_000), 0);
    }
}

/// Zero-alloc additive PCM mixer combining `src` scaled by `gain` into `dst` (Surf v2.3).
pub fn mix_audio_inplace(dst: &mut [f32], src: &[f32], gain: f32) -> usize {
    let n = dst.len().min(src.len());
    for i in 0..n {
        dst[i] += src[i] * gain;
    }
    n
}

/// Zero-alloc linear sample-rate converter adapting decoded audio to any host OS DAC rate (Surf v2.3).
pub fn resample_linear_into(src: &[f32], dst: &mut [f32]) -> usize {
    if src.is_empty() || dst.is_empty() {
        return 0;
    }
    if src.len() == 1 || dst.len() == 1 {
        dst[0] = src[0];
        return 1;
    }
    let last_src = (src.len() - 1) as f32;
    let last_dst = (dst.len() - 1) as f32;
    for (i, out) in dst.iter_mut().enumerate() {
        let pos = (i as f32) * last_src / last_dst;
        let idx = (pos.floor() as usize).min(src.len() - 1);
        let next = (idx + 1).min(src.len() - 1);
        let frac = pos - (idx as f32);
        *out = src[idx] + (src[next] - src[idx]) * frac;
    }
    dst.len()
}

#[cfg(test)]
mod v37_surf_tests {
    use super::*;

    #[test]
    fn v37_mix_and_resample_work() {
        let mut dst = [0.25f32, 0.5, -0.25];
        assert_eq!(mix_audio_inplace(&mut dst, &[0.5, -0.25, 0.75], 0.5), 3);
        assert!((dst[0] - 0.5).abs() < 1e-6);

        let mut up = [0.0f32; 5];
        assert_eq!(resample_linear_into(&[0.0, 1.0, 0.0], &mut up), 5);
        assert!((up[1] - 0.5).abs() < 1e-6);
        assert!((up[2] - 1.0).abs() < 1e-6);
    }
}

/// Zero-alloc `f32` -> signed 16-bit PCM encoder for bare-metal HDA/AC97 hardware DAC buffers (Surf v2.4).
pub fn pcm_f32_to_i16_into(src: &[f32], dst: &mut [i16]) -> usize {
    let n = src.len().min(dst.len());
    for i in 0..n {
        let clamped = src[i].clamp(-1.0, 1.0);
        dst[i] = if clamped >= 1.0 {
            i16::MAX
        } else if clamped <= -1.0 {
            i16::MIN
        } else {
            (clamped * 32767.0) as i16
        };
    }
    n
}

#[cfg(test)]
mod v38_surf_tests {
    use super::*;

    #[test]
    fn v38_pcm_f32_to_i16_zero_alloc_works() {
        let mut out = [0i16; 4];
        assert_eq!(pcm_f32_to_i16_into(&[-2.0, 0.0, 0.5, 2.0], &mut out), 4);
        assert_eq!(out[0], i16::MIN);
        assert_eq!(out[1], 0);
        assert!((out[2] - 16383).abs() <= 1);
        assert_eq!(out[3], i16::MAX);
    }
}

/// Zero-alloc silence detector letting host OS audio drivers skip waking hardware DMA rings on quiet frames (Surf v2.5).
#[inline]
pub fn pcm_is_silent(samples: &[f32], threshold: f32) -> bool {
    let lim = threshold.abs();
    samples.iter().all(|&s| s.abs() <= lim)
}

/// First-order zero-alloc DC-offset blocker eliminating speaker pops on raw DAC streams (Surf v2.5).
pub fn pcm_apply_dc_block_inplace(samples: &mut [f32], prev_in: &mut f32, prev_out: &mut f32) {
    const R: f32 = 0.995;
    for s in samples.iter_mut() {
        let x = *s;
        let y = x - *prev_in + R * *prev_out;
        *prev_in = x;
        *prev_out = y;
        *s = y;
    }
}

#[cfg(test)]
mod v39_surf_tests {
    use super::*;

    #[test]
    fn v39_silence_gate_and_dc_blocker_work() {
        assert!(pcm_is_silent(&[0.0, 0.0002, -0.0003], 0.001));
        assert!(!pcm_is_silent(&[0.0, 0.25, 0.0], 0.001));

        let mut dc = [0.5f32; 64];
        let (mut pi, mut po) = (0.0f32, 0.0f32);
        pcm_apply_dc_block_inplace(&mut dc, &mut pi, &mut po);
        assert!(dc[63].abs() < dc[0].abs());
    }
}

/// Buffer-aware adaptive bitrate (ABR) ladder selector with 25% safety headroom (Surf v2.6).
pub fn abr_pick_variant_kbps(bandwidth_kbps: u32, buffer_ms: u32, tiers_kbps: &[u32]) -> u32 {
    if tiers_kbps.is_empty() {
        return 0;
    }
    let min_tier = *tiers_kbps.iter().min().unwrap_or(&0);
    if buffer_ms < 1_500 {
        return min_tier;
    }
    let safe_budget = if buffer_ms >= 8_000 {
        (bandwidth_kbps as u64 * 85) / 100
    } else {
        (bandwidth_kbps as u64 * 70) / 100
    } as u32;
    tiers_kbps
        .iter()
        .copied()
        .filter(|&t| t <= safe_budget)
        .max()
        .unwrap_or(min_tier)
}

/// Compute signed A/V clock drift in parts-per-million (`ppm`) over a measurement window (Surf v2.6).
#[inline]
pub fn media_clock_drift_ppm(audio_us: i64, video_us: i64, window_us: i64) -> i32 {
    if window_us <= 0 {
        return 0;
    }
    let delta = video_us.saturating_sub(audio_us) as i128;
    ((delta * 1_000_000) / (window_us as i128)).clamp(i32::MIN as i128, i32::MAX as i128) as i32
}

#[cfg(test)]
mod v40_surf_tests {
    use super::*;

    #[test]
    fn v40_abr_selector_and_drift_ppm_work() {
        let tiers = [360, 1200, 2800, 6000];
        assert_eq!(abr_pick_variant_kbps(5000, 800, &tiers), 360);
        assert_eq!(abr_pick_variant_kbps(5000, 10_000, &tiers), 2800);
        assert_eq!(abr_pick_variant_kbps(8000, 10_000, &tiers), 6000);
        assert_eq!(media_clock_drift_ppm(1_000_000, 1_001_000, 1_000_000), 1000);
    }
}

/// Measure short-window RMS loudness in dBFS (`-120.0` floor for silence) (Surf v2.7).
pub fn pcm_rms_dbfs(samples: &[f32]) -> f32 {
    if samples.is_empty() {
        return -120.0;
    }
    let sum_sq: f64 = samples.iter().map(|&s| (s as f64) * (s as f64)).sum();
    let rms = (sum_sq / (samples.len() as f64)).sqrt();
    if rms <= 1e-6 {
        -120.0
    } else {
        (20.0 * rms.log10()).clamp(-120.0, 0.0) as f32
    }
}

/// Apply linear volume gain in-place with strict `[-1.0, 1.0]` DAC safety clamping (Surf v2.7).
pub fn pcm_apply_gain_clamped(samples: &mut [f32], gain: f32) {
    let g = gain.max(0.0);
    for s in samples.iter_mut() {
        *s = (*s * g).clamp(-1.0, 1.0);
    }
}

#[cfg(test)]
mod v41_surf_tests {
    use super::*;

    #[test]
    fn v41_loudness_dbfs_and_clamped_gain_work() {
        assert_eq!(pcm_rms_dbfs(&[]), -120.0);
        assert_eq!(pcm_rms_dbfs(&[0.0; 16]), -120.0);
        assert!((pcm_rms_dbfs(&[0.5, -0.5, 0.5, -0.5]) + 6.0206).abs() < 0.05);

        let mut buf = [0.6f32, -0.8f32];
        pcm_apply_gain_clamped(&mut buf, 2.0);
        assert_eq!(buf, [1.0, -1.0]);
    }
}

/// Find maximum absolute sample amplitude in `samples` without heap allocation (Surf v2.8).
#[inline]
pub fn pcm_peak_abs(samples: &[f32]) -> f32 {
    samples.iter().fold(0.0f32, |acc, &s| acc.max(s.abs()))
}

/// Zero-alloc linear crossfade mixing `fade_out` down to 0 and `dst_fade_in` up from 0 (Surf v2.8).
pub fn pcm_crossfade_inplace(fade_out: &[f32], dst_fade_in: &mut [f32]) -> usize {
    let n = fade_out.len().min(dst_fade_in.len());
    if n == 0 {
        return 0;
    }
    let denom = (n.max(2) - 1) as f32;
    for i in 0..n {
        let t = (i as f32) / denom;
        dst_fade_in[i] = (fade_out[i] * (1.0 - t) + dst_fade_in[i] * t).clamp(-1.0, 1.0);
    }
    n
}

#[cfg(test)]
mod v42_surf_tests {
    use super::*;

    #[test]
    fn v42_peak_meter_and_crossfade_work() {
        assert_eq!(pcm_peak_abs(&[-0.25, 0.91, -0.4]), 0.91);
        let fade_out = [1.0f32; 5];
        let mut fade_in = [0.0f32; 5];
        assert_eq!(pcm_crossfade_inplace(&fade_out, &mut fade_in), 5);
        assert!((fade_in[0] - 1.0).abs() < 1e-5);
        assert!((fade_in[2] - 0.5).abs() < 1e-5);
        assert!(fade_in[4].abs() < 1e-5);
    }
}

/// Zero-alloc smooth soft-limiter keeping audio peaks under `ceiling` without harsh clipping (Surf v2.9).
/// Returns the number of samples whose magnitude exceeded `knee = ceiling * 0.75`.
pub fn pcm_soft_limit_inplace(samples: &mut [f32], ceiling: f32) -> usize {
    let ceil = ceiling.abs().max(0.01).min(1.0);
    let knee = ceil * 0.75;
    let headroom = ceil - knee;
    let mut limited = 0usize;
    for s in samples.iter_mut() {
        let a = s.abs();
        if a > knee {
            let excess = a - knee;
            let shaped = knee + headroom * (excess / (excess + headroom));
            *s = shaped.copysign(*s).clamp(-ceil, ceil);
            limited += 1;
        }
    }
    limited
}

#[cfg(test)]
mod v43_surf_tests {
    use super::*;

    #[test]
    fn v43_soft_limiter_shapes_peaks_without_clipping_quiet_audio() {
        let mut buf = [0.2f32, -0.5f32, 1.5f32, -2.0f32];
        let count = pcm_soft_limit_inplace(&mut buf, 1.0);
        assert_eq!(count, 2);
        assert_eq!(buf[0], 0.2);
        assert_eq!(buf[1], -0.5);
        assert!(buf[2] > 0.75 && buf[2] < 1.0);
        assert!(buf[3] < -0.75 && buf[3] > -1.0);
    }
}

/// Zero-alloc constant-power stereo balance/panner for interleaved `[L, R, ...]` samples (`pan` in `-1.0..=1.0`, Surf v3.0).
pub fn pcm_stereo_pan_inplace(interleaved_lr: &mut [f32], pan: f32) {
    let p = pan.clamp(-1.0, 1.0);
    let angle = (p + 1.0) * core::f32::consts::FRAC_PI_4;
    let gain_l = angle.cos();
    let gain_r = angle.sin();
    for frame in interleaved_lr.chunks_exact_mut(2) {
        frame[0] = (frame[0] * gain_l).clamp(-1.0, 1.0);
        frame[1] = (frame[1] * gain_r).clamp(-1.0, 1.0);
    }
}

#[cfg(test)]
mod v44_surf_tests {
    use super::*;

    #[test]
    fn v44_stereo_panner_preserves_equal_power_at_center() {
        let mut center = [1.0f32, 1.0f32];
        pcm_stereo_pan_inplace(&mut center, 0.0);
        assert!((center[0] - core::f32::consts::FRAC_1_SQRT_2).abs() < 1e-4);
        assert!((center[1] - core::f32::consts::FRAC_1_SQRT_2).abs() < 1e-4);

        let mut hard_left = [1.0f32, 1.0f32];
        pcm_stereo_pan_inplace(&mut hard_left, -1.0);
        assert!((hard_left[0] - 1.0).abs() < 1e-4);
        assert!(hard_left[1].abs() < 1e-4);
    }
}

/// Split interleaved stereo `[L, R, L, R, ...]` samples into planar `(left, right)` channel buffers (Surf v3.1).
pub fn pcm_deinterleave_stereo(interleaved_lr: &[f32]) -> (Vec<f32>, Vec<f32>) {
    let frames = interleaved_lr.len() / 2;
    let mut left = Vec::with_capacity(frames);
    let mut right = Vec::with_capacity(frames);
    for frame in interleaved_lr.chunks_exact(2) {
        left.push(frame[0]);
        right.push(frame[1]);
    }
    (left, right)
}

#[cfg(test)]
mod v45_surf_tests {
    use super::*;

    #[test]
    fn v45_deinterleave_stereo_splits_channels_accurately() {
        let (l, r) = pcm_deinterleave_stereo(&[0.1, -0.1, 0.5, -0.5, 0.9]);
        assert_eq!(l, vec![0.1, 0.5]);
        assert_eq!(r, vec![-0.1, -0.5]);
    }
}

/// Downmix interleaved stereo `[L, R, ...]` samples into clamped mono `(L + R) * 0.5` output (Surf v3.2).
pub fn pcm_mono_mixdown(interleaved_lr: &[f32]) -> Vec<f32> {
    let mut out = Vec::with_capacity(interleaved_lr.len() / 2);
    for frame in interleaved_lr.chunks_exact(2) {
        out.push(((frame[0] + frame[1]) * 0.5).clamp(-1.0, 1.0));
    }
    out
}

#[cfg(test)]
mod v46_surf_tests {
    use super::*;

    #[test]
    fn v46_mono_mixdown_averages_stereo_pairs() {
        let mono = pcm_mono_mixdown(&[1.0, 0.0, -0.4, -0.8, 0.9]);
        assert_eq!(mono.len(), 2);
        assert!((mono[0] - 0.5).abs() < 1e-5);
        assert!((mono[1] + 0.6).abs() < 1e-5);
    }
}

/// Apply finite scalar gain in-place across PCM samples with hard safety clamping to `[-1.0, 1.0]` (Surf v3.3).
pub fn pcm_apply_gain_inplace(samples: &mut [f32], gain: f32) {
    let g = if gain.is_finite() { gain.max(0.0) } else { 0.0 };
    for s in samples.iter_mut() {
        *s = (*s * g).clamp(-1.0, 1.0);
    }
}

#[cfg(test)]
mod v47_surf_tests {
    use super::*;

    #[test]
    fn v47_gain_scaler_clamps_and_rejects_nan() {
        let mut buf = [0.5_f32, -0.8, 0.25];
        pcm_apply_gain_inplace(&mut buf, 2.0);
        assert!((buf[0] - 1.0).abs() < 1e-5);
        assert!((buf[1] + 1.0).abs() < 1e-5);
        assert!((buf[2] - 0.5).abs() < 1e-5);
        pcm_apply_gain_inplace(&mut buf, f32::NAN);
        assert_eq!(buf, [0.0, 0.0, 0.0]);
    }
}

/// Remove finite mean DC bias from a mono/interleaved PCM buffer in-place, clamped to `[-1.0, 1.0]` (Surf v3.4).
pub fn pcm_dc_offset_remove_inplace(samples: &mut [f32]) {
    if samples.is_empty() {
        return;
    }
    let mut sum = 0.0_f64;
    let mut count = 0usize;
    for &s in samples.iter() {
        if s.is_finite() {
            sum += s as f64;
            count += 1;
        }
    }
    if count == 0 {
        return;
    }
    let mean = (sum / count as f64) as f32;
    for s in samples.iter_mut() {
        if s.is_finite() {
            *s = (*s - mean).clamp(-1.0, 1.0);
        } else {
            *s = 0.0;
        }
    }
}

#[cfg(test)]
mod v48_surf_tests {
    use super::*;

    #[test]
    fn v48_dc_offset_removal_recenters_buffer() {
        let mut buf = [0.2_f32, 0.6, 0.4];
        pcm_dc_offset_remove_inplace(&mut buf);
        let mean: f32 = buf.iter().sum::<f32>() / buf.len() as f32;
        assert!(mean.abs() < 1e-5);
    }
}

/// Compute NaN-safe linear RMS amplitude across a PCM buffer (returns `0.0` for empty/non-finite buffers, Surf v3.5).
pub fn pcm_rms_amplitude(samples: &[f32]) -> f32 {
    let mut sum_sq = 0.0_f64;
    let mut count = 0usize;
    for &s in samples {
        if s.is_finite() {
            let v = s as f64;
            sum_sq += v * v;
            count += 1;
        }
    }
    if count == 0 {
        return 0.0;
    }
    (sum_sq / count as f64).sqrt() as f32
}

#[cfg(test)]
mod v49_surf_tests {
    use super::*;

    #[test]
    fn v49_rms_amplitude_computes_expected_level_and_skips_nan() {
        assert_eq!(pcm_rms_amplitude(&[]), 0.0);
        let rms = pcm_rms_amplitude(&[0.5, -0.5, f32::NAN, 0.5, -0.5]);
        assert!((rms - 0.5).abs() < 1e-5);
    }
}





