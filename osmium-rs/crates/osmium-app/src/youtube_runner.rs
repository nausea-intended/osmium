//! Native open-web YouTube DASH streamer & playback controller.
//!
//! Fetches real desktop open-codec adaptive streams (`VP9`, `AV1`, `H.264`, `Opus`, `AAC`)
//! selected by `osmium_prism::yt_stream::OpenPlaybackPlan` via HTTP byte-range (`Range:`)
//! requests, feeds init + media chunks directly into Spark's `MediaSourceHost`, pumps
//! decoded RGBA8 video frames & PCM audio through `MediaPump`, and renders active WebVTT
//! captions — with zero Chromium, zero proprietary DRM, and zero mobile extractor spoofing.

use osmium_bridge::net::{parse_content_range, NetClient, Request};
use osmium_prism::media_backends::{AudioDecoderBackend, VideoDecoderBackend};
use osmium_prism::yt_stream::{OpenPlaybackPlan, YtCaptionTrack};
use osmium_prism::{find_active_cue, parse_vtt, VttCue};
use osmium_spark::web_apis::MediaSourceHost;

use crate::media_pump::{MediaPump, PumpStats};

/// Default byte size per adaptive DASH range fetch (`256 KiB`).
pub const DEFAULT_CHUNK_BYTES: u64 = 256 * 1024;

#[derive(Clone, Debug)]
struct TrackStreamState {
    url: String,
    mime_type: String,
    sb_idx: Option<usize>,
    init_range: Option<(u64, u64)>,
    media_start: u64,
    init_fetched: bool,
    cursor: u64,
    total_len: Option<u64>,
    eof: bool,
}

impl TrackStreamState {
    fn from_format(fmt: &osmium_prism::yt_stream::YtAdaptiveFormat) -> Self {
        let initial_cursor = fmt
            .index_range
            .map(|(_, end)| end.saturating_add(1))
            .or_else(|| fmt.init_range.map(|(_, end)| end.saturating_add(1)))
            .unwrap_or(0);
        Self {
            url: fmt.url.clone(),
            mime_type: fmt.mime_type.clone(),
            sb_idx: None,
            init_range: fmt.init_range,
            media_start: initial_cursor,
            init_fetched: fmt.init_range.is_none(),
            cursor: initial_cursor,
            total_len: fmt.content_length,
            eof: false,
        }
    }

    fn ensure_source_buffer(&mut self, mse: &mut MediaSourceHost) -> Option<usize> {
        if let Some(idx) = self.sb_idx {
            return Some(idx);
        }
        if !mse.is_open {
            mse.open();
        }
        let idx = mse.add_source_buffer(&self.mime_type).ok()?;
        self.sb_idx = Some(idx);
        Some(idx)
    }

    fn fetch_next(&mut self, net: &NetClient, mse: &mut MediaSourceHost, chunk_bytes: u64) -> Result<usize, String> {
        if self.eof {
            return Ok(0);
        }
        let sb_idx = self
            .ensure_source_buffer(mse)
            .ok_or_else(|| "failed to create MSE SourceBuffer".to_string())?;

        // 1. Fetch container initialization segment (`moov` / EBML `Tracks`) once first.
        if !self.init_fetched {
            if let Some((start, end)) = self.init_range {
                let req = Request::range_get(&self.url, start, end).max_bytes(2 * 1024 * 1024);
                let resp = net.fetch(&req).map_err(|e| format!("{:?}", e))?;
                if resp.status >= 400 {
                    self.eof = true;
                    return Err(format!("init segment HTTP {}", resp.status));
                }
                let len = resp.body.len();
                if len > 0 {
                    mse.append_to(sb_idx, &resp.body).map_err(|e| e.to_string())?;
                }
                self.init_fetched = true;
                return Ok(len);
            }
            self.init_fetched = true;
        }

        // 2. Fetch next sequential media range chunk.
        if let Some(total) = self.total_len {
            if self.cursor >= total {
                self.eof = true;
                return Ok(0);
            }
        }
        let end_inclusive = match self.total_len {
            Some(total) => self.cursor.saturating_add(chunk_bytes.saturating_sub(1)).min(total.saturating_sub(1)),
            None => self.cursor.saturating_add(chunk_bytes.saturating_sub(1)),
        };
        let req = Request::range_get(&self.url, self.cursor, end_inclusive)
            .max_bytes(chunk_bytes as usize + 4096);
        let resp = net.fetch(&req).map_err(|e| format!("{:?}", e))?;
        if resp.status == 416 {
            self.eof = true;
            return Ok(0);
        }
        if resp.status >= 400 {
            self.eof = true;
            return Err(format!("media chunk HTTP {}", resp.status));
        }
        if let Some(cr) = resp.header("content-range") {
            if let Some((_, _, total_opt)) = parse_content_range(cr) {
                if total_opt.is_some() {
                    self.total_len = total_opt;
                }
            }
        }
        let got = resp.body.len();
        if got == 0 {
            self.eof = true;
            return Ok(0);
        }
        mse.append_to(sb_idx, &resp.body).map_err(|e| e.to_string())?;
        self.cursor = self.cursor.saturating_add(got as u64);
        if let Some(total) = self.total_len {
            if self.cursor >= total {
                self.eof = true;
            }
        } else if resp.status == 200 && !resp.truncated {
            self.eof = true;
        }
        Ok(got)
    }

    fn reset_for_seek(&mut self, approx_byte_offset: u64) {
        self.cursor = approx_byte_offset.max(self.media_start);
        self.eof = false;
    }
}

/// Drives native desktop open-codec YouTube playback directly into `MediaSourceHost` & `MediaPump`.
#[derive(Clone, Debug)]
pub struct NativeYoutubeRunner {
    video: TrackStreamState,
    audio: Option<TrackStreamState>,
    pub chunk_bytes: u64,
    pub duration_ms: u64,
    pub paused: bool,
    pub muted: bool,
    pub volume: f32,
    pub captions: Vec<VttCue>,
    pub last_error: Option<String>,
    pub bytes_fetched: u64,
}

impl NativeYoutubeRunner {
    pub fn from_plan(plan: &OpenPlaybackPlan, duration_seconds: u64) -> Self {
        Self {
            video: TrackStreamState::from_format(&plan.video),
            audio: plan.audio.as_ref().map(TrackStreamState::from_format),
            chunk_bytes: DEFAULT_CHUNK_BYTES,
            duration_ms: duration_seconds.saturating_mul(1000),
            paused: false,
            muted: false,
            volume: 1.0,
            captions: Vec::new(),
            last_error: None,
            bytes_fetched: 0,
        }
    }

    /// Fetch and parse a WebVTT caption track (`&fmt=vtt` if no format parameter is set).
    pub fn load_captions(&mut self, net: &NetClient, track: &YtCaptionTrack) -> usize {
        let url = if track.base_url.contains("fmt=") {
            track.base_url.clone()
        } else if track.base_url.contains('?') {
            format!("{}&fmt=vtt", track.base_url)
        } else {
            format!("{}?fmt=vtt", track.base_url)
        };
        if let Ok(resp) = net.fetch(&Request::get(&url)) {
            if resp.status == 200 {
                self.captions = parse_vtt(&resp.text());
                return self.captions.len();
            }
        }
        0
    }

    pub fn active_caption(&self, position_ms: u64) -> Option<&str> {
        find_active_cue(&self.captions, position_ms).map(|c| c.text.as_str())
    }

    pub fn toggle_pause(&mut self) -> bool {
        self.paused = !self.paused;
        self.paused
    }

    pub fn toggle_mute(&mut self) -> bool {
        self.muted = !self.muted;
        self.muted
    }

    pub fn set_volume(&mut self, volume: f32) {
        self.volume = volume.clamp(0.0, 1.0);
    }

    /// Approximate linear seek across video & audio byte streams (for instant scrubbing).
    pub fn seek_to_ms(&mut self, target_ms: u64) {
        if self.duration_ms == 0 {
            return;
        }
        let ratio = (target_ms.min(self.duration_ms) as f64) / (self.duration_ms as f64);
        if let Some(total) = self.video.total_len {
            self.video.reset_for_seek((total as f64 * ratio) as u64);
        }
        if let Some(ref mut a) = self.audio {
            if let Some(total) = a.total_len {
                a.reset_for_seek((total as f64 * ratio) as u64);
            }
        }
    }

    pub fn is_eof(&self) -> bool {
        self.video.eof && self.audio.as_ref().map_or(true, |a| a.eof)
    }

    pub fn video_sb_idx(&self) -> Option<usize> {
        self.video.sb_idx
    }

    pub fn audio_sb_idx(&self) -> Option<usize> {
        self.audio.as_ref().and_then(|a| a.sb_idx)
    }

    /// Fetch the next audio + video range chunks and pump decoded samples into `MediaPump`.
    pub fn pump_step<'v, 'a>(
        &mut self,
        net: &NetClient,
        mse: &mut MediaSourceHost,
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
        if self.paused {
            return combined;
        }

        // Fetch audio first so A/V clock advances cleanly ahead of video frames.
        if let Some(ref mut audio_stream) = self.audio {
            match audio_stream.fetch_next(net, mse, self.chunk_bytes / 2) {
                Ok(n) => {
                    self.bytes_fetched = self.bytes_fetched.saturating_add(n as u64);
                    if let Some(sb_idx) = audio_stream.sb_idx {
                        let s = pump.pump_media_source(mse, sb_idx, None, audio_dec.as_deref_mut());
                        combined.blocks_seen += s.blocks_seen;
                        combined.bmff_boxes_seen += s.bmff_boxes_seen;
                        combined.audio_samples_queued += s.audio_samples_queued;
                    }
                }
                Err(e) => self.last_error = Some(e),
            }
        }

        match self.video.fetch_next(net, mse, self.chunk_bytes) {
            Ok(n) => {
                self.bytes_fetched = self.bytes_fetched.saturating_add(n as u64);
                if let Some(sb_idx) = self.video.sb_idx {
                    let s = pump.pump_media_source(mse, sb_idx, video_dec.as_deref_mut(), None);
                    combined.blocks_seen += s.blocks_seen;
                    combined.bmff_boxes_seen += s.bmff_boxes_seen;
                    combined.video_frames_rgba += s.video_frames_rgba;
                    combined.last_sync = s.last_sync;
                }
            }
            Err(e) => self.last_error = Some(e),
        }

        // Zero queued samples when muted without interrupting A/V clock progression.
        if self.muted && combined.audio_samples_queued > 0 {
            if let Ok(mut q) = pump.pcm_queue.lock() {
                let len = q.len();
                let start = len.saturating_sub(combined.audio_samples_queued);
                for sample in q.iter_mut().skip(start) {
                    *sample = 0.0;
                }
            }
        } else if (self.volume - 1.0).abs() > 0.01 && combined.audio_samples_queued > 0 {
            let gain = self.volume;
            if let Ok(mut q) = pump.pcm_queue.lock() {
                let len = q.len();
                let start = len.saturating_sub(combined.audio_samples_queued);
                for sample in q.iter_mut().skip(start) {
                    *sample *= gain;
                }
            }
        }

        combined
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use osmium_bridge::net::{NetTransport, Response};
    use osmium_bridge::Manifest;
    use osmium_prism::yt_stream::YtAdaptiveFormat;
    use osmium_prism::Codec;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    struct RangeMockTransport {
        video_init: Vec<u8>,
        video_body: Vec<u8>,
        vtt: String,
    }

    impl NetTransport for RangeMockTransport {
        fn fetch(&self, req: &Request) -> Result<Response, String> {
            if req.url.contains("timedtext") {
                return Ok(Response {
                    url: req.url.clone(),
                    status: 200,
                    reason: "OK".into(),
                    headers: Vec::new(),
                    body: self.vtt.as_bytes().to_vec(),
                    truncated: false,
                });
            }
            let total = (self.video_init.len() + self.video_body.len()) as u64;
            let mut full = self.video_init.clone();
            full.extend_from_slice(&self.video_body);
            let range = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("range"))
                .and_then(|(_, v)| v.strip_prefix("bytes="));
            let (s, e) = if let Some(spec) = range {
                let (a, b) = spec.split_once('-').unwrap();
                (a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap().min(full.len() - 1))
            } else {
                (0, full.len() - 1)
            };
            Ok(Response {
                url: req.url.clone(),
                status: 206,
                reason: "Partial Content".into(),
                headers: vec![("Content-Range".into(), format!("bytes {}-{}/{}", s, e, total))],
                body: full[s..=e].to_vec(),
                truncated: false,
            })
        }
    }

    #[test]
    fn streams_init_and_media_ranges_plus_captions_and_controls() {
        let init = [0x1A, 0x45, 0xDF, 0xA3, 0x01, 0x02].to_vec();
        let body = [0xE7, 0x82, 0x00, 0x64, 0xA3, 0x85, 0x81, 0x00, 0x00, 0x80, 0xBB].to_vec();
        let total = (init.len() + body.len()) as u64;

        let plan = OpenPlaybackPlan {
            video: YtAdaptiveFormat {
                itag: 248,
                url: "https://rr1.googlevideo.com/videoplayback".into(),
                mime_type: "video/webm; codecs=\"vp09.00.40.08\"".into(),
                codec: Some(Codec::Vp9),
                width: 1280,
                height: 720,
                fps: 30,
                bitrate_bps: 1_500_000,
                content_length: Some(total),
                init_range: Some((0, (init.len() - 1) as u64)),
                index_range: None,
                is_video: true,
                is_audio: false,
                is_drm_protected: false,
            },
            audio: None,
        };

        let net = NetClient::with_transport(
            Manifest::osmium_default().permission_set(),
            Box::new(RangeMockTransport {
                video_init: init,
                video_body: body,
                vtt: "WEBVTT\n\n00:01.000 --> 00:03.000\nNative YouTube!\n".into(),
            }),
        );
        let mut runner = NativeYoutubeRunner::from_plan(&plan, 60);
        let cap_count = runner.load_captions(
            &net,
            &YtCaptionTrack {
                language_code: "en".into(),
                name: "English".into(),
                base_url: "https://www.youtube.com/api/timedtext?v=os76".into(),
            },
        );
        assert_eq!(cap_count, 1);
        assert_eq!(runner.active_caption(1500), Some("Native YouTube!"));

        let mut mse = MediaSourceHost::default();
        let mut pump = MediaPump::new(1, 2, Arc::new(Mutex::new(VecDeque::new())));
        // Step 1: fetches init range
        let _ = runner.pump_step(&net, &mut mse, &mut pump, None, None);
        // Step 2: fetches media range
        let s2 = runner.pump_step(&net, &mut mse, &mut pump, None, None);
        assert_eq!(s2.blocks_seen, 1);
        assert!(runner.is_eof());

        assert!(runner.toggle_pause());
        assert!(runner.toggle_mute());
        runner.seek_to_ms(0);
        assert!(!runner.is_eof());
    }
}
