//! Osmium Browser v3.5 — 100% open-source, zero-Chromium, zero-DRM browser.
//!
//! Browses heavy modern web pages including `https://www.youtube.com` directly via HTTP/2+TLS 1.3,
//! Shark ThreatGuard (virus, malware, phishing, homograph, download scanner, HTTPS-Only),
//! Midoa CSS/DOM layout + viewport culling, Spark persistent V8 Web APIs (`fetch`, XHR, timers, DOM, `MediaSource`),
//! Surf open-codec decoders (`VP9`, `AV1`, `H.264`, `Opus`, `AAC`), and ClearKey-only EME
//! (no Widevine, PlayReady, or FairPlay CDM blobs).

mod desktop;
mod media_pump;
mod runtime;
mod youtube_runner;

use osmium_aegis::{
    compute_referrer, is_youtube_ad_endpoint, should_send_cookie, storage_partition_key,
    strip_tracking_params, strip_youtube_redirect, AdBlocker, Cookie, CookieJar, CspPolicy,
    GlobalCookieMode, PermissionsPolicy, ReferrerPolicy, ThreatGuard, EICAR_SIGNATURE,
    PRIVACY_HEADERS,
};
use osmium_bridge::innertube::{
    build_player_request, parse_innertube_player_json, select_best_av_pair,
};
use osmium_bridge::net::{
    allow_cors_origin, build_range_header, decode_chunked_body, decode_hpack_int,
    encode_hpack_int, hpack_static_entry, is_googlevideo_host, parse_cache_control,
    parse_content_encoding, parse_content_range, resolve_favicon_url, retry_backoff_ms,
    url_origin, AlpnProtocol, H2ErrorCode, H2Settings, HpackDynamicTable, Http2FrameHeader,
    HttpCache, NetClient, NetTransport, RedirectGuard, Request, Response, StreamWindow, WsFrame,
};
use osmium_bridge::{Canvas, Manifest, Rect, ABI_VERSION, SDK_VERSION};
use osmium_forge::layout_engine::{break_inline_runs, CascadeOrigin, CascadePriority, TextDirection, TextRun};
use osmium_forge::native_backends::compiled_forge_backends;
use osmium_forge::{
    compute_aspect_rect, compute_auto_fit_grid, compute_cover_rect, compute_flex_layout,
    compute_grid_layout, compute_scrollbar_thumb, compute_sticky_y, compute_watch_layout,
    decode_html_entities, escape_html_text, eval_css_calc_px, eval_css_length_px,
    eval_ease_out_cubic, eval_media_query, extract_favicon_href, hit_test_link,
    parse_edge_shorthand, parse_html, pick_srcset_candidate, query_selector_all, render_document,
    render_document_with_styles, resolve_url, sort_by_stacking, wrap_text_lines, BoxModel,
    FlexChildSpec, FlexDirection, FocusManager, GridTrack, JustifyContent, Position, RenderOptions,
    StackedLayer, WatchMode,
};
use osmium_prism::media_backends::{ClearKeySession, ColorSpace, DecodedVideoFrame, EmeError, PixelFormat};
use osmium_prism::native_decoders::compiled_decoder_backends;
use osmium_prism::webm::{is_webm_ebml_header, parse_webm_tracks};
use osmium_prism::yuv::{i420_to_rgba, scale_rgba_nearest};
use osmium_prism::{
    active_chapter_for_sec, apply_gain, av_sync_decision, buffered_ahead_ms, caption_box_rect,
    clamp_pip_rect, clamp_playback_rate, estimate_bandwidth_ewma, find_active_cue,
    find_segment_for_ms, loudness_gain_db, merge_time_ranges, parse_bmff_boxes,
    parse_codec_profile, parse_dash_mpd, parse_hls_master, parse_time_param, parse_vtt,
    select_abr_variant, select_best_format, storyboard_frame_for_sec, tonemap_pq_to_sdr,
    AdaptiveFormat, AudioRingBuffer, FullscreenController, MediaSourceState, MseSourceBuffer,
    PlaybackHealthMonitor, PlaybackStats, PrismPlayer, SegmentIndexEntry, SegmentPrefetchQueue,
    SegmentRange, StoryboardSpec, VideoItem,
};
use osmium_spark::js_engine::{BytecodeChunk, BytecodeVm, JsValue, OpCode};
use osmium_spark::v8_backend::compiled_js_backends;
use osmium_spark::{
    atob, btoa, dispatch_event_path, eval_simple_math, extract_json_string_field,
    extract_yt_initial_player_response, extract_yt_player_metadata, parse_yt_chapter_timestamps,
    verify_post_message_origin, AbortSignal, ClassList, EventLoop, EventPhase, FetchResponse,
    HistoryApi, IntersectionTracker, PromiseState, ResizeTracker, ShortcutRegistry, SparkRuntime,
    StorageQuota, TrustedTypesPolicy, UrlSearchParams,
};

const SAMPLE_WATCH_HTML: &str = r#"<!doctype html><html><head>
<title>Osmium &amp; Forge Watch</title>
<link rel="icon" href="/favicon.ico">
<script>var ytInitialPlayerResponse = {"videoDetails":{"videoId":"yt76","title":"Osmium Pipeline","author":"Osmium","lengthSeconds":"420"}};</script>
</head><body>
<ytd-app><ytd-watch-flexy><div id="player"><video></video></div></ytd-watch-flexy></ytd-app>
</body></html>"#;

const SAMPLE_HLS: &str = "\
#EXTM3U
#EXT-X-STREAM-INF:BANDWIDTH=800000,RESOLUTION=640x360,CODECS=\"vp9\"
360p.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=4500000,RESOLUTION=1920x1080,CODECS=\"vp9\"
1080p.m3u8
#EXT-X-STREAM-INF:BANDWIDTH=12000000,RESOLUTION=3840x2160,CODECS=\"av01\"
2160p.m3u8";

const SAMPLE_DASH: &str = r#"<MPD>
  <AdaptationSet>
    <Representation id="248" bandwidth="2500000" height="1080" codecs="vp9" />
    <Representation id="313" bandwidth="9800000" height="2160" codecs="av01" />
  </AdaptationSet>
</MPD>"#;

const SAMPLE_VTT: &str = "WEBVTT\n\n00:00:01.000 --> 00:00:04.500\nWelcome to Osmium.\n";

struct DemoWatchTransport;

impl NetTransport for DemoWatchTransport {
    fn fetch(&self, req: &Request) -> Result<Response, String> {
        if req.url == "https://youtu.be/yt76" {
            return Ok(Response {
                url: req.url.clone(),
                status: 302,
                reason: "Found".into(),
                headers: vec![("Location".into(), "https://www.youtube.com/watch?v=yt76".into())],
                ..Default::default()
            });
        }
        Ok(Response {
            url: req.url.clone(),
            status: 200,
            reason: "OK".into(),
            headers: vec![
                ("Cache-Control".into(), "public, max-age=120".into()),
                ("ETag".into(), "\"yt76-v8\"".into()),
                ("Content-Encoding".into(), "br".into()),
            ],
            body: SAMPLE_WATCH_HTML.as_bytes().to_vec(),
            truncated: false,
        })
    }
}

fn build_sample_fmp4_segment() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&12u32.to_be_bytes());
    bytes.extend_from_slice(b"ftyp");
    bytes.extend_from_slice(b"isom");
    bytes.extend_from_slice(&16u32.to_be_bytes());
    bytes.extend_from_slice(b"sidx");
    bytes.extend_from_slice(&[0u8; 8]);
    bytes.extend_from_slice(&12u32.to_be_bytes());
    bytes.extend_from_slice(b"moof");
    bytes.extend_from_slice(&[0u8; 4]);
    bytes
}

fn parse_scan_url_arg() -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if let Some(val) = arg.strip_prefix("--scan=") {
            return Some(val.to_string());
        }
        if arg == "--scan" {
            return args.next();
        }
    }
    None
}

fn parse_open_url_arg() -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if let Some(val) = arg.strip_prefix("--open=") {
            return Some(val.to_string());
        }
        if arg == "--open" {
            return args.next();
        }
        if arg.starts_with("http://") || arg.starts_with("https://") {
            return Some(arg);
        }
    }
    None
}

#[cfg(feature = "live-net")]
fn run_live_browser_page(url: &str, open_window: bool) -> Result<(), String> {
    use osmium_bridge::live_transport::LiveNetTransport;
    use osmium_prism::media_backends::{AudioDecoderBackend, VideoDecoderBackend};

    let perms = Manifest::osmium_default().permission_set();
    let transport = LiveNetTransport::new("Mozilla/5.0 (X11; Linux x86_64) Osmium/1.5 (Zero-Chromium)")?;
    let net = NetClient::with_transport(perms, Box::new(transport));
    let mut rt = runtime::OsmiumRuntime::new(false);
    let mut session = rt.open_page(&net, url, Rect { x: 0, y: 0, width: 1280, height: 720 })?;

    let pcm_q = std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
    let mut pump = media_pump::MediaPump::new(1, 2, std::sync::Arc::clone(&pcm_q));

    // Publish initial rendered webpage frame to the window framebuffer
    let initial_rgba = session.canvas_to_rgba();
    if let Ok(mut sink) = pump.frame_sink.lock() {
        *sink = Some((session.canvas.width, session.canvas.height, initial_rgba));
    }

    #[allow(unused_variables)]
    let preferred_video_codec = session.playback_plan.as_ref().and_then(|p| p.video.codec);
    #[allow(unused_mut)]
    let mut video_dec: Option<Box<dyn VideoDecoderBackend>> = None;
    #[cfg(feature = "dav1d-av1")]
    if matches!(preferred_video_codec, Some(osmium_prism::Codec::Av1)) {
        if let Ok(d) = osmium_prism::native_decoders::Dav1dDecoder::new() {
            video_dec = Some(Box::new(d));
        }
    }
    #[cfg(feature = "openh264-video")]
    if video_dec.is_none() && matches!(preferred_video_codec, Some(osmium_prism::Codec::H264)) {
        if let Ok(d) = osmium_prism::native_decoders::OpenH264Decoder::new() {
            video_dec = Some(Box::new(d));
        }
    }
    #[cfg(feature = "vp9-video")]
    if video_dec.is_none() && matches!(preferred_video_codec, None | Some(osmium_prism::Codec::Vp9)) {
        video_dec = Some(Box::new(osmium_prism::native_decoders::RustyVp9Decoder::new()));
    }
    #[cfg(feature = "vp9-video")]
    if video_dec.is_none() {
        video_dec = Some(Box::new(osmium_prism::native_decoders::RustyVp9Decoder::new()));
    }
    #[cfg(feature = "dav1d-av1")]
    if video_dec.is_none() {
        if let Ok(d) = osmium_prism::native_decoders::Dav1dDecoder::new() {
            video_dec = Some(Box::new(d));
        }
    }
    #[cfg(feature = "openh264-video")]
    if video_dec.is_none() {
        if let Ok(d) = osmium_prism::native_decoders::OpenH264Decoder::new() {
            video_dec = Some(Box::new(d));
        }
    }

    #[allow(unused_mut)]
    let mut audio_dec: Option<Box<dyn AudioDecoderBackend>> = None;
    let preferred_audio_codec = session
        .playback_plan
        .as_ref()
        .and_then(|p| p.audio.as_ref())
        .and_then(|a| a.codec);
    #[cfg(feature = "opus-audio")]
    if matches!(preferred_audio_codec, None | Some(osmium_prism::Codec::Opus)) {
        if let Ok(d) = osmium_prism::native_decoders::AudiopusDecoder::new(audiopus::Channels::Stereo) {
            audio_dec = Some(Box::new(d));
        }
    }
    #[allow(unused_variables)]
    let _ = preferred_audio_codec;

    // Create native open-codec DASH runner when YouTube watch page exposes adaptive open formats.
    let mut yt_runner = session.playback_plan.as_ref().map(|plan| {
        let dur_sec = session
            .yt_player
            .as_ref()
            .map(|yp| yp.details.length_seconds)
            .unwrap_or(0);
        let mut r = youtube_runner::NativeYoutubeRunner::from_plan(plan, dur_sec);
        if let Some(yp) = session.yt_player.as_ref() {
            let cap = yp
                .captions
                .iter()
                .find(|c| c.language_code.starts_with("en"))
                .or_else(|| yp.captions.first());
            if let Some(track) = cap {
                r.load_captions(&net, track);
            }
        }
        r
    });

    let mut stats = rt.pump_media_to_page(
        &mut session,
        &mut pump,
        video_dec.as_deref_mut(),
        audio_dec.as_deref_mut(),
    );

    if let Some(ref mut runner) = yt_runner {
        // Step 1 fetches init segments (`moov`/`Tracks`), step 2 fetches first playable chunk.
        for _ in 0..2 {
            let s = runner.pump_step(
                &net,
                &mut rt.web_api.media_source,
                &mut pump,
                video_dec.as_deref_mut(),
                audio_dec.as_deref_mut(),
            );
            stats.blocks_seen += s.blocks_seen;
            stats.bmff_boxes_seen += s.bmff_boxes_seen;
            stats.video_frames_rgba += s.video_frames_rgba;
            stats.audio_samples_queued += s.audio_samples_queued;
            #[cfg(feature = "symphonia-audio")]
            if audio_dec.is_none() {
                if let Some(a_sb) = runner.audio_sb_idx() {
                    if let Some(demux) = pump.fmp4_demuxers.get(&a_sb) {
                        if let Some(track) = demux.tracks.iter().find(|t| t.is_audio && t.codec == Some(osmium_prism::Codec::Aac)) {
                            if let Ok(aac) = osmium_prism::native_decoders::SymphoniaAudioDecoder::from_aac_config(
                                track.sample_rate,
                                track.channels,
                                &track.audio_extra_data,
                            ) {
                                audio_dec = Some(Box::new(aac));
                            }
                        }
                    }
                }
            }
        }
    }

    #[cfg(feature = "audio-out")]
    let _audio_sink = if stats.audio_samples_queued > 0 {
        desktop::AudioOutputSink::open(std::sync::Arc::clone(&pcm_q)).ok()
    } else {
        None
    };

    if let Some(ref plan) = session.playback_plan {
        println!(
            "Osmium Native YouTube Plan: video=itag:{} ({:?} {}p@{}fps) audio={:?} decoders={:?}",
            plan.video.itag,
            plan.video.codec,
            plan.video.height,
            plan.video.fps,
            plan.audio.as_ref().map(|a| (a.itag, a.codec)),
            compiled_decoder_backends()
        );
    } else if let Some(ref notice) = session.yt_player.as_ref().and_then(|yp| yp.drm_notice.clone()) {
        println!("Osmium Media Notice: {}", notice);
    }

    println!(
        "Osmium Page: \"{}\" ({}) | shield={:?} css={}/{} scripts={}(blk={}) timers={} js_fetches={} mse_chunks={} planes={} video_frames={} audio_samples={}",
        session.title,
        session.final_url,
        session.security_report.level,
        session.stylesheets_applied,
        session.stylesheets_found,
        session.scripts_found,
        session.scripts_blocked,
        session.timers_fired,
        session.js_fetches_served,
        session.mse_chunks_queued,
        session.media_planes.len(),
        stats.video_frames_rgba,
        stats.audio_samples_queued
    );

    #[cfg(feature = "desktop-shell")]
    if open_window {
        use std::sync::{Arc, Mutex};
        let win_title = if session.title.is_empty() {
            session.final_url.clone()
        } else {
            format!("{} — Osmium", session.title)
        };
        let sink_for_window = pump.frame_sink.clone();

        struct LiveHostState {
            rt: runtime::OsmiumRuntime,
            session: runtime::PageSession,
            net: NetClient,
            pump: media_pump::MediaPump,
            yt_runner: Option<youtube_runner::NativeYoutubeRunner>,
            video_dec: Option<Box<dyn VideoDecoderBackend>>,
            audio_dec: Option<Box<dyn AudioDecoderBackend>>,
            #[cfg(feature = "audio-out")]
            audio_sink: Option<desktop::AudioOutputSink>,
        }

        let shared = Arc::new(Mutex::new(LiveHostState {
            rt,
            session,
            net,
            pump,
            yt_runner,
            video_dec,
            audio_dec,
            #[cfg(feature = "audio-out")]
            audio_sink: _audio_sink,
        }));

        let s_scroll = Arc::clone(&shared);
        let s_click = Arc::clone(&shared);
        let s_key = Arc::clone(&shared);
        let s_resize = Arc::clone(&shared);
        let s_tick = Arc::clone(&shared);

        desktop::run_desktop_window_interactive(
            &win_title,
            1280,
            720,
            Some(sink_for_window),
            desktop::DesktopCallbacks {
                on_scroll: Some(Box::new(move |delta_y| {
                    if let Ok(mut st) = s_scroll.lock() {
                        let LiveHostState { ref rt, ref mut session, ref mut pump, .. } = *st;
                        rt.rerender_scroll(session, delta_y, &RenderOptions::dark());
                        if let (Some(target_rect), Some((fw, fh, rgba))) =
                            (session.media_planes.first().copied(), pump.last_rgba_frame.as_ref())
                        {
                            session.canvas.blit_rgba_rect(target_rect, rgba, *fw, *fh);
                        }
                        let rgba_out = session.canvas_to_rgba();
                        if let Ok(mut guard) = pump.frame_sink.lock() {
                            *guard = Some((session.canvas.width, session.canvas.height, rgba_out));
                        }
                    }
                })),
                on_click: Some(Box::new(move |x, y, _btn| {
                    if let Ok(mut st) = s_click.lock() {
                        let LiveHostState { ref mut rt, ref mut session, ref net, ref pump, ref mut yt_runner, .. } = *st;
                        if let Ok(true) = rt.dispatch_click(session, net, x, y, &RenderOptions::dark()) {
                            if session.playback_plan.is_none() {
                                *yt_runner = None;
                            }
                        }
                        let rgba_out = session.canvas_to_rgba();
                        if let Ok(mut guard) = pump.frame_sink.lock() {
                            *guard = Some((session.canvas.width, session.canvas.height, rgba_out));
                        }
                    }
                })),
                on_key: Some(Box::new(move |key| {
                    if let Ok(mut st) = s_key.lock() {
                        match key {
                            "F5" => {
                                let LiveHostState { ref mut rt, ref mut session, ref net, ref pump, ref mut yt_runner, .. } = *st;
                                if let Ok(reloaded) = rt.reload(net, session, &RenderOptions::dark()) {
                                    *session = reloaded;
                                    if session.playback_plan.is_none() {
                                        *yt_runner = None;
                                    }
                                    if let (Some(target_rect), Some((fw, fh, rgba))) =
                                        (session.media_planes.first().copied(), pump.last_rgba_frame.as_ref())
                                    {
                                        session.canvas.blit_rgba_rect(target_rect, rgba, *fw, *fh);
                                    }
                                    let rgba_out = session.canvas_to_rgba();
                                    if let Ok(mut guard) = pump.frame_sink.lock() {
                                        *guard = Some((session.canvas.width, session.canvas.height, rgba_out));
                                    }
                                }
                                return;
                            }
                            "BrowserBack" => {
                                let LiveHostState { ref mut rt, ref mut session, ref net, ref pump, ref mut yt_runner, .. } = *st;
                                let vp = Rect {
                                    x: 0,
                                    y: 0,
                                    width: session.canvas.width,
                                    height: session.canvas.height,
                                };
                                if let Ok(Some(prev)) = rt.go_back(net, vp) {
                                    *session = prev;
                                    *yt_runner = None;
                                    let rgba_out = session.canvas_to_rgba();
                                    if let Ok(mut guard) = pump.frame_sink.lock() {
                                        *guard = Some((session.canvas.width, session.canvas.height, rgba_out));
                                    }
                                }
                                return;
                            }
                            "BrowserForward" => {
                                let LiveHostState { ref mut rt, ref mut session, ref net, ref pump, ref mut yt_runner, .. } = *st;
                                let vp = Rect {
                                    x: 0,
                                    y: 0,
                                    width: session.canvas.width,
                                    height: session.canvas.height,
                                };
                                if let Ok(Some(next)) = rt.go_forward(net, vp) {
                                    *session = next;
                                    *yt_runner = None;
                                    let rgba_out = session.canvas_to_rgba();
                                    if let Ok(mut guard) = pump.frame_sink.lock() {
                                        *guard = Some((session.canvas.width, session.canvas.height, rgba_out));
                                    }
                                }
                                return;
                            }
                            _ => {}
                        }
                        let LiveHostState { ref mut yt_runner, ref pump, .. } = *st;
                        if let Some(ref mut runner) = yt_runner {
                            match key {
                                "Space" | "k" | "K" => {
                                    runner.toggle_pause();
                                    return;
                                }
                                "m" | "M" => {
                                    runner.toggle_mute();
                                    return;
                                }
                                "ArrowLeft" | "j" | "J" => {
                                    let cur = pump.last_audio_pts_ms.max(0) as u64;
                                    runner.seek_to_ms(cur.saturating_sub(5_000));
                                    return;
                                }
                                "ArrowRight" | "l" | "L" => {
                                    let cur = pump.last_audio_pts_ms.max(0) as u64;
                                    runner.seek_to_ms(cur.saturating_add(5_000));
                                    return;
                                }
                                _ => {}
                            }
                        } else if key == "Space" {
                            let h = (st.session.canvas.height as i32 / 2).max(240);
                            let LiveHostState { ref rt, ref mut session, ref mut pump, .. } = *st;
                            rt.rerender_scroll(session, h, &RenderOptions::dark());
                            let rgba_out = session.canvas_to_rgba();
                            if let Ok(mut guard) = pump.frame_sink.lock() {
                                *guard = Some((session.canvas.width, session.canvas.height, rgba_out));
                            }
                            return;
                        }
                        let LiveHostState { ref mut rt, ref mut session, ref pump, .. } = *st;
                        if rt.dispatch_key_in_session(session, key, &RenderOptions::dark()) {
                            let rgba_out = session.canvas_to_rgba();
                            if let Ok(mut guard) = pump.frame_sink.lock() {
                                *guard = Some((session.canvas.width, session.canvas.height, rgba_out));
                            }
                        }
                    }
                })),
                on_resize: Some(Box::new(move |w, h| {
                    if let Ok(mut st) = s_resize.lock() {
                        let LiveHostState { ref mut rt, ref mut session, ref pump, .. } = *st;
                        rt.resize_session(session, w, h, &RenderOptions::dark());
                        let rgba_out = session.canvas_to_rgba();
                        if let Ok(mut guard) = pump.frame_sink.lock() {
                            *guard = Some((session.canvas.width, session.canvas.height, rgba_out));
                        }
                    }
                })),
                on_tick: Some(Box::new(move || {
                    if let Ok(mut st) = s_tick.lock() {
                        let LiveHostState {
                            ref mut rt,
                            ref mut session,
                            ref net,
                            ref mut pump,
                            ref mut yt_runner,
                            ref mut video_dec,
                            ref mut audio_dec,
                            #[cfg(feature = "audio-out")]
                            ref mut audio_sink,
                        } = *st;
                        let mut tick_audio = 0usize;
                        if let Some(ref mut runner) = yt_runner {
                            if !runner.is_eof() && !runner.paused {
                                let ys = runner.pump_step(
                                    net,
                                    &mut rt.web_api.media_source,
                                    pump,
                                    video_dec.as_deref_mut(),
                                    audio_dec.as_deref_mut(),
                                );
                                tick_audio += ys.audio_samples_queued;
                                #[cfg(feature = "symphonia-audio")]
                                if audio_dec.is_none() {
                                    if let Some(a_sb) = runner.audio_sb_idx() {
                                        if let Some(demux) = pump.fmp4_demuxers.get(&a_sb) {
                                            if let Some(track) = demux.tracks.iter().find(|t| t.is_audio && t.codec == Some(osmium_prism::Codec::Aac)) {
                                                if let Ok(aac) = osmium_prism::native_decoders::SymphoniaAudioDecoder::from_aac_config(
                                                    track.sample_rate,
                                                    track.channels,
                                                    &track.audio_extra_data,
                                                ) {
                                                    *audio_dec = Some(Box::new(aac));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        let ts = rt.tick_frame(
                            session,
                            net,
                            pump,
                            video_dec.as_deref_mut(),
                            audio_dec.as_deref_mut(),
                        );
                        tick_audio += ts.audio_samples_queued;
                        #[cfg(feature = "audio-out")]
                        if audio_sink.is_none() && tick_audio > 0 {
                            *audio_sink = desktop::AudioOutputSink::open(Arc::clone(&pump.pcm_queue)).ok();
                        }
                        let _ = tick_audio;
                    }
                })),
            },
        )?;
    }
    #[cfg(not(feature = "desktop-shell"))]
    let _ = open_window;

    Ok(())
}

fn main() {
    if let Some(scan_url) = parse_scan_url_arg() {
        let mut guard = ThreatGuard::default();
        let report = guard.inspect_navigation(&scan_url);
        println!(
            "ThreatGuard Scan: url={} host={} level={:?} blocked={} upgrade={:?} reasons={:?}",
            report.url,
            report.host,
            report.level,
            report.blocked,
            report.upgraded_https_url,
            report.reasons
        );
        if report.blocked {
            std::process::exit(3);
        }
        return;
    }

    let headless = std::env::args().any(|a| a == "--headless");
    let open_window = std::env::args().any(|a| a == "--window")
        || (cfg!(feature = "desktop-shell") && !headless);
    if let Some(target_url) = parse_open_url_arg() {
        #[cfg(feature = "live-net")]
        {
            if let Err(err) = run_live_browser_page(&target_url, open_window) {
                eprintln!("Osmium navigation error: {}", err);
                std::process::exit(1);
            }
            return;
        }
        #[cfg(not(feature = "live-net"))]
        {
            eprintln!(
                "Cannot open live URL '{}' without live networking. Rebuild with `--features full-open` (or `open-media`).",
                target_url
            );
            std::process::exit(2);
        }
    }

    let manifest = Manifest::osmium_default();
    let perms = manifest.permission_set();
    assert!(manifest.abi_compatible());

    // 1. Privacy & Navigation Hygiene (Aegis)
    let raw_url = "https://www.youtube.com/watch?v=yt76&t=1m30s&si=track&utm_source=share";
    let clean_url = strip_tracking_params(raw_url);
    let mut jar = CookieJar::new(false, GlobalCookieMode::BlockThirdParty);
    if let Some(c) = Cookie::parse_set_cookie("PREF=tz=UTC; Secure; SameSite=Lax; Path=/; Max-Age=86400", "youtube.com") {
        let send_ok = should_send_cookie(&c, "www.youtube.com", true, true, true);
        assert!(send_ok);
        jar.store(c, false);
    }
    let aegis = AdBlocker::with_defaults();
    let cosmetic_css = aegis.cosmetic_stylesheet_for("www.youtube.com");
    let ad_midroll = is_youtube_ad_endpoint("https://www.youtube.com/get_midroll_info?v=yt76");
    let unwrapped = strip_youtube_redirect("https://www.youtube.com/redirect?q=https%3A%2F%2Fgithub.com%2Fosmium");
    let csp = CspPolicy::parse("default-src 'self'; media-src https://*.googlevideo.com");
    let csp_ok = csp.allows_source("media-src", "https://rr1.googlevideo.com/videoplayback", "https://www.youtube.com");
    let perm_policy = PermissionsPolicy::parse("fullscreen=(self), picture-in-picture=(self)");
    let pp_fs = perm_policy.allows("fullscreen", true, "https://www.youtube.com");
    let ref_hdr = compute_referrer(&clean_url, "https://rr1.googlevideo.com/videoplayback", ReferrerPolicy::StrictOriginWhenCrossOrigin);
    let part_key = storage_partition_key("https://youtube.com", "https://accounts.google.com");
    let pruned = jar.prune_expired(100);
    let mut guard = ThreatGuard::default();
    let phish_blk = guard.inspect_navigation("https://y0utube.com/login").blocked;
    let idn_blk = guard.inspect_navigation("https://xn--pple-43d.com/signin").blocked;
    let eicar_quar = guard.scan_download("notes.txt", EICAR_SIGNATURE.as_bytes()).quarantined;
    let dbl_ext_quar = guard.scan_download("invoice.pdf.exe", b"MZ\x90\x00").quarantined;

    // 2. Network & Cache-Aware Fetch Pipeline (Bridge)
    let net = NetClient::with_transport(perms, Box::new(DemoWatchTransport));
    let mut cache = HttpCache::new(64 * 1024);
    let watch_resp = net
        .fetch_with_pipeline("https://youtu.be/yt76", 10, &mut cache, 5)
        .expect("pipeline fetch");
    let transport_status = net.readiness();
    let h2 = Http2FrameHeader { length: 4096, frame_type: Http2FrameHeader::TYPE_HEADERS, flags: 0x04, stream_id: 1 };
    let h2_decoded = Http2FrameHeader::decode(&h2.encode()).expect("valid h2 header");
    let wu_frame = Http2FrameHeader::encode_window_update(1, 65_536);
    let h2_err = H2ErrorCode::from_u32(0x7);
    let hpack_get = hpack_static_entry(2).expect("static GET");
    let hpack_int = encode_hpack_int(1337, 5);
    let hpack_round = decode_hpack_int(&hpack_int, 5);
    let mut dyn_table = HpackDynamicTable::new(256);
    dyn_table.insert("x-youtube-client-name", "1");
    let alpn = AlpnProtocol::Http2.wire_id();
    let chunked = decode_chunked_body(b"6\r\nOsmium\r\n0\r\n\r\n").unwrap_or_default();
    let ws_wire = WsFrame { fin: true, opcode: WsFrame::OPCODE_TEXT, payload: b"yt-chat".to_vec() }.encode_masked([1, 2, 3, 4]);
    let mut win = StreamWindow::new(StreamWindow::INITIAL_SIZE);
    let _ = win.consume_send(1024);
    let cr = parse_content_range("bytes 0-65535/1048576");
    let cors_ok = allow_cors_origin("https://www.youtube.com", Some("https://www.youtube.com"), true);
    let cc = parse_cache_control("public, max-age=31536000, immutable");
    let h2_yt = H2Settings::youtube_streaming();
    let gv = is_googlevideo_host("https://rr1---sn.googlevideo.com/videoplayback");
    let rng = build_range_header(0, Some(65_535));
    let enc = parse_content_encoding(watch_resp.header("content-encoding"));
    let origin = url_origin("https://www.youtube.com:443/watch?v=yt76");
    let mut redir = RedirectGuard::new(5, "https://youtu.be/yt76");
    let _ = redir.register_hop("https://www.youtube.com/watch?v=yt76");
    let backoff = retry_backoff_ms(1, None, 8_000);

    // 3. HTML Parse, DOM Query, CSS Layout & Canvas (Forge)
    let html_body = watch_resp.text();
    let mut doc = parse_html(&html_body);
    let video_nodes = query_selector_all(&doc, "ytd-watch-flexy #player > video");
    let host = doc.find_all("ytd-app")[0];
    let shadow = doc.attach_shadow(host).expect("shadow root");
    doc.append_element(shadow, "div", Some("ytd-watch-flexy"));
    let favicon_href = extract_favicon_href(&doc);
    let favicon_url = resolve_favicon_url("https://youtube.com/watch?v=yt76", favicon_href.as_deref());
    let edges = parse_edge_shorthand("8px 16px");
    let bm = BoxModel { width: 896.0, height: 504.0, padding: (0.0, 0.0, 0.0, 0.0), border: (1.0, 1.0, 1.0, 1.0), border_box: true };
    let escaped = escape_html_text("Osmium <v0.8>");
    let mq_wide_dark = eval_media_query("(min-width: 1024px) and (prefers-color-scheme: dark)", 1280, true);
    let mut layers = [
        StackedLayer { node_id: 0, position: Position::Fixed, z_index: 10, tree_order: 0 },
        StackedLayer { node_id: 1, position: Position::Static, z_index: 0, tree_order: 1 },
    ];
    sort_by_stacking(&mut layers);
    let flex = compute_flex_layout(
        Rect { x: 0, y: 0, width: 1280, height: 720 },
        FlexDirection::Row,
        JustifyContent::Start,
        24.0,
        &[
            FlexChildSpec { basis: 0.0, grow: 1.0, cross_size: 720.0 },
            FlexChildSpec { basis: 360.0, grow: 0.0, cross_size: 720.0 },
        ],
    );
    let grid = compute_grid_layout(
        Rect { x: 0, y: 0, width: 1200, height: 400 },
        &[GridTrack::Fr(1.0), GridTrack::Fr(1.0), GridTrack::Fr(1.0)],
        180,
        16.0,
        6,
    );
    let cover = compute_cover_rect(1920.0, 1080.0, Rect { x: 0, y: 0, width: 1280, height: 720 });
    let sticky = compute_sticky_y(120, 180, 48, 900, 56);
    let eased = eval_ease_out_cubic(0.0, 1.0, 0.5);
    let player_rect = compute_aspect_rect(0, 0, 1280, 16.0, 9.0);
    let mut focus = FocusManager::default();
    focus.register("ytd-search", 0);
    let (feed_cols, _) = compute_auto_fit_grid(1328, 320, 16);
    let watch = compute_watch_layout(Rect { x: 0, y: 0, width: 1280, height: 720 }, WatchMode::Default, 360, 24);
    let (_, thumb_h) = compute_scrollbar_thumb(2000.0, 500.0, 250.0, 24.0);
    let ent = decode_html_entities("Osmium &amp; Forge&#39;s v8");
    let abs = resolve_url("https://www.youtube.com/watch?v=yt76", "/results?search_query=rust");
    let srcset = pick_srcset_candidate("sm.jpg 320w, hd.jpg 1280w", 640.0, 2.0);
    let calc_w = eval_css_calc_px("calc(100% - 360px)", 1280.0);
    let rem_px = eval_css_length_px("2.5rem", 1280.0, 16.0, 1280.0, 720.0);
    let wrapped = wrap_text_lines("Zero Chromium browser engine built in Rust", 18, Some(2));
    let mut canvas = Canvas::new(1280, 720);
    let layout = render_document_with_styles(
        &mut canvas,
        &doc,
        &[&cosmetic_css],
        Rect { x: 0, y: 0, width: 1280, height: 720 },
        0,
        &RenderOptions::dark(),
    );
    let hit_miss = hit_test_link(&layout, 1279, 719);
    let _legacy_layout = render_document(&mut Canvas::new(320, 180), &doc, Rect { x: 0, y: 0, width: 320, height: 180 }, 0, &RenderOptions::light());

    // 4. Scripting, SPA Routing, Promises & Events (Spark)
    let mut spark = SparkRuntime::new(&decode_html_entities(&layout.title));
    spark.mutations.record_attr("ytd-watch-flexy", "theater");
    let fetch_ok = FetchResponse::new(watch_resp.status, "ok").ok;
    let mut evloop = EventLoop::default();
    evloop.set_timeout(0, r#"console.log("timer")"#);
    evloop.enqueue_microtask(r#"customElements.define("ytd-app", "YtdApp")"#);
    evloop.enqueue_microtask(r#"console.log("microtask")"#);
    evloop.tick(&mut jar, "youtube.com", true, &mut spark);
    let pr = extract_yt_initial_player_response(&html_body).expect("ytInitialPlayerResponse");
    let meta = extract_yt_player_metadata(pr).expect("player metadata");
    let vid_id = extract_json_string_field(pr, "videoId");
    let chapters = parse_yt_chapter_timestamps("00:00 Intro\n01:30 Engine\n04:00 Playback");
    let mut tt = TrustedTypesPolicy::default();
    tt.allow("youtube#base");
    let tt_ok = tt.create_html("youtube#base", "<div>ok</div>").is_ok();
    let qp = UrlSearchParams::parse("?v=yt76&t=1m30s");
    let sc = ShortcutRegistry::with_youtube_defaults();
    let pm_ok = verify_post_message_origin("https://www.youtube.com", "https://www.youtube.com");
    let mut quota = StorageQuota::default();
    let _ = quota.set_item("pref", "dark");
    let mut io = IntersectionTracker::default();
    let lazy_vis = io.update("thumb-1", 400, 620, 720);
    let mut hist = HistoryApi::new("https://youtube.com/");
    hist.push_state(&clean_url);
    let mut sig = AbortSignal::default();
    sig.abort("switched video");
    let mut resizer = ResizeTracker::default();
    let resized = resizer.update("ytd-player", player_rect.width, player_rect.height);
    let mut promise: PromiseState<String> = PromiseState::Pending;
    promise.resolve(meta.video_id.clone());
    let tok_b64 = btoa(meta.video_id.as_bytes());
    let tok_round = atob(&tok_b64).unwrap_or_default();
    let mut cl = ClassList::from_attr("ytp-player");
    let _ = cl.toggle("theater");
    let phases_fired = dispatch_event_path(&["document", "ytd-watch-flexy", "button"], true, |_, phase| {
        phase != EventPhase::Bubbling
    });
    let calc_expr = eval_simple_math("(1280 - 360) / 2 + 16 * 2");

    // 5. Adaptive Media, fMP4 BMFF & Live Playback Tick (Prism)
    let hls_variants = parse_hls_master(SAMPLE_HLS);
    let dash_variants = parse_dash_mpd(SAMPLE_DASH);
    let abr = select_abr_variant(&hls_variants, 7_000_000, 2160).expect("abr rendition");
    let mut prefetch = SegmentPrefetchQueue::new(3);
    prefetch.plan_ahead(4);
    let mut mse = MseSourceBuffer::new("video/webm; codecs=vp9", 4 * 1024 * 1024);
    mse.append_buffer(SegmentRange { start_ms: 0, end_ms: 4000, bytes: 512_000 });
    let vtt_cues = parse_vtt(SAMPLE_VTT);
    let sync = av_sync_decision(4005, 4000);
    let rate = clamp_playback_rate(1.5);
    let mut pcm = [0.5_f32, -0.5_f32];
    apply_gain(&mut pcm, 0.8, false);
    let pip = clamp_pip_rect(1400, 900, 288, 162, 1280, 720, 16);
    let fmts = [AdaptiveFormat { itag: 248, mime: "video/webm; codecs=vp9".into(), bitrate_bps: 3_600_000, height: 1080, fps: 60, hdr: false }];
    let best_fmt = select_best_format(&fmts, 6_000_000, 1080, false);
    let mut ring = AudioRingBuffer::new(16);
    let _ = ring.push(&pcm);
    let active_cue = find_active_cue(&vtt_cues, 2000);
    let mut fs = FullscreenController::default();
    let fs_on = fs.toggle("ytd-player");
    let sidx = [SegmentIndexEntry { start_ms: 0, end_ms: 4000, byte_start: 0, byte_end: 99_999 }];
    let seg_hit = find_segment_for_ms(&sidx, 2000).is_some();
    let ewma = estimate_bandwidth_ewma(4_000_000.0, 500_000, 500, 0.4);
    let sb = storyboard_frame_for_sec(StoryboardSpec { cols: 5, rows: 5, frame_w: 160, frame_h: 90, interval_sec: 5 }, 60);
    let gain = loudness_gain_db(4.0);
    let stats = PlaybackStats { total_frames: 600, dropped_frames: 2, buffer_health_sec: 14.5, throughput_mbps: 12.0, active_itag: 248 };
    let start_sec = parse_time_param(qp.get("t").unwrap_or("0")).unwrap_or(0);
    let mut health = PlaybackHealthMonitor::default();
    let action = health.evaluate(14.5, stats.drop_ratio());
    let chap = active_chapter_for_sec(&chapters, start_sec, meta.length_seconds);
    let cap_box = caption_box_rect(1280, 720, 420, 34, 56);
    let sdr = tonemap_pq_to_sdr(400.0, 203.0);
    let fmp4_boxes = parse_bmff_boxes(&build_sample_fmp4_segment());
    let codec_prof = parse_codec_profile("av01.0.08M.08");
    let merged_ranges = merge_time_ranges(&[(0, 4000), (3500, 12_000)]);
    let buf_ahead = buffered_ahead_ms(&merged_ranges, 5000);
    let stalled = MediaSourceState::Open.is_stalled(buf_ahead);

    let mut prism = PrismPlayer::default();
    let _ = prism.load(
        VideoItem { id: meta.video_id.clone(), title: meta.title.clone(), channel: meta.author.clone(), duration_sec: meta.length_seconds },
        perms,
    );
    prism.seek(start_sec);
    prism.tick(15);
    let pill = prism.status_pill(perms);

    // Open-source backend adapters & ClearKey-only EME (zero proprietary DRM)
    let cascade_imp = CascadePriority::new(CascadeOrigin::Author, true, false, (0, 0, 1), 0);
    let ifc_lines = break_inline_runs(
        &[TextRun { text: "Osmium inline layout box".into(), font_size_px: 16.0, direction: TextDirection::Ltr, width_px: 200.0 }],
        0.0,
        0.0,
        110.0,
        1.4,
    );
    let mut bc = BytecodeChunk::default();
    let k1 = bc.add_const(JsValue::Number(20.0));
    let k2 = bc.add_const(JsValue::Number(22.0));
    bc.emit(OpCode::PushConst(k1));
    bc.emit(OpCode::PushConst(k2));
    bc.emit(OpCode::Add);
    bc.emit(OpCode::Return);
    let vm_res = BytecodeVm::new(0).execute(&bc);
    let drm_notice = matches!(
        ClearKeySession::new("com.widevine.alpha"),
        Err(EmeError::ProtectedContentUnsupported(_))
    );
    let clearkey_ok = ClearKeySession::new("org.w3.clearkey").is_ok();
    let forge_backends = compiled_forge_backends();
    let js_backends = compiled_js_backends();
    let media_backends = compiled_decoder_backends();
    let host_features = desktop::compiled_host_features();

    let mut rt = runtime::OsmiumRuntime::new(false);
    let mut session = rt
        .open_page(&net, raw_url, Rect { x: 0, y: 0, width: 1280, height: 720 })
        .expect("runtime open_page");
    let rt_eme = rt.web_api.request_media_key_system_access("org.w3.clearkey");
    let pcm_q = std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
    let mut pump = media_pump::MediaPump::new(1, 2, pcm_q);
    let _ = rt.pump_media_to_page(&mut session, &mut pump, None, None);
    let initial_rgba = session.canvas_to_rgba();
    if let Ok(mut sink) = pump.frame_sink.lock() {
        *sink = Some((session.canvas.width, session.canvas.height, initial_rgba));
    }

    // Media primitives exercise (pure open-web WebM + BT.709 YUV blit)
    let it_req = build_player_request("yt76", "2.20261201.00.00");
    let it_bundle = parse_innertube_player_json(
        r#"{"videoDetails":{"videoId":"yt76","title":"Osmium Live"},"streamingData":{"adaptiveFormats":[{"itag":248,"url":"https://rr1.googlevideo.com/v248\u0026itag=248","mimeType":"video/webm; codecs=\"vp9\"","bitrate":2500000,"width":1920,"height":1080,"fps":60},{"itag":251,"url":"https://rr1.googlevideo.com/a251","mimeType":"audio/webm; codecs=\"opus\"","bitrate":160000}]}}"#,
    );
    let (it_vid, it_aud) = select_best_av_pair(&it_bundle, 2160, 12_000_000);
    let ebml_ok = is_webm_ebml_header(&[0x1A, 0x45, 0xDF, 0xA3]);
    let webm_tracks = parse_webm_tracks(&[0xAE, 0x8A, 0xD7, 0x81, 0x01, 0x86, 0x85, b'V', b'_', b'V', b'P', b'9']);
    let sample_i420 = DecodedVideoFrame {
        width: 2,
        height: 2,
        pts_us: 0,
        format: PixelFormat::I420,
        color_space: ColorSpace::Bt709,
        hardware_surface: false,
        planes: vec![vec![235, 16, 235, 16], vec![128], vec![128]],
        strides: vec![2, 1, 1],
    };
    let rgba_bytes = i420_to_rgba(&sample_i420).map(|b| scale_rgba_nearest(&b, 2, 2, 4, 4).len()).unwrap_or(0);

    #[cfg(feature = "live-net")]
    let live_net_caps = osmium_bridge::live_transport::LiveNetTransport::new("Osmium/1.5")
        .map(|t| t.capabilities().tls1_3)
        .unwrap_or(false);
    #[cfg(not(feature = "live-net"))]
    let live_net_caps = false;

    println!("Osmium v1.5 (sdk v{} · ABI {} · drm=none · transport={:?} · live_tls={} · host={:?})", SDK_VERSION, ABI_VERSION, transport_status, live_net_caps, host_features);
    println!("  runtime: final={} title={:?} css={}/{} scripts={}(blk={}) timers={} planes={} ck_ready={} web_eme={:?} it_post={} v_itag={:?} a_itag={:?} ebml={} tracks={} yuv_px={}",
        session.final_url, session.title, session.stylesheets_applied, session.stylesheets_found, session.scripts_found, session.scripts_blocked, session.timers_fired, session.media_planes.len(), session.clearkey_ready, rt_eme, it_req.url.len(), it_vid.map(|s| s.itag), it_aud.map(|s| s.itag), ebml_ok, webm_tracks.len(), rgba_bytes);
    println!("  net: h2_sid={} wu={} err={:?} alpn={} hpack={:?} dyn={} int={:?} chunked={} ws={} cr={:?} cors={} cc_imm={} h2_win={} gv={} rng={} enc={:?} origin={:?} hops={} backoff={}ms",
        h2_decoded.stream_id, wu_frame.len(), h2_err, std::str::from_utf8(alpn).unwrap_or(""), hpack_get, dyn_table.used_size(), hpack_round, chunked.len(), ws_wire.len(), cr, cors_ok, cc.immutable, h2_yt.initial_window_size, gv, rng, enc, origin, redir.hop_count(), backoff);
    println!("  aegis: clean={} cosmetic_bytes={} ad_midroll={} unwrap={} pruned={} csp={} pp_fs={} ref={:?} gpc={} part={} phish={} idn={} eicar={} dblext={}",
        clean_url, cosmetic_css.len(), ad_midroll, unwrapped, pruned, csp_ok, pp_fs, ref_hdr, PRIVACY_HEADERS[0].1, part_key, phish_blk, idn_blk, eicar_quar, dbl_ext_quar);
    println!("  forge: video_hits={} favicon={} edges={:?} outer={:?} esc={} flex_w={} grid={} mq={} top={} media={} cover={:?} sticky={} eased={:.2} focus={:?} cols={} watch_h={} thumb_h={:.0} ent={} abs={} srcset={:?} calc={:?} rem={:?} hit={:?} lines={} imp={} ifc={} backends={:?}",
        video_nodes.len(), favicon_url, edges, bm.outer_size(), escaped, flex[0].width, grid.len(), mq_wide_dark, layers[1].node_id, layout.media_planes.len(), cover, sticky, eased, focus.focus_next(), feed_cols, watch.player.height, thumb_h, ent, abs, srcset, calc_w, rem_px, hit_miss, wrapped.len(), cascade_imp.important_tier, ifc_lines.len(), forge_backends);
    println!("  spark: logs={:?} mut={} ok={} lazy={:?} hist={:?} abort={} resize={} vid={:?} chapters={} tt={} key={:?} pm={} qbytes={} promise={:?} b64={} cl={} phases={} math={:?} vm={:?} backends={:?}",
        spark.console_logs, spark.mutations.take_records().len(), fetch_ok, lazy_vis, hist.current(), sig.aborted, resized, vid_id, chapters.len(), tt_ok, sc.resolve("k", false, false, false), pm_ok, quota.used_bytes(), promise, tok_round.len(), cl.to_attr_value(), phases_fired, calc_expr, vm_res, js_backends);
    println!("  prism: abr={}p itag={:?} dash={} prefetch={:?} cues={} cue={} buf_ms={} sync={:?} rate={} ring={} pip={:?} fs={} seg={} ewma={:.0} sb_x={} gain={:.2} drop={:.4} t={}s health={:?} chap={:?} cap={:?} sdr={:.2} boxes={} av1={:?} ahead={}ms stalled={} pill={:?} drm_notice={} ck={} backends={:?}",
        abr.height, best_fmt.map(|f| f.itag), dash_variants.len(), prefetch.queued_indices, vtt_cues.len(), active_cue.is_some(), mse.buffered_end_ms(), sync, rate, ring.available(), pip, fs_on, seg_hit, ewma, sb.rect_x, gain, stats.drop_ratio(), start_sec, action, chap, cap_box, sdr, fmp4_boxes.len(), codec_prof.map(|c| c.codec), buf_ahead, stalled, pill.map(|p| p.progress), drm_notice, clearkey_ok, media_backends);

    #[cfg(feature = "desktop-shell")]
    if open_window {
        let _ = desktop::run_desktop_window("Osmium Browser", 1280, 720, Some(pump.frame_sink.clone()));
    }
    #[cfg(not(feature = "desktop-shell"))]
    let _ = open_window;
}
