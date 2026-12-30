//! Live YouTube A/V media pump connecting Spark MSE `SourceBufferHost` queues →
//! WebM/fMP4 inspection → video/audio decoders → BT.709 `I420`-to-`RGBA8` conversion →
//! shared `cpal` PCM queue + shared desktop RGBA framebuffer + A/V sync checks.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use osmium_prism::fmp4::Fmp4Demuxer;
use osmium_prism::media_backends::{AudioDecoderBackend, VideoDecoderBackend};
use osmium_prism::webm::{parse_webm_stream, WebmCodec};
use osmium_prism::yuv::i420_to_rgba;
use osmium_prism::{av_sync_decision, parse_bmff_boxes, FrameAction};
use osmium_spark::web_apis::MediaSourceHost;

/// Shared RGBA8 framebuffer written by `MediaPump` and blitted to the native OS window.
pub type SharedRgbaFrame = Arc<Mutex<Option<(u32, u32, Vec<u8>)>>>;

/// Output produced by pumping WebM, fMP4, or queued MSE chunks through Osmium's media pipeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PumpStats {
    pub blocks_seen: usize,
    pub bmff_boxes_seen: usize,
    pub video_frames_rgba: usize,
    pub audio_samples_queued: usize,
    pub last_sync: FrameAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamHint {
    Muxed,
    VideoOnly,
    AudioOnly,
}

/// Demuxes WebM & fragmented MP4 (`moov`/`moof`/`mdat`) streams or drains Spark
/// `MediaSourceHost` SourceBuffers (both muxed and split DASH video-only / audio-only),
/// dispatches VP9/AV1/H.264 video & Opus/AAC audio to pluggable decoders, pushes PCM
/// samples to the speaker queue, and publishes RGBA8 frames.
pub struct MediaPump {
    pub video_track_number: u64,
    pub audio_track_number: u64,
    pub pcm_queue: Arc<Mutex<VecDeque<f32>>>,
    pub frame_sink: SharedRgbaFrame,
    pub last_rgba_frame: Option<(u32, u32, Vec<u8>)>,
    pub last_audio_pts_ms: i64,
    pub has_audio_stream: bool,
    pub fmp4_demuxers: BTreeMap<usize, Fmp4Demuxer>,
}

impl MediaPump {
    pub fn new(
        video_track_number: u64,
        audio_track_number: u64,
        pcm_queue: Arc<Mutex<VecDeque<f32>>>,
    ) -> Self {
        Self {
            video_track_number,
            audio_track_number,
            pcm_queue,
            frame_sink: Arc::new(Mutex::new(None)),
            last_rgba_frame: None,
            last_audio_pts_ms: 0,
            has_audio_stream: false,
            fmp4_demuxers: BTreeMap::new(),
        }
    }

    pub fn with_frame_sink(mut self, frame_sink: SharedRgbaFrame) -> Self {
        self.frame_sink = frame_sink;
        self
    }

    fn publish_i420_frame(
        &mut self,
        frame: &osmium_prism::media_backends::DecodedVideoFrame,
    ) -> bool {
        if let Ok(rgba) = i420_to_rgba(frame) {
            let tuple = (frame.width, frame.height, rgba);
            if let Ok(mut sink) = self.frame_sink.lock() {
                *sink = Some(tuple.clone());
            }
            self.last_rgba_frame = Some(tuple);
            true
        } else {
            false
        }
    }

    fn pump_webm_bytes_with_hint<'v, 'a>(
        &mut self,
        bytes: &[u8],
        hint: StreamHint,
        video_dec: Option<&mut (dyn VideoDecoderBackend + 'v)>,
        audio_dec: Option<&mut (dyn AudioDecoderBackend + 'a)>,
    ) -> PumpStats {
        let parsed = parse_webm_stream(bytes);
        let mut video_track = self.video_track_number;
        let mut audio_track = self.audio_track_number;

        for track in &parsed.tracks {
            if track.codec.is_video() {
                video_track = track.track_number;
            } else if track.codec.is_audio() {
                audio_track = track.track_number;
            } else if matches!(track.codec, WebmCodec::Unknown) && hint == StreamHint::VideoOnly {
                video_track = track.track_number;
            }
        }

        let mut video_frames_rgba = 0usize;
        let mut audio_samples_queued = 0usize;
        let mut last_sync = FrameAction::Present;
        let mut v_dec = video_dec;
        let mut a_dec = audio_dec;

        for block in &parsed.blocks {
            let pts_us = block.timestamp_ms.saturating_mul(1000);
            let treat_as_audio = match hint {
                StreamHint::AudioOnly => true,
                StreamHint::VideoOnly => false,
                StreamHint::Muxed => block.track_number == audio_track,
            };

            if treat_as_audio {
                if let Some(dec) = a_dec.as_deref_mut() {
                    if let Ok(Some(audio)) = dec.decode_packet(&block.payload, pts_us) {
                        self.has_audio_stream = true;
                        self.last_audio_pts_ms = block.timestamp_ms;
                        if let Ok(mut q) = self.pcm_queue.lock() {
                            q.extend(audio.interleaved_f32.iter().copied());
                            audio_samples_queued += audio.interleaved_f32.len();
                        }
                    }
                }
            } else if hint == StreamHint::VideoOnly || block.track_number == video_track {
                if self.has_audio_stream {
                    last_sync = av_sync_decision(block.timestamp_ms, self.last_audio_pts_ms);
                    if last_sync == FrameAction::DropFrame {
                        continue;
                    }
                }
                if let Some(dec) = v_dec.as_deref_mut() {
                    if let Ok(Some(frame)) = dec.decode_packet(&block.payload, pts_us) {
                        if self.publish_i420_frame(&frame) {
                            video_frames_rgba += 1;
                        }
                    }
                }
            }
        }

        PumpStats {
            blocks_seen: parsed.blocks.len(),
            bmff_boxes_seen: 0,
            video_frames_rgba,
            audio_samples_queued,
            last_sync,
        }
    }

    fn pump_fmp4_bytes_with_hint<'v, 'a>(
        &mut self,
        sb_idx: usize,
        bytes: &[u8],
        hint: StreamHint,
        video_dec: Option<&mut (dyn VideoDecoderBackend + 'v)>,
        audio_dec: Option<&mut (dyn AudioDecoderBackend + 'a)>,
    ) -> PumpStats {
        let boxes_seen = parse_bmff_boxes(bytes).len();
        let samples = self.fmp4_demuxers.entry(sb_idx).or_default().push_fragment(bytes);
        let mut video_frames_rgba = 0usize;
        let mut audio_samples_queued = 0usize;
        let mut last_sync = FrameAction::Present;
        let mut v_dec = video_dec;
        let mut a_dec = audio_dec;

        for sample in &samples {
            let pts_ms = sample.pts_us / 1000;
            let treat_as_audio = match hint {
                StreamHint::AudioOnly => true,
                StreamHint::VideoOnly => false,
                StreamHint::Muxed => !sample.is_video,
            };
            if treat_as_audio {
                if let Some(dec) = a_dec.as_deref_mut() {
                    if let Ok(Some(audio)) = dec.decode_packet(&sample.data, sample.pts_us) {
                        self.has_audio_stream = true;
                        self.last_audio_pts_ms = pts_ms;
                        if let Ok(mut q) = self.pcm_queue.lock() {
                            q.extend(audio.interleaved_f32.iter().copied());
                            audio_samples_queued += audio.interleaved_f32.len();
                        }
                    }
                }
            } else {
                if self.has_audio_stream {
                    last_sync = av_sync_decision(pts_ms, self.last_audio_pts_ms);
                    if last_sync == FrameAction::DropFrame {
                        continue;
                    }
                }
                if let Some(dec) = v_dec.as_deref_mut() {
                    if let Ok(Some(frame)) = dec.decode_packet(&sample.data, sample.pts_us) {
                        if self.publish_i420_frame(&frame) {
                            video_frames_rgba += 1;
                        }
                    }
                }
            }
        }

        PumpStats {
            blocks_seen: samples.len(),
            bmff_boxes_seen: boxes_seen,
            video_frames_rgba,
            audio_samples_queued,
            last_sync,
        }
    }

    pub fn pump_webm_cluster(
        &mut self,
        cluster_bytes: &[u8],
        video_dec: &mut dyn VideoDecoderBackend,
        audio_dec: &mut dyn AudioDecoderBackend,
    ) -> PumpStats {
        self.pump_webm_bytes_with_hint(cluster_bytes, StreamHint::Muxed, Some(video_dec), Some(audio_dec))
    }

    /// Drain all queued chunks from a Spark MSE `SourceBuffer` (muxed or YouTube split A/V)
    /// and route WebM clusters or fragmented MP4 (`moov`/`moof`/`mdat`) samples into decoders.
    pub fn pump_media_source<'v, 'a>(
        &mut self,
        media_source: &mut MediaSourceHost,
        sb_idx: usize,
        mut video_dec: Option<&mut (dyn VideoDecoderBackend + 'v)>,
        mut audio_dec: Option<&mut (dyn AudioDecoderBackend + 'a)>,
    ) -> PumpStats {
        let Some(sb) = media_source.source_buffers.get_mut(sb_idx) else {
            return PumpStats {
                blocks_seen: 0,
                bmff_boxes_seen: 0,
                video_frames_rgba: 0,
                audio_samples_queued: 0,
                last_sync: FrameAction::Present,
            };
        };

        let mime_lower = sb.mime_type.to_ascii_lowercase();
        let has_separate_audio_sb = media_source
            .source_buffers
            .iter()
            .any(|other| other.mime_type.to_ascii_lowercase().starts_with("audio/"));
        let hint = if mime_lower.starts_with("audio/") {
            StreamHint::AudioOnly
        } else if mime_lower.starts_with("video/") && has_separate_audio_sb {
            StreamHint::VideoOnly
        } else {
            StreamHint::Muxed
        };
        let is_webm = mime_lower.contains("webm");
        let chunks = media_source.source_buffers[sb_idx].drain_chunks();
        let mut total = PumpStats {
            blocks_seen: 0,
            bmff_boxes_seen: 0,
            video_frames_rgba: 0,
            audio_samples_queued: 0,
            last_sync: FrameAction::Present,
        };

        for chunk in chunks {
            if is_webm {
                let cluster_stats = self.pump_webm_bytes_with_hint(
                    &chunk,
                    hint,
                    video_dec.as_deref_mut(),
                    audio_dec.as_deref_mut(),
                );
                total.blocks_seen += cluster_stats.blocks_seen;
                total.video_frames_rgba += cluster_stats.video_frames_rgba;
                total.audio_samples_queued += cluster_stats.audio_samples_queued;
                total.last_sync = cluster_stats.last_sync;
                if cluster_stats.blocks_seen > 0 {
                    continue;
                }
            }
            let mp4_stats = self.pump_fmp4_bytes_with_hint(
                sb_idx,
                &chunk,
                hint,
                video_dec.as_deref_mut(),
                audio_dec.as_deref_mut(),
            );
            total.blocks_seen += mp4_stats.blocks_seen;
            total.bmff_boxes_seen += mp4_stats.bmff_boxes_seen;
            total.video_frames_rgba += mp4_stats.video_frames_rgba;
            total.audio_samples_queued += mp4_stats.audio_samples_queued;
            total.last_sync = mp4_stats.last_sync;
        }

        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use osmium_prism::media_backends::{
        ColorSpace, DecodedAudioFrame, DecodedVideoFrame, DecoderError, PixelFormat,
    };
    use osmium_prism::Codec;

    struct DummyVideo;
    impl VideoDecoderBackend for DummyVideo {
        fn backend_name(&self) -> &'static str { "dummy-v" }
        fn codec(&self) -> Codec { Codec::Vp9 }
        fn hardware_accelerated(&self) -> bool { false }
        fn decode_packet(&mut self, _p: &[u8], pts_us: i64) -> Result<Option<DecodedVideoFrame>, DecoderError> {
            Ok(Some(DecodedVideoFrame {
                width: 2,
                height: 2,
                pts_us,
                format: PixelFormat::I420,
                color_space: ColorSpace::Bt709,
                hardware_surface: false,
                planes: vec![vec![128; 4], vec![128], vec![128]],
                strides: vec![2, 1, 1],
            }))
        }
        fn flush(&mut self) -> Result<Vec<DecodedVideoFrame>, DecoderError> { Ok(Vec::new()) }
    }

    struct DummyAudio;
    impl AudioDecoderBackend for DummyAudio {
        fn backend_name(&self) -> &'static str { "dummy-a" }
        fn codec(&self) -> Codec { Codec::Opus }
        fn decode_packet(&mut self, _p: &[u8], pts_us: i64) -> Result<Option<DecodedAudioFrame>, DecoderError> {
            Ok(Some(DecodedAudioFrame {
                pts_us,
                sample_rate: 48_000,
                channels: 2,
                interleaved_f32: vec![0.25, -0.25, 0.1, -0.1],
            }))
        }
        fn flush(&mut self) {}
    }

    #[test]
    fn pumps_webm_audio_and_video_blocks_to_rgba_and_pcm_queue() {
        let cluster = [
            0xE7, 0x82, 0x00, 0x64, // cluster timecode = 100ms
            0xA3, 0x85, 0x82, 0x00, 0x00, 0x80, 0xAA, // audio track 2
            0xA3, 0x85, 0x81, 0x00, 0x00, 0x80, 0xBB, // video track 1 keyframe
        ];
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        let mut pump = MediaPump::new(1, 2, Arc::clone(&queue));
        let stats = pump.pump_webm_cluster(&cluster, &mut DummyVideo, &mut DummyAudio);
        assert_eq!(stats.blocks_seen, 2);
        assert_eq!(stats.audio_samples_queued, 4);
        assert_eq!(stats.video_frames_rgba, 1);
        assert_eq!(queue.lock().unwrap().len(), 4);
        assert_eq!(pump.last_rgba_frame.as_ref().unwrap().2.len(), 16);
        assert!(pump.frame_sink.lock().unwrap().is_some());
    }

    #[test]
    fn drains_separate_adaptive_youtube_audio_and_video_source_buffers() {
        let mut mse = MediaSourceHost::default();
        mse.open();
        let sb_video = mse.add_source_buffer("video/webm; codecs=vp9").unwrap();
        let sb_audio = mse.add_source_buffer("audio/webm; codecs=opus").unwrap();

        // Both adaptive DASH streams on YouTube use track_number = 1 inside their own container.
        let track1_cluster = [
            0x1F, 0x43, 0xB6, 0x75, 0xFF,
            0xE7, 0x82, 0x00, 0x64,
            0xA3, 0x85, 0x81, 0x00, 0x00, 0x80, 0xBB,
        ];
        mse.append_to(sb_video, &track1_cluster).unwrap();
        mse.append_to(sb_audio, &track1_cluster).unwrap();

        let sb_mp4 = mse.add_source_buffer("video/mp4; codecs=av01").unwrap();
        let mut ftyp = Vec::new();
        ftyp.extend_from_slice(&12u32.to_be_bytes());
        ftyp.extend_from_slice(b"ftyp");
        ftyp.extend_from_slice(b"isom");
        mse.append_to(sb_mp4, &ftyp).unwrap();

        let queue = Arc::new(Mutex::new(VecDeque::new()));
        let mut pump = MediaPump::new(1, 2, Arc::clone(&queue));
        let sa = pump.pump_media_source(&mut mse, sb_audio, None, Some(&mut DummyAudio));
        assert_eq!(sa.audio_samples_queued, 4);

        let sv = pump.pump_media_source(&mut mse, sb_video, Some(&mut DummyVideo), None);
        assert_eq!(sv.video_frames_rgba, 1);

        let s_mp4 = pump.pump_media_source(&mut mse, sb_mp4, Some(&mut DummyVideo), None);
        assert_eq!(s_mp4.bmff_boxes_seen, 1);
    }

    #[test]
    fn drains_fmp4_init_and_fragment_into_rgba_without_audio_clock() {
        fn mk_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let len = (8 + payload.len()) as u32;
            let mut out = Vec::with_capacity(len as usize);
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(kind);
            out.extend_from_slice(payload);
            out
        }

        let mut tkhd = vec![0u8; 24];
        tkhd[12..16].copy_from_slice(&1u32.to_be_bytes());
        let mut mdhd = vec![0u8; 20];
        mdhd[12..16].copy_from_slice(&1000u32.to_be_bytes());
        let mut hdlr = vec![0u8; 16];
        hdlr[8..12].copy_from_slice(b"vide");
        let mut stsd = vec![0u8; 8];
        stsd[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsd.extend_from_slice(&mk_box(b"vp09", &vec![0u8; 78]));
        let mut mdia = Vec::new();
        mdia.extend_from_slice(&mk_box(b"mdhd", &mdhd));
        mdia.extend_from_slice(&mk_box(b"hdlr", &hdlr));
        mdia.extend_from_slice(&mk_box(b"minf", &mk_box(b"stbl", &mk_box(b"stsd", &stsd))));
        let mut trak = Vec::new();
        trak.extend_from_slice(&mk_box(b"tkhd", &tkhd));
        trak.extend_from_slice(&mk_box(b"mdia", &mdia));
        let moov = mk_box(b"moov", &mk_box(b"trak", &trak));

        let mut tfhd = vec![0u8; 8];
        tfhd[4..8].copy_from_slice(&1u32.to_be_bytes());
        let tfdt = [0, 0, 0, 0, 0, 0, 0x03, 0xE8]; // 1000ms (> 25ms ahead of default 0 audio clock)
        let mut trun = vec![0, 0, 0x03, 0x00];
        trun.extend_from_slice(&1u32.to_be_bytes());
        trun.extend_from_slice(&33u32.to_be_bytes());
        trun.extend_from_slice(&4u32.to_be_bytes());
        let mut traf = Vec::new();
        traf.extend_from_slice(&mk_box(b"tfhd", &tfhd));
        traf.extend_from_slice(&mk_box(b"tfdt", &tfdt));
        traf.extend_from_slice(&mk_box(b"trun", &trun));
        let mut frag = Vec::new();
        frag.extend_from_slice(&mk_box(b"moof", &mk_box(b"traf", &traf)));
        frag.extend_from_slice(&mk_box(b"mdat", &[1, 2, 3, 4]));

        let mut mse = MediaSourceHost::default();
        mse.open();
        let sb = mse.add_source_buffer("video/mp4; codecs=\"vp09.00.40.08\"").unwrap();
        mse.append_to(sb, &moov).unwrap();
        mse.append_to(sb, &frag).unwrap();

        let queue = Arc::new(Mutex::new(VecDeque::new()));
        let mut pump = MediaPump::new(1, 2, queue);
        let stats = pump.pump_media_source(&mut mse, sb, Some(&mut DummyVideo), None);
        assert_eq!(stats.blocks_seen, 1);
        assert_eq!(stats.video_frames_rgba, 1);
        assert!(pump.frame_sink.lock().unwrap().is_some());
    }
}
