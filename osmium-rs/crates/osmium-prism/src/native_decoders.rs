//! Optional feature-gated open-source media decoder backends for Osmium Surf.
//!
//! Zero proprietary codecs or commercial DRM blobs are included:
//! - `--features openh264-video`  → Cisco OpenH264 software H.264 decoder (`I420`)
//! - `--features dav1d-av1`       → VideoLAN dav1d AV1 decoder (`I420`)
//! - `--features vp9-video`       → Pure-Rust `rusty_vp9` VP9 decoder (`I420`, zero C/FFI)
//! - `--features symphonia-audio` → Pure-Rust Symphonia audio decoder (AAC/MP3/Vorbis/FLAC)
//! - `--features opus-audio`      → `audiopus` 48kHz stereo Opus decoder (`f32` PCM)

#[cfg(any(feature = "openh264-video", feature = "dav1d-av1", feature = "vp9-video"))]
use crate::media_backends::{ColorSpace, DecodedVideoFrame, PixelFormat, VideoDecoderBackend};
#[cfg(any(feature = "symphonia-audio", feature = "opus-audio"))]
use crate::media_backends::{AudioDecoderBackend, DecodedAudioFrame};
#[cfg(any(
    feature = "openh264-video",
    feature = "dav1d-av1",
    feature = "vp9-video",
    feature = "symphonia-audio",
    feature = "opus-audio"
))]
use crate::{media_backends::DecoderError, Codec};

/// Lists open-source decoder backends compiled into this binary.
pub fn compiled_decoder_backends() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut backends = Vec::new();
    #[cfg(feature = "openh264-video")]
    backends.push("openh264");
    #[cfg(feature = "dav1d-av1")]
    backends.push("dav1d");
    #[cfg(feature = "vp9-video")]
    backends.push("rusty_vp9");
    #[cfg(feature = "symphonia-audio")]
    backends.push("symphonia");
    #[cfg(feature = "opus-audio")]
    backends.push("audiopus");
    backends
}

/// Software H.264 Annex-B decoder powered by Cisco OpenH264 (`--features openh264-video`).
#[cfg(feature = "openh264-video")]
pub struct OpenH264Decoder {
    inner: openh264::decoder::Decoder,
}

#[cfg(feature = "openh264-video")]
impl OpenH264Decoder {
    pub fn new() -> Result<Self, DecoderError> {
        let inner = openh264::decoder::Decoder::new()
            .map_err(|e| DecoderError::BitstreamInvalid(format!("openh264 init: {}", e)))?;
        Ok(Self { inner })
    }
}

#[cfg(feature = "openh264-video")]
impl VideoDecoderBackend for OpenH264Decoder {
    fn backend_name(&self) -> &'static str {
        "openh264"
    }

    fn codec(&self) -> Codec {
        Codec::H264
    }

    fn hardware_accelerated(&self) -> bool {
        false
    }

    fn decode_packet(&mut self, packet: &[u8], pts_us: i64) -> Result<Option<DecodedVideoFrame>, DecoderError> {
        use openh264::formats::YUVSource;
        let maybe_yuv = self
            .inner
            .decode(packet)
            .map_err(|e| DecoderError::BitstreamInvalid(e.to_string()))?;
        let Some(yuv) = maybe_yuv else {
            return Ok(None);
        };
        let (width, height) = yuv.dimensions();
        let (sy, su, sv) = yuv.strides();
        Ok(Some(DecodedVideoFrame {
            width: width as u32,
            height: height as u32,
            pts_us,
            format: PixelFormat::I420,
            color_space: ColorSpace::Bt709,
            hardware_surface: false,
            planes: vec![yuv.y().to_vec(), yuv.u().to_vec(), yuv.v().to_vec()],
            strides: vec![sy, su, sv],
        }))
    }

    fn flush(&mut self) -> Result<Vec<DecodedVideoFrame>, DecoderError> {
        Ok(Vec::new())
    }
}

/// Software AV1 OBU decoder powered by VideoLAN dav1d (`--features dav1d-av1`).
#[cfg(feature = "dav1d-av1")]
pub struct Dav1dDecoder {
    inner: dav1d::Decoder,
}

#[cfg(feature = "dav1d-av1")]
impl Dav1dDecoder {
    pub fn new() -> Result<Self, DecoderError> {
        let settings = dav1d::Settings::new();
        let inner = dav1d::Decoder::with_settings(&settings)
            .map_err(|e| DecoderError::BitstreamInvalid(format!("dav1d init: {:?}", e)))?;
        Ok(Self { inner })
    }

    fn picture_to_frame(pic: dav1d::Picture, fallback_pts_us: i64) -> DecodedVideoFrame {
        use dav1d::PlanarImageComponent;
        let y = pic.plane(PlanarImageComponent::Y).as_ref().to_vec();
        let u = pic.plane(PlanarImageComponent::U).as_ref().to_vec();
        let v = pic.plane(PlanarImageComponent::V).as_ref().to_vec();
        let sy = pic.stride(PlanarImageComponent::Y) as usize;
        let su = pic.stride(PlanarImageComponent::U) as usize;
        let sv = pic.stride(PlanarImageComponent::V) as usize;
        DecodedVideoFrame {
            width: pic.width(),
            height: pic.height(),
            pts_us: pic.timestamp().unwrap_or(fallback_pts_us),
            format: PixelFormat::I420,
            color_space: ColorSpace::Bt709,
            hardware_surface: false,
            planes: vec![y, u, v],
            strides: vec![sy, su, sv],
        }
    }
}

#[cfg(feature = "dav1d-av1")]
impl VideoDecoderBackend for Dav1dDecoder {
    fn backend_name(&self) -> &'static str {
        "dav1d"
    }

    fn codec(&self) -> Codec {
        Codec::Av1
    }

    fn hardware_accelerated(&self) -> bool {
        false
    }

    fn decode_packet(&mut self, packet: &[u8], pts_us: i64) -> Result<Option<DecodedVideoFrame>, DecoderError> {
        match self.inner.send_data(packet.to_vec(), None, Some(pts_us), None) {
            Ok(()) | Err(dav1d::Error::Again) => {}
            Err(e) => return Err(DecoderError::BitstreamInvalid(format!("dav1d send: {:?}", e))),
        }
        match self.inner.get_picture() {
            Ok(pic) => Ok(Some(Self::picture_to_frame(pic, pts_us))),
            Err(dav1d::Error::Again) => Ok(None),
            Err(e) => Err(DecoderError::BitstreamInvalid(format!("dav1d picture: {:?}", e))),
        }
    }

    fn flush(&mut self) -> Result<Vec<DecodedVideoFrame>, DecoderError> {
        self.inner.flush();
        let mut frames = Vec::new();
        while let Ok(pic) = self.inner.get_picture() {
            frames.push(Self::picture_to_frame(pic, 0));
        }
        Ok(frames)
    }
}

/// Pure-Rust audio decoder powered by Symphonia (`--features symphonia-audio`).
#[cfg(feature = "symphonia-audio")]
pub struct SymphoniaAudioDecoder {
    inner: Box<dyn symphonia::core::codecs::Decoder>,
    sample_buf: Option<symphonia::core::audio::SampleBuffer<f32>>,
    codec: Codec,
}

#[cfg(feature = "symphonia-audio")]
impl SymphoniaAudioDecoder {
    pub fn new(
        params: &symphonia::core::codecs::CodecParameters,
        codec: Codec,
    ) -> Result<Self, DecoderError> {
        let inner = symphonia::default::get_codecs()
            .make(params, &symphonia::core::codecs::DecoderOptions::default())
            .map_err(|_| DecoderError::UnsupportedCodec(codec))?;
        Ok(Self { inner, sample_buf: None, codec })
    }

    /// Construct an AAC-LC decoder directly from fMP4 `AudioSampleEntry` + `esds` `AudioSpecificConfig`.
    pub fn from_aac_config(
        sample_rate: u32,
        channels: u16,
        extra_data: &[u8],
    ) -> Result<Self, DecoderError> {
        use symphonia::core::audio::Channels;
        use symphonia::core::codecs::{CodecParameters, CODEC_TYPE_AAC};
        let mut params = CodecParameters::new();
        params.for_codec(CODEC_TYPE_AAC).with_sample_rate(sample_rate.max(8_000));
        let ch_mask = if channels <= 1 {
            Channels::FRONT_LEFT
        } else {
            Channels::FRONT_LEFT | Channels::FRONT_RIGHT
        };
        params.with_channels(ch_mask);
        if !extra_data.is_empty() {
            params.with_extra_data(extra_data.to_vec().into_boxed_slice());
        }
        Self::new(&params, Codec::Aac)
    }
}

#[cfg(feature = "symphonia-audio")]
impl AudioDecoderBackend for SymphoniaAudioDecoder {
    fn backend_name(&self) -> &'static str {
        "symphonia"
    }

    fn codec(&self) -> Codec {
        self.codec
    }

    fn decode_packet(&mut self, packet: &[u8], pts_us: i64) -> Result<Option<DecodedAudioFrame>, DecoderError> {
        let pkt = symphonia::core::formats::Packet::new_from_slice(0, pts_us as u64, 0, packet);
        let decoded = self
            .inner
            .decode(&pkt)
            .map_err(|e| DecoderError::BitstreamInvalid(e.to_string()))?;
        let spec = *decoded.spec();
        let duration = decoded.capacity() as u64;
        let buf = self.sample_buf.get_or_insert_with(|| {
            symphonia::core::audio::SampleBuffer::<f32>::new(duration, spec)
        });
        buf.copy_interleaved_ref(decoded);
        Ok(Some(DecodedAudioFrame {
            pts_us,
            sample_rate: spec.rate,
            channels: spec.channels.count() as u16,
            interleaved_f32: buf.samples().to_vec(),
        }))
    }

    fn flush(&mut self) {
        self.inner.reset();
        self.sample_buf = None;
    }
}

/// Pure-Rust VP9 decoder powered by `rusty_vp9` (`--features vp9-video`, zero C/FFI).
#[cfg(feature = "vp9-video")]
pub struct RustyVp9Decoder {
    inner: rusty_vp9::Vp9Decoder,
}

#[cfg(feature = "vp9-video")]
impl RustyVp9Decoder {
    pub fn new() -> Self {
        Self { inner: rusty_vp9::Vp9Decoder::new() }
    }
}

#[cfg(feature = "vp9-video")]
impl VideoDecoderBackend for RustyVp9Decoder {
    fn backend_name(&self) -> &'static str {
        "rusty_vp9"
    }

    fn codec(&self) -> Codec {
        Codec::Vp9
    }

    fn hardware_accelerated(&self) -> bool {
        false
    }

    fn decode_packet(&mut self, packet: &[u8], pts_us: i64) -> Result<Option<DecodedVideoFrame>, DecoderError> {
        self.inner
            .push(packet, Some(pts_us))
            .map_err(|e| DecoderError::BitstreamInvalid(format!("vp9 push: {:?}", e)))?;
        match self.inner.next_frame() {
            Ok(frame) => Ok(Some(DecodedVideoFrame {
                width: frame.width as u32,
                height: frame.height as u32,
                pts_us,
                format: PixelFormat::I420,
                color_space: ColorSpace::Bt709,
                hardware_surface: false,
                planes: frame.planes.iter().map(|p| p.clone()).collect(),
                strides: frame.strides.to_vec(),
            })),
            Err(rusty_vp9::Error::Again) | Err(rusty_vp9::Error::Eof) => Ok(None),
            Err(e) => Err(DecoderError::BitstreamInvalid(format!("vp9 frame: {:?}", e))),
        }
    }

    fn flush(&mut self) -> Result<Vec<DecodedVideoFrame>, DecoderError> {
        let mut out = Vec::new();
        while let Ok(frame) = self.inner.next_frame() {
            out.push(DecodedVideoFrame {
                width: frame.width as u32,
                height: frame.height as u32,
                pts_us: 0,
                format: PixelFormat::I420,
                color_space: ColorSpace::Bt709,
                hardware_surface: false,
                planes: frame.planes.iter().map(|p| p.clone()).collect(),
                strides: frame.strides.to_vec(),
            });
        }
        Ok(out)
    }
}

/// Opus 48kHz stereo audio decoder powered by `audiopus` (`--features opus-audio`).
#[cfg(feature = "opus-audio")]
pub struct AudiopusDecoder {
    inner: audiopus::coder::Decoder,
    channels: audiopus::Channels,
}

#[cfg(feature = "opus-audio")]
impl AudiopusDecoder {
    pub fn new(channels: audiopus::Channels) -> Result<Self, DecoderError> {
        let inner = audiopus::coder::Decoder::new(audiopus::SampleRate::Hz48000, channels)
            .map_err(|e| DecoderError::BitstreamInvalid(format!("opus init: {:?}", e)))?;
        Ok(Self { inner, channels })
    }
}

#[cfg(feature = "opus-audio")]
impl AudioDecoderBackend for AudiopusDecoder {
    fn backend_name(&self) -> &'static str {
        "audiopus"
    }

    fn codec(&self) -> Codec {
        Codec::Opus
    }

    fn decode_packet(&mut self, packet: &[u8], pts_us: i64) -> Result<Option<DecodedAudioFrame>, DecoderError> {
        let ch: usize = self.channels.into();
        let pkt = audiopus::packet::Packet::try_from(packet)
            .map_err(|e| DecoderError::BitstreamInvalid(format!("opus packet: {:?}", e)))?;
        let mut pcm = vec![0.0f32; 5760 * ch];
        let samples_per_ch = self
            .inner
            .decode_float(Some(pkt), &mut pcm[..], false)
            .map_err(|e| DecoderError::BitstreamInvalid(format!("opus decode: {:?}", e)))?;
        pcm.truncate(samples_per_ch * ch);
        Ok(Some(DecodedAudioFrame {
            pts_us,
            sample_rate: 48_000,
            channels: ch as u16,
            interleaved_f32: pcm,
        }))
    }

    fn flush(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_backends_list_is_well_formed() {
        let list = compiled_decoder_backends();
        assert!(list.len() <= 5);
    }
}
