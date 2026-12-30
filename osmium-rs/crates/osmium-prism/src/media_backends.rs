//! Open-source media decoder backend traits (AV1, VP9, H.264, Opus, AAC)
//! and W3C ClearKey Encrypted Media Extensions (EME) session handling.
//!
//! Osmium intentionally ships **no proprietary DRM** (no Widevine, no PlayReady,
//! no commercial CDM binaries). Standard YouTube videos, Shorts, livestreams, and
//! open-web media play unencrypted; if a site requests a proprietary key system,
//! Osmium returns a clean `EmeError::ProtectedContentUnsupported` notice.

use crate::Codec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Nv12,
    I420,
    P010,
    Bgra8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorSpace {
    Bt709,
    Bt2020Pq,
    Bt2020Hlg,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedVideoFrame {
    pub width: u32,
    pub height: u32,
    pub pts_us: i64,
    pub format: PixelFormat,
    pub color_space: ColorSpace,
    pub hardware_surface: bool,
    pub planes: Vec<Vec<u8>>,
    pub strides: Vec<usize>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DecodedAudioFrame {
    pub pts_us: i64,
    pub sample_rate: u32,
    pub channels: u16,
    pub interleaved_f32: Vec<f32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecoderError {
    UnsupportedCodec(Codec),
    BitstreamInvalid(String),
    NeedMoreData,
    HardwareUnavailable(String),
}

/// Pluggable video decoder interface for AV1 (`dav1d`), VP9 (`libvpx`), or H.264 (`openh264`).
pub trait VideoDecoderBackend {
    fn backend_name(&self) -> &'static str;
    fn codec(&self) -> Codec;
    fn hardware_accelerated(&self) -> bool;
    fn decode_packet(&mut self, packet: &[u8], pts_us: i64) -> Result<Option<DecodedVideoFrame>, DecoderError>;
    fn flush(&mut self) -> Result<Vec<DecodedVideoFrame>, DecoderError>;
}

/// Pluggable audio decoder interface for AAC, MP3, Vorbis, FLAC (`symphonia`), or Opus (`libopus`).
pub trait AudioDecoderBackend {
    fn backend_name(&self) -> &'static str;
    fn codec(&self) -> Codec;
    fn decode_packet(&mut self, packet: &[u8], pts_us: i64) -> Result<Option<DecodedAudioFrame>, DecoderError>;
    fn flush(&mut self);
}

/// Open-web key systems supported natively by Osmium.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrmKeySystem {
    /// Open W3C ClearKey (unencumbered AES-128 CTR streams & conformance tests).
    ClearKey,
}

impl DrmKeySystem {
    pub fn parse(id: &str) -> Result<Self, EmeError> {
        let normalized = id.trim().to_ascii_lowercase();
        if normalized == "org.w3.clearkey" {
            Ok(Self::ClearKey)
        } else if normalized.contains("widevine")
            || normalized.contains("playready")
            || normalized.contains("fairplay")
        {
            Err(EmeError::ProtectedContentUnsupported(normalized))
        } else {
            Err(EmeError::UnsupportedKeySystem(normalized))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmeError {
    UnsupportedKeySystem(String),
    /// Returned politely when a streaming service requires proprietary commercial DRM.
    ProtectedContentUnsupported(String),
    LicenseRejected(String),
}

impl EmeError {
    pub fn user_message(&self) -> String {
        match self {
            Self::ProtectedContentUnsupported(_) => {
                "Protected playback (DRM) isn't enabled in this open-source browser.".into()
            }
            Self::UnsupportedKeySystem(id) => format!("Unsupported media key system: {}", id),
            Self::LicenseRejected(reason) => format!("Media license rejected: {}", reason),
        }
    }
}

/// Open W3C ClearKey Encrypted Media Extensions session state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearKeySession {
    pub key_system: DrmKeySystem,
    pub license_loaded: bool,
    pub key_ids: Vec<Vec<u8>>,
}

impl ClearKeySession {
    pub fn new(key_system_id: &str) -> Result<Self, EmeError> {
        let key_system = DrmKeySystem::parse(key_system_id)?;
        Ok(Self { key_system, license_loaded: false, key_ids: Vec::new() })
    }

    pub fn generate_request(&mut self, init_data: &[u8]) -> Result<Vec<u8>, EmeError> {
        if init_data.is_empty() {
            return Err(EmeError::LicenseRejected("empty initData".into()));
        }
        self.key_ids.push(init_data.to_vec());
        Ok(init_data.to_vec())
    }

    pub fn update(&mut self, license_response: &[u8]) -> Result<(), EmeError> {
        if license_response.is_empty() {
            return Err(EmeError::LicenseRejected("empty license response".into()));
        }
        self.license_loaded = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proprietary_drm_returns_friendly_open_source_notice() {
        let err = ClearKeySession::new("com.widevine.alpha").unwrap_err();
        assert!(matches!(err, EmeError::ProtectedContentUnsupported(_)));
        assert!(err.user_message().contains("open-source browser"));
    }

    #[test]
    fn clearkey_session_generates_request_and_loads_license() {
        let mut session = ClearKeySession::new("org.w3.clearkey").unwrap();
        let req = session.generate_request(b"kid-123").unwrap();
        assert_eq!(req, b"kid-123");
        session.update(b"license-ok").unwrap();
        assert!(session.license_loaded);
    }
}
