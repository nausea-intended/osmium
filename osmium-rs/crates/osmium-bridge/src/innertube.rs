//! Lightweight open-web player stream metadata parser for browser MSE inspection.
//!
//! Zero external JSON dependencies and zero mobile client spoofing or extraction bypasses.
//! Decodes `\u0026` query separators cleanly when inspecting standard web player responses.

use crate::net::{Method, Request};

pub const INNERTUBE_PLAYER_ENDPOINT: &str = "https://www.youtube.com/youtubei/v1/player";

/// Extract a video ID from standard watch, shorts, embed, `youtu.be`, or raw ID strings.
pub fn extract_youtube_video_id(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.contains('/') && !trimmed.contains('?') && !trimmed.contains('.') {
        return Some(trimmed.to_string());
    }
    if let Some((_, after_q)) = trimmed.split_once('?') {
        for pair in after_q.split('&') {
            if let Some(id) = pair.strip_prefix("v=") {
                let clean = id.split(['#', '/']).next().unwrap_or("");
                if !clean.is_empty() {
                    return Some(clean.to_string());
                }
            }
        }
    }
    let without_query = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    for marker in ["youtu.be/", "/shorts/", "/embed/", "/live/"] {
        if let Some((_, rest)) = without_query.split_once(marker) {
            let id = rest.split('/').next().unwrap_or("");
            if !id.is_empty() {
                return Some(id.to_string());
            }
        }
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveStream {
    pub itag: u32,
    pub mime_type: String,
    pub bitrate_bps: u64,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub url: String,
    pub init_range: Option<ByteRange>,
    pub index_range: Option<ByteRange>,
    pub needs_signature_cipher: bool,
}

impl AdaptiveStream {
    pub fn is_video(&self) -> bool {
        self.mime_type.to_ascii_lowercase().starts_with("video/")
    }

    pub fn is_audio(&self) -> bool {
        self.mime_type.to_ascii_lowercase().starts_with("audio/")
    }

    pub fn codec_score(&self) -> u8 {
        let lower = self.mime_type.to_ascii_lowercase();
        if lower.contains("av01") {
            3
        } else if lower.contains("vp9") || lower.contains("vp09") || lower.contains("opus") {
            2
        } else if lower.contains("avc1") || lower.contains("mp4a") {
            1
        } else {
            0
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptionTrackInfo {
    pub lang_code: String,
    pub base_url: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlayerStreamBundle {
    pub video_id: String,
    pub title: String,
    pub author: String,
    pub length_seconds: u64,
    pub adaptive_formats: Vec<AdaptiveStream>,
    pub captions: Vec<CaptionTrackInfo>,
}

/// Build a standard desktop `WEB` `/youtubei/v1/player` HTTP POST request.
pub fn build_player_request(video_id: &str, client_version: &str) -> Request {
    let body = format!(
        r#"{{"videoId":"{}","context":{{"client":{{"clientName":"WEB","clientVersion":"{}"}}}}}}"#,
        video_id.replace('"', ""),
        client_version.replace('"', "")
    );
    Request {
        method: Method::Post,
        url: INNERTUBE_PLAYER_ENDPOINT.into(),
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("Origin".into(), "https://www.youtube.com".into()),
            ("Referer".into(), format!("https://www.youtube.com/watch?v={}", video_id)),
        ],
        body: Some(body.into_bytes()),
        timeout_ms: 15_000,
        max_bytes: 4 * 1024 * 1024,
    }
}

fn find_json_string(obj: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let idx = obj.find(&needle)?;
    let rest = obj[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(esc) = chars.next() {
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let hex: String = chars.by_ref().take(4).collect();
                        if hex.len() == 4 {
                            if let Ok(code) = u32::from_str_radix(&hex, 16) {
                                if let Some(ch) = char::from_u32(code) {
                                    out.push(ch);
                                }
                            }
                        }
                    }
                    _ => out.push(esc),
                }
            }
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
    }
    None
}

fn find_json_u64(obj: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{}\"", key);
    let idx = obj.find(&needle)?;
    let rest = obj[idx + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let trimmed = rest.strip_prefix('"').unwrap_or(rest);
    let digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn extract_object_array(json: &str, array_key: &str) -> Vec<String> {
    let needle = format!("\"{}\"", array_key);
    let Some(start_key) = json.find(&needle) else {
        return Vec::new();
    };
    let rest = &json[start_key + needle.len()..];
    let Some(arr_start) = rest.find('[') else {
        return Vec::new();
    };
    let bytes = rest[arr_start + 1..].as_bytes();
    let mut items = Vec::new();
    let mut depth = 0usize;
    let mut obj_start = None;
    let mut in_str = false;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    obj_start = Some(i);
                }
                depth += 1;
            }
            b'}' => {
                if depth > 0 {
                    depth -= 1;
                    if depth == 0 {
                        if let Some(s) = obj_start.take() {
                            items.push(rest[arr_start + 1 + s..arr_start + 1 + i + 1].to_string());
                        }
                    }
                }
            }
            b']' if depth == 0 => break,
            _ => {}
        }
    }
    items
}

fn parse_range_object(obj: &str, key: &str) -> Option<ByteRange> {
    let needle = format!("\"{}\"", key);
    let idx = obj.find(&needle)?;
    let rest = &obj[idx + needle.len()..];
    let b_start = rest.find('{')?;
    let b_end = rest[b_start..].find('}')?;
    let slice = &rest[b_start..b_start + b_end + 1];
    Some(ByteRange {
        start: find_json_u64(slice, "start")?,
        end: find_json_u64(slice, "end")?,
    })
}

/// Parse a desktop web player JSON response into adaptive formats and captions.
pub fn parse_innertube_player_json(json: &str) -> PlayerStreamBundle {
    let mut bundle = PlayerStreamBundle {
        video_id: find_json_string(json, "videoId").unwrap_or_default(),
        title: find_json_string(json, "title").unwrap_or_default(),
        author: find_json_string(json, "author").unwrap_or_default(),
        length_seconds: find_json_u64(json, "lengthSeconds").unwrap_or(0),
        adaptive_formats: Vec::new(),
        captions: Vec::new(),
    };

    for obj in extract_object_array(json, "adaptiveFormats") {
        let itag = find_json_u64(&obj, "itag").unwrap_or(0) as u32;
        let mime_type = find_json_string(&obj, "mimeType").unwrap_or_default();
        if itag == 0 || mime_type.is_empty() {
            continue;
        }
        let url = find_json_string(&obj, "url").unwrap_or_default();
        let needs_signature_cipher = obj.contains("\"signatureCipher\"") || url.is_empty();
        bundle.adaptive_formats.push(AdaptiveStream {
            itag,
            mime_type,
            bitrate_bps: find_json_u64(&obj, "bitrate").unwrap_or(0),
            width: find_json_u64(&obj, "width").unwrap_or(0) as u32,
            height: find_json_u64(&obj, "height").unwrap_or(0) as u32,
            fps: find_json_u64(&obj, "fps").unwrap_or(30) as u32,
            url,
            init_range: parse_range_object(&obj, "initRange"),
            index_range: parse_range_object(&obj, "indexRange"),
            needs_signature_cipher,
        });
    }

    for obj in extract_object_array(json, "captionTracks") {
        if let (Some(lang_code), Some(base_url)) = (
            find_json_string(&obj, "languageCode"),
            find_json_string(&obj, "baseUrl"),
        ) {
            bundle.captions.push(CaptionTrackInfo { lang_code, base_url });
        }
    }

    bundle
}

/// Choose the highest-quality direct unencrypted video + audio stream pair within constraints.
pub fn select_best_av_pair(
    bundle: &PlayerStreamBundle,
    max_height: u32,
    max_bitrate_bps: u64,
) -> (Option<&AdaptiveStream>, Option<&AdaptiveStream>) {
    let video = bundle
        .adaptive_formats
        .iter()
        .filter(|s| s.is_video() && !s.needs_signature_cipher && s.height <= max_height && s.bitrate_bps <= max_bitrate_bps)
        .max_by_key(|s| (s.height, s.fps, s.codec_score(), s.bitrate_bps));
    let audio = bundle
        .adaptive_formats
        .iter()
        .filter(|s| s.is_audio() && !s.needs_signature_cipher)
        .max_by_key(|s| (s.codec_score(), s.bitrate_bps));
    (video, audio)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_video_ids_from_all_youtube_url_shapes() {
        assert_eq!(extract_youtube_video_id("dQw4w9WgXcQ"), Some("dQw4w9WgXcQ".into()));
        assert_eq!(
            extract_youtube_video_id("https://www.youtube.com/watch?v=yt76&t=42s"),
            Some("yt76".into())
        );
        assert_eq!(extract_youtube_video_id("https://youtu.be/abc123?si=xyz"), Some("abc123".into()));
        assert_eq!(extract_youtube_video_id("https://youtube.com/shorts/short99"), Some("short99".into()));
    }

    #[test]
    fn unescapes_unicode_ampersands_and_selects_best_vp9_opus_pair() {
        let req = build_player_request("yt76", "2.20261201.00.00");
        assert_eq!(req.method, Method::Post);
        assert!(req.url.contains("/youtubei/v1/player"));

        let sample = r#"{
          "videoDetails":{"videoId":"yt76","title":"Osmium Live","author":"Osmium","lengthSeconds":"300"},
          "streamingData":{"adaptiveFormats":[
            {"itag":248,"url":"https://rr1.googlevideo.com/videoplayback?id=1\u0026itag=248","mimeType":"video/webm; codecs=\"vp9\"","bitrate":2500000,"width":1920,"height":1080,"fps":60,"initRange":{"start":"0","end":"218"},"indexRange":{"start":"219","end":"510"}},
            {"itag":137,"url":"https://rr1.googlevideo.com/v137","mimeType":"video/mp4; codecs=\"avc1.640028\"","bitrate":3500000,"width":1920,"height":1080,"fps":30},
            {"itag":251,"url":"https://rr1.googlevideo.com/a251","mimeType":"audio/webm; codecs=\"opus\"","bitrate":160000},
            {"itag":313,"signatureCipher":"s=xyz","mimeType":"video/webm; codecs=\"vp9\"","bitrate":9000000,"width":3840,"height":2160,"fps":60}
          ]},
          "captions":{"playerCaptionsTracklistRenderer":{"captionTracks":[
            {"languageCode":"en","baseUrl":"https://www.youtube.com/api/timedtext?v=yt76\u0026lang=en"}
          ]}}
        }"#;

        let bundle = parse_innertube_player_json(sample);
        assert_eq!(bundle.video_id, "yt76");
        assert_eq!(bundle.adaptive_formats[0].url, "https://rr1.googlevideo.com/videoplayback?id=1&itag=248");
        assert_eq!(bundle.captions[0].base_url, "https://www.youtube.com/api/timedtext?v=yt76&lang=en");

        let (v, a) = select_best_av_pair(&bundle, 2160, 12_000_000);
        assert_eq!(v.unwrap().itag, 248);
        assert_eq!(a.unwrap().itag, 251);
    }
}
