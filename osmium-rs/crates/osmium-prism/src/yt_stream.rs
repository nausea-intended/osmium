//! Open-web YouTube `ytInitialPlayerResponse` parser & adaptive DASH playback planner.
//!
//! Zero proprietary DRM (`Widevine`/`PlayReady`/`FairPlay`) and zero mobile extractor spoofing:
//! only standard desktop open-codec adaptive streams (`VP9`, `AV1`, `H.264`, `Opus`, `AAC`)
//! and WebVTT captions are selected. Protected DRM-only formats are skipped with a clear notice.

use crate::Codec;

/// Video metadata extracted from `ytInitialPlayerResponse.videoDetails`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct YtVideoDetails {
    pub video_id: String,
    pub title: String,
    pub author: String,
    pub length_seconds: u64,
    pub is_live: bool,
}

/// WebVTT/XML caption track descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YtCaptionTrack {
    pub language_code: String,
    pub name: String,
    pub base_url: String,
}

/// One adaptive DASH stream descriptor from `streamingData.adaptiveFormats`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YtAdaptiveFormat {
    pub itag: u32,
    pub url: String,
    pub mime_type: String,
    pub codec: Option<Codec>,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_bps: u64,
    pub content_length: Option<u64>,
    pub init_range: Option<(u64, u64)>,
    pub index_range: Option<(u64, u64)>,
    pub is_video: bool,
    pub is_audio: bool,
    pub is_drm_protected: bool,
}

/// Parsed open-web YouTube player response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct YtPlayerResponse {
    pub details: YtVideoDetails,
    pub hls_manifest_url: Option<String>,
    pub dash_manifest_url: Option<String>,
    pub formats: Vec<YtAdaptiveFormat>,
    pub captions: Vec<YtCaptionTrack>,
    pub drm_notice: Option<String>,
}

/// Best paired open-codec video + audio streams ready for `MediaPump` + `NetClient::range_get`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenPlaybackPlan {
    pub video: YtAdaptiveFormat,
    pub audio: Option<YtAdaptiveFormat>,
}

pub const DRM_DISABLED_NOTICE: &str =
    "Protected playback (DRM) isn't enabled in this open-source browser.";

fn parse_hex4(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<u16> {
    let mut val = 0u16;
    for _ in 0..4 {
        let d = chars.next()?.to_digit(16)?;
        val = (val << 4) | (d as u16);
    }
    Some(val)
}

fn json_unescape(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000C}'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('u') => {
                    if let Some(hi) = parse_hex4(&mut chars) {
                        if (0xD800..=0xDBFF).contains(&hi) {
                            if chars.next() == Some('\\') && chars.next() == Some('u') {
                                if let Some(lo) = parse_hex4(&mut chars) {
                                    if (0xDC00..=0xDFFF).contains(&lo) {
                                        let cp = 0x1_0000
                                            + (((hi as u32 - 0xD800) << 10) | (lo as u32 - 0xDC00));
                                        if let Some(decoded) = char::from_u32(cp) {
                                            out.push(decoded);
                                        }
                                    }
                                }
                            }
                        } else if let Some(decoded) = char::from_u32(hi as u32) {
                            out.push(decoded);
                        }
                    }
                }
                Some(other) => out.push(other),
                None => break,
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Zero-allocation lookup returning the trimmed slice right after `"key":`.
/// Verifies the match is a real object key (not an escaped quote inside a string value).
fn find_json_value_start<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let bytes = obj.as_bytes();
    let key_bytes = key.as_bytes();
    let mut pos = 0usize;
    while pos + key_bytes.len() + 2 <= bytes.len() {
        let rel = obj[pos..].find('"')?;
        let q = pos + rel;
        // Skip escaped quotes
        if q > 0 && bytes[q - 1] == b'\\' {
            pos = q + 1;
            continue;
        }
        let key_start = q + 1;
        let key_end = key_start + key_bytes.len();
        if key_end < bytes.len()
            && &bytes[key_start..key_end] == key_bytes
            && bytes[key_end] == b'"'
        {
            let rest = obj[key_end + 1..].trim_start();
            if let Some(after_colon) = rest.strip_prefix(':') {
                return Some(after_colon.trim_start());
            }
        }
        pos = q + 1;
    }
    None
}

fn find_json_string(obj: &str, key: &str) -> Option<String> {
    let rest = find_json_value_start(obj, key)?.strip_prefix('"')?;
    let mut end = None;
    let mut escaped = false;
    for (i, ch) in rest.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            end = Some(i);
            break;
        }
    }
    Some(json_unescape(&rest[..end?]))
}

fn find_json_u64(obj: &str, key: &str) -> Option<u64> {
    let rest = find_json_value_start(obj, key)?;
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    let len = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
    rest[..len].parse::<u64>().ok()
}

fn find_json_bool(obj: &str, key: &str) -> Option<bool> {
    let rest = find_json_value_start(obj, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn extract_balanced<'a>(src: &'a str, open_idx: usize, open_ch: char, close_ch: char) -> Option<&'a str> {
    let slice = src.get(open_idx..)?;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    for (i, ch) in slice.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
        } else if ch == open_ch {
            depth += 1;
        } else if ch == close_ch {
            depth -= 1;
            if depth == 0 {
                return Some(&slice[..i + ch.len_utf8()]);
            }
        }
    }
    None
}

fn find_json_object<'a>(src: &'a str, key: &str) -> Option<&'a str> {
    let after = find_json_value_start(src, key)?;
    if !after.starts_with('{') {
        return None;
    }
    let abs_open = src.len() - after.len();
    extract_balanced(src, abs_open, '{', '}')
}

fn find_json_array_objects<'a>(src: &'a str, key: &str) -> Vec<&'a str> {
    let Some(after) = find_json_value_start(src, key) else { return Vec::new() };
    if !after.starts_with('[') {
        return Vec::new();
    }
    let abs_open = src.len() - after.len();
    let Some(arr) = extract_balanced(src, abs_open, '[', ']') else { return Vec::new() };
    let mut objs = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    let mut in_str = false;
    let mut escaped = false;
    for (i, ch) in arr.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => {
                if depth == 1 {
                    start = Some(i);
                }
                depth += 1;
            }
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 1 {
                    if let Some(s) = start.take() {
                        objs.push(&arr[s..=i]);
                    }
                }
            }
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    objs
}

fn parse_range(obj: &str, key: &str) -> Option<(u64, u64)> {
    let sub = find_json_object(obj, key)?;
    let start = find_json_u64(sub, "start")?;
    let end = find_json_u64(sub, "end")?;
    Some((start, end))
}

fn detect_codec_from_mime(mime: &str) -> Option<Codec> {
    let lower = mime.to_ascii_lowercase();
    if lower.contains("vp9") || lower.contains("vp09") {
        Some(Codec::Vp9)
    } else if lower.contains("av01") {
        Some(Codec::Av1)
    } else if lower.contains("avc1") || lower.contains("avc3") {
        Some(Codec::H264)
    } else if lower.contains("opus") {
        Some(Codec::Opus)
    } else if lower.contains("mp4a") {
        Some(Codec::Aac)
    } else {
        None
    }
}

/// Extract a JSON `ytInitialPlayerResponse` payload directly from desktop YouTube watch HTML.
pub fn extract_player_response_json(html: &str) -> Option<&str> {
    let marker = html.find("ytInitialPlayerResponse")?;
    let after = &html[marker..];
    let eq = after.find('=')?;
    let brace_rel = after[eq + 1..].find('{')?;
    let abs_open = marker + eq + 1 + brace_rel;
    extract_balanced(html, abs_open, '{', '}')
}

/// Parse a desktop `ytInitialPlayerResponse` JSON object into structured open-codec streams.
pub fn parse_player_response(json: &str) -> YtPlayerResponse {
    let mut out = YtPlayerResponse::default();
    if let Some(vd) = find_json_object(json, "videoDetails") {
        out.details = YtVideoDetails {
            video_id: find_json_string(vd, "videoId").unwrap_or_default(),
            title: find_json_string(vd, "title").unwrap_or_default(),
            author: find_json_string(vd, "author").unwrap_or_default(),
            length_seconds: find_json_u64(vd, "lengthSeconds").unwrap_or(0),
            is_live: find_json_bool(vd, "isLive").unwrap_or(false),
        };
    }
    if let Some(sd) = find_json_object(json, "streamingData") {
        out.hls_manifest_url = find_json_string(sd, "hlsManifestUrl");
        out.dash_manifest_url = find_json_string(sd, "dashManifestUrl");

        let mut saw_drm = false;
        let mut raw_formats = find_json_array_objects(sd, "adaptiveFormats");
        raw_formats.extend(find_json_array_objects(sd, "formats"));

        for fmt_obj in raw_formats {
            let mime = find_json_string(fmt_obj, "mimeType").unwrap_or_default();
            let drm_flag = fmt_obj.contains("\"drmFamilies\"")
                || fmt_obj.contains("widevine")
                || fmt_obj.contains("playready")
                || fmt_obj.contains("fairplay");
            if drm_flag {
                saw_drm = true;
            }
            let Some(url) = find_json_string(fmt_obj, "url") else { continue };
            let lower = mime.to_ascii_lowercase();
            let is_video = lower.starts_with("video/");
            let is_audio = lower.starts_with("audio/");
            out.formats.push(YtAdaptiveFormat {
                itag: find_json_u64(fmt_obj, "itag").unwrap_or(0) as u32,
                url,
                codec: detect_codec_from_mime(&mime),
                mime_type: mime,
                width: find_json_u64(fmt_obj, "width").unwrap_or(0) as u32,
                height: find_json_u64(fmt_obj, "height").unwrap_or(0) as u32,
                fps: find_json_u64(fmt_obj, "fps").unwrap_or(0) as u32,
                bitrate_bps: find_json_u64(fmt_obj, "bitrate").unwrap_or(0),
                content_length: find_json_u64(fmt_obj, "contentLength"),
                init_range: parse_range(fmt_obj, "initRange"),
                index_range: parse_range(fmt_obj, "indexRange"),
                is_video,
                is_audio,
                is_drm_protected: drm_flag,
            });
        }
        if saw_drm && out.formats.iter().all(|f| f.is_drm_protected) {
            out.drm_notice = Some(DRM_DISABLED_NOTICE.to_string());
        }
    }

    for ct in find_json_array_objects(json, "captionTracks") {
        let Some(base_url) = find_json_string(ct, "baseUrl") else { continue };
        let language_code = find_json_string(ct, "languageCode").unwrap_or_else(|| "und".into());
        let name = find_json_object(ct, "name")
            .and_then(|n| find_json_string(n, "simpleText"))
            .unwrap_or_else(|| language_code.clone());
        out.captions.push(YtCaptionTrack { language_code, name, base_url });
    }
    out
}

impl OpenPlaybackPlan {
    /// Pair the highest quality non-DRM open-codec video + audio stream within bandwidth limits.
    pub fn select(resp: &YtPlayerResponse, estimated_bps: u64, max_height: u32) -> Option<Self> {
        let budget = (estimated_bps as f64 * 0.85) as u64;
        let open_videos: Vec<&YtAdaptiveFormat> = resp
            .formats
            .iter()
            .filter(|f| !f.is_drm_protected && f.is_video && f.codec.is_some())
            .collect();
        let video = open_videos
            .iter()
            .copied()
            .filter(|f| f.height <= max_height && f.bitrate_bps <= budget)
            .max_by_key(|f| (f.height, f.fps, f.bitrate_bps))
            .or_else(|| open_videos.iter().copied().min_by_key(|f| f.bitrate_bps))?
            .clone();

        let prefer_webm = video.mime_type.to_ascii_lowercase().contains("webm");
        let audio = resp
            .formats
            .iter()
            .filter(|f| !f.is_drm_protected && f.is_audio && f.codec.is_some())
            .max_by_key(|f| {
                let container_match = f.mime_type.to_ascii_lowercase().contains("webm") == prefer_webm;
                (container_match as u8, f.bitrate_bps)
            })
            .cloned();

        Some(Self { video, audio })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_open_codec_plan_and_skips_drm_streams() {
        let html = r#"<script>var ytInitialPlayerResponse = {
            "videoDetails":{"videoId":"os76","title":"Osmium Live","author":"Osmium","lengthSeconds":"180","isLive":false},
            "streamingData":{
                "adaptiveFormats":[
                    {"itag":999,"url":"https://rr1.googlevideo.com/drm","mimeType":"video/mp4; codecs=\"avc1.640028\"","height":1080,"fps":60,"bitrate":5000000,"drmFamilies":["WIDEVINE"]},
                    {"itag":248,"url":"https://rr1.googlevideo.com/vp9","mimeType":"video/webm; codecs=\"vp09.00.40.08\"","width":1920,"height":1080,"fps":30,"bitrate":2500000,"contentLength":"900000","initRange":{"start":"0","end":"219"},"indexRange":{"start":"220","end":"510"}},
                    {"itag":251,"url":"https://rr1.googlevideo.com/opus","mimeType":"audio/webm; codecs=\"opus\"","bitrate":160000},
                    {"itag":140,"url":"https://rr1.googlevideo.com/aac","mimeType":"audio/mp4; codecs=\"mp4a.40.2\"","bitrate":128000}
                ]
            },
            "captions":{"playerCaptionsTracklistRenderer":{"captionTracks":[{"baseUrl":"https://www.youtube.com/api/timedtext?v=os76&lang=en","languageCode":"en","name":{"simpleText":"English"}}]}}
        };</script>"#;

        let json = extract_player_response_json(html).unwrap();
        let parsed = parse_player_response(json);
        assert_eq!(parsed.details.video_id, "os76");
        assert_eq!(parsed.details.title, "Osmium Live");
        assert_eq!(parsed.captions.len(), 1);
        assert_eq!(parsed.captions[0].language_code, "en");

        let plan = OpenPlaybackPlan::select(&parsed, 10_000_000, 1080).unwrap();
        assert_eq!(plan.video.itag, 248);
        assert_eq!(plan.video.codec, Some(Codec::Vp9));
        assert_eq!(plan.video.init_range, Some((0, 219)));
        assert_eq!(plan.video.index_range, Some((220, 510)));
        assert_eq!(plan.audio.unwrap().itag, 251);
    }

    #[test]
    fn v24_decodes_surrogate_pairs_and_rejects_unterminated_strings() {
        let json = r#"{"title":"Osmium \uD83D\uDE80 \"title\": fake","bad":"unterminated"#;
        assert_eq!(
            find_json_string(json, "title").as_deref(),
            Some("Osmium 🚀 \"title\": fake")
        );
        assert_eq!(find_json_string(json, "bad"), None);
    }
}
