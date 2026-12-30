//! Dependency-free WebM / Matroska EBML demuxer for YouTube VP9, AV1, and Opus streams.
//!
//! Walks full real `EBML` -> `Segment` (including unknown-size live segments) -> `Info`
//! (`TimecodeScale`) -> `Tracks` (`V_VP9`, `V_AV1`, `A_OPUS`) -> `Cluster` (`0x1F43B675`) ->
//! `Timecode` (`0xE7`) + `SimpleBlock` (`0xA3`) + `BlockGroup` (`0xA0`/`0xA1`).

/// Known open-web codecs carried inside YouTube WebM containers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WebmCodec {
    Vp9,
    Vp8,
    Av1,
    Opus,
    Vorbis,
    Unknown,
}

impl WebmCodec {
    pub fn from_codec_id(id: &str) -> Self {
        match id.trim() {
            "V_VP9" => Self::Vp9,
            "V_VP8" => Self::Vp8,
            "V_AV1" => Self::Av1,
            "A_OPUS" => Self::Opus,
            "A_VORBIS" => Self::Vorbis,
            _ => Self::Unknown,
        }
    }

    pub fn is_video(self) -> bool {
        matches!(self, Self::Vp9 | Self::Vp8 | Self::Av1)
    }

    pub fn is_audio(self) -> bool {
        matches!(self, Self::Opus | Self::Vorbis)
    }
}

/// Decoded WebM track entry discovered from a `Tracks` (0x1654AE6B) section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebmTrack {
    pub track_number: u64,
    pub codec: WebmCodec,
    pub codec_id: String,
}

/// Demuxed elementary frame extracted from a Matroska `SimpleBlock` (0xA3) or `Block` (0xA1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebmBlock {
    pub track_number: u64,
    pub timestamp_ms: i64,
    pub keyframe: bool,
    pub payload: Vec<u8>,
}

/// Structured result produced by parsing a full or partial WebM initialization + cluster byte slice.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebmStreamData {
    pub timecode_scale_ns: u64,
    pub tracks: Vec<WebmTrack>,
    pub blocks: Vec<WebmBlock>,
}

impl WebmStreamData {
    /// Return demuxed blocks belonging to recognized video tracks (`VP9`, `VP8`, `AV1`).
    pub fn video_blocks(&self) -> Vec<&WebmBlock> {
        self.blocks
            .iter()
            .filter(|b| {
                self.tracks
                    .iter()
                    .any(|t| t.track_number == b.track_number && t.codec.is_video())
            })
            .collect()
    }

    /// Return demuxed blocks belonging to recognized audio tracks (`Opus`, `Vorbis`).
    pub fn audio_blocks(&self) -> Vec<&WebmBlock> {
        self.blocks
            .iter()
            .filter(|b| {
                self.tracks
                    .iter()
                    .any(|t| t.track_number == b.track_number && t.codec.is_audio())
            })
            .collect()
    }
}

/// Decode an EBML element ID VINT (keeps the leading length marker bit per Matroska spec).
pub fn read_vint_id(bytes: &[u8]) -> Option<(u32, usize)> {
    let first = *bytes.first()?;
    if first == 0 {
        return None;
    }
    let len = first.leading_zeros() as usize + 1;
    if len > 4 || bytes.len() < len {
        return None;
    }
    let mut val = 0u32;
    for &b in &bytes[..len] {
        val = (val << 8) | (b as u32);
    }
    Some((val, len))
}

/// Decode an EBML data size VINT (strips the leading length marker bit).
pub fn read_vint_size(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    if first == 0 {
        return None;
    }
    let len = first.leading_zeros() as usize + 1;
    if len > 8 || bytes.len() < len {
        return None;
    }
    let mask = if len == 8 { 0 } else { (1u8 << (8 - len)) - 1 };
    let mut val = (first & mask) as u64;
    for &b in &bytes[1..len] {
        val = (val << 8) | (b as u64);
    }
    let all_ones = if len == 8 { (1u64 << 56) - 1 } else { (1u64 << (7 * len)) - 1 };
    if val == all_ones {
        return Some((u64::MAX, len));
    }
    Some((val, len))
}

fn read_uint_be(bytes: &[u8]) -> u64 {
    let mut val = 0u64;
    for &b in bytes.iter().take(8) {
        val = (val << 8) | (b as u64);
    }
    val
}

/// Scan an EBML `Tracks` payload for `TrackEntry` (0xAE) items (`TrackNumber` + `CodecID`).
pub fn parse_webm_tracks(data: &[u8]) -> Vec<WebmTrack> {
    const ID_TRACK_ENTRY: u32 = 0xAE;
    const ID_TRACK_NUMBER: u32 = 0xD7;
    const ID_CODEC_ID: u32 = 0x86;

    let mut tracks = Vec::new();
    let mut offset = 0usize;
    while offset < data.len() {
        let Some((id, id_len)) = read_vint_id(&data[offset..]) else {
            break;
        };
        let Some((size, sz_len)) = read_vint_size(&data[offset + id_len..]) else {
            break;
        };
        let body_start = offset + id_len + sz_len;
        if size == u64::MAX {
            offset = body_start;
            continue;
        }
        let body_end = body_start.saturating_add(size as usize).min(data.len());
        if id == ID_TRACK_ENTRY {
            let entry = &data[body_start..body_end];
            let mut inner = 0usize;
            let mut track_number = 0u64;
            let mut codec_id = String::new();
            while inner < entry.len() {
                let Some((cid, cid_len)) = read_vint_id(&entry[inner..]) else {
                    break;
                };
                let Some((csz, csz_len)) = read_vint_size(&entry[inner + cid_len..]) else {
                    break;
                };
                let cstart = inner + cid_len + csz_len;
                let cend = cstart.saturating_add(csz as usize).min(entry.len());
                if cid == ID_TRACK_NUMBER {
                    track_number = read_uint_be(&entry[cstart..cend]);
                } else if cid == ID_CODEC_ID {
                    codec_id = String::from_utf8_lossy(&entry[cstart..cend]).into_owned();
                }
                inner = cend;
            }
            if !codec_id.is_empty() {
                tracks.push(WebmTrack {
                    track_number,
                    codec: WebmCodec::from_codec_id(&codec_id),
                    codec_id,
                });
            }
        }
        offset = body_end;
    }
    tracks
}

fn parse_block_payload(
    body: &[u8],
    cluster_ts_ms: i64,
    timecode_scale_ns: u64,
    is_simple: bool,
) -> Option<WebmBlock> {
    if body.len() < 4 {
        return None;
    }
    let (track_number, t_len) = read_vint_size(body)?;
    if body.len() < t_len + 3 {
        return None;
    }
    let rel_raw = i16::from_be_bytes([body[t_len], body[t_len + 1]]) as i128;
    let scale_ns = if timecode_scale_ns == 0 {
        1_000_000i128
    } else {
        timecode_scale_ns as i128
    };
    let rel_ms = ((rel_raw * scale_ns) / 1_000_000).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let flags = body[t_len + 2];
    let keyframe = if is_simple { (flags & 0x80) != 0 } else { false };
    let payload = body[t_len + 3..].to_vec();
    Some(WebmBlock {
        track_number,
        timestamp_ms: cluster_ts_ms.saturating_add(rel_ms),
        keyframe,
        payload,
    })
}

fn walk_webm_elements(data: &[u8], out: &mut WebmStreamData, cluster_ts_ms: &mut i64, depth: u8) {
    const ID_SEGMENT: u32 = 0x1853_8067;
    const ID_INFO: u32 = 0x1549_A966;
    const ID_TIMECODE_SCALE: u32 = 0x002A_D7B1;
    const ID_TRACKS: u32 = 0x1654_AE6B;
    const ID_CLUSTER: u32 = 0x1F43_B675;
    const ID_TIMECODE: u32 = 0xE7;
    const ID_BLOCK_GROUP: u32 = 0xA0;
    const ID_BLOCK: u32 = 0xA1;
    const ID_SIMPLE_BLOCK: u32 = 0xA3;

    if depth > 6 {
        return;
    }

    let mut offset = 0usize;
    while offset < data.len() {
        let Some((id, id_len)) = read_vint_id(&data[offset..]) else {
            break;
        };
        let Some((size, sz_len)) = read_vint_size(&data[offset + id_len..]) else {
            break;
        };
        let body_start = offset + id_len + sz_len;
        let is_master = matches!(id, ID_SEGMENT | ID_INFO | ID_CLUSTER | ID_BLOCK_GROUP);
        let body_end = if size == u64::MAX {
            data.len()
        } else {
            body_start.saturating_add(size as usize).min(data.len())
        };
        let body = &data[body_start..body_end];

        match id {
            ID_SEGMENT | ID_INFO => {
                walk_webm_elements(body, out, cluster_ts_ms, depth + 1);
            }
            ID_TIMECODE_SCALE => {
                out.timecode_scale_ns = read_uint_be(body).clamp(1, 100_000_000);
            }
            ID_TRACKS => {
                out.tracks.extend(parse_webm_tracks(body));
            }
            ID_CLUSTER => {
                *cluster_ts_ms = 0;
                walk_webm_elements(body, out, cluster_ts_ms, depth + 1);
            }
            ID_BLOCK_GROUP => {
                walk_webm_elements(body, out, cluster_ts_ms, depth + 1);
            }
            ID_TIMECODE => {
                let raw_ts = read_uint_be(body) as i128;
                let scale_ns = if out.timecode_scale_ns == 0 {
                    1_000_000i128
                } else {
                    out.timecode_scale_ns as i128
                };
                *cluster_ts_ms = ((raw_ts * scale_ns) / 1_000_000).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
            }
            ID_SIMPLE_BLOCK => {
                if let Some(blk) = parse_block_payload(body, *cluster_ts_ms, out.timecode_scale_ns, true) {
                    out.blocks.push(blk);
                }
            }
            ID_BLOCK => {
                if let Some(blk) = parse_block_payload(body, *cluster_ts_ms, out.timecode_scale_ns, false) {
                    out.blocks.push(blk);
                }
            }
            _ => {
                if size == u64::MAX && !is_master {
                    offset = body_start;
                    continue;
                }
            }
        }

        if body_end <= offset {
            break;
        }
        offset = body_end;
    }
}

/// Parse a full WebM file, initialization segment, or live cluster range into tracks and frames.
pub fn parse_webm_stream(data: &[u8]) -> WebmStreamData {
    let mut out = WebmStreamData {
        timecode_scale_ns: 1_000_000,
        tracks: Vec::new(),
        blocks: Vec::new(),
    };
    let mut cluster_ts_ms = 0i64;
    walk_webm_elements(data, &mut out, &mut cluster_ts_ms, 0);
    out
}

/// Extract elementary frames from a Matroska `Cluster` or full WebM stream slice.
pub fn parse_webm_cluster_blocks(data: &[u8]) -> Vec<WebmBlock> {
    parse_webm_stream(data).blocks
}

/// Fast signature check for EBML header magic (`1A 45 DF A3`).
pub fn is_webm_ebml_header(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == [0x1A, 0x45, 0xDF, 0xA3]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vint_id_and_size_decode_correctly() {
        assert_eq!(read_vint_id(&[0x1A, 0x45, 0xDF, 0xA3]), Some((0x1A45_DFA3, 4)));
        assert_eq!(read_vint_size(&[0x85]), Some((5, 1)));
        assert_eq!(read_vint_size(&[0x41, 0x00]), Some((0x100, 2)));
        assert_eq!(read_vint_size(&[0xFF]), Some((u64::MAX, 1)));
    }

    #[test]
    fn parses_vp9_and_opus_tracks_from_ebml() {
        let mut entry1 = vec![0xD7, 0x81, 0x01, 0x86, 0x85];
        entry1.extend_from_slice(b"V_VP9");
        let mut entry2 = vec![0xD7, 0x81, 0x02, 0x86, 0x86];
        entry2.extend_from_slice(b"A_OPUS");

        let mut buf = vec![0xAE, 0x80 | (entry1.len() as u8)];
        buf.extend_from_slice(&entry1);
        buf.push(0xAE);
        buf.push(0x80 | (entry2.len() as u8));
        buf.extend_from_slice(&entry2);

        let tracks = parse_webm_tracks(&buf);
        assert_eq!(tracks.len(), 2);
        assert_eq!(tracks[0].track_number, 1);
        assert_eq!(tracks[0].codec, WebmCodec::Vp9);
        assert!(tracks[0].codec.is_video());
        assert_eq!(tracks[1].track_number, 2);
        assert_eq!(tracks[1].codec, WebmCodec::Opus);
        assert!(tracks[1].codec.is_audio());
    }

    #[test]
    fn parses_full_ebml_segment_tracks_and_unknown_size_cluster() {
        let mut track_entry = vec![0xD7, 0x81, 0x01, 0x86, 0x85];
        track_entry.extend_from_slice(b"V_VP9");
        let mut tracks = vec![0x16, 0x54, 0xAE, 0x6B, 0x80 | ((track_entry.len() + 2) as u8)];
        tracks.push(0xAE);
        tracks.push(0x80 | (track_entry.len() as u8));
        tracks.extend_from_slice(&track_entry);

        let cluster = [
            0x1F, 0x43, 0xB6, 0x75, 0xFF, // Cluster with unknown size
            0xE7, 0x82, 0x03, 0xE8, // Timecode = 1000ms
            0xA3, 0x87, 0x81, 0x00, 0x21, 0x80, 0x01, 0x02, 0x03, // SimpleBlock
        ];

        let mut webm = vec![
            0x1A, 0x45, 0xDF, 0xA3, 0x82, 0x42, 0x86, // minimal EBML header
            0x18, 0x53, 0x80, 0x67, 0xFF, // Segment unknown size
        ];
        webm.extend_from_slice(&tracks);
        webm.extend_from_slice(&cluster);

        let parsed = parse_webm_stream(&webm);
        assert_eq!(parsed.tracks.len(), 1);
        assert_eq!(parsed.tracks[0].codec, WebmCodec::Vp9);
        assert_eq!(parsed.blocks.len(), 1);
        assert_eq!(parsed.blocks[0].timestamp_ms, 1033);
        assert!(parsed.blocks[0].keyframe);
    }

    #[test]
    fn parses_cluster_timecode_and_simple_block_keyframe() {
        let buf = [
            0xE7, 0x82, 0x03, 0xE8, // Timecode
            0xA3, 0x87, 0x81, 0x00, 0x21, 0x80, 0x01, 0x02, 0x03, // SimpleBlock
        ];
        let blocks = parse_webm_cluster_blocks(&buf);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].track_number, 1);
        assert_eq!(blocks[0].timestamp_ms, 1033);
        assert!(blocks[0].keyframe);
        assert_eq!(blocks[0].payload, vec![1, 2, 3]);
    }

    #[test]
    fn video_and_audio_block_helpers_split_tracks() {
        let data = WebmStreamData {
            timecode_scale_ns: 1_000_000,
            tracks: vec![
                WebmTrack { track_number: 1, codec: WebmCodec::Vp9, codec_id: "V_VP9".into() },
                WebmTrack { track_number: 2, codec: WebmCodec::Opus, codec_id: "A_OPUS".into() },
            ],
            blocks: vec![
                WebmBlock { track_number: 1, timestamp_ms: 0, keyframe: true, payload: vec![1] },
                WebmBlock { track_number: 2, timestamp_ms: 20, keyframe: false, payload: vec![2] },
            ],
        };
        assert_eq!(data.video_blocks().len(), 1);
        assert_eq!(data.audio_blocks().len(), 1);
    }

    #[test]
    fn v23_scales_relative_block_timestamps_by_timecode_scale() {
        let mut buf = Vec::new();
        // Info -> TimecodeScale = 2_000_000 ns (2 ms per tick)
        buf.extend_from_slice(&[0x15, 0x49, 0xA9, 0x66, 0x87]);
        buf.extend_from_slice(&[0x2A, 0xD7, 0xB1, 0x83, 0x1E, 0x84, 0x80]);
        // Cluster -> Timecode = 500 ticks (= 1000 ms)
        buf.extend_from_slice(&[0x1F, 0x43, 0xB6, 0x75, 0xFF]);
        buf.extend_from_slice(&[0xE7, 0x82, 0x01, 0xF4]);
        // SimpleBlock with track=1, rel_ts=+15 ticks (= +30 ms), keyframe=true
        buf.extend_from_slice(&[0xA3, 0x86, 0x81, 0x00, 0x0F, 0x80, 0xAA, 0xBB]);
        let parsed = parse_webm_stream(&buf);
        assert_eq!(parsed.timecode_scale_ns, 2_000_000);
        assert_eq!(parsed.blocks.len(), 1);
        assert_eq!(parsed.blocks[0].timestamp_ms, 1030);
        assert!(parsed.blocks[0].keyframe);
    }
}
