//! Pure-Rust fragmented MP4 (`fMP4` / ISO BMFF) demuxer for adaptive open-web streaming.
//!
//! Parses initialization segments (`moov` → `trak`/`mdhd`/`hdlr`/`stsd`/`avcC` + `mvex`/`trex`)
//! and media fragments (`moof` → `traf`/`tfhd`/`tfdt`/`trun` + `mdat`) so YouTube H.264,
//! AV1, VP9, AAC, and Opus fMP4 DASH streams can be demuxed directly into `VideoDecoderBackend`
//! and `AudioDecoderBackend` with zero external C dependencies.

use crate::Codec;

/// Track initialization metadata extracted from a `moov` box.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fmp4TrackInfo {
    pub track_id: u32,
    pub is_video: bool,
    pub is_audio: bool,
    pub codec: Option<Codec>,
    pub codec_fourcc: [u8; 4],
    pub timescale: u32,
    pub default_sample_duration: u32,
    pub default_sample_size: u32,
    pub default_sample_flags: u32,
    /// H.264 AVCC NAL unit length field size in bytes (typically 4).
    pub nal_length_size: usize,
    /// Raw SPS/PPS NAL units extracted from `avcC` for Annex-B prepending on keyframes.
    pub avcc_params: Vec<Vec<u8>>,
    /// Audio sample rate from `AudioSampleEntry` (e.g. `44100` or `48000`).
    pub sample_rate: u32,
    /// Audio channel count from `AudioSampleEntry` (e.g. `2`).
    pub channels: u16,
    /// Raw codec-specific config bytes (e.g. `esds` AAC `AudioSpecificConfig` for Symphonia).
    pub audio_extra_data: Vec<u8>,
}

impl Default for Fmp4TrackInfo {
    fn default() -> Self {
        Self {
            track_id: 0,
            is_video: false,
            is_audio: false,
            codec: None,
            codec_fourcc: [0; 4],
            timescale: 1000,
            default_sample_duration: 0,
            default_sample_size: 0,
            default_sample_flags: 0,
            nal_length_size: 4,
            avcc_params: Vec::new(),
            sample_rate: 0,
            channels: 0,
            audio_extra_data: Vec::new(),
        }
    }
}

/// One encoded video or audio sample extracted from a `moof` + `mdat` fragment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fmp4Sample {
    pub track_id: u32,
    pub is_video: bool,
    pub codec: Option<Codec>,
    pub dts_us: i64,
    pub pts_us: i64,
    pub duration_us: u64,
    pub is_sync: bool,
    pub data: Vec<u8>,
}

/// Stateful fMP4 demuxer retaining `moov` track definitions across appended `moof`+`mdat` chunks.
#[derive(Clone, Debug, Default)]
pub struct Fmp4Demuxer {
    pub tracks: Vec<Fmp4TrackInfo>,
}

fn read_u32_be(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn read_u64_be(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

fn read_u16_be(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn read_i32_be(b: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

/// Iterate direct child boxes `(fourcc, box_start_offset, payload_slice)` inside a container payload.
fn iter_boxes(data: &[u8]) -> Vec<([u8; 4], usize, &[u8])> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= data.len() {
        let Some(size32) = read_u32_be(data, pos) else { break };
        let kind: [u8; 4] = [data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]];
        let (box_size, header_len) = if size32 == 1 {
            let Some(ext) = read_u64_be(data, pos + 8) else { break };
            let Ok(ext_sz) = usize::try_from(ext) else { break };
            (ext_sz, 16usize)
        } else if size32 == 0 {
            (data.len() - pos, 8usize)
        } else {
            (size32 as usize, 8usize)
        };
        if box_size < header_len {
            break;
        }
        let Some(box_end) = pos.checked_add(box_size) else { break };
        let Some(payload_start) = pos.checked_add(header_len) else { break };
        if box_end > data.len() {
            break;
        }
        out.push((kind, pos, &data[payload_start..box_end]));
        pos = box_end;
    }
    out
}

fn fourcc_to_codec(kind: [u8; 4]) -> Option<Codec> {
    match &kind {
        b"avc1" | b"avc3" => Some(Codec::H264),
        b"vp09" => Some(Codec::Vp9),
        b"av01" => Some(Codec::Av1),
        b"mp4a" => Some(Codec::Aac),
        b"Opus" | b"opus" => Some(Codec::Opus),
        _ => None,
    }
}

/// Extract `nal_length_size` and SPS/PPS parameter sets from an `avcC` box payload.
fn parse_avcc(payload: &[u8]) -> (usize, Vec<Vec<u8>>) {
    if payload.len() < 7 {
        return (4, Vec::new());
    }
    let nal_len_size = ((payload[4] & 0x03) as usize) + 1;
    let num_sps = (payload[5] & 0x1F) as usize;
    let mut off = 6usize;
    let mut params = Vec::new();
    for _ in 0..num_sps {
        let Some(len) = read_u16_be(payload, off).map(|v| v as usize) else { return (nal_len_size, params) };
        off += 2;
        if let Some(nal) = payload.get(off..off + len) {
            params.push(nal.to_vec());
            off += len;
        } else {
            return (nal_len_size, params);
        }
    }
    let Some(&num_pps) = payload.get(off) else { return (nal_len_size, params) };
    off += 1;
    for _ in 0..num_pps {
        let Some(len) = read_u16_be(payload, off).map(|v| v as usize) else { return (nal_len_size, params) };
        off += 2;
        if let Some(nal) = payload.get(off..off + len) {
            params.push(nal.to_vec());
            off += len;
        } else {
            return (nal_len_size, params);
        }
    }
    (nal_len_size, params)
}

/// Read an ISO 14496-1 expandable descriptor length (up to 4 bytes, 7 bits each).
fn read_desc_len(b: &[u8], off: &mut usize) -> Option<usize> {
    let mut len = 0usize;
    for _ in 0..4 {
        let byte = *b.get(*off)?;
        *off += 1;
        len = (len << 7) | ((byte & 0x7F) as usize);
        if (byte & 0x80) == 0 {
            return Some(len);
        }
    }
    Some(len)
}

/// Extract raw AAC `AudioSpecificConfig` bytes (`tag 0x05`) from an `esds` FullBox payload.
fn parse_esds_audio_specific_config(payload: &[u8]) -> Option<Vec<u8>> {
    // FullBox version + flags = 4 bytes
    let mut off = 4usize;
    let mut end = payload.len();
    // Walk nested descriptors: 0x03 ES_Descriptor -> 0x04 DecoderConfig -> 0x05 DecoderSpecificInfo
    while off < end {
        let tag = *payload.get(off)?;
        off += 1;
        let len = read_desc_len(payload, &mut off)?;
        let body_end = off.saturating_add(len).min(end);
        match tag {
            0x03 => {
                // ES_ID (2) + flags (1)
                if off + 3 > body_end {
                    return None;
                }
                let flags = payload[off + 2];
                off += 3;
                if (flags & 0x80) != 0 {
                    off += 2; // dependsOn_ES_ID
                }
                if (flags & 0x40) != 0 {
                    let url_len = *payload.get(off)? as usize;
                    off += 1 + url_len;
                }
                if (flags & 0x20) != 0 {
                    off += 2; // OCR_ES_Id
                }
                end = body_end;
            }
            0x04 => {
                // objectTypeIndication (1) + streamType (1) + bufferSizeDB (3) + maxBitrate (4) + avgBitrate (4)
                if off + 13 > body_end {
                    return None;
                }
                off += 13;
                end = body_end;
            }
            0x05 => {
                return Some(payload[off..body_end].to_vec());
            }
            _ => {
                off = body_end;
            }
        }
    }
    None
}

/// Convert length-prefixed AVCC H.264 sample bytes into Annex-B (`00 00 00 01`) format for OpenH264.
pub fn avcc_to_annexb(
    sample: &[u8],
    nal_length_size: usize,
    avcc_params: &[Vec<u8>],
    prepend_params: bool,
) -> Vec<u8> {
    if nal_length_size == 0 || nal_length_size > 4 {
        return sample.to_vec();
    }
    let mut out = Vec::with_capacity(sample.len() + 64);
    if prepend_params {
        for p in avcc_params {
            out.extend_from_slice(&[0, 0, 0, 1]);
            out.extend_from_slice(p);
        }
    }
    let mut pos = 0usize;
    while let Some(hdr_end) = pos.checked_add(nal_length_size) {
        if hdr_end > sample.len() {
            break;
        }
        let mut nal_len = 0usize;
        for i in 0..nal_length_size {
            nal_len = (nal_len << 8) | (sample[pos + i] as usize);
        }
        pos = hdr_end;
        let Some(nal_end) = pos.checked_add(nal_len) else { break };
        if nal_len == 0 || nal_end > sample.len() {
            break;
        }
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&sample[pos..nal_end]);
        pos = nal_end;
    }
    if out.is_empty() {
        sample.to_vec()
    } else {
        out
    }
}

fn ticks_to_us(ticks: i128, timescale: u32) -> i64 {
    let ts = (timescale.max(1)) as i128;
    ((ticks * 1_000_000) / ts).clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

impl Fmp4Demuxer {
    pub fn new() -> Self {
        Self { tracks: Vec::new() }
    }

    pub fn track(&self, track_id: u32) -> Option<&Fmp4TrackInfo> {
        self.tracks.iter().find(|t| t.track_id == track_id)
    }

    /// Parse any `moov` init boxes inside `data` and register track metadata.
    pub fn parse_init(&mut self, data: &[u8]) -> usize {
        let mut added = 0usize;
        for (kind, _, payload) in iter_boxes(data) {
            if &kind != b"moov" {
                continue;
            }
            for (ckind, _, cpayload) in iter_boxes(payload) {
                if &ckind == b"trak" {
                    if let Some(info) = Self::parse_trak(cpayload) {
                        if let Some(existing) = self.tracks.iter_mut().find(|t| t.track_id == info.track_id) {
                            *existing = info;
                        } else {
                            self.tracks.push(info);
                        }
                        added += 1;
                    }
                } else if &ckind == b"mvex" {
                    for (mkind, _, mpayload) in iter_boxes(cpayload) {
                        if &mkind == b"trex" && mpayload.len() >= 24 {
                            let tid = read_u32_be(mpayload, 4).unwrap_or(0);
                            let dur = read_u32_be(mpayload, 12).unwrap_or(0);
                            let sz = read_u32_be(mpayload, 16).unwrap_or(0);
                            let flags = read_u32_be(mpayload, 20).unwrap_or(0);
                            if let Some(t) = self.tracks.iter_mut().find(|t| t.track_id == tid) {
                                t.default_sample_duration = dur;
                                t.default_sample_size = sz;
                                t.default_sample_flags = flags;
                            }
                        }
                    }
                }
            }
        }
        added
    }

    fn parse_trak(trak: &[u8]) -> Option<Fmp4TrackInfo> {
        let mut info = Fmp4TrackInfo::default();
        for (kind, _, payload) in iter_boxes(trak) {
            match &kind {
                b"tkhd" if payload.len() >= 24 => {
                    let version = payload[0];
                    info.track_id = if version == 1 {
                        read_u32_be(payload, 20).unwrap_or(0)
                    } else {
                        read_u32_be(payload, 12).unwrap_or(0)
                    };
                }
                b"mdia" => {
                    for (mkind, _, mp) in iter_boxes(payload) {
                        match &mkind {
                            b"mdhd" if mp.len() >= 20 => {
                                let version = mp[0];
                                info.timescale = if version == 1 {
                                    read_u32_be(mp, 20).unwrap_or(1000).max(1)
                                } else {
                                    read_u32_be(mp, 12).unwrap_or(1000).max(1)
                                };
                            }
                            b"hdlr" if mp.len() >= 12 => {
                                let handler = &mp[8..12];
                                info.is_video = handler == b"vide";
                                info.is_audio = handler == b"soun";
                            }
                            b"minf" => {
                                for (sk, _, sp) in iter_boxes(mp) {
                                    if &sk != b"stbl" {
                                        continue;
                                    }
                                    for (tk, _, tp) in iter_boxes(sp) {
                                        if &tk == b"stsd" && tp.len() >= 16 {
                                            // FullBox header (4 bytes) + entry_count (4 bytes)
                                            for (entry_kind, _, ep) in iter_boxes(&tp[8..]) {
                                                info.codec_fourcc = entry_kind;
                                                info.codec = fourcc_to_codec(entry_kind);
                                                // VisualSampleEntry has 78-byte fixed header before child boxes (avcC/vp09/av01)
                                                if info.is_video && ep.len() > 78 {
                                                    for (vk, _, vp) in iter_boxes(&ep[78..]) {
                                                        if &vk == b"avcC" {
                                                            let (nlen, params) = parse_avcc(vp);
                                                            info.nal_length_size = nlen;
                                                            info.avcc_params = params;
                                                        }
                                                    }
                                                } else if info.is_audio && ep.len() >= 28 {
                                                    // AudioSampleEntry: reserved(6) + data_ref_idx(2) + reserved(8)
                                                    // + channelcount(2) + samplesize(2) + pre_defined(2) + reserved(2)
                                                    // + samplerate 16.16 fixed-point(4) = 28 bytes before child boxes (esds)
                                                    info.channels = read_u16_be(ep, 16).unwrap_or(2);
                                                    info.sample_rate = read_u32_be(ep, 24).unwrap_or(0) >> 16;
                                                    for (ak, _, ap) in iter_boxes(&ep[28..]) {
                                                        if &ak == b"esds" {
                                                            if let Some(asc) = parse_esds_audio_specific_config(ap) {
                                                                info.audio_extra_data = asc;
                                                            }
                                                        }
                                                    }
                                                }
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        if info.track_id == 0 {
            None
        } else {
            Some(info)
        }
    }

    /// Parse `moov` (if present) and extract all encoded samples from `moof` + `mdat` pairs in `data`.
    pub fn push_fragment(&mut self, data: &[u8]) -> Vec<Fmp4Sample> {
        self.parse_init(data);
        let top = iter_boxes(data);
        let mut samples = Vec::new();
        let mut pending_moof: Option<(usize, &[u8])> = None;

        for (kind, box_start, payload) in top {
            match &kind {
                b"moof" => pending_moof = Some((box_start, payload)),
                b"mdat" => {
                    if let Some((moof_start, moof_payload)) = pending_moof.take() {
                        self.extract_moof_mdat(data, moof_start, moof_payload, box_start + 8, payload.len(), &mut samples);
                    }
                }
                _ => {}
            }
        }
        samples
    }

    fn extract_moof_mdat(
        &self,
        full_buf: &[u8],
        moof_start: usize,
        moof_payload: &[u8],
        mdat_payload_start: usize,
        mdat_payload_len: usize,
        out: &mut Vec<Fmp4Sample>,
    ) {
        let mdat_end = mdat_payload_start.saturating_add(mdat_payload_len).min(full_buf.len());
        for (kind, _, traf) in iter_boxes(moof_payload) {
            if &kind != b"traf" {
                continue;
            }
            let mut track_id = 0u32;
            let mut def_dur: Option<u32> = None;
            let mut def_size: Option<u32> = None;
            let mut def_flags: Option<u32> = None;
            let mut base_decode_time: u64 = 0;
            let mut truns: Vec<&[u8]> = Vec::new();

            for (tk, _, tp) in iter_boxes(traf) {
                match &tk {
                    b"tfhd" if tp.len() >= 8 => {
                        let flags = ((tp[1] as u32) << 16) | ((tp[2] as u32) << 8) | (tp[3] as u32);
                        track_id = read_u32_be(tp, 4).unwrap_or(0);
                        let mut off = 8usize;
                        if (flags & 0x000001) != 0 {
                            off += 8; // base_data_offset
                        }
                        if (flags & 0x000002) != 0 {
                            off += 4; // sample_description_index
                        }
                        if (flags & 0x000008) != 0 {
                            def_dur = read_u32_be(tp, off);
                            off += 4;
                        }
                        if (flags & 0x000010) != 0 {
                            def_size = read_u32_be(tp, off);
                            off += 4;
                        }
                        if (flags & 0x000020) != 0 {
                            def_flags = read_u32_be(tp, off);
                        }
                    }
                    b"tfdt" if tp.len() >= 8 => {
                        let version = tp[0];
                        base_decode_time = if version == 1 && tp.len() >= 12 {
                            read_u64_be(tp, 4).unwrap_or(0)
                        } else {
                            read_u32_be(tp, 4).unwrap_or(0) as u64
                        };
                    }
                    b"trun" => truns.push(tp),
                    _ => {}
                }
            }

            let track_info = self.track(track_id);
            let timescale = track_info.map(|t| t.timescale).unwrap_or(1000);
            let fallback_dur = def_dur.or_else(|| track_info.map(|t| t.default_sample_duration)).unwrap_or(0);
            let fallback_size = def_size.or_else(|| track_info.map(|t| t.default_sample_size)).unwrap_or(0);
            let fallback_flags = def_flags.or_else(|| track_info.map(|t| t.default_sample_flags)).unwrap_or(0);
            let is_video = track_info.map(|t| t.is_video).unwrap_or(true);
            let codec = track_info.and_then(|t| t.codec);
            let nal_len_size = track_info.map(|t| t.nal_length_size).unwrap_or(4);
            let avcc_params = track_info.map(|t| t.avcc_params.as_slice()).unwrap_or(&[]);

            let mut cur_dts = base_decode_time as i128;
            let mut cursor = mdat_payload_start;

            for trun in truns {
                if trun.len() < 8 {
                    continue;
                }
                let version = trun[0];
                let flags = ((trun[1] as u32) << 16) | ((trun[2] as u32) << 8) | (trun[3] as u32);
                let sample_count = read_u32_be(trun, 4).unwrap_or(0) as usize;
                let mut off = 8usize;
                if (flags & 0x000001) != 0 {
                    if let Some(rel) = read_i32_be(trun, off) {
                        let abs = (moof_start as i64).saturating_add(rel as i64);
                        if abs >= mdat_payload_start as i64 && (abs as usize) <= mdat_end {
                            cursor = abs as usize;
                        }
                    }
                    off += 4;
                }
                let first_sample_flags = if (flags & 0x000004) != 0 {
                    let f = read_u32_be(trun, off);
                    off += 4;
                    f
                } else {
                    None
                };

                for idx in 0..sample_count {
                    let dur = if (flags & 0x000100) != 0 {
                        let d = read_u32_be(trun, off).unwrap_or(fallback_dur);
                        off += 4;
                        d
                    } else {
                        fallback_dur
                    };
                    let sz = if (flags & 0x000200) != 0 {
                        let s = read_u32_be(trun, off).unwrap_or(fallback_size);
                        off += 4;
                        s
                    } else {
                        fallback_size
                    };
                    let sflags = if (flags & 0x000400) != 0 {
                        let sf = read_u32_be(trun, off).unwrap_or(fallback_flags);
                        off += 4;
                        sf
                    } else if idx == 0 {
                        first_sample_flags.unwrap_or(fallback_flags)
                    } else {
                        fallback_flags
                    };
                    let cto: i128 = if (flags & 0x000800) != 0 {
                        let v = if version == 0 {
                            read_u32_be(trun, off).unwrap_or(0) as i128
                        } else {
                            read_i32_be(trun, off).unwrap_or(0) as i128
                        };
                        off += 4;
                        v
                    } else {
                        0
                    };
                    let sz_usize = sz as usize;
                    if sz_usize == 0 || cursor.saturating_add(sz_usize) > mdat_end {
                        break;
                    }
                    let raw = &full_buf[cursor..cursor + sz_usize];
                    cursor += sz_usize;
                    // ISO BMFF sample_is_non_sync_sample flag is bit 16 (0x0001_0000).
                    let is_sync = (sflags & 0x0001_0000) == 0;
                    let data = if codec == Some(Codec::H264) && !avcc_params.is_empty() {
                        avcc_to_annexb(raw, nal_len_size, avcc_params, is_sync)
                    } else {
                        raw.to_vec()
                    };
                    out.push(Fmp4Sample {
                        track_id,
                        is_video,
                        codec,
                        dts_us: ticks_to_us(cur_dts, timescale),
                        pts_us: ticks_to_us(cur_dts + cto, timescale),
                        duration_us: ticks_to_us(dur as i128, timescale).max(0) as u64,
                        is_sync,
                        data,
                    });
                    cur_dts += dur as i128;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let len = (8 + payload.len()) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn demuxes_avc1_moov_and_moof_mdat_with_annexb_conversion() {
        // tkhd v0 (track_id = 1)
        let mut tkhd = vec![0u8; 24];
        tkhd[12..16].copy_from_slice(&1u32.to_be_bytes());
        let tkhd_box = mk_box(b"tkhd", &tkhd);

        // mdhd v0 (timescale = 90000)
        let mut mdhd = vec![0u8; 20];
        mdhd[12..16].copy_from_slice(&90_000u32.to_be_bytes());
        let mdhd_box = mk_box(b"mdhd", &mdhd);

        // hdlr (vide)
        let mut hdlr = vec![0u8; 16];
        hdlr[8..12].copy_from_slice(b"vide");
        let hdlr_box = mk_box(b"hdlr", &hdlr);

        // avcC with 1 SPS [0x67, 0x42] and 1 PPS [0x68, 0xCE]
        let avcc_payload = [1, 0x42, 0, 0x1E, 0xFF, 0xE1, 0x00, 0x02, 0x67, 0x42, 0x01, 0x00, 0x02, 0x68, 0xCE];
        let avcc_box = mk_box(b"avcC", &avcc_payload);
        let mut avc1_payload = vec![0u8; 78];
        avc1_payload.extend_from_slice(&avcc_box);
        let avc1_box = mk_box(b"avc1", &avc1_payload);
        let mut stsd_payload = vec![0u8; 8];
        stsd_payload[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsd_payload.extend_from_slice(&avc1_box);
        let stbl = mk_box(b"stbl", &mk_box(b"stsd", &stsd_payload));
        let minf = mk_box(b"minf", &stbl);
        let mut mdia_p = Vec::new();
        mdia_p.extend_from_slice(&mdhd_box);
        mdia_p.extend_from_slice(&hdlr_box);
        mdia_p.extend_from_slice(&minf);
        let mdia = mk_box(b"mdia", &mdia_p);
        let mut trak_p = Vec::new();
        trak_p.extend_from_slice(&tkhd_box);
        trak_p.extend_from_slice(&mdia);
        let moov = mk_box(b"moov", &mk_box(b"trak", &trak_p));

        // moof with tfhd(track_id=1), tfdt(v1=90000 => 1_000_000us), trun(1 sample size=7 dur=3000)
        let mut tfhd_p = vec![0u8; 8];
        tfhd_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        let mut tfdt_p = vec![1, 0, 0, 0];
        tfdt_p.extend_from_slice(&90_000u64.to_be_bytes());
        let mut trun_p = vec![0, 0, 0x03, 0x00]; // flags: sample_duration | sample_size
        trun_p.extend_from_slice(&1u32.to_be_bytes()); // sample_count = 1
        trun_p.extend_from_slice(&3_000u32.to_be_bytes()); // duration
        trun_p.extend_from_slice(&7u32.to_be_bytes()); // size
        let mut traf_p = Vec::new();
        traf_p.extend_from_slice(&mk_box(b"tfhd", &tfhd_p));
        traf_p.extend_from_slice(&mk_box(b"tfdt", &tfdt_p));
        traf_p.extend_from_slice(&mk_box(b"trun", &trun_p));
        let moof = mk_box(b"moof", &mk_box(b"traf", &traf_p));
        // Length-prefixed IDR NAL (len=3, bytes=[0x65, 0x88, 0x84])
        let mdat = mk_box(b"mdat", &[0, 0, 0, 3, 0x65, 0x88, 0x84]);

        let mut stream = Vec::new();
        stream.extend_from_slice(&moov);
        stream.extend_from_slice(&moof);
        stream.extend_from_slice(&mdat);

        let mut demux = Fmp4Demuxer::new();
        let samples = demux.push_fragment(&stream);
        assert_eq!(demux.tracks.len(), 1);
        assert_eq!(demux.tracks[0].codec, Some(Codec::H264));
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].pts_us, 1_000_000);
        assert_eq!(samples[0].duration_us, 33_333);
        assert!(samples[0].is_sync);
        // Should contain Annex-B SPS, PPS, and IDR NALs.
        assert_eq!(
            samples[0].data,
            vec![0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68, 0xCE, 0, 0, 0, 1, 0x65, 0x88, 0x84]
        );
    }

    #[test]
    fn parses_mp4a_audio_sample_entry_and_esds_asc() {
        let mut tkhd = vec![0u8; 24];
        tkhd[12..16].copy_from_slice(&2u32.to_be_bytes());
        let mut mdhd = vec![0u8; 20];
        mdhd[12..16].copy_from_slice(&44_100u32.to_be_bytes());
        let mut hdlr = vec![0u8; 16];
        hdlr[8..12].copy_from_slice(b"soun");

        // esds FullBox (4) + tag 0x03 len 23 + ES_ID/flags (3) + tag 0x04 len 17 + cfg (13) + tag 0x05 len 2 + ASC [0x12, 0x10]
        let esds_payload = [
            0, 0, 0, 0, // FullBox
            0x03, 22, 0x00, 0x01, 0x00, // ES_Descriptor
            0x04, 17, // DecoderConfigDescriptor
            0x40, 0x15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // AAC-LC config header (13 bytes)
            0x05, 2, 0x12, 0x10, // DecoderSpecificInfo: 44.1kHz stereo AAC-LC
        ];
        let mut mp4a_p = vec![0u8; 28];
        mp4a_p[16..18].copy_from_slice(&2u16.to_be_bytes()); // stereo
        mp4a_p[24..28].copy_from_slice(&(44_100u32 << 16).to_be_bytes()); // 44.1kHz 16.16
        mp4a_p.extend_from_slice(&mk_box(b"esds", &esds_payload));

        let mut stsd_p = vec![0u8; 8];
        stsd_p[4..8].copy_from_slice(&1u32.to_be_bytes());
        stsd_p.extend_from_slice(&mk_box(b"mp4a", &mp4a_p));
        let mut mdia_p = Vec::new();
        mdia_p.extend_from_slice(&mk_box(b"mdhd", &mdhd));
        mdia_p.extend_from_slice(&mk_box(b"hdlr", &hdlr));
        mdia_p.extend_from_slice(&mk_box(b"minf", &mk_box(b"stbl", &mk_box(b"stsd", &stsd_p))));
        let mut trak_p = Vec::new();
        trak_p.extend_from_slice(&mk_box(b"tkhd", &tkhd));
        trak_p.extend_from_slice(&mk_box(b"mdia", &mdia_p));
        let moov = mk_box(b"moov", &mk_box(b"trak", &trak_p));

        let mut demux = Fmp4Demuxer::new();
        assert_eq!(demux.parse_init(&moov), 1);
        let t = demux.track(2).unwrap();
        assert_eq!(t.codec, Some(Codec::Aac));
        assert_eq!(t.channels, 2);
        assert_eq!(t.sample_rate, 44_100);
        assert_eq!(t.audio_extra_data, vec![0x12, 0x10]);
    }

    #[test]
    fn v23_malformed_huge_box_and_nal_sizes_do_not_panic() {
        // Extended 64-bit box size set to u64::MAX must terminate cleanly.
        let mut huge_box = Vec::new();
        huge_box.extend_from_slice(&1u32.to_be_bytes());
        huge_box.extend_from_slice(b"moov");
        huge_box.extend_from_slice(&u64::MAX.to_be_bytes());
        assert!(iter_boxes(&huge_box).is_empty());

        // Huge 4-byte NAL length must stop cleanly without panicking.
        let malformed_nal = [0xFF, 0xFF, 0xFF, 0xFF, 0x65, 0x01];
        assert_eq!(avcc_to_annexb(&malformed_nal, 4, &[], false), malformed_nal.to_vec());
    }
}
