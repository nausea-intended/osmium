//! Fast BT.709 `I420` (planar YUV 4:2:0) to `RGBA8` converter and video frame scaler.
//!
//! Respects codec row strides (padding bytes) so frames decoded by OpenH264, dav1d,
//! or libvpx blit cleanly onto Osmium's `Canvas` or GPU upload textures.

use crate::media_backends::{DecodedVideoFrame, PixelFormat};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum YuvError {
    UnsupportedFormat(PixelFormat),
    InvalidPlanes,
    DimensionsOverflow,
}

#[inline]
fn clamp_u8(v: i32) -> u8 {
    if v < 0 {
        0
    } else if v > 255 {
        255
    } else {
        v as u8
    }
}

/// Convert a decoded `I420` frame into tightly packed `RGBA8` pixels using BT.709 coefficients.
/// Validates plane bounds once per plane so the inner pixel loop stays branch-free for 1080p/4K playback.
pub fn i420_to_rgba(frame: &DecodedVideoFrame) -> Result<Vec<u8>, YuvError> {
    if frame.format != PixelFormat::I420 {
        return Err(YuvError::UnsupportedFormat(frame.format));
    }
    if frame.planes.len() < 3 || frame.strides.len() < 3 {
        return Err(YuvError::InvalidPlanes);
    }
    let w = frame.width as usize;
    let h = frame.height as usize;
    if w == 0 || h == 0 {
        return Ok(Vec::new());
    }
    let total_bytes = w
        .checked_mul(h)
        .and_then(|px| px.checked_mul(4))
        .ok_or(YuvError::DimensionsOverflow)?;

    let y_plane = &frame.planes[0];
    let u_plane = &frame.planes[1];
    let v_plane = &frame.planes[2];
    let sy = frame.strides[0];
    let su = frame.strides[1];
    let sv = frame.strides[2];
    let uv_w = (w + 1) / 2;
    let uv_h = (h + 1) / 2;

    let need_y = (h - 1).checked_mul(sy).and_then(|o| o.checked_add(w)).ok_or(YuvError::DimensionsOverflow)?;
    let need_u = (uv_h - 1).checked_mul(su).and_then(|o| o.checked_add(uv_w)).ok_or(YuvError::DimensionsOverflow)?;
    let need_v = (uv_h - 1).checked_mul(sv).and_then(|o| o.checked_add(uv_w)).ok_or(YuvError::DimensionsOverflow)?;
    if y_plane.len() < need_y || u_plane.len() < need_u || v_plane.len() < need_v {
        return Err(YuvError::InvalidPlanes);
    }

    let mut rgba = vec![0u8; total_bytes];
    for row in 0..h {
        let y_row = &y_plane[row * sy..row * sy + w];
        let uv_row = row / 2;
        let u_row = &u_plane[uv_row * su..uv_row * su + uv_w];
        let v_row = &v_plane[uv_row * sv..uv_row * sv + uv_w];
        let dst_row = &mut rgba[row * w * 4..(row + 1) * w * 4];

        for col in 0..w {
            let uv_col = col / 2;
            // Limited-range BT.709 integer approximation (scaled by 256)
            let c = (y_row[col] as i32 - 16).max(0);
            let d = u_row[uv_col] as i32 - 128;
            let e = v_row[uv_col] as i32 - 128;

            let r = (298 * c + 459 * e + 128) >> 8;
            let g = (298 * c - 55 * d - 136 * e + 128) >> 8;
            let b = (298 * c + 541 * d + 128) >> 8;

            let dst = col * 4;
            dst_row[dst] = clamp_u8(r);
            dst_row[dst + 1] = clamp_u8(g);
            dst_row[dst + 2] = clamp_u8(b);
            dst_row[dst + 3] = 255;
        }
    }
    Ok(rgba)
}

/// Nearest-neighbor scaler for fitting decoded `RGBA8` video frames into a viewport plane.
pub fn scale_rgba_nearest(src: &[u8], src_w: usize, src_h: usize, dst_w: usize, dst_h: usize) -> Vec<u8> {
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 || src.len() < src_w * src_h * 4 {
        return Vec::new();
    }
    let mut out = vec![0u8; dst_w * dst_h * 4];
    for dy in 0..dst_h {
        let sy = (dy * src_h) / dst_h;
        for dx in 0..dst_w {
            let sx = (dx * src_w) / dst_w;
            let si = (sy * src_w + sx) * 4;
            let di = (dy * dst_w + dx) * 4;
            out[di..di + 4].copy_from_slice(&src[si..si + 4]);
        }
    }
    out
}

/// Smooth bilinear scaler for high-quality `RGBA8` video presentation at non-native viewport sizes.
pub fn scale_rgba_bilinear(src: &[u8], src_w: usize, src_h: usize, dst_w: usize, dst_h: usize) -> Vec<u8> {
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 || src.len() < src_w * src_h * 4 {
        return Vec::new();
    }
    if src_w == dst_w && src_h == dst_h {
        return src[..src_w * src_h * 4].to_vec();
    }
    let mut out = vec![0u8; dst_w * dst_h * 4];
    let x_ratio = if dst_w > 1 { (src_w - 1) as f32 / (dst_w - 1) as f32 } else { 0.0 };
    let y_ratio = if dst_h > 1 { (src_h - 1) as f32 / (dst_h - 1) as f32 } else { 0.0 };

    for dy in 0..dst_h {
        let fy = dy as f32 * y_ratio;
        let y0 = fy.floor() as usize;
        let y1 = (y0 + 1).min(src_h - 1);
        let wy = fy - y0 as f32;
        let iwy = 1.0 - wy;

        for dx in 0..dst_w {
            let fx = dx as f32 * x_ratio;
            let x0 = fx.floor() as usize;
            let x1 = (x0 + 1).min(src_w - 1);
            let wx = fx - x0 as f32;
            let iwx = 1.0 - wx;

            let p00 = (y0 * src_w + x0) * 4;
            let p10 = (y0 * src_w + x1) * 4;
            let p01 = (y1 * src_w + x0) * 4;
            let p11 = (y1 * src_w + x1) * 4;
            let di = (dy * dst_w + dx) * 4;

            for ch in 0..4 {
                let top = src[p00 + ch] as f32 * iwx + src[p10 + ch] as f32 * wx;
                let bot = src[p01 + ch] as f32 * iwx + src[p11 + ch] as f32 * wx;
                out[di + ch] = clamp_u8((top * iwy + bot * wy + 0.5) as i32);
            }
        }
    }
    out
}

/// Convert packed `RGBA8` bytes into `0xAARRGGBB` words compatible with software framebuffers.
pub fn rgba_to_argb_u32(rgba: &[u8]) -> Vec<u32> {
    rgba.chunks_exact(4)
        .map(|px| ((px[3] as u32) << 24) | ((px[0] as u32) << 16) | ((px[1] as u32) << 8) | (px[2] as u32))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media_backends::ColorSpace;

    #[test]
    fn converts_strided_i420_white_and_black_to_rgba() {
        // 2x2 frame with stride padding (Y stride = 4, UV stride = 2)
        let frame = DecodedVideoFrame {
            width: 2,
            height: 2,
            pts_us: 0,
            format: PixelFormat::I420,
            color_space: ColorSpace::Bt709,
            hardware_surface: false,
            planes: vec![
                vec![235, 16, 0, 0, 235, 16, 0, 0], // Row0: white, black (+2 pad)
                vec![128, 0],                        // U neutral (+1 pad)
                vec![128, 0],                        // V neutral (+1 pad)
            ],
            strides: vec![4, 2, 2],
        };
        let rgba = i420_to_rgba(&frame).unwrap();
        assert_eq!(rgba.len(), 16);
        assert!(rgba[0] >= 250 && rgba[1] >= 250 && rgba[2] >= 250 && rgba[3] == 255);
        assert!(rgba[4] <= 2 && rgba[5] <= 2 && rgba[6] <= 2 && rgba[7] == 255);
        let scaled = scale_rgba_nearest(&rgba, 2, 2, 4, 4);
        assert_eq!(scaled.len(), 64);
        let smooth = scale_rgba_bilinear(&rgba, 2, 2, 3, 2);
        assert_eq!(smooth.len(), 24);
        assert!(smooth[4] > 100 && smooth[4] < 160, "midpoint interpolates white and black");
        let argb = rgba_to_argb_u32(&rgba);
        assert_eq!(argb.len(), 4);
    }
}
