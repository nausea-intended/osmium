//! Bridge layer for Osmium host networking, sandbox permissions, and framebuffer surfaces.
//! Adds RFC 7541 HPACK integer/dynamic table codec, cache- & redirect-aware
//! `fetch_with_pipeline`, and explicit host transport readiness diagnostics.

pub mod sandbox;
pub use sandbox::{Permission, PermissionSet};
use sandbox::Font;

pub mod innertube;
#[cfg(feature = "live-net")]
pub mod live_transport;

pub const SDK_VERSION: &str = "3.0.0";
pub const ABI_VERSION: u32 = 3;

pub const PERMISSION_NAMES: [&str; 7] = [
    "net_client",
    "fs_shared_read",
    "fs_shared_write",
    "audio_playback",
    "clipboard_read",
    "system_notify",
    "status_pill",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub name: String,
    pub version: u32,
    pub sdk_version: u32,
    pub permissions: Vec<Permission>,
}

impl Manifest {
    pub fn osmium_default() -> Self {
        Self::new("osmium", 2)
            .require(Permission::NetClient)
            .require(Permission::FsSharedRead)
            .require(Permission::FsSharedWrite)
            .require(Permission::AudioPlayback)
            .require(Permission::ClipboardRead)
            .require(Permission::SystemNotify)
            .require(Permission::StatusPill)
    }

    pub fn new(name: &str, version: u32) -> Self {
        Self { name: name.to_string(), version, sdk_version: ABI_VERSION, permissions: Vec::new() }
    }

    pub fn abi_compatible(&self) -> bool {
        self.sdk_version == ABI_VERSION
    }

    pub fn require(mut self, permission: Permission) -> Self {
        if !self.permissions.contains(&permission) {
            self.permissions.push(permission);
        }
        self
    }

    pub fn permission_set(&self) -> PermissionSet {
        let mut set = PermissionSet::empty();
        for &p in &self.permissions {
            set.insert(p);
        }
        set
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FontFamily {
    #[default]
    Ui,
    Small,
    Title,
    Mono,
}

fn font_for(family: FontFamily) -> Font {
    match family {
        FontFamily::Ui => Font::fallback(20, 15, 9),
        FontFamily::Small => Font::fallback(16, 12, 7),
        FontFamily::Title => Font::fallback(28, 22, 13),
        FontFamily::Mono => Font::fallback(18, 14, 9),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

#[inline]
pub fn alpha_of(color: u32) -> u32 {
    let a = (color >> 24) & 0xFF;
    if a == 0 { 255 } else { a }
}

#[inline]
pub fn blend_argb(dst: u32, color: u32) -> u32 {
    let sa = alpha_of(color);
    if sa >= 255 {
        return 0xFF00_0000 | (color & 0x00FF_FFFF);
    }
    let (sr, sg, sb) = ((color >> 16) & 0xFF, (color >> 8) & 0xFF, color & 0xFF);
    let da = if dst == 0 { 0 } else { (dst >> 24) & 0xFF };
    let (dr, dg, db) = ((dst >> 16) & 0xFF, (dst >> 8) & 0xFF, dst & 0xFF);
    let inv = 255 - sa;
    let out_a = sa + (da * inv + 127) / 255;
    let mix = |s: u32, d: u32| -> u32 { (s * sa + d * inv * da / 255 + 127) / 255 };
    ((out_a.min(255)) << 24) | (mix(sr, dr).min(255) << 16) | (mix(sg, dg).min(255) << 8) | mix(sb, db).min(255)
}

#[derive(Clone, Debug)]
pub struct Canvas {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
    pub clips: Vec<Rect>,
    pub family: FontFamily,
}

impl Canvas {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            pixels: vec![0; (width as usize) * (height as usize)],
            clips: Vec::new(),
            family: FontFamily::Ui,
        }
    }

    fn clip_rect(&self) -> Rect {
        let mut r = Rect { x: 0, y: 0, width: self.width, height: self.height };
        for c in &self.clips {
            let x0 = r.x.max(c.x);
            let y0 = r.y.max(c.y);
            let x1 = (r.x + r.width as i32).min(c.x + c.width as i32);
            let y1 = (r.y + r.height as i32).min(c.y + c.height as i32);
            r = Rect { x: x0, y: y0, width: (x1 - x0).max(0) as u32, height: (y1 - y0).max(0) as u32 };
        }
        r
    }

    pub fn push_clip(&mut self, rect: Rect) {
        let c = self.clip_rect();
        let x0 = rect.x.max(c.x);
        let y0 = rect.y.max(c.y);
        let x1 = (rect.x + rect.width as i32).min(c.x + c.width as i32);
        let y1 = (rect.y + rect.height as i32).min(c.y + c.height as i32);
        self.clips.push(Rect { x: x0, y: y0, width: (x1 - x0).max(0) as u32, height: (y1 - y0).max(0) as u32 });
    }

    pub fn pop_clip(&mut self) {
        self.clips.pop();
    }

    /// Compute the minimal bounding rectangle of pixels that differ from `prev` (Bridge v2.6).
    /// Returns `None` when both canvases are identical; returns full canvas if dimensions changed.
    pub fn diff_dirty_rect(&self, prev: &Canvas) -> Option<Rect> {
        if self.width != prev.width || self.height != prev.height || self.pixels.len() != prev.pixels.len() {
            return Some(Rect { x: 0, y: 0, width: self.width, height: self.height });
        }
        let w = self.width as usize;
        let h = self.height as usize;
        let (mut min_x, mut min_y) = (w, h);
        let (mut max_x, mut max_y) = (0usize, 0usize);
        let mut any = false;
        for y in 0..h {
            let row = y * w;
            for x in 0..w {
                if self.pixels[row + x] != prev.pixels[row + x] {
                    any = true;
                    if x < min_x { min_x = x; }
                    if x > max_x { max_x = x; }
                    if y < min_y { min_y = y; }
                    if y > max_y { max_y = y; }
                }
            }
        }
        if !any {
            None
        } else {
            Some(Rect {
                x: min_x as i32,
                y: min_y as i32,
                width: (max_x - min_x + 1) as u32,
                height: (max_y - min_y + 1) as u32,
            })
        }
    }

    /// Clear the entire canvas in a single vectorized slice fill.
    #[inline]
    pub fn clear_fast(&mut self, color: u32) {
        let argb = if alpha_of(color) >= 255 {
            0xFF00_0000 | (color & 0x00FF_FFFF)
        } else {
            color
        };
        self.pixels.fill(argb);
    }

    /// Reuse the existing pixel buffer and clip stack across frames to avoid reallocations.
    pub fn reset(&mut self, width: u32, height: u32, clear_color: u32) {
        let needed = (width as usize) * (height as usize);
        self.width = width;
        self.height = height;
        self.clips.clear();
        if self.pixels.len() != needed {
            self.pixels.resize(needed, 0);
        }
        self.clear_fast(clear_color);
    }

    /// Current pixel + clip buffer memory footprint in bytes.
    #[inline]
    pub fn memory_bytes(&self) -> usize {
        self.pixels.capacity() * std::mem::size_of::<u32>()
            + self.clips.capacity() * std::mem::size_of::<Rect>()
    }

    pub fn fill(&mut self, rect: Rect, color: u32) {
        let clip = self.clip_rect();
        let x0 = rect.x.max(clip.x);
        let y0 = rect.y.max(clip.y);
        let x1 = (rect.x + rect.width as i32).min(clip.x + clip.width as i32);
        let y1 = (rect.y + rect.height as i32).min(clip.y + clip.height as i32);
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        let w = self.width as usize;
        let len = self.pixels.len();
        let x0u = x0 as usize;
        let x1u = x1 as usize;
        if alpha_of(color) >= 255 {
            let argb = 0xFF00_0000 | (color & 0x00FF_FFFF);
            for y in y0..y1 {
                let start = y as usize * w + x0u;
                let end = (y as usize * w + x1u).min(len);
                if start < end {
                    self.pixels[start..end].fill(argb);
                }
            }
        } else {
            for y in y0..y1 {
                let start = y as usize * w + x0u;
                let end = (y as usize * w + x1u).min(len);
                if start < end {
                    for px in &mut self.pixels[start..end] {
                        *px = blend_argb(*px, color);
                    }
                }
            }
        }
    }

    pub fn fill_rounded_rect(&mut self, rect: Rect, radius: f32, color: u32) {
        if rect.width == 0 || rect.height == 0 {
            return;
        }
        let clip = self.clip_rect();
        let x0 = rect.x.max(clip.x);
        let y0 = rect.y.max(clip.y);
        let x1 = (rect.x + rect.width as i32).min(clip.x + clip.width as i32);
        let y1 = (rect.y + rect.height as i32).min(clip.y + clip.height as i32);
        let hx = rect.width as f32 * 0.5;
        let hy = rect.height as f32 * 0.5;
        let cx = rect.x as f32 + hx;
        let cy = rect.y as f32 + hy;
        let r = radius.min(hx).min(hy).max(0.0);
        for y in y0..y1 {
            for x in x0..x1 {
                let qx = (x as f32 + 0.5 - cx).abs() - (hx - r);
                let qy = (y as f32 + 0.5 - cy).abs() - (hy - r);
                let d = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - r;
                let cov = (0.5 - d).clamp(0.0, 1.0);
                if cov > 0.0 {
                    let a = (alpha_of(color) as f32 * cov) as u32;
                    let c = (a.min(255) << 24) | (color & 0x00FF_FFFF);
                    let idx = y as usize * self.width as usize + x as usize;
                    if idx < self.pixels.len() {
                        self.pixels[idx] = blend_argb(self.pixels[idx], c);
                    }
                }
            }
        }
    }

    /// Fill a rounded rectangle with a smooth vertical linear gradient from `top_color` to `bottom_color`.
    pub fn fill_rounded_gradient(&mut self, rect: Rect, radius: f32, top_color: u32, bottom_color: u32) {
        if rect.width == 0 || rect.height == 0 {
            return;
        }
        let clip = self.clip_rect();
        let x0 = rect.x.max(clip.x);
        let y0 = rect.y.max(clip.y);
        let x1 = (rect.x + rect.width as i32).min(clip.x + clip.width as i32);
        let y1 = (rect.y + rect.height as i32).min(clip.y + clip.height as i32);
        let hx = rect.width as f32 * 0.5;
        let hy = rect.height as f32 * 0.5;
        let cx = rect.x as f32 + hx;
        let cy = rect.y as f32 + hy;
        let r = radius.min(hx).min(hy).max(0.0);
        let ta = alpha_of(top_color) as f32;
        let tr = ((top_color >> 16) & 0xFF) as f32;
        let tg = ((top_color >> 8) & 0xFF) as f32;
        let tb = (top_color & 0xFF) as f32;
        let ba = alpha_of(bottom_color) as f32;
        let br = ((bottom_color >> 16) & 0xFF) as f32;
        let bg = ((bottom_color >> 8) & 0xFF) as f32;
        let bb = (bottom_color & 0xFF) as f32;
        let h_denom = (rect.height.max(1) - 1).max(1) as f32;

        for y in y0..y1 {
            let t = (((y - rect.y) as f32) / h_denom).clamp(0.0, 1.0);
            let inv = 1.0 - t;
            let row_a = ta * inv + ba * t;
            let row_r = (tr * inv + br * t).round() as u32;
            let row_g = (tg * inv + bg * t).round() as u32;
            let row_b = (tb * inv + bb * t).round() as u32;
            let rgb = (row_r.min(255) << 16) | (row_g.min(255) << 8) | row_b.min(255);
            for x in x0..x1 {
                let qx = (x as f32 + 0.5 - cx).abs() - (hx - r);
                let qy = (y as f32 + 0.5 - cy).abs() - (hy - r);
                let d = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - r;
                let cov = (0.5 - d).clamp(0.0, 1.0);
                if cov > 0.0 {
                    let a = (row_a * cov) as u32;
                    let c = (a.min(255) << 24) | rgb;
                    let idx = y as usize * self.width as usize + x as usize;
                    if idx < self.pixels.len() {
                        self.pixels[idx] = blend_argb(self.pixels[idx], c);
                    }
                }
            }
        }
    }

    pub fn stroke_rect(&mut self, rect: Rect, width: u32, color: u32) {
        let w = width.max(1);
        self.fill(Rect { x: rect.x, y: rect.y, width: rect.width, height: w }, color);
        self.fill(Rect { x: rect.x, y: rect.y + rect.height as i32 - w as i32, width: rect.width, height: w }, color);
        self.fill(Rect { x: rect.x, y: rect.y, width: w, height: rect.height }, color);
        self.fill(Rect { x: rect.x + rect.width as i32 - w as i32, y: rect.y, width: w, height: rect.height }, color);
    }

    pub fn stroke_rounded_rect(&mut self, rect: Rect, radius: f32, width: u32, color: u32) {
        if rect.width == 0 || rect.height == 0 {
            return;
        }
        if radius <= 0.5 {
            self.stroke_rect(rect, width, color);
            return;
        }
        let clip = self.clip_rect();
        let x0 = rect.x.max(clip.x);
        let y0 = rect.y.max(clip.y);
        let x1 = (rect.x + rect.width as i32).min(clip.x + clip.width as i32);
        let y1 = (rect.y + rect.height as i32).min(clip.y + clip.height as i32);
        let hx = rect.width as f32 * 0.5;
        let hy = rect.height as f32 * 0.5;
        let cx = rect.x as f32 + hx;
        let cy = rect.y as f32 + hy;
        let r = radius.min(hx).min(hy).max(0.0);
        let stroke = (width.max(1) as f32).min(hx.min(hy));
        for y in y0..y1 {
            for x in x0..x1 {
                let qx = (x as f32 + 0.5 - cx).abs() - (hx - r);
                let qy = (y as f32 + 0.5 - cy).abs() - (hy - r);
                let d = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - r;
                // Signed ring: outer edge at d = 0, inner edge at d = -stroke
                let cov = (0.5 - d).clamp(0.0, 1.0).min((d + stroke + 0.5).clamp(0.0, 1.0));
                if cov > 0.0 {
                    let a = (alpha_of(color) as f32 * cov) as u32;
                    let c = (a.min(255) << 24) | (color & 0x00FF_FFFF);
                    let idx = y as usize * self.width as usize + x as usize;
                    if idx < self.pixels.len() {
                        self.pixels[idx] = blend_argb(self.pixels[idx], c);
                    }
                }
            }
        }
    }

    /// Fill an anti-aliased circle using signed-distance coverage.
    pub fn fill_circle(&mut self, cx: f32, cy: f32, radius: f32, color: u32) {
        if radius <= 0.0 {
            return;
        }
        let clip = self.clip_rect();
        let x0 = ((cx - radius - 1.0).floor() as i32).max(clip.x);
        let y0 = ((cy - radius - 1.0).floor() as i32).max(clip.y);
        let x1 = ((cx + radius + 1.0).ceil() as i32).min(clip.x + clip.width as i32);
        let y1 = ((cy + radius + 1.0).ceil() as i32).min(clip.y + clip.height as i32);
        for y in y0..y1 {
            let dy = (y as f32 + 0.5) - cy;
            for x in x0..x1 {
                let dx = (x as f32 + 0.5) - cx;
                let d = (dx * dx + dy * dy).sqrt() - radius;
                let cov = (0.5 - d).clamp(0.0, 1.0);
                if cov > 0.0 {
                    let a = (alpha_of(color) as f32 * cov) as u32;
                    let c = (a.min(255) << 24) | (color & 0x00FF_FFFF);
                    let idx = y as usize * self.width as usize + x as usize;
                    if idx < self.pixels.len() {
                        self.pixels[idx] = blend_argb(self.pixels[idx], c);
                    }
                }
            }
        }
    }

    /// Stroke an anti-aliased circle ring of thickness `width`.
    pub fn stroke_circle(&mut self, cx: f32, cy: f32, radius: f32, width: u32, color: u32) {
        if radius <= 0.0 {
            return;
        }
        let stroke = (width.max(1) as f32).min(radius);
        let clip = self.clip_rect();
        let x0 = ((cx - radius - 1.0).floor() as i32).max(clip.x);
        let y0 = ((cy - radius - 1.0).floor() as i32).max(clip.y);
        let x1 = ((cx + radius + 1.0).ceil() as i32).min(clip.x + clip.width as i32);
        let y1 = ((cy + radius + 1.0).ceil() as i32).min(clip.y + clip.height as i32);
        for y in y0..y1 {
            let dy = (y as f32 + 0.5) - cy;
            for x in x0..x1 {
                let dx = (x as f32 + 0.5) - cx;
                let d = (dx * dx + dy * dy).sqrt() - radius;
                let cov = (0.5 - d).clamp(0.0, 1.0).min((d + stroke + 0.5).clamp(0.0, 1.0));
                if cov > 0.0 {
                    let a = (alpha_of(color) as f32 * cov) as u32;
                    let c = (a.min(255) << 24) | (color & 0x00FF_FFFF);
                    let idx = y as usize * self.width as usize + x as usize;
                    if idx < self.pixels.len() {
                        self.pixels[idx] = blend_argb(self.pixels[idx], c);
                    }
                }
            }
        }
    }

    /// Rasterize a filled triangle (winding-independent) with clip-rect bounds.
    pub fn fill_triangle(&mut self, p0: (f32, f32), p1: (f32, f32), p2: (f32, f32), color: u32) {
        let clip = self.clip_rect();
        let min_x = p0.0.min(p1.0).min(p2.0).floor() as i32;
        let min_y = p0.1.min(p1.1).min(p2.1).floor() as i32;
        let max_x = p0.0.max(p1.0).max(p2.0).ceil() as i32;
        let max_y = p0.1.max(p1.1).max(p2.1).ceil() as i32;
        let x0 = min_x.max(clip.x);
        let y0 = min_y.max(clip.y);
        let x1 = max_x.min(clip.x + clip.width as i32);
        let y1 = max_y.min(clip.y + clip.height as i32);
        let edge = |a: (f32, f32), b: (f32, f32), px: f32, py: f32| -> f32 {
            (px - a.0) * (b.1 - a.1) - (py - a.1) * (b.0 - a.0)
        };
        let area = edge(p0, p1, p2.0, p2.1);
        if area.abs() < 1e-5 {
            return;
        }
        let sign = if area >= 0.0 { 1.0 } else { -1.0 };
        for y in y0..y1 {
            let py = y as f32 + 0.5;
            for x in x0..x1 {
                let px = x as f32 + 0.5;
                let w0 = edge(p1, p2, px, py) * sign;
                let w1 = edge(p2, p0, px, py) * sign;
                let w2 = edge(p0, p1, px, py) * sign;
                if w0 >= 0.0 && w1 >= 0.0 && w2 >= 0.0 {
                    let idx = y as usize * self.width as usize + x as usize;
                    if idx < self.pixels.len() {
                        self.pixels[idx] = blend_argb(self.pixels[idx], color);
                    }
                }
            }
        }
    }

    /// Rasterize an anti-aliased diagonal line using Xiaolin Wu's coverage algorithm.
    pub fn line_aa(&mut self, mut x0: f32, mut y0: f32, mut x1: f32, mut y1: f32, color: u32) {
        let base_a = ((color >> 24) & 0xFF) as f32;
        if base_a <= 0.0 {
            return;
        }
        let rgb = color & 0x00FF_FFFF;
        let clip = self.clip_rect();
        let plot = |buf: &mut [u32], w: u32, px: i32, py: i32, cov: f32| {
            if cov <= 0.0
                || px < clip.x
                || py < clip.y
                || px >= clip.x + clip.width as i32
                || py >= clip.y + clip.height as i32
            {
                return;
            }
            let a = (base_a * cov.clamp(0.0, 1.0)).round() as u32;
            if a == 0 {
                return;
            }
            let idx = py as usize * w as usize + px as usize;
            if idx < buf.len() {
                buf[idx] = blend_argb(buf[idx], (a << 24) | rgb);
            }
        };

        let steep = (y1 - y0).abs() > (x1 - x0).abs();
        if steep {
            std::mem::swap(&mut x0, &mut y0);
            std::mem::swap(&mut x1, &mut y1);
        }
        if x0 > x1 {
            std::mem::swap(&mut x0, &mut x1);
            std::mem::swap(&mut y0, &mut y1);
        }
        let dx = x1 - x0;
        let dy = y1 - y0;
        let gradient = if dx.abs() < 1e-5 { 1.0 } else { dy / dx };
        let w = self.width;
        let mut inter_y = y0;
        let start_x = x0.floor() as i32;
        let end_x = x1.ceil() as i32;
        for x in start_x..=end_x {
            let iy = inter_y.floor() as i32;
            let f = inter_y - inter_y.floor();
            if steep {
                plot(&mut self.pixels, w, iy, x, 1.0 - f);
                plot(&mut self.pixels, w, iy + 1, x, f);
            } else {
                plot(&mut self.pixels, w, x, iy, 1.0 - f);
                plot(&mut self.pixels, w, x, iy + 1, f);
            }
            inter_y += gradient;
        }
    }

    /// Blit an ARGB source image scaled onto `dst` using bilinear interpolation and alpha compositing.
    pub fn blit_scaled(&mut self, src: &[u32], src_w: u32, src_h: u32, dst: Rect) {
        if src_w == 0 || src_h == 0 || dst.width == 0 || dst.height == 0 {
            return;
        }
        if src.len() < (src_w as usize) * (src_h as usize) {
            return;
        }
        let clip = self.clip_rect();
        let x0 = dst.x.max(clip.x);
        let y0 = dst.y.max(clip.y);
        let x1 = (dst.x + dst.width as i32).min(clip.x + clip.width as i32);
        let y1 = (dst.y + dst.height as i32).min(clip.y + clip.height as i32);
        let sample = |sx: u32, sy: u32| -> u32 {
            src[sy.min(src_h - 1) as usize * src_w as usize + sx.min(src_w - 1) as usize]
        };
        let scale_x = if dst.width > 1 { (src_w - 1) as f32 / (dst.width - 1) as f32 } else { 0.0 };
        let scale_y = if dst.height > 1 { (src_h - 1) as f32 / (dst.height - 1) as f32 } else { 0.0 };
        for y in y0..y1 {
            let fy = (y - dst.y) as f32 * scale_y;
            let sy0 = fy.floor() as u32;
            let ty = fy - sy0 as f32;
            for x in x0..x1 {
                let fx = (x - dst.x) as f32 * scale_x;
                let sx0 = fx.floor() as u32;
                let tx = fx - sx0 as f32;
                let c00 = sample(sx0, sy0);
                let c10 = sample(sx0 + 1, sy0);
                let c01 = sample(sx0, sy0 + 1);
                let c11 = sample(sx0 + 1, sy0 + 1);
                let lerp_ch = |shift: u32| -> u32 {
                    let v00 = ((c00 >> shift) & 0xFF) as f32;
                    let v10 = ((c10 >> shift) & 0xFF) as f32;
                    let v01 = ((c01 >> shift) & 0xFF) as f32;
                    let v11 = ((c11 >> shift) & 0xFF) as f32;
                    let top = v00 + (v10 - v00) * tx;
                    let bot = v01 + (v11 - v01) * tx;
                    (top + (bot - top) * ty).round().clamp(0.0, 255.0) as u32
                };
                let color = (lerp_ch(24) << 24) | (lerp_ch(16) << 16) | (lerp_ch(8) << 8) | lerp_ch(0);
                let idx = y as usize * self.width as usize + x as usize;
                if idx < self.pixels.len() {
                    self.pixels[idx] = blend_argb(self.pixels[idx], color);
                }
            }
        }
    }

    /// Apply a separable ARGB box blur over the canvas (supports CSS `filter: blur()`).
    pub fn box_blur(&mut self, radius: usize) {
        if radius == 0 || self.width == 0 || self.height == 0 {
            return;
        }
        let w = self.width as usize;
        let h = self.height as usize;
        let r = radius as isize;
        let mut horiz = vec![0u32; self.pixels.len()];

        for y in 0..h {
            let row = y * w;
            for x in 0..w {
                let mut sa = 0u32;
                let mut sr = 0u32;
                let mut sg = 0u32;
                let mut sb = 0u32;
                let mut count = 0u32;
                for dx in -r..=r {
                    let sx = (x as isize + dx).clamp(0, (w - 1) as isize) as usize;
                    let c = self.pixels[row + sx];
                    sa += (c >> 24) & 0xFF;
                    sr += (c >> 16) & 0xFF;
                    sg += (c >> 8) & 0xFF;
                    sb += c & 0xFF;
                    count += 1;
                }
                horiz[row + x] = ((sa / count) << 24)
                    | ((sr / count) << 16)
                    | ((sg / count) << 8)
                    | (sb / count);
            }
        }

        for y in 0..h {
            for x in 0..w {
                let mut sa = 0u32;
                let mut sr = 0u32;
                let mut sg = 0u32;
                let mut sb = 0u32;
                let mut count = 0u32;
                for dy in -r..=r {
                    let sy = (y as isize + dy).clamp(0, (h - 1) as isize) as usize;
                    let c = horiz[sy * w + x];
                    sa += (c >> 24) & 0xFF;
                    sr += (c >> 16) & 0xFF;
                    sg += (c >> 8) & 0xFF;
                    sb += c & 0xFF;
                    count += 1;
                }
                self.pixels[y * w + x] = ((sa / count) << 24)
                    | ((sr / count) << 16)
                    | ((sg / count) << 8)
                    | (sb / count);
            }
        }
    }

    /// Convert RGB channels to BT.709 grayscale luminance while preserving alpha.
    pub fn to_grayscale(&mut self) {
        for px in &mut self.pixels {
            let a = *px & 0xFF00_0000;
            let r = ((*px >> 16) & 0xFF) as f32;
            let g = ((*px >> 8) & 0xFF) as f32;
            let b = (*px & 0xFF) as f32;
            let lum = (0.2126 * r + 0.7152 * g + 0.0722 * b).round().clamp(0.0, 255.0) as u32;
            *px = a | (lum << 16) | (lum << 8) | lum;
        }
    }

    /// Invert RGB channels while preserving alpha (supports CSS `filter: invert(1)`).
    pub fn invert_colors(&mut self) {
        for px in &mut self.pixels {
            let a = *px & 0xFF00_0000;
            let rgb = *px & 0x00FF_FFFF;
            *px = a | (!rgb & 0x00FF_FFFF);
        }
    }

    /// Apply W3C CSS `filter: sepia(amount)` matrix (`amount` in `[0, 1]`) preserving alpha.
    pub fn apply_sepia(&mut self, amount: f32) {
        let t = amount.clamp(0.0, 1.0);
        let inv = 1.0 - t;
        for px in &mut self.pixels {
            let a = *px & 0xFF00_0000;
            let r = ((*px >> 16) & 0xFF) as f32;
            let g = ((*px >> 8) & 0xFF) as f32;
            let b = (*px & 0xFF) as f32;
            let sr = r * (0.393 + 0.607 * inv) + g * (0.769 * t) + b * (0.189 * t);
            let sg = r * (0.349 * t) + g * (0.686 + 0.314 * inv) + b * (0.168 * t);
            let sb = r * (0.272 * t) + g * (0.534 * t) + b * (0.131 + 0.869 * inv);
            let nr = sr.round().clamp(0.0, 255.0) as u32;
            let ng = sg.round().clamp(0.0, 255.0) as u32;
            let nb = sb.round().clamp(0.0, 255.0) as u32;
            *px = a | (nr << 16) | (ng << 8) | nb;
        }
    }

    /// Scale RGB brightness (`factor = 1.0` unchanged, `0.0` black) while preserving alpha.
    pub fn apply_brightness(&mut self, factor: f32) {
        let f = factor.max(0.0);
        for px in &mut self.pixels {
            let a = *px & 0xFF00_0000;
            let nr = ((((*px >> 16) & 0xFF) as f32) * f).round().clamp(0.0, 255.0) as u32;
            let ng = ((((*px >> 8) & 0xFF) as f32) * f).round().clamp(0.0, 255.0) as u32;
            let nb = (((*px & 0xFF) as f32) * f).round().clamp(0.0, 255.0) as u32;
            *px = a | (nr << 16) | (ng << 8) | nb;
        }
    }

    /// Adjust RGB contrast around midpoint `127.5` (`factor = 1.0` unchanged) while preserving alpha.
    pub fn apply_contrast(&mut self, factor: f32) {
        let f = factor.max(0.0);
        let adj = |ch: u32| -> u32 {
            ((ch as f32 - 127.5) * f + 127.5).round().clamp(0.0, 255.0) as u32
        };
        for px in &mut self.pixels {
            let a = *px & 0xFF00_0000;
            let nr = adj((*px >> 16) & 0xFF);
            let ng = adj((*px >> 8) & 0xFF);
            let nb = adj(*px & 0xFF);
            *px = a | (nr << 16) | (ng << 8) | nb;
        }
    }

    /// Apply W3C CSS `filter: saturate(amount)` matrix (`1.0` = unchanged, `0.0` = grayscale) preserving alpha.
    pub fn apply_saturate(&mut self, amount: f32) {
        let s = amount.max(0.0);
        let m00 = 0.213 + 0.787 * s;
        let m01 = 0.715 - 0.715 * s;
        let m02 = 0.072 - 0.072 * s;
        let m10 = 0.213 - 0.213 * s;
        let m11 = 0.715 + 0.285 * s;
        let m12 = 0.072 - 0.072 * s;
        let m20 = 0.213 - 0.213 * s;
        let m21 = 0.715 - 0.715 * s;
        let m22 = 0.072 + 0.928 * s;
        for px in &mut self.pixels {
            let a = *px & 0xFF00_0000;
            let r = ((*px >> 16) & 0xFF) as f32;
            let g = ((*px >> 8) & 0xFF) as f32;
            let b = (*px & 0xFF) as f32;
            let nr = (r * m00 + g * m01 + b * m02).round().clamp(0.0, 255.0) as u32;
            let ng = (r * m10 + g * m11 + b * m12).round().clamp(0.0, 255.0) as u32;
            let nb = (r * m20 + g * m21 + b * m22).round().clamp(0.0, 255.0) as u32;
            *px = a | (nr << 16) | (ng << 8) | nb;
        }
    }

    /// Apply W3C CSS `filter: hue-rotate(deg)` luminance-preserving rotation matrix preserving alpha.
    pub fn apply_hue_rotate(&mut self, degrees: f32) {
        let rad = degrees.to_radians();
        let cos = rad.cos();
        let sin = rad.sin();
        let m00 = 0.213 + cos * 0.787 - sin * 0.213;
        let m01 = 0.715 - cos * 0.715 - sin * 0.715;
        let m02 = 0.072 - cos * 0.072 + sin * 0.928;
        let m10 = 0.213 - cos * 0.213 + sin * 0.143;
        let m11 = 0.715 + cos * 0.285 + sin * 0.140;
        let m12 = 0.072 - cos * 0.072 - sin * 0.283;
        let m20 = 0.213 - cos * 0.213 - sin * 0.787;
        let m21 = 0.715 - cos * 0.715 + sin * 0.715;
        let m22 = 0.072 + cos * 0.928 + sin * 0.072;
        for px in &mut self.pixels {
            let a = *px & 0xFF00_0000;
            let r = ((*px >> 16) & 0xFF) as f32;
            let g = ((*px >> 8) & 0xFF) as f32;
            let b = (*px & 0xFF) as f32;
            let nr = (r * m00 + g * m01 + b * m02).round().clamp(0.0, 255.0) as u32;
            let ng = (r * m10 + g * m11 + b * m12).round().clamp(0.0, 255.0) as u32;
            let nb = (r * m20 + g * m21 + b * m22).round().clamp(0.0, 255.0) as u32;
            *px = a | (nr << 16) | (ng << 8) | nb;
        }
    }

    /// Composite an 8-bit coverage alpha mask tinted with `color` into `dst` (for AA vector/glyph caches).
    pub fn blit_alpha_mask(&mut self, dst: Rect, mask: &[u8], mask_w: u32, mask_h: u32, color: u32) {
        if dst.width == 0 || dst.height == 0 || mask_w == 0 || mask_h == 0 || mask.is_empty() {
            return;
        }
        let base_a = alpha_of(color);
        if base_a == 0 {
            return;
        }
        let clip = self.clip_rect();
        let x0 = dst.x.max(clip.x);
        let y0 = dst.y.max(clip.y);
        let x1 = (dst.x + dst.width as i32).min(clip.x + clip.width as i32);
        let y1 = (dst.y + dst.height as i32).min(clip.y + clip.height as i32);
        for py in y0..y1 {
            let sy = (((py - dst.y) as u64 * mask_h as u64) / dst.height as u64).min(mask_h as u64 - 1) as usize;
            let row_off = py as usize * self.width as usize;
            for px in x0..x1 {
                let sx = (((px - dst.x) as u64 * mask_w as u64) / dst.width as u64).min(mask_w as u64 - 1) as usize;
                let cov = *mask.get(sy * mask_w as usize + sx).unwrap_or(&0) as u32;
                if cov == 0 {
                    continue;
                }
                let eff_a = (base_a * cov + 127) / 255;
                let tinted = (eff_a << 24) | (color & 0x00FF_FFFF);
                let idx = row_off + px as usize;
                self.pixels[idx] = blend_argb(self.pixels[idx], tinted);
            }
        }
    }

    /// Scale all pixel alpha values on the canvas by `factor` (`0.0..=1.0`), useful for layer fades.
    pub fn apply_opacity(&mut self, factor: f32) {
        let f = factor.clamp(0.0, 1.0);
        for px in &mut self.pixels {
            let a = ((*px >> 24) & 0xFF) as f32;
            let na = (a * f).round().clamp(0.0, 255.0) as u32;
            *px = (na << 24) | (*px & 0x00FF_FFFF);
        }
    }

    /// Rasterize a subpixel anti-aliased filled disc using 1px smooth SDF edge falloff.
    pub fn fill_circle_aa(&mut self, cx: f32, cy: f32, radius: f32, color: u32) {
        let base_a = alpha_of(color);
        if base_a == 0 || radius <= 0.0 {
            return;
        }
        let clip = self.clip_rect();
        let x0 = ((cx - radius - 1.0).floor() as i32).max(clip.x);
        let y0 = ((cy - radius - 1.0).floor() as i32).max(clip.y);
        let x1 = ((cx + radius + 1.0).ceil() as i32).min(clip.x + clip.width as i32);
        let y1 = ((cy + radius + 1.0).ceil() as i32).min(clip.y + clip.height as i32);
        let rgb = color & 0x00FF_FFFF;
        for py in y0..y1 {
            let dy = py as f32 + 0.5 - cy;
            let row_off = py as usize * self.width as usize;
            for px in x0..x1 {
                let dx = px as f32 + 0.5 - cx;
                let dist = (dx * dx + dy * dy).sqrt();
                let cov = (radius + 0.5 - dist).clamp(0.0, 1.0);
                if cov <= 0.0 {
                    continue;
                }
                let eff_a = ((base_a as f32) * cov).round().clamp(0.0, 255.0) as u32;
                let idx = row_off + px as usize;
                self.pixels[idx] = blend_argb(self.pixels[idx], (eff_a << 24) | rgb);
            }
        }
    }

    /// Rasterize a smooth cubic Bezier curve `p0 -> p3` with control points `p1`, `p2` via AA segments.
    pub fn draw_cubic_bezier(
        &mut self,
        p0: (f32, f32),
        p1: (f32, f32),
        p2: (f32, f32),
        p3: (f32, f32),
        steps: usize,
        color: u32,
    ) {
        let segs = steps.clamp(4, 128);
        let eval = |t: f32| -> (f32, f32) {
            let u = 1.0 - t;
            let u2 = u * u;
            let t2 = t * t;
            let b0 = u2 * u;
            let b1 = 3.0 * u2 * t;
            let b2 = 3.0 * u * t2;
            let b3 = t2 * t;
            (
                b0 * p0.0 + b1 * p1.0 + b2 * p2.0 + b3 * p3.0,
                b0 * p0.1 + b1 * p1.1 + b2 * p2.1 + b3 * p3.1,
            )
        };
        let mut prev = p0;
        for s in 1..=segs {
            let cur = eval(s as f32 / segs as f32);
            self.line_aa(prev.0, prev.1, cur.0, cur.1, color);
            prev = cur;
        }
    }

    pub fn line(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, thickness: u32, color: u32) {
        let t = thickness.max(1) as i32;
        if y0 == y1 {
            self.fill(Rect { x: x0.min(x1), y: y0, width: (x1 - x0).unsigned_abs().max(1), height: t as u32 }, color);
            return;
        }
        if x0 == x1 {
            self.fill(Rect { x: x0, y: y0.min(y1), width: t as u32, height: (y1 - y0).unsigned_abs().max(1) }, color);
            return;
        }
        let mut cx = x0;
        let mut cy = y0;
        let dx = (x1 - x0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let dy = -(y1 - y0).abs();
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        let half = t / 2;
        let step_budget = (dx + (-dy) + 2) as usize;
        for _ in 0..step_budget {
            self.fill(Rect { x: cx - half, y: cy - half, width: t as u32, height: t as u32 }, color);
            if cx == x1 && cy == y1 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                cx += sx;
            }
            if e2 <= dx {
                err += dx;
                cy += sy;
            }
        }
    }

    pub fn text_line_height(&self, family: FontFamily, scale: f32) -> f32 {
        font_for(family).line_height as f32 * scale.max(0.05)
    }

    pub fn measure_text(&self, text: &str, scale: f32, family: FontFamily) -> f32 {
        let font = font_for(family);
        let scale = scale.max(0.05);
        text.chars().count() as f32 * font.advance_px as f32 * scale
    }

    pub fn draw_text(&mut self, x: i32, y: i32, text: &str, color: u32, scale: f32, family: FontFamily) -> f32 {
        let w = self.measure_text(text, scale, family);
        let h = (self.text_line_height(family, scale) * 0.65).max(3.0) as u32;
        if !text.trim().is_empty() && w > 0.0 {
            let ink = ((alpha_of(color) / 3) << 24) | (color & 0x00FF_FFFF);
            self.fill(Rect { x, y: y + 2, width: w.ceil() as u32, height: h }, ink);
        }
        w
    }

    /// Composite a tightly packed RGBA8 video/image frame into `dest` using nearest-neighbor scaling
    /// and Porter-Duff source-over alpha blending for transparent pixels.
    pub fn blit_rgba_rect(&mut self, dest: Rect, src_rgba: &[u8], src_w: u32, src_h: u32) {
        if dest.width == 0 || dest.height == 0 || src_w == 0 || src_h == 0 {
            return;
        }
        if src_rgba.len() < (src_w as usize) * (src_h as usize) * 4 {
            return;
        }
        let clip = self.clip_rect();
        let x0 = dest.x.max(clip.x);
        let y0 = dest.y.max(clip.y);
        let x1 = (dest.x + dest.width as i32).min(clip.x + clip.width as i32);
        let y1 = (dest.y + dest.height as i32).min(clip.y + clip.height as i32);
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        for dy in y0..y1 {
            let rel_y = (dy - dest.y) as usize;
            let sy = (rel_y * src_h as usize) / dest.height as usize;
            let row = dy as usize * self.width as usize;
            for dx in x0..x1 {
                let rel_x = (dx - dest.x) as usize;
                let sx = (rel_x * src_w as usize) / dest.width as usize;
                let si = (sy * src_w as usize + sx) * 4;
                let sa = src_rgba[si + 3];
                if sa == 0 {
                    continue;
                }
                let idx = row + dx as usize;
                if idx >= self.pixels.len() {
                    continue;
                }
                let argb = ((sa as u32) << 24)
                    | ((src_rgba[si] as u32) << 16)
                    | ((src_rgba[si + 1] as u32) << 8)
                    | (src_rgba[si + 2] as u32);
                self.pixels[idx] = if sa == 255 {
                    argb
                } else {
                    blend_argb(self.pixels[idx], argb)
                };
            }
        }
    }

    /// Composite an RGBA8 frame using bilinear filtering and source-over alpha blending.
    pub fn blit_rgba_rect_bilinear(&mut self, dest: Rect, src_rgba: &[u8], src_w: u32, src_h: u32) {
        if dest.width == 0 || dest.height == 0 || src_w == 0 || src_h == 0 {
            return;
        }
        if src_rgba.len() < (src_w as usize) * (src_h as usize) * 4 {
            return;
        }
        let clip = self.clip_rect();
        let x0 = dest.x.max(clip.x);
        let y0 = dest.y.max(clip.y);
        let x1 = (dest.x + dest.width as i32).min(clip.x + clip.width as i32);
        let y1 = (dest.y + dest.height as i32).min(clip.y + clip.height as i32);
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        let max_sx = (src_w - 1) as f32;
        let max_sy = (src_h - 1) as f32;
        let scale_x = src_w as f32 / dest.width as f32;
        let scale_y = src_h as f32 / dest.height as f32;
        for dy in y0..y1 {
            let fy = (((dy - dest.y) as f32 + 0.5) * scale_y - 0.5).clamp(0.0, max_sy);
            let sy0 = fy.floor() as usize;
            let sy1 = (sy0 + 1).min(src_h as usize - 1);
            let wy = fy - sy0 as f32;
            let row = dy as usize * self.width as usize;
            for dx in x0..x1 {
                let fx = (((dx - dest.x) as f32 + 0.5) * scale_x - 0.5).clamp(0.0, max_sx);
                let sx0 = fx.floor() as usize;
                let sx1 = (sx0 + 1).min(src_w as usize - 1);
                let wx = fx - sx0 as f32;
                let sample = |x: usize, y: usize| -> [f32; 4] {
                    let i = (y * src_w as usize + x) * 4;
                    [src_rgba[i] as f32, src_rgba[i + 1] as f32, src_rgba[i + 2] as f32, src_rgba[i + 3] as f32]
                };
                let p00 = sample(sx0, sy0);
                let p10 = sample(sx1, sy0);
                let p01 = sample(sx0, sy1);
                let p11 = sample(sx1, sy1);
                let lerp4 = |c: usize| -> u32 {
                    let top = p00[c] + (p10[c] - p00[c]) * wx;
                    let bot = p01[c] + (p11[c] - p01[c]) * wx;
                    (top + (bot - top) * wy).round().clamp(0.0, 255.0) as u32
                };
                let sa = lerp4(3);
                if sa == 0 {
                    continue;
                }
                let idx = row + dx as usize;
                if idx >= self.pixels.len() {
                    continue;
                }
                let argb = (sa << 24) | (lerp4(0) << 16) | (lerp4(1) << 8) | lerp4(2);
                self.pixels[idx] = if sa == 255 {
                    argb
                } else {
                    blend_argb(self.pixels[idx], argb)
                };
            }
        }
    }
}

pub mod net {
    use super::{Permission, PermissionSet};

    /// Host transport capability flags reported to Forge & Prism.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
    pub struct TransportCapabilities {
        pub http1_1: bool,
        pub http2: bool,
        pub http3_quic: bool,
        pub tls1_3: bool,
        pub brotli: bool,
        pub websocket: bool,
    }

    /// RFC 9113 HTTP/2 9-byte frame header for multiplexed YouTube requests.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Http2FrameHeader {
        /// 24-bit payload length (max 16_777_215 bytes).
        pub length: u32,
        pub frame_type: u8,
        pub flags: u8,
        /// 31-bit stream identifier (highest bit reserved/cleared).
        pub stream_id: u32,
    }

    impl Http2FrameHeader {
        pub const TYPE_DATA: u8 = 0x0;
        pub const TYPE_HEADERS: u8 = 0x1;
        pub const TYPE_SETTINGS: u8 = 0x4;
        pub const TYPE_PING: u8 = 0x6;
        pub const TYPE_WINDOW_UPDATE: u8 = 0x8;

        pub fn encode(self) -> [u8; 9] {
            let len = self.length & 0x00FF_FFFF;
            let sid = self.stream_id & 0x7FFF_FFFF;
            [
                ((len >> 16) & 0xFF) as u8,
                ((len >> 8) & 0xFF) as u8,
                (len & 0xFF) as u8,
                self.frame_type,
                self.flags,
                ((sid >> 24) & 0xFF) as u8,
                ((sid >> 16) & 0xFF) as u8,
                ((sid >> 8) & 0xFF) as u8,
                (sid & 0xFF) as u8,
            ]
        }

        pub fn decode(bytes: &[u8]) -> Option<Self> {
            if bytes.len() < 9 {
                return None;
            }
            let length = ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | (bytes[2] as u32);
            let frame_type = bytes[3];
            let flags = bytes[4];
            let stream_id = (((bytes[5] as u32) << 24)
                | ((bytes[6] as u32) << 16)
                | ((bytes[7] as u32) << 8)
                | (bytes[8] as u32))
                & 0x7FFF_FFFF;
            Some(Self { length, frame_type, flags, stream_id })
        }

        pub fn is_settings_ack(&self) -> bool {
            self.frame_type == Self::TYPE_SETTINGS && (self.flags & 0x1) != 0
        }

        /// Encode a complete 13-byte HTTP/2 `WINDOW_UPDATE` frame (9-byte header + 4-byte increment).
        pub fn encode_window_update(stream_id: u32, increment: u32) -> [u8; 13] {
            let hdr = Self {
                length: 4,
                frame_type: Self::TYPE_WINDOW_UPDATE,
                flags: 0,
                stream_id,
            }
            .encode();
            let inc = (increment & 0x7FFF_FFFF).to_be_bytes();
            [
                hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], hdr[5], hdr[6], hdr[7], hdr[8],
                inc[0], inc[1], inc[2], inc[3],
            ]
        }
    }

    /// RFC 9113 §7 HTTP/2 error codes returned by `RST_STREAM` and `GOAWAY`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum H2ErrorCode {
        NoError,
        ProtocolError,
        InternalError,
        FlowControlError,
        StreamClosed,
        RefusedStream,
        Cancel,
        Unknown(u32),
    }

    impl H2ErrorCode {
        pub fn from_u32(code: u32) -> Self {
            match code {
                0x0 => Self::NoError,
                0x1 => Self::ProtocolError,
                0x2 => Self::InternalError,
                0x3 => Self::FlowControlError,
                0x5 => Self::StreamClosed,
                0x7 => Self::RefusedStream,
                0x8 => Self::Cancel,
                other => Self::Unknown(other),
            }
        }
    }

    /// ALPN protocol identifiers negotiated over TLS 1.3.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AlpnProtocol {
        Http3,
        Http2,
        Http1_1,
    }

    impl AlpnProtocol {
        pub fn wire_id(self) -> &'static [u8] {
            match self {
                Self::Http3 => b"h3",
                Self::Http2 => b"h2",
                Self::Http1_1 => b"http/1.1",
            }
        }
    }

    /// Complete RFC 7541 Appendix A HPACK static table (indices 1..=61).
    pub fn hpack_static_entry(index: usize) -> Option<(&'static str, &'static str)> {
        match index {
            1 => Some((":authority", "")),
            2 => Some((":method", "GET")),
            3 => Some((":method", "POST")),
            4 => Some((":path", "/")),
            5 => Some((":path", "/index.html")),
            6 => Some((":scheme", "http")),
            7 => Some((":scheme", "https")),
            8 => Some((":status", "200")),
            9 => Some((":status", "204")),
            10 => Some((":status", "206")),
            11 => Some((":status", "304")),
            12 => Some((":status", "400")),
            13 => Some((":status", "404")),
            14 => Some((":status", "500")),
            15 => Some(("accept-charset", "")),
            16 => Some(("accept-encoding", "gzip, deflate")),
            17 => Some(("accept-language", "")),
            18 => Some(("accept-ranges", "")),
            19 => Some(("accept", "")),
            20 => Some(("access-control-allow-origin", "")),
            21 => Some(("age", "")),
            22 => Some(("allow", "")),
            23 => Some(("authorization", "")),
            24 => Some(("cache-control", "")),
            25 => Some(("content-disposition", "")),
            26 => Some(("content-encoding", "")),
            27 => Some(("content-language", "")),
            28 => Some(("content-length", "")),
            29 => Some(("content-location", "")),
            30 => Some(("content-range", "")),
            31 => Some(("content-type", "")),
            32 => Some(("cookie", "")),
            33 => Some(("date", "")),
            34 => Some(("etag", "")),
            35 => Some(("expect", "")),
            36 => Some(("expires", "")),
            37 => Some(("from", "")),
            38 => Some(("host", "")),
            39 => Some(("if-match", "")),
            40 => Some(("if-modified-since", "")),
            41 => Some(("if-none-match", "")),
            42 => Some(("if-range", "")),
            43 => Some(("if-unmodified-since", "")),
            44 => Some(("last-modified", "")),
            45 => Some(("link", "")),
            46 => Some(("location", "")),
            47 => Some(("max-forwards", "")),
            48 => Some(("proxy-authenticate", "")),
            49 => Some(("proxy-authorization", "")),
            50 => Some(("range", "")),
            51 => Some(("referer", "")),
            52 => Some(("refresh", "")),
            53 => Some(("retry-after", "")),
            54 => Some(("server", "")),
            55 => Some(("set-cookie", "")),
            56 => Some(("strict-transport-security", "")),
            57 => Some(("transfer-encoding", "")),
            58 => Some(("user-agent", "")),
            59 => Some(("vary", "")),
            60 => Some(("via", "")),
            61 => Some(("www-authenticate", "")),
            _ => None,
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct CacheEntry {
        pub url: String,
        pub etag: Option<String>,
        pub expires_at_sec: u64,
        pub bytes: usize,
        pub body: Vec<u8>,
    }

    /// Bounded HTTP resource cache with freshness and ETag conditional revalidation
    /// to avoid re-fetching heavy JS bundles and thumbnails on repeat visits.
    #[derive(Clone, Debug)]
    pub struct HttpCache {
        max_bytes: usize,
        used_bytes: usize,
        entries: Vec<CacheEntry>,
    }

    impl HttpCache {
        pub fn new(max_bytes: usize) -> Self {
            Self { max_bytes, used_bytes: 0, entries: Vec::new() }
        }

        pub fn put(&mut self, entry: CacheEntry) {
            if entry.bytes > self.max_bytes {
                return;
            }
            self.entries.retain(|e| {
                if e.url == entry.url {
                    self.used_bytes = self.used_bytes.saturating_sub(e.bytes);
                    false
                } else {
                    true
                }
            });
            self.used_bytes = self.used_bytes.saturating_add(entry.bytes);
            self.entries.push(entry);
            while self.used_bytes > self.max_bytes && !self.entries.is_empty() {
                let evicted = self.entries.remove(0);
                self.used_bytes = self.used_bytes.saturating_sub(evicted.bytes);
            }
        }

        pub fn get_fresh(&self, url: &str, now_sec: u64) -> Option<&CacheEntry> {
            self.entries.iter().find(|e| e.url == url && now_sec < e.expires_at_sec)
        }

        /// Freshness lookup that promotes a cache hit to most-recently-used for true LRU eviction.
        pub fn get_fresh_lru(&mut self, url: &str, now_sec: u64) -> Option<&CacheEntry> {
            let pos = self.entries.iter().position(|e| e.url == url && now_sec < e.expires_at_sec)?;
            let last = self.entries.len() - 1;
            if pos != last {
                let entry = self.entries.remove(pos);
                self.entries.push(entry);
            }
            self.entries.last()
        }

        /// Eagerly drop expired entries and return the number removed.
        pub fn prune_expired(&mut self, now_sec: u64) -> usize {
            let before = self.entries.len();
            let mut used = 0usize;
            self.entries.retain(|e| {
                let keep = now_sec < e.expires_at_sec;
                if keep {
                    used += e.bytes;
                }
                keep
            });
            self.used_bytes = used;
            before.saturating_sub(self.entries.len())
        }

        pub fn if_none_match(&self, url: &str) -> Option<&str> {
            self.entries.iter().find(|e| e.url == url).and_then(|e| e.etag.as_deref())
        }

        pub fn used_bytes(&self) -> usize {
            self.used_bytes
        }
    }

    /// Origin-keyed keep-alive / multiplexed connection pool for parallel asset loads.
    #[derive(Clone, Debug)]
    pub struct ConnectionPool {
        pub max_per_origin: usize,
        active: Vec<(String, usize)>,
    }

    impl ConnectionPool {
        pub fn new(max_per_origin: usize) -> Self {
            Self { max_per_origin: max_per_origin.max(1), active: Vec::new() }
        }

        pub fn acquire(&mut self, origin: &str) -> bool {
            if let Some((_, count)) = self.active.iter_mut().find(|(o, _)| o == origin) {
                if *count < self.max_per_origin {
                    *count += 1;
                    return true;
                }
                return false;
            }
            self.active.push((origin.to_string(), 1));
            true
        }

        pub fn release(&mut self, origin: &str) {
            if let Some((_, count)) = self.active.iter_mut().find(|(o, _)| o == origin) {
                *count = count.saturating_sub(1);
            }
        }
    }

    /// Resolve a site's `<link rel="icon">` href against the page origin,
    /// falling back to `<origin>/favicon.ico`.
    pub fn resolve_favicon_url(origin: &str, icon_href: Option<&str>) -> String {
        let base = origin.trim_end_matches('/');
        let Some(href) = icon_href.map(str::trim).filter(|s| !s.is_empty()) else {
            return format!("{}/favicon.ico", base);
        };
        if href.starts_with("https://") || href.starts_with("http://") || href.starts_with("data:") {
            return href.to_string();
        }
        if let Some(rest) = href.strip_prefix("//") {
            let scheme = if base.starts_with("http://") { "http" } else { "https" };
            return format!("{}://{}", scheme, rest);
        }
        if href.starts_with('/') {
            return format!("{}{}", base, href);
        }
        format!("{}/{}", base, href)
    }

    /// Decode an HTTP/1.1 `Transfer-Encoding: chunked` payload stream cleanly.
    pub fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < raw.len() {
            let rel_end = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
            let size_line = std::str::from_utf8(&raw[pos..pos + rel_end]).ok()?;
            let hex = size_line.split(';').next()?.trim();
            let size = usize::from_str_radix(hex, 16).ok()?;
            pos += rel_end + 2;
            if size == 0 {
                return Some(out);
            }
            if pos + size + 2 > raw.len() {
                return None;
            }
            out.extend_from_slice(&raw[pos..pos + size]);
            pos += size + 2;
        }
        None
    }

    /// HTTP/2 flow-control window tracker (RFC 9113 §6.9) preventing receiver buffer overflow.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct StreamWindow {
        pub send_remaining: i64,
        pub recv_remaining: i64,
    }

    impl StreamWindow {
        pub const INITIAL_SIZE: i64 = 65_535;

        pub fn new(initial: i64) -> Self {
            Self { send_remaining: initial.max(0), recv_remaining: initial.max(0) }
        }

        pub fn consume_send(&mut self, bytes: u32) -> bool {
            let n = bytes as i64;
            if n > self.send_remaining {
                return false;
            }
            self.send_remaining -= n;
            true
        }

        pub fn apply_window_update(&mut self, increment: u32) {
            self.send_remaining = self.send_remaining.saturating_add(increment as i64).min(0x7FFF_FFFF);
        }
    }

    /// Minimal RFC 6455 WebSocket frame codec used by YouTube live chat & real-time events.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct WsFrame {
        pub fin: bool,
        pub opcode: u8,
        pub payload: Vec<u8>,
    }

    impl WsFrame {
        pub const OPCODE_TEXT: u8 = 0x1;
        pub const OPCODE_BINARY: u8 = 0x2;
        pub const OPCODE_CLOSE: u8 = 0x8;
        pub const OPCODE_PING: u8 = 0x9;
        pub const OPCODE_PONG: u8 = 0xA;

        pub fn encode_masked(&self, mask_key: [u8; 4]) -> Vec<u8> {
            let mut out = Vec::with_capacity(self.payload.len() + 14);
            let b0 = (if self.fin { 0x80 } else { 0 }) | (self.opcode & 0x0F);
            out.push(b0);
            let len = self.payload.len();
            if len <= 125 {
                out.push(0x80 | (len as u8));
            } else if len <= 0xFFFF {
                out.push(0x80 | 126);
                out.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                out.push(0x80 | 127);
                out.extend_from_slice(&(len as u64).to_be_bytes());
            }
            out.extend_from_slice(&mask_key);
            for (idx, byte) in self.payload.iter().enumerate() {
                out.push(byte ^ mask_key[idx % 4]);
            }
            out
        }

        pub fn decode(raw: &[u8]) -> Option<(Self, usize)> {
            if raw.len() < 2 {
                return None;
            }
            let fin = (raw[0] & 0x80) != 0;
            let opcode = raw[0] & 0x0F;
            let masked = (raw[1] & 0x80) != 0;
            let mut len = (raw[1] & 0x7F) as usize;
            let mut pos = 2usize;
            if len == 126 {
                if raw.len() < pos + 2 {
                    return None;
                }
                len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
                pos += 2;
            } else if len == 127 {
                if raw.len() < pos + 8 {
                    return None;
                }
                let ext = u64::from_be_bytes([
                    raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3],
                    raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7],
                ]);
                len = usize::try_from(ext).ok()?;
                pos += 8;
            }
            let mask = if masked {
                if raw.len() < pos + 4 {
                    return None;
                }
                let m = [raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]];
                pos += 4;
                Some(m)
            } else {
                None
            };
            if raw.len() < pos + len {
                return None;
            }
            let mut payload = raw[pos..pos + len].to_vec();
            if let Some(m) = mask {
                for (i, b) in payload.iter_mut().enumerate() {
                    *b ^= m[i % 4];
                }
            }
            Some((Self { fin, opcode, payload }, pos + len))
        }
    }

    /// Parse HTTP `Content-Range: bytes START-END/TOTAL` for seekable YouTube segment playback.
    pub fn parse_content_range(header: &str) -> Option<(u64, u64, Option<u64>)> {
        let rest = header.trim().strip_prefix("bytes ")?;
        let (range, total_s) = rest.split_once('/')?;
        let (start_s, end_s) = range.split_once('-')?;
        let start = start_s.trim().parse::<u64>().ok()?;
        let end = end_s.trim().parse::<u64>().ok()?;
        let total = if total_s.trim() == "*" {
            None
        } else {
            Some(total_s.trim().parse::<u64>().ok()?)
        };
        Some((start, end, total))
    }

    /// Evaluate `Access-Control-Allow-Origin` for XHR/Fetch media CDN requests (`googlevideo.com`).
    pub fn allow_cors_origin(request_origin: &str, acao_header: Option<&str>, with_credentials: bool) -> bool {
        let Some(allow) = acao_header.map(str::trim) else {
            return false;
        };
        if allow == "*" {
            return !with_credentials;
        }
        allow.eq_ignore_ascii_case(request_origin.trim())
    }

    /// Parsed HTTP `Cache-Control` directives for immutable bundles and CDN streams.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct CacheControl {
        pub max_age_sec: Option<u64>,
        pub s_maxage_sec: Option<u64>,
        pub stale_while_revalidate_sec: Option<u64>,
        pub no_store: bool,
        pub no_cache: bool,
        pub must_revalidate: bool,
        pub immutable: bool,
        pub is_private: bool,
        pub is_public: bool,
    }

    impl CacheControl {
        pub fn is_cacheable(self) -> bool {
            !self.no_store && self.effective_ttl_sec() > 0
        }

        pub fn effective_ttl_sec(self) -> u64 {
            if self.no_store || self.no_cache {
                0
            } else {
                self.max_age_sec.or(self.s_maxage_sec).unwrap_or(0)
            }
        }
    }

    pub fn parse_cache_control(header: &str) -> CacheControl {
        let mut cc = CacheControl::default();
        for part in header.split(',') {
            let tok = part.trim().to_ascii_lowercase();
            if tok == "no-store" {
                cc.no_store = true;
            } else if tok == "no-cache" {
                cc.no_cache = true;
            } else if tok == "must-revalidate" {
                cc.must_revalidate = true;
            } else if tok == "immutable" {
                cc.immutable = true;
            } else if tok == "private" {
                cc.is_private = true;
            } else if tok == "public" {
                cc.is_public = true;
            } else if let Some(val) = tok.strip_prefix("max-age=") {
                cc.max_age_sec = val.trim().trim_matches('"').parse::<u64>().ok();
            } else if let Some(val) = tok.strip_prefix("s-maxage=") {
                cc.s_maxage_sec = val.trim().trim_matches('"').parse::<u64>().ok();
            } else if let Some(val) = tok.strip_prefix("stale-while-revalidate=") {
                cc.stale_while_revalidate_sec = val.trim().trim_matches('"').parse::<u64>().ok();
            }
        }
        cc
    }

    /// RFC 9113 HTTP/2 `SETTINGS` negotiation defaults tuned for multiplexed video streaming.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct H2Settings {
        pub header_table_size: u32,
        pub enable_push: bool,
        pub max_concurrent_streams: u32,
        pub initial_window_size: u32,
        pub max_frame_size: u32,
    }

    impl Default for H2Settings {
        fn default() -> Self {
            Self {
                header_table_size: 4096,
                enable_push: false,
                max_concurrent_streams: 100,
                initial_window_size: 65_535,
                max_frame_size: 16_384,
            }
        }
    }

    impl H2Settings {
        pub fn youtube_streaming() -> Self {
            Self {
                header_table_size: 65_536,
                enable_push: false,
                max_concurrent_streams: 128,
                initial_window_size: 1_048_576,
                max_frame_size: 16_384,
            }
        }

        pub fn encode_pairs(&self) -> [(u16, u32); 5] {
            [
                (0x1, self.header_table_size),
                (0x2, u32::from(self.enable_push)),
                (0x3, self.max_concurrent_streams),
                (0x4, self.initial_window_size),
                (0x5, self.max_frame_size),
            ]
        }
    }

    /// Check whether a URL targets YouTube's adaptive media CDN (`*.googlevideo.com`).
    pub fn is_googlevideo_host(url: &str) -> bool {
        let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
        let host = rest.split('/').next().unwrap_or("").split(':').next().unwrap_or("").to_ascii_lowercase();
        host == "googlevideo.com" || host.ends_with(".googlevideo.com")
    }

    /// Format an HTTP `Range` request header supporting both bounded and open-ended streaming fetches.
    pub fn build_range_header(start: u64, end_inclusive: Option<u64>) -> String {
        match end_inclusive {
            Some(end) if end >= start => format!("bytes={}-{}", start, end),
            _ => format!("bytes={}-", start),
        }
    }

    /// HTTP `Content-Encoding` values negotiated for compact JS/JSON/HTML payloads.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ContentEncoding {
        Brotli,
        Gzip,
        Deflate,
        Identity,
    }

    pub fn parse_content_encoding(header: Option<&str>) -> ContentEncoding {
        let Some(raw) = header else {
            return ContentEncoding::Identity;
        };
        let first = raw.split(',').next().unwrap_or("").trim().to_ascii_lowercase();
        match first.as_str() {
            "br" => ContentEncoding::Brotli,
            "gzip" | "x-gzip" => ContentEncoding::Gzip,
            "deflate" => ContentEncoding::Deflate,
            _ => ContentEncoding::Identity,
        }
    }

    /// Extract normalized `scheme://host[:port]` origin (omitting default `:80` / `:443`).
    pub fn url_origin(url: &str) -> Option<String> {
        let (scheme, rest) = url.trim().split_once("://")?;
        let scheme_lc = scheme.to_ascii_lowercase();
        if scheme_lc != "http" && scheme_lc != "https" {
            return None;
        }
        let authority = rest.split(['/', '?', '#']).next()?;
        if authority.is_empty() {
            return None;
        }
        let host_port = authority.rsplit('@').next().unwrap_or(authority).to_ascii_lowercase();
        let normalized = if scheme_lc == "https" {
            host_port.strip_suffix(":443").unwrap_or(&host_port)
        } else {
            host_port.strip_suffix(":80").unwrap_or(&host_port)
        };
        Some(format!("{}://{}", scheme_lc, normalized))
    }

    /// Tracks HTTP redirect hops to prevent infinite loops and runaway redirect chains.
    #[derive(Clone, Debug)]
    pub struct RedirectGuard {
        pub max_hops: usize,
        visited: Vec<String>,
    }

    impl RedirectGuard {
        pub fn new(max_hops: usize, initial_url: impl Into<String>) -> Self {
            Self { max_hops: max_hops.max(1), visited: vec![initial_url.into()] }
        }

        pub fn register_hop(&mut self, next_url: &str) -> Result<(), &'static str> {
            if self.visited.iter().any(|u| u == next_url) {
                return Err("Redirect loop detected");
            }
            if self.visited.len() > self.max_hops {
                return Err("Too many redirects");
            }
            self.visited.push(next_url.to_string());
            Ok(())
        }

        pub fn hop_count(&self) -> usize {
            self.visited.len().saturating_sub(1)
        }
    }

    /// Compute exponential retry delay in ms, honoring numeric `Retry-After` headers when present.
    pub fn retry_backoff_ms(attempt: u32, retry_after_header: Option<&str>, max_delay_ms: u64) -> u64 {
        if let Some(secs) = retry_after_header.and_then(|s| s.trim().parse::<u64>().ok()) {
            return secs.saturating_mul(1000).min(max_delay_ms);
        }
        let exp = 1u64.checked_shl(attempt.min(10)).unwrap_or(1024);
        (250u64.saturating_mul(exp)).min(max_delay_ms)
    }

    /// RFC 7541 §5.1 prefix integer encoder for HTTP/2 HPACK headers.
    pub fn encode_hpack_int(value: u64, prefix_bits: u8) -> Vec<u8> {
        let bits = prefix_bits.clamp(1, 8);
        let max_prefix = (1u64 << bits) - 1;
        if value < max_prefix {
            return vec![value as u8];
        }
        let mut out = vec![max_prefix as u8];
        let mut rem = value - max_prefix;
        while rem >= 128 {
            out.push(((rem % 128) + 128) as u8);
            rem /= 128;
        }
        out.push(rem as u8);
        out
    }

    /// RFC 7541 §5.1 prefix integer decoder returning `(value, bytes_consumed)`.
    pub fn decode_hpack_int(bytes: &[u8], prefix_bits: u8) -> Option<(u64, usize)> {
        if bytes.is_empty() {
            return None;
        }
        let bits = prefix_bits.clamp(1, 8);
        let max_prefix = (1u64 << bits) - 1;
        let first = (bytes[0] as u64) & max_prefix;
        if first < max_prefix {
            return Some((first, 1));
        }
        let mut val = first;
        let mut m = 0u32;
        for (idx, &b) in bytes[1..].iter().enumerate() {
            val = val.checked_add(((b & 0x7F) as u64).checked_shl(m)?)?;
            m += 7;
            if (b & 0x80) == 0 {
                return Some((val, idx + 2));
            }
        }
        None
    }

    /// Bounded RFC 7541 §4 HPACK dynamic table (32-byte per-entry overhead).
    #[derive(Clone, Debug)]
    pub struct HpackDynamicTable {
        pub max_size: usize,
        used_size: usize,
        entries: Vec<(String, String)>,
    }

    impl HpackDynamicTable {
        pub fn new(max_size: usize) -> Self {
            Self { max_size, used_size: 0, entries: Vec::new() }
        }

        pub fn insert(&mut self, name: impl Into<String>, value: impl Into<String>) {
            let n = name.into();
            let v = value.into();
            let cost = n.len() + v.len() + 32;
            while self.used_size + cost > self.max_size && !self.entries.is_empty() {
                let evicted = self.entries.pop().unwrap();
                self.used_size = self.used_size.saturating_sub(evicted.0.len() + evicted.1.len() + 32);
            }
            if cost <= self.max_size {
                self.used_size += cost;
                self.entries.insert(0, (n, v));
            }
        }

        pub fn get(&self, index: usize) -> Option<(&str, &str)> {
            self.entries.get(index).map(|(k, v)| (k.as_str(), v.as_str()))
        }

        pub fn used_size(&self) -> usize {
            self.used_size
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum HostTransportStatus {
        ReadyForLiveYouTube,
        MissingTlsOrQuic,
        NoHostTransport,
    }

    pub fn evaluate_transport_readiness(caps: TransportCapabilities, has_transport: bool) -> HostTransportStatus {
        if !has_transport {
            HostTransportStatus::NoHostTransport
        } else if caps.tls1_3 && caps.http2 && caps.brotli {
            HostTransportStatus::ReadyForLiveYouTube
        } else {
            HostTransportStatus::MissingTlsOrQuic
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum NetError {
        PermissionDenied,
        Unsupported,
        BlockedByAegis(String),
        Io(String),
        TooManyRedirects,
        InvalidUrl,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Method {
        Get,
        Post,
        Head,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Request {
        pub method: Method,
        pub url: String,
        pub headers: Vec<(String, String)>,
        pub body: Option<Vec<u8>>,
        pub timeout_ms: u32,
        pub max_bytes: usize,
    }

    impl Request {
        pub fn get(url: &str) -> Self {
            Self {
                method: Method::Get,
                url: url.to_string(),
                headers: Vec::new(),
                body: None,
                timeout_ms: 15_000,
                max_bytes: 2 * 1024 * 1024,
            }
        }

        pub fn with_method(method: Method, url: &str) -> Self {
            Self { method, ..Self::get(url) }
        }

        pub fn post(url: &str, body: Vec<u8>) -> Self {
            Self { method: Method::Post, body: Some(body), ..Self::get(url) }
        }

        /// Build a byte-range request used for adaptive video segment fetches.
        pub fn range_get(url: &str, start: u64, end_inclusive: u64) -> Self {
            Self::get(url).header("Range", &format!("bytes={}-{}", start, end_inclusive))
        }

        pub fn header(mut self, name: &str, value: &str) -> Self {
            self.headers.push((name.to_string(), value.to_string()));
            self
        }

        pub fn body(mut self, bytes: Vec<u8>) -> Self {
            self.body = Some(bytes);
            self
        }

        pub fn max_bytes(mut self, bytes: usize) -> Self {
            self.max_bytes = bytes;
            self
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq, Default)]
    pub struct Response {
        pub url: String,
        pub status: u16,
        pub reason: String,
        pub headers: Vec<(String, String)>,
        pub body: Vec<u8>,
        pub truncated: bool,
    }

    impl Response {
        pub fn header(&self, name: &str) -> Option<&str> {
            self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
        }

        pub fn is_redirect(&self) -> bool {
            matches!(self.status, 301 | 302 | 303 | 307 | 308)
        }

        pub fn text(&self) -> String {
            String::from_utf8_lossy(&self.body).into_owned()
        }
    }

    pub trait NetTransport {
        fn capabilities(&self) -> TransportCapabilities {
            TransportCapabilities { http1_1: true, ..Default::default() }
        }
        fn fetch(&self, req: &Request) -> Result<Response, String>;
    }

    pub struct NetClient {
        allowed: bool,
        transport: Option<Box<dyn NetTransport>>,
    }

    impl NetClient {
        pub fn new(perms: PermissionSet) -> Self {
            Self { allowed: perms.contains(Permission::NetClient), transport: None }
        }

        pub fn with_transport(perms: PermissionSet, transport: Box<dyn NetTransport>) -> Self {
            Self { allowed: perms.contains(Permission::NetClient), transport: Some(transport) }
        }

        pub fn capabilities(&self) -> TransportCapabilities {
            self.transport.as_ref().map(|t| t.capabilities()).unwrap_or_default()
        }

        pub fn fetch(&self, req: &Request) -> Result<Response, NetError> {
            if !self.allowed {
                return Err(NetError::PermissionDenied);
            }
            let t = self.transport.as_deref().ok_or(NetError::Unsupported)?;
            t.fetch(req).map_err(NetError::Io)
        }

        pub fn readiness(&self) -> HostTransportStatus {
            evaluate_transport_readiness(self.capabilities(), self.transport.is_some())
        }

        /// Execute a GET request with `HttpCache` lookup, `If-None-Match` 304 revalidation,
        /// and `RedirectGuard` loop/hop protection.
        pub fn fetch_with_pipeline(
            &self,
            url: &str,
            now_sec: u64,
            cache: &mut HttpCache,
            max_redirects: usize,
        ) -> Result<Response, NetError> {
            self.fetch_with_pipeline_headers(url, &[], now_sec, cache, max_redirects)
        }

        /// Execute a GET request with custom outbound headers (e.g. `Cookie`, `Sec-GPC`, `DNT`),
        /// `HttpCache` lookup, `If-None-Match` 304 revalidation, and relative `Location` redirect resolution.
        pub fn fetch_with_pipeline_headers(
            &self,
            url: &str,
            headers: &[(&str, &str)],
            now_sec: u64,
            cache: &mut HttpCache,
            max_redirects: usize,
        ) -> Result<Response, NetError> {
            if let Some(hit) = cache.get_fresh_lru(url, now_sec) {
                return Ok(Response {
                    url: hit.url.clone(),
                    status: 200,
                    reason: "OK (Cache)".into(),
                    headers: Vec::new(),
                    body: hit.body.clone(),
                    truncated: false,
                });
            }
            let mut guard = RedirectGuard::new(max_redirects, url);
            let mut current = url.to_string();
            loop {
                let mut req = Request::get(&current);
                for &(name, value) in headers {
                    req = req.header(name, value);
                }
                if let Some(etag) = cache.if_none_match(&current) {
                    req = req.header("If-None-Match", etag);
                }
                let resp = self.fetch(&req)?;
                if resp.status == 304 {
                    if let Some(pos) = cache.entries.iter().position(|e| e.url == current) {
                        let mut cached = cache.entries.remove(pos);
                        let cc = resp.header("cache-control").map(parse_cache_control).unwrap_or_default();
                        if let Some(new_etag) = resp.header("etag") {
                            cached.etag = Some(new_etag.to_string());
                        }
                        if let Some(max_age) = cc.max_age_sec {
                            cached.expires_at_sec = now_sec.saturating_add(max_age);
                        }
                        let out = Response {
                            url: cached.url.clone(),
                            status: 200,
                            reason: "OK (Revalidated)".into(),
                            headers: resp.headers,
                            body: cached.body.clone(),
                            truncated: false,
                        };
                        cache.entries.push(cached);
                        return Ok(out);
                    }
                }
                if resp.is_redirect() {
                    let Some(loc) = resp.header("location") else {
                        return Err(NetError::InvalidUrl);
                    };
                    let next_url = resolve_redirect_location(&current, loc);
                    guard.register_hop(&next_url).map_err(|_| NetError::TooManyRedirects)?;
                    current = next_url;
                    continue;
                }
                let cc = resp.header("cache-control").map(parse_cache_control).unwrap_or_default();
                if resp.status == 200 && !cc.no_store {
                    if let Some(max_age) = cc.max_age_sec {
                        cache.put(CacheEntry {
                            url: current.clone(),
                            etag: resp.header("etag").map(|s| s.to_string()),
                            expires_at_sec: now_sec.saturating_add(max_age),
                            bytes: resp.body.len(),
                            body: resp.body.clone(),
                        });
                    }
                }
                return Ok(resp);
            }
        }
    }

    /// Resolve absolute, protocol-relative (`//host/path`), root-relative (`/path`),
    /// and relative HTTP `Location` redirect headers against the current request URL.
    pub fn resolve_redirect_location(base_url: &str, location: &str) -> String {
        let loc = location.trim();
        if loc.starts_with("https://") || loc.starts_with("http://") {
            return loc.to_string();
        }
        let Some((scheme, rest)) = base_url.split_once("://") else {
            return loc.to_string();
        };
        if loc.starts_with("//") {
            return format!("{}:{}", scheme, loc);
        }
        let (origin_path, _) = rest.split_once('#').unwrap_or((rest, ""));
        let (origin_path, _) = origin_path.split_once('?').unwrap_or((origin_path, ""));
        let (authority, path) = origin_path.split_once('/').unwrap_or((origin_path, ""));
        if loc.starts_with('/') {
            return format!("{}://{}{}", scheme, authority, loc);
        }
        let dir = match path.rfind('/') {
            Some(pos) => &path[..=pos],
            None => "",
        };
        format!("{}://{}/{}{}", scheme, authority, dir, loc)
    }

    /// Parsed RFC 8288 `Link` resource hint for early preload / preconnect scheduling.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct LinkPreload {
        pub uri: String,
        pub rel: String,
        pub as_type: Option<String>,
        pub crossorigin: bool,
    }

    /// Parse HTTP `Link` headers such as `</app.js>; rel=preload; as=script; crossorigin`.
    pub fn parse_link_preload(header: &str) -> Vec<LinkPreload> {
        let mut out = Vec::new();
        for item in header.split(',') {
            let trimmed = item.trim();
            let Some(start) = trimmed.find('<') else { continue };
            let Some(end_rel) = trimmed[start + 1..].find('>') else { continue };
            let uri = trimmed[start + 1..start + 1 + end_rel].trim().to_string();
            if uri.is_empty() {
                continue;
            }
            let params = &trimmed[start + 1 + end_rel + 1..];
            let mut rel = String::new();
            let mut as_type = None;
            let mut crossorigin = false;
            for param in params.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some((k, v)) = param.split_once('=') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().trim_matches('"').to_string();
                    match key.as_str() {
                        "rel" => rel = val.to_ascii_lowercase(),
                        "as" => as_type = Some(val.to_ascii_lowercase()),
                        "crossorigin" => crossorigin = true,
                        _ => {}
                    }
                } else if param.eq_ignore_ascii_case("crossorigin") {
                    crossorigin = true;
                }
            }
            out.push(LinkPreload { uri, rel, as_type, crossorigin });
        }
        out
    }

    /// Parsed W3C `Server-Timing` entry (`name;desc="...";dur=ms`).
    #[derive(Clone, Debug, PartialEq)]
    pub struct ServerTimingMetric {
        pub name: String,
        pub duration_ms: Option<f64>,
        pub description: Option<String>,
    }

    /// Parse W3C `Server-Timing` HTTP response telemetry headers.
    pub fn parse_server_timing(header: &str) -> Vec<ServerTimingMetric> {
        let mut out = Vec::new();
        for item in header.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let mut parts = item.split(';').map(str::trim);
            let Some(name) = parts.next().filter(|n| !n.is_empty()) else { continue };
            let mut duration_ms = None;
            let mut description = None;
            for param in parts {
                if let Some((k, v)) = param.split_once('=') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().trim_matches('"');
                    if key == "dur" {
                        duration_ms = val.parse::<f64>().ok();
                    } else if key == "desc" {
                        description = Some(val.to_string());
                    }
                }
            }
            out.push(ServerTimingMetric {
                name: name.to_string(),
                duration_ms,
                description,
            });
        }
        out
    }

    /// Returns `true` when an HTTP request method is RFC 9110 idempotent (safe for retry).
    pub fn is_idempotent_method(method: Method) -> bool {
        matches!(method, Method::Get | Method::Head)
    }

    /// Select preferred HTTP ALPN protocol string based on endpoint capability.
    pub fn negotiate_alpn(supports_h3: bool, supports_h2: bool) -> &'static str {
        if supports_h3 {
            "h3"
        } else if supports_h2 {
            "h2"
        } else {
            "http/1.1"
        }
    }

    /// Parse RFC 6266 / RFC 5987 `Content-Disposition` filename (`filename*` prioritized over `filename`).
    pub fn parse_content_disposition(header: &str) -> Option<String> {
        let mut fallback: Option<String> = None;
        for part in header.split(';').map(str::trim) {
            let lower = part.to_ascii_lowercase();
            if let Some(rest) = lower.strip_prefix("filename*=") {
                let raw_orig = &part[part.len() - rest.len()..];
                let trimmed = raw_orig.trim().trim_matches('"');
                let encoded = trimmed.splitn(3, '\'').nth(2).unwrap_or(trimmed);
                let decoded = percent_decode(encoded);
                let clean = sanitize_filename(&decoded);
                if !clean.is_empty() {
                    return Some(clean);
                }
            } else if let Some(rest) = lower.strip_prefix("filename=") {
                let raw_orig = &part[part.len() - rest.len()..];
                let clean = sanitize_filename(raw_orig.trim().trim_matches('"'));
                if !clean.is_empty() {
                    fallback = Some(clean);
                }
            }
        }
        fallback
    }

    fn sanitize_filename(raw: &str) -> String {
        raw.rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .trim()
            .replace('\0', "")
    }

    fn percent_decode(input: &str) -> String {
        let mut bytes = Vec::with_capacity(input.len());
        let raw = input.as_bytes();
        let mut i = 0;
        while i < raw.len() {
            if raw[i] == b'%' && i + 2 < raw.len() {
                if let (Some(h), Some(l)) = (
                    (raw[i + 1] as char).to_digit(16),
                    (raw[i + 2] as char).to_digit(16),
                ) {
                    bytes.push(((h << 4) | l) as u8);
                    i += 3;
                    continue;
                }
            }
            bytes.push(raw[i]);
            i += 1;
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Parse integer seconds from an HTTP `Retry-After: <seconds>` response header.
    pub fn parse_retry_after_sec(header: &str) -> Option<u64> {
        header.trim().parse::<u64>().ok()
    }

    /// Validate and clamp an inclusive HTTP byte range `[start..=end]` against `total_len`.
    pub fn validate_byte_range(start: u64, end: Option<u64>, total_len: u64) -> Option<(u64, u64)> {
        if total_len == 0 || start >= total_len {
            return None;
        }
        let resolved_end = end.unwrap_or(total_len - 1).min(total_len - 1);
        if resolved_end < start {
            return None;
        }
        Some((start, resolved_end))
    }

    /// Zero-allocation ASCII case-insensitive HTTP header comparison.
    #[inline]
    pub fn header_eq_icase(a: &str, b: &str) -> bool {
        a.eq_ignore_ascii_case(b)
    }

    /// Zero-allocation `Cache-Control` summary returning `(no_store, max_age_sec, immutable)`.
    pub fn parse_cache_control_lite(header: &str) -> (bool, Option<u32>, bool) {
        let mut no_store = false;
        let mut max_age = None;
        let mut immutable = false;
        for part in header.split(',') {
            let dir = part.trim();
            if dir.eq_ignore_ascii_case("no-store") {
                no_store = true;
            } else if dir.eq_ignore_ascii_case("immutable") {
                immutable = true;
            } else if let Some((k, v)) = dir.split_once('=') {
                if k.trim().eq_ignore_ascii_case("max-age") {
                    max_age = v.trim().trim_matches('"').parse::<u32>().ok();
                }
            }
        }
        (no_store, max_age, immutable)
    }
}

pub mod status {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum StatusState {
        Active,
        Success,
        Error,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct StatusUpdate {
        pub id: String,
        pub icon: String,
        pub label: String,
        pub progress: Option<u8>,
        pub state: StatusState,
        pub ttl_ms: u64,
    }

    impl StatusUpdate {
        pub fn new(id: &str, label: &str) -> Self {
            Self {
                id: id.to_string(),
                icon: String::new(),
                label: label.to_string(),
                progress: None,
                state: StatusState::Active,
                ttl_ms: 5000,
            }
        }

        pub fn with_progress(mut self, p: u8) -> Self {
            self.progress = Some(p.min(100));
            self
        }
    }
}

pub mod surface {
    use super::Rect;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DirtyRect {
        pub x: i32,
        pub y: i32,
        pub width: u32,
        pub height: u32,
    }

    pub struct Surface {
        pub width: u32,
        pub height: u32,
        dirty: Vec<DirtyRect>,
        popups: Vec<Rect>,
    }

    impl Surface {
        pub fn new(width: u32, height: u32) -> Self {
            Self { width, height, dirty: Vec::new(), popups: Vec::new() }
        }

        pub fn submit_dirty_rect(&mut self, r: DirtyRect) {
            if r.width > 0 && r.height > 0 {
                self.dirty.push(r);
            }
        }

        pub fn add_popup(&mut self, rect: Rect) {
            self.popups.push(rect);
        }

        pub fn dirty_len(&self) -> usize {
            self.dirty.len()
        }

        pub fn popups_len(&self) -> usize {
            self.popups.len()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::net::{Http2FrameHeader, Request};

    #[test]
    fn manifest_matches_sdk_v3_abi() {
        let m = Manifest::osmium_default();
        assert!(m.abi_compatible());
        assert_eq!(m.sdk_version, 3);
        assert_eq!(PERMISSION_NAMES.len(), 7);
        assert!(m.permission_set().contains(Permission::StatusPill));
    }

    #[test]
    fn http2_frame_header_roundtrips_rfc9113() {
        let hdr = Http2FrameHeader {
            length: 16_384,
            frame_type: Http2FrameHeader::TYPE_DATA,
            flags: 0x1,
            stream_id: 0x8000_0005, // MSB must be masked off per RFC 9113
        };
        let encoded = hdr.encode();
        let decoded = Http2FrameHeader::decode(&encoded).unwrap();
        assert_eq!(decoded.length, 16_384);
        assert_eq!(decoded.frame_type, Http2FrameHeader::TYPE_DATA);
        assert_eq!(decoded.flags, 0x1);
        assert_eq!(decoded.stream_id, 5);
    }

    #[test]
    fn range_request_sets_byte_header() {
        let req = Request::range_get("https://googlevideo.com/videoplayback", 0, 65535);
        assert_eq!(req.headers[0], ("Range".into(), "bytes=0-65535".into()));
    }

    #[test]
    fn hpack_and_alpn_match_rfc_values() {
        assert_eq!(net::hpack_static_entry(2), Some((":method", "GET")));
        assert_eq!(net::hpack_static_entry(10), Some((":status", "206")));
        assert_eq!(net::hpack_static_entry(50), Some(("range", "")));
        assert_eq!(net::AlpnProtocol::Http3.wire_id(), b"h3");
        assert_eq!(net::AlpnProtocol::Http2.wire_id(), b"h2");
    }

    #[test]
    fn http_cache_and_connection_pool_work() {
        let mut cache = net::HttpCache::new(100);
        cache.put(net::CacheEntry {
            url: "https://youtube.com/base.js".into(),
            etag: Some("\"v1\"".into()),
            expires_at_sec: 120,
            bytes: 60,
            body: vec![0; 60],
        });
        assert!(cache.get_fresh("https://youtube.com/base.js", 100).is_some());
        assert!(cache.get_fresh("https://youtube.com/base.js", 150).is_none());
        assert_eq!(cache.if_none_match("https://youtube.com/base.js"), Some("\"v1\""));
        cache.put(net::CacheEntry {
            url: "https://youtube.com/thumb.webp".into(),
            etag: None,
            expires_at_sec: 300,
            bytes: 60,
            body: vec![1; 60],
        });
        assert_eq!(cache.used_bytes(), 60);

        let mut pool = net::ConnectionPool::new(2);
        assert!(pool.acquire("youtube.com"));
        assert!(pool.acquire("youtube.com"));
        assert!(!pool.acquire("youtube.com"));
        pool.release("youtube.com");
        assert!(pool.acquire("youtube.com"));
    }

    #[test]
    fn favicon_and_chunked_decoding_work() {
        assert_eq!(net::resolve_favicon_url("https://youtube.com", Some("/s/icon.ico")), "https://youtube.com/s/icon.ico");
        assert_eq!(net::resolve_favicon_url("https://github.com", None), "https://github.com/favicon.ico");
        assert_eq!(net::resolve_favicon_url("https://x.com", Some("//abs.twimg.com/fav.ico")), "https://abs.twimg.com/fav.ico");

        let chunked = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(net::decode_chunked_body(chunked), Some(b"hello world".to_vec()));
    }

    #[test]
    fn websocket_window_content_range_and_cors_work() {
        let frame = net::WsFrame {
            fin: true,
            opcode: net::WsFrame::OPCODE_TEXT,
            payload: b"live-chat-ping".to_vec(),
        };
        let wire = frame.encode_masked([0x12, 0x34, 0x56, 0x78]);
        let (decoded, consumed) = net::WsFrame::decode(&wire).unwrap();
        assert_eq!(consumed, wire.len());
        assert_eq!(decoded, frame);

        let mut win = net::StreamWindow::new(net::StreamWindow::INITIAL_SIZE);
        assert!(win.consume_send(60_000));
        assert!(!win.consume_send(10_000));
        win.apply_window_update(20_000);
        assert!(win.consume_send(10_000));

        assert_eq!(net::parse_content_range("bytes 0-65535/1048576"), Some((0, 65535, Some(1048576))));
        assert!(net::allow_cors_origin("https://www.youtube.com", Some("*"), false));
        assert!(!net::allow_cors_origin("https://www.youtube.com", Some("*"), true));
        assert!(net::allow_cors_origin("https://www.youtube.com", Some("https://www.youtube.com"), true));
    }

    #[test]
    fn cache_control_h2_settings_and_googlevideo_helpers_work() {
        let cc = net::parse_cache_control("public, max-age=31536000, immutable");
        assert_eq!(cc.max_age_sec, Some(31_536_000));
        assert!(cc.immutable && !cc.no_store);

        let settings = net::H2Settings::youtube_streaming();
        assert_eq!(settings.encode_pairs()[3], (0x4, 1_048_576));
        assert!(!settings.enable_push);

        assert!(net::is_googlevideo_host("https://rr3---sn-ab5.googlevideo.com/videoplayback"));
        assert!(!net::is_googlevideo_host("https://evilgooglevideo.com/videoplayback"));
        assert_eq!(net::build_range_header(1024, Some(4095)), "bytes=1024-4095");
        assert_eq!(net::build_range_header(4096, None), "bytes=4096-");
    }

    #[test]
    fn v07_encoding_origin_redirect_and_backoff_work() {
        let wu = Http2FrameHeader::encode_window_update(3, 65_536);
        let decoded = Http2FrameHeader::decode(&wu).unwrap();
        assert_eq!(decoded.frame_type, Http2FrameHeader::TYPE_WINDOW_UPDATE);
        assert_eq!(decoded.stream_id, 3);
        assert_eq!(net::H2ErrorCode::from_u32(0x7), net::H2ErrorCode::RefusedStream);

        assert_eq!(net::parse_content_encoding(Some("br, gzip")), net::ContentEncoding::Brotli);
        assert_eq!(net::parse_content_encoding(None), net::ContentEncoding::Identity);
        assert_eq!(
            net::url_origin("https://www.YouTube.com:443/watch?v=abc"),
            Some("https://www.youtube.com".into())
        );
        assert_eq!(
            net::url_origin("http://localhost:3000/test"),
            Some("http://localhost:3000".into())
        );

        let mut rg = net::RedirectGuard::new(3, "https://a.example/");
        assert!(rg.register_hop("https://b.example/").is_ok());
        assert!(rg.register_hop("https://a.example/").is_err());
        assert_eq!(rg.hop_count(), 1);

        assert_eq!(net::retry_backoff_ms(0, Some("5"), 10_000), 5_000);
        assert_eq!(net::retry_backoff_ms(2, None, 10_000), 1_000);
    }

    #[test]
    fn v08_hpack_dynamic_table_and_fetch_pipeline_work() {
        let enc = net::encode_hpack_int(1337, 5);
        assert_eq!(net::decode_hpack_int(&enc, 5), Some((1337, enc.len())));
        let mut dt = net::HpackDynamicTable::new(100);
        dt.insert("x-yt-client", "WEB"); // 11 + 3 + 32 = 46
        dt.insert("accept-encoding", "br"); // 15 + 2 + 32 = 49 (total 95)
        assert_eq!(dt.used_size(), 95);
        assert_eq!(dt.get(0), Some(("accept-encoding", "br")));
        dt.insert("range", "bytes=0-1"); // evicts oldest
        assert!(dt.used_size() <= 100);

        struct MockTransport;
        impl net::NetTransport for MockTransport {
            fn fetch(&self, req: &net::Request) -> Result<net::Response, String> {
                if req.url == "https://youtu.be/os" {
                    Ok(net::Response {
                        url: req.url.clone(),
                        status: 302,
                        headers: vec![("Location".into(), "https://www.youtube.com/watch?v=os".into())],
                        ..Default::default()
                    })
                } else {
                    Ok(net::Response {
                        url: req.url.clone(),
                        status: 200,
                        headers: vec![("Cache-Control".into(), "max-age=60".into()), ("ETag".into(), "\"v8\"".into())],
                        body: b"<html>ok</html>".to_vec(),
                        ..Default::default()
                    })
                }
            }
        }

        let client = net::NetClient::with_transport(
            Manifest::osmium_default().permission_set(),
            Box::new(MockTransport),
        );
        let mut cache = net::HttpCache::new(4096);
        let r1 = client.fetch_with_pipeline("https://youtu.be/os", 10, &mut cache, 4).unwrap();
        assert_eq!(r1.url, "https://www.youtube.com/watch?v=os");
        let r2 = client.fetch_with_pipeline("https://www.youtube.com/watch?v=os", 20, &mut cache, 4).unwrap();
        assert_eq!(r2.reason, "OK (Cache)");
        assert_eq!(client.readiness(), net::HostTransportStatus::MissingTlsOrQuic);
    }

    #[test]
    fn resolves_relative_and_protocol_relative_redirect_locations() {
        assert_eq!(
            net::resolve_redirect_location("https://example.com/a/b", "/login"),
            "https://example.com/login"
        );
        assert_eq!(
            net::resolve_redirect_location("https://example.com/a/b", "next.html"),
            "https://example.com/a/next.html"
        );
        assert_eq!(
            net::resolve_redirect_location("https://example.com/a/b", "//cdn.example.com/x.css"),
            "https://cdn.example.com/x.css"
        );
        assert_eq!(
            net::resolve_redirect_location("https://example.com/a/b", "https://other.test/ok"),
            "https://other.test/ok"
        );
    }

    #[test]
    fn http_cache_evicts_lru_and_prunes_expired() {
        let mut cache = net::HttpCache::new(100);
        cache.put(net::CacheEntry { url: "a".into(), etag: None, expires_at_sec: 100, bytes: 50, body: vec![1; 50] });
        cache.put(net::CacheEntry { url: "b".into(), etag: None, expires_at_sec: 200, bytes: 50, body: vec![2; 50] });
        // Touch "a" so "b" becomes least-recently used.
        assert!(cache.get_fresh_lru("a", 50).is_some());
        cache.put(net::CacheEntry { url: "c".into(), etag: None, expires_at_sec: 300, bytes: 50, body: vec![3; 50] });
        assert!(cache.get_fresh("a", 50).is_some());
        assert!(cache.get_fresh("b", 50).is_none());
        assert!(cache.get_fresh("c", 50).is_some());
        assert_eq!(cache.prune_expired(150), 1);
        assert_eq!(cache.used_bytes(), 50);
    }

    #[test]
    fn http_cache_304_revalidation_refreshes_expiry_and_etag() {
        struct RevalidateTransport;
        impl net::NetTransport for RevalidateTransport {
            fn fetch(&self, req: &net::Request) -> Result<net::Response, String> {
                let has_inm = req
                    .headers
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("if-none-match") && v == "\"v1\"");
                if has_inm {
                    Ok(net::Response {
                        url: req.url.clone(),
                        status: 304,
                        headers: vec![
                            ("Cache-Control".into(), "max-age=120".into()),
                            ("ETag".into(), "\"v2\"".into()),
                        ],
                        ..Default::default()
                    })
                } else {
                    Ok(net::Response {
                        url: req.url.clone(),
                        status: 200,
                        headers: vec![
                            ("Cache-Control".into(), "max-age=10".into()),
                            ("ETag".into(), "\"v1\"".into()),
                        ],
                        body: b"cached-body".to_vec(),
                        ..Default::default()
                    })
                }
            }
        }

        let client = net::NetClient::with_transport(
            Manifest::osmium_default().permission_set(),
            Box::new(RevalidateTransport),
        );
        let mut cache = net::HttpCache::new(4096);
        let r1 = client.fetch_with_pipeline("https://cdn.example/app.js", 10, &mut cache, 2).unwrap();
        assert_eq!(r1.reason, "");
        // After max-age=10 expires at t=25, server returns 304 with new max-age=120 and ETag="v2".
        let r2 = client.fetch_with_pipeline("https://cdn.example/app.js", 25, &mut cache, 2).unwrap();
        assert_eq!(r2.reason, "OK (Revalidated)");
        assert_eq!(r2.body, b"cached-body");
        assert_eq!(cache.if_none_match("https://cdn.example/app.js"), Some("\"v2\""));
        // At t=80, renewed cache entry must be fresh without hitting transport again.
        let r3 = client.fetch_with_pipeline("https://cdn.example/app.js", 80, &mut cache, 2).unwrap();
        assert_eq!(r3.reason, "OK (Cache)");
    }

    #[test]
    fn v23_oversized_put_preserves_cache_and_hpack_table_is_complete() {
        let mut cache = net::HttpCache::new(100);
        cache.put(net::CacheEntry { url: "keep".into(), etag: None, expires_at_sec: 500, bytes: 40, body: vec![7; 40] });
        cache.put(net::CacheEntry { url: "huge".into(), etag: None, expires_at_sec: 500, bytes: 200, body: vec![9; 200] });
        assert!(cache.get_fresh("keep", 10).is_some());
        assert!(cache.get_fresh("huge", 10).is_none());
        assert_eq!(cache.used_bytes(), 40);

        assert_eq!(net::hpack_static_entry(11), Some((":status", "304")));
        assert_eq!(net::hpack_static_entry(13), Some((":status", "404")));
        assert_eq!(net::hpack_static_entry(16), Some(("accept-encoding", "gzip, deflate")));
        assert_eq!(net::hpack_static_entry(34), Some(("etag", "")));
        assert_eq!(net::hpack_static_entry(41), Some(("if-none-match", "")));
        assert_eq!(net::hpack_static_entry(61), Some(("www-authenticate", "")));
        assert_eq!(net::hpack_static_entry(62), None);
    }

    #[test]
    fn v26_stroke_rounded_rect_clips_corners_cleanly() {
        let mut c = Canvas::new(40, 40);
        c.fill(Rect { x: 0, y: 0, width: 40, height: 40 }, 0xFF00_0000);
        c.stroke_rounded_rect(Rect { x: 4, y: 4, width: 32, height: 32 }, 8.0, 2, 0xFFFF_FFFF);
        // Corner pixel (4, 4) lies outside the rounded corner radius and must remain black.
        assert_eq!(c.pixels[4 * 40 + 4], 0xFF00_0000);
        // Top midpoint (20, 4) lies directly on the stroke border and must be bright.
        assert_ne!(c.pixels[4 * 40 + 20], 0xFF00_0000);
    }

    #[test]
    fn v27_fill_rounded_gradient_interpolates_stops_and_clips() {
        let mut c = Canvas::new(40, 40);
        c.fill(Rect { x: 0, y: 0, width: 40, height: 40 }, 0xFF00_0000);
        c.fill_rounded_gradient(Rect { x: 4, y: 4, width: 32, height: 32 }, 6.0, 0xFFFF_0000, 0xFF00_00FF);
        // Outside rounded corner remains black
        assert_eq!(c.pixels[4 * 40 + 4], 0xFF00_0000);
        // Top center leans red, bottom center leans blue
        let top = c.pixels[6 * 40 + 20];
        let bot = c.pixels[33 * 40 + 20];
        assert!(((top >> 16) & 0xFF) > (top & 0xFF));
        assert!((bot & 0xFF) > ((bot >> 16) & 0xFF));
    }

    #[test]
    fn v28_circle_stroke_circle_and_triangle_rasterize() {
        let mut c = Canvas::new(40, 40);
        c.fill(Rect { x: 0, y: 0, width: 40, height: 40 }, 0xFF00_0000);
        c.fill_circle(12.0, 12.0, 6.0, 0xFF00_FF00);
        assert_eq!(c.pixels[12 * 40 + 12], 0xFF00_FF00);
        assert_eq!(c.pixels[1 * 40 + 1], 0xFF00_0000);

        c.stroke_circle(28.0, 12.0, 6.0, 2, 0xFFFF_0000);
        assert_eq!(c.pixels[12 * 40 + 28], 0xFF00_0000);
        assert_ne!(c.pixels[7 * 40 + 28], 0xFF00_0000);

        c.fill_triangle((10.0, 24.0), (30.0, 24.0), (20.0, 36.0), 0xFF00_00FF);
        assert_eq!(c.pixels[28 * 40 + 20], 0xFF00_00FF);
        assert_eq!(c.pixels[38 * 40 + 20], 0xFF00_0000);
    }

    #[test]
    fn v29_line_aa_and_blit_scaled_work() {
        let mut c = Canvas::new(20, 20);
        c.fill(Rect { x: 0, y: 0, width: 20, height: 20 }, 0xFF00_0000);
        c.line_aa(2.0, 2.0, 18.0, 10.0, 0xFFFF_FFFF);
        assert_ne!(c.pixels[6 * 20 + 10], 0xFF00_0000);
        assert_eq!(c.pixels[18 * 20 + 2], 0xFF00_0000);

        let src = [0xFFFF_0000, 0xFF00_00FF, 0xFFFF_0000, 0xFF00_00FF];
        c.blit_scaled(&src, 2, 2, Rect { x: 0, y: 12, width: 5, height: 4 });
        let mid = c.pixels[13 * 20 + 2];
        assert!(((mid >> 16) & 0xFF) > 100 && (mid & 0xFF) > 100);
    }

    #[test]
    fn v30_box_blur_grayscale_and_invert_filters_work() {
        let mut c = Canvas::new(5, 5);
        c.fill(Rect { x: 0, y: 0, width: 5, height: 5 }, 0xFF00_0000);
        c.pixels[2 * 5 + 2] = 0xFFFF_FFFF;
        c.box_blur(1);
        assert!(c.pixels[2 * 5 + 2] < 0xFFFF_FFFF && c.pixels[2 * 5 + 2] > 0xFF00_0000);
        assert!(c.pixels[2 * 5 + 1] > 0xFF00_0000);

        let mut g = Canvas::new(1, 1);
        g.pixels[0] = 0x80FF_0000;
        g.to_grayscale();
        let r = (g.pixels[0] >> 16) & 0xFF;
        let gr = (g.pixels[0] >> 8) & 0xFF;
        let b = g.pixels[0] & 0xFF;
        assert_eq!((g.pixels[0] >> 24) & 0xFF, 0x80);
        assert!(r == gr && gr == b && r == 54);

        g.invert_colors();
        assert_eq!(g.pixels[0], 0x80C9_C9C9);
    }

    #[test]
    fn v31_cache_control_directives_and_canvas_tone_filters_work() {
        let cc = net::parse_cache_control("public, max-age=300, s-maxage=900, stale-while-revalidate=60, must-revalidate");
        assert!(cc.is_public && cc.must_revalidate && cc.is_cacheable());
        assert_eq!(cc.s_maxage_sec, Some(900));
        assert_eq!(cc.stale_while_revalidate_sec, Some(60));
        assert_eq!(cc.effective_ttl_sec(), 300);

        let no_store = net::parse_cache_control("private, no-store, max-age=600");
        assert!(no_store.is_private && !no_store.is_cacheable());
        assert_eq!(no_store.effective_ttl_sec(), 0);

        let mut c = Canvas::new(1, 1);
        c.pixels[0] = 0xFF80_4020;
        c.apply_brightness(2.0);
        assert_eq!((c.pixels[0] >> 16) & 0xFF, 255);
        assert_eq!((c.pixels[0] >> 8) & 0xFF, 128);

        let mut sep = Canvas::new(1, 1);
        sep.pixels[0] = 0xFF00_00FF;
        sep.apply_sepia(1.0);
        assert!(((sep.pixels[0] >> 16) & 0xFF) > (sep.pixels[0] & 0xFF));

        let mut con = Canvas::new(1, 1);
        con.pixels[0] = 0xFF00_FF00;
        con.apply_contrast(0.0);
        assert_eq!(con.pixels[0], 0xFF80_8080);
    }

    #[test]
    fn v32_canvas_color_filters_link_preload_and_server_timing_work() {
        let mut sat = Canvas::new(1, 1);
        sat.pixels[0] = 0xFFFF_0000;
        sat.apply_saturate(0.0);
        let r = (sat.pixels[0] >> 16) & 0xFF;
        let g = (sat.pixels[0] >> 8) & 0xFF;
        let b = sat.pixels[0] & 0xFF;
        assert!(r == g && g == b && r == 54);

        let mut hue = Canvas::new(1, 1);
        hue.pixels[0] = 0xFFFF_0000;
        hue.apply_hue_rotate(120.0);
        assert!(((hue.pixels[0] >> 8) & 0xFF) > ((hue.pixels[0] >> 16) & 0xFF));

        let mut masked = Canvas::new(4, 4);
        masked.fill(Rect { x: 0, y: 0, width: 4, height: 4 }, 0xFF00_0000);
        masked.blit_alpha_mask(Rect { x: 1, y: 1, width: 2, height: 2 }, &[255, 128, 0, 255], 2, 2, 0xFFFF_FFFF);
        assert_eq!(masked.pixels[1 * 4 + 1], 0xFFFF_FFFF);
        assert_eq!(masked.pixels[2 * 4 + 1], 0xFF00_0000);

        let preloads = net::parse_link_preload("</hero.webp>; rel=preload; as=image, <https://cdn.example/app.js>; rel=\"preload\"; as=\"script\"; crossorigin");
        assert_eq!(preloads.len(), 2);
        assert_eq!(preloads[0].uri, "/hero.webp");
        assert_eq!(preloads[0].as_type.as_deref(), Some("image"));
        assert!(!preloads[0].crossorigin);
        assert!(preloads[1].crossorigin);

        let timings = net::parse_server_timing("cdn;desc=\"HIT\";dur=12.5, origin;dur=44.0");
        assert_eq!(timings.len(), 2);
        assert_eq!(timings[0].name, "cdn");
        assert_eq!(timings[0].description.as_deref(), Some("HIT"));
        assert_eq!(timings[0].duration_ms, Some(12.5));
        assert!(net::is_idempotent_method(net::Method::Get));
        assert!(!net::is_idempotent_method(net::Method::Post));
        assert_eq!(net::negotiate_alpn(true, true), "h3");
    }

    #[test]
    fn v33_canvas_aa_circle_opacity_bezier_and_http_headers_work() {
        let mut c = Canvas::new(32, 32);
        c.fill(Rect { x: 0, y: 0, width: 32, height: 32 }, 0xFF00_0000);
        c.fill_circle_aa(16.0, 16.0, 6.0, 0xFFFF_FFFF);
        assert_eq!(c.pixels[16 * 32 + 16], 0xFFFF_FFFF);
        assert_eq!(c.pixels[1 * 32 + 1], 0xFF00_0000);

        c.apply_opacity(0.5);
        let center_a = (c.pixels[16 * 32 + 16] >> 24) & 0xFF;
        assert!(center_a >= 126 && center_a <= 130);

        let mut curve = Canvas::new(32, 32);
        curve.fill(Rect { x: 0, y: 0, width: 32, height: 32 }, 0xFF00_0000);
        curve.draw_cubic_bezier((2.0, 28.0), (10.0, 4.0), (22.0, 4.0), (30.0, 28.0), 24, 0xFF00_FFFF);
        assert_ne!(curve.pixels[10 * 32 + 16], 0xFF00_0000);

        assert_eq!(
            net::parse_content_disposition("attachment; filename=\"fallback.zip\"; filename*=UTF-8''osmium%20build%20v1.zip").as_deref(),
            Some("osmium build v1.zip")
        );
        assert_eq!(
            net::parse_content_disposition("attachment; filename=\"../../etc/passwd\"").as_deref(),
            Some("passwd")
        );
        assert_eq!(net::parse_retry_after_sec(" 120 "), Some(120));
        assert_eq!(net::validate_byte_range(100, Some(500), 250), Some((100, 249)));
        assert_eq!(net::validate_byte_range(300, Some(400), 250), None);
    }

    #[test]
    fn v34_canvas_fast_fill_reuse_and_zero_alloc_net_helpers_work() {
        let mut c = Canvas::new(64, 32);
        let initial_cap = c.pixels.capacity();
        c.fill(Rect { x: 4, y: 4, width: 16, height: 8 }, 0xFF11_2233);
        assert_eq!(c.pixels[5 * 64 + 6], 0xFF11_2233);
        assert_eq!(c.pixels[0], 0);
        c.reset(64, 32, 0xFF0A_0B0C);
        assert_eq!(c.pixels.capacity(), initial_cap);
        assert_eq!(c.pixels[5 * 64 + 6], 0xFF0A_0B0C);
        assert!(c.memory_bytes() >= 64 * 32 * 4);

        assert!(net::header_eq_icase("Content-Type", "content-type"));
        assert_eq!(
            net::parse_cache_control_lite("public, max-age=31536000, immutable"),
            (false, Some(31_536_000), true)
        );
        assert_eq!(
            net::parse_cache_control_lite("private, no-store"),
            (true, None, false)
        );
    }
}

/// Hardware linear framebuffer pixel formats supported by Bridge v2.3 for custom OS targets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Argb8888,
    Bgra8888,
    Rgba8888,
    Bgr888,
    Rgb565,
}

/// Runtime capability contract declared by any host OS (including minimal scratch kernels).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostOsCapabilities {
    pub has_framebuffer: bool,
    pub has_monotonic_clock: bool,
    pub has_tcp_sockets: bool,
    pub has_persistent_fs: bool,
    pub has_audio_dac: bool,
}

impl HostOsCapabilities {
    /// Minimal freestanding kernel profile: only linear framebuffer + memory allocator required.
    pub const fn bare_metal_minimal() -> Self {
        Self {
            has_framebuffer: true,
            has_monotonic_clock: false,
            has_tcp_sockets: false,
            has_persistent_fs: false,
            has_audio_dac: false,
        }
    }

    #[inline]
    pub const fn can_render(&self) -> bool {
        self.has_framebuffer
    }

    #[inline]
    pub const fn can_browse_online(&self) -> bool {
        self.has_tcp_sockets
    }
}

/// Blit an Osmium `Canvas` directly into a host linear framebuffer (`dst_bytes`) with zero heap allocations.
pub fn blit_canvas_to_framebuffer(
    canvas: &Canvas,
    dst_bytes: &mut [u8],
    dst_stride_bytes: usize,
    fmt: PixelFormat,
) -> usize {
    let bpp = match fmt {
        PixelFormat::Rgb565 => 2usize,
        PixelFormat::Bgr888 => 3usize,
        PixelFormat::Argb8888 | PixelFormat::Bgra8888 | PixelFormat::Rgba8888 => 4usize,
    };
    let w = canvas.width as usize;
    let h = canvas.height as usize;
    if w == 0 || h == 0 || dst_stride_bytes < w * bpp {
        return 0;
    }
    let mut rows_written = 0usize;
    for y in 0..h {
        let dst_row_start = y * dst_stride_bytes;
        let dst_row_end = dst_row_start + w * bpp;
        if dst_row_end > dst_bytes.len() {
            break;
        }
        let src_row_start = y * w;
        let src_row = &canvas.pixels[src_row_start..src_row_start + w];
        let dst_row = &mut dst_bytes[dst_row_start..dst_row_end];
        for (i, &px) in src_row.iter().enumerate() {
            let a = ((px >> 24) & 0xFF) as u8;
            let r = ((px >> 16) & 0xFF) as u8;
            let g = ((px >> 8) & 0xFF) as u8;
            let b = (px & 0xFF) as u8;
            let off = i * bpp;
            match fmt {
                PixelFormat::Bgra8888 => {
                    dst_row[off] = b;
                    dst_row[off + 1] = g;
                    dst_row[off + 2] = r;
                    dst_row[off + 3] = a;
                }
                PixelFormat::Rgba8888 => {
                    dst_row[off] = r;
                    dst_row[off + 1] = g;
                    dst_row[off + 2] = b;
                    dst_row[off + 3] = a;
                }
                PixelFormat::Argb8888 => {
                    dst_row[off] = a;
                    dst_row[off + 1] = r;
                    dst_row[off + 2] = g;
                    dst_row[off + 3] = b;
                }
                PixelFormat::Bgr888 => {
                    dst_row[off] = b;
                    dst_row[off + 1] = g;
                    dst_row[off + 2] = r;
                }
                PixelFormat::Rgb565 => {
                    let v = (((r as u16) >> 3) << 11) | (((g as u16) >> 2) << 5) | ((b as u16) >> 3);
                    let le = v.to_le_bytes();
                    dst_row[off] = le[0];
                    dst_row[off + 1] = le[1];
                }
            }
        }
        rows_written += 1;
    }
    rows_written
}

#[cfg(test)]
mod v37_bridge_os_portability_tests {
    use super::*;

    #[test]
    fn v37_framebuffer_blit_and_host_caps_work() {
        let caps = HostOsCapabilities::bare_metal_minimal();
        assert!(caps.can_render());
        assert!(!caps.can_browse_online());

        let mut c = Canvas::new(2, 2);
        c.pixels[0] = 0xFF11_2233;
        let mut rgba = vec![0u8; 2 * 2 * 4];
        assert_eq!(blit_canvas_to_framebuffer(&c, &mut rgba, 8, PixelFormat::Rgba8888), 2);
        assert_eq!(&rgba[0..4], &[0x11, 0x22, 0x33, 0xFF]);

        let mut bgr24 = vec![0u8; 2 * 2 * 3];
        assert_eq!(blit_canvas_to_framebuffer(&c, &mut bgr24, 6, PixelFormat::Bgr888), 2);
        assert_eq!(&bgr24[0..3], &[0x33, 0x22, 0x11]);

        let mut rgb565 = vec![0u8; 2 * 2 * 2];
        c.pixels[0] = 0xFFFF_0000;
        assert_eq!(blit_canvas_to_framebuffer(&c, &mut rgb565, 4, PixelFormat::Rgb565), 2);
        assert_eq!(u16::from_le_bytes([rgb565[0], rgb565[1]]), 0xF800);
    }
}

/// Blit only a dirty sub-rectangle of `Canvas` into a host linear framebuffer (`dst_bytes`) with zero heap allocations (Bridge v2.5).
pub fn blit_canvas_rect_to_framebuffer(
    canvas: &Canvas,
    dirty: Rect,
    dst_bytes: &mut [u8],
    dst_stride_bytes: usize,
    fmt: PixelFormat,
) -> usize {
    let bpp = match fmt {
        PixelFormat::Rgb565 => 2usize,
        PixelFormat::Bgr888 => 3usize,
        PixelFormat::Argb8888 | PixelFormat::Bgra8888 | PixelFormat::Rgba8888 => 4usize,
    };
    let cw = canvas.width as i32;
    let ch = canvas.height as i32;
    if cw <= 0 || ch <= 0 || dst_stride_bytes < (cw as usize) * bpp {
        return 0;
    }
    let x0 = dirty.x.clamp(0, cw) as usize;
    let y0 = dirty.y.clamp(0, ch) as usize;
    let x1 = dirty.x.saturating_add(dirty.width as i32).clamp(0, cw) as usize;
    let y1 = dirty.y.saturating_add(dirty.height as i32).clamp(0, ch) as usize;
    if x1 <= x0 || y1 <= y0 {
        return 0;
    }
    let mut rows_written = 0usize;
    for y in y0..y1 {
        let dst_row_end = y * dst_stride_bytes + x1 * bpp;
        if dst_row_end > dst_bytes.len() {
            break;
        }
        let src_row_off = y * (cw as usize);
        for x in x0..x1 {
            let px = canvas.pixels[src_row_off + x];
            let a = ((px >> 24) & 0xFF) as u8;
            let r = ((px >> 16) & 0xFF) as u8;
            let g = ((px >> 8) & 0xFF) as u8;
            let b = (px & 0xFF) as u8;
            let off = y * dst_stride_bytes + x * bpp;
            match fmt {
                PixelFormat::Bgra8888 => {
                    dst_bytes[off] = b;
                    dst_bytes[off + 1] = g;
                    dst_bytes[off + 2] = r;
                    dst_bytes[off + 3] = a;
                }
                PixelFormat::Rgba8888 => {
                    dst_bytes[off] = r;
                    dst_bytes[off + 1] = g;
                    dst_bytes[off + 2] = b;
                    dst_bytes[off + 3] = a;
                }
                PixelFormat::Argb8888 => {
                    dst_bytes[off] = a;
                    dst_bytes[off + 1] = r;
                    dst_bytes[off + 2] = g;
                    dst_bytes[off + 3] = b;
                }
                PixelFormat::Bgr888 => {
                    dst_bytes[off] = b;
                    dst_bytes[off + 1] = g;
                    dst_bytes[off + 2] = r;
                }
                PixelFormat::Rgb565 => {
                    let v = (((r as u16) >> 3) << 11) | (((g as u16) >> 2) << 5) | ((b as u16) >> 3);
                    let le = v.to_le_bytes();
                    dst_bytes[off] = le[0];
                    dst_bytes[off + 1] = le[1];
                }
            }
        }
        rows_written += 1;
    }
    rows_written
}

#[cfg(test)]
mod v39_bridge_dirty_rect_tests {
    use super::*;

    #[test]
    fn v39_partial_dirty_rect_blit_preserves_untouched_pixels() {
        let mut c = Canvas::new(4, 4);
        c.fill(Rect { x: 1, y: 1, width: 2, height: 2 }, 0xFFAA_BBCC);
        let mut fb = vec![0x11u8; 4 * 4 * 4];
        let rows = blit_canvas_rect_to_framebuffer(
            &c,
            Rect { x: 1, y: 1, width: 2, height: 2 },
            &mut fb,
            16,
            PixelFormat::Rgba8888,
        );
        assert_eq!(rows, 2);
        // Untouched pixel (0,0) keeps 0x11 sentinel
        assert_eq!(&fb[0..4], &[0x11, 0x11, 0x11, 0x11]);
        // Updated pixel (1,1) receives RGBA 0xAA, 0xBB, 0xCC, 0xFF
        let off = 1 * 16 + 1 * 4;
        assert_eq!(&fb[off..off + 4], &[0xAA, 0xBB, 0xCC, 0xFF]);
    }
}

#[cfg(test)]
mod v40_bridge_canvas_diff_tests {
    use super::*;

    #[test]
    fn v40_diff_dirty_rect_finds_minimal_bounds() {
        let a = Canvas::new(8, 8);
        let mut b = Canvas::new(8, 8);
        assert_eq!(a.diff_dirty_rect(&b), None);

        b.fill(Rect { x: 2, y: 3, width: 3, height: 2 }, 0xFFFF_0000);
        assert_eq!(
            b.diff_dirty_rect(&a),
            Some(Rect { x: 2, y: 3, width: 3, height: 2 })
        );

        let c = Canvas::new(10, 8);
        assert_eq!(
            c.diff_dirty_rect(&a),
            Some(Rect { x: 0, y: 0, width: 10, height: 8 })
        );
    }
}

/// Fast integer 2x2 box-filter downsampler producing tightly-packed RGBA8 thumbnails for tab previews (Bridge v2.7).
pub fn downsample_canvas_half_rgba(canvas: &Canvas) -> (u32, u32, Vec<u8>) {
    let out_w = (canvas.width / 2).max(1);
    let out_h = (canvas.height / 2).max(1);
    let cw = canvas.width as usize;
    let ch = canvas.height as usize;
    if cw == 0 || ch == 0 || canvas.pixels.is_empty() {
        return (out_w, out_h, vec![0u8; (out_w as usize) * (out_h as usize) * 4]);
    }
    let mut out = Vec::with_capacity((out_w as usize) * (out_h as usize) * 4);
    for oy in 0..(out_h as usize) {
        let y0 = (oy * 2).min(ch - 1);
        let y1 = (y0 + 1).min(ch - 1);
        for ox in 0..(out_w as usize) {
            let x0 = (ox * 2).min(cw - 1);
            let x1 = (x0 + 1).min(cw - 1);
            let p = [
                canvas.pixels[y0 * cw + x0],
                canvas.pixels[y0 * cw + x1],
                canvas.pixels[y1 * cw + x0],
                canvas.pixels[y1 * cw + x1],
            ];
            let r = (p.iter().map(|&c| (c >> 16) & 0xFF).sum::<u32>() / 4) as u8;
            let g = (p.iter().map(|&c| (c >> 8) & 0xFF).sum::<u32>() / 4) as u8;
            let b = (p.iter().map(|&c| c & 0xFF).sum::<u32>() / 4) as u8;
            let a = (p.iter().map(|&c| (c >> 24) & 0xFF).sum::<u32>() / 4) as u8;
            out.extend_from_slice(&[r, g, b, a]);
        }
    }
    (out_w, out_h, out)
}

#[cfg(test)]
mod v41_bridge_tests {
    use super::*;

    #[test]
    fn v41_downsample_half_averages_2x2_blocks() {
        let mut c = Canvas::new(4, 4);
        c.fill(Rect { x: 0, y: 0, width: 2, height: 2 }, 0xFF80_4020);
        let (w, h, rgba) = downsample_canvas_half_rgba(&c);
        assert_eq!((w, h), (2, 2));
        assert_eq!(rgba.len(), 2 * 2 * 4);
        assert_eq!(&rgba[0..4], &[0x80, 0x40, 0x20, 0xFF]);
    }
}

/// Fixed-point integer nearest-neighbor canvas scaler for arbitrary display/HiDPI sizes (Bridge v2.8).
pub fn stretch_canvas_nearest(src: &Canvas, dst_width: u32, dst_height: u32) -> Canvas {
    let dw = dst_width.max(1);
    let dh = dst_height.max(1);
    let mut dst = Canvas::new(dw, dh);
    if src.width == 0 || src.height == 0 || src.pixels.is_empty() {
        return dst;
    }
    let sw = src.width as usize;
    let sh = src.height as usize;
    for dy in 0..(dh as usize) {
        let sy = ((dy * sh) / (dh as usize)).min(sh - 1);
        let srow = sy * sw;
        let drow = dy * (dw as usize);
        for dx in 0..(dw as usize) {
            let sx = ((dx * sw) / (dw as usize)).min(sw - 1);
            dst.pixels[drow + dx] = src.pixels[srow + sx];
        }
    }
    dst
}

#[cfg(test)]
mod v42_bridge_tests {
    use super::*;

    #[test]
    fn v42_nearest_scaler_upscales_cleanly() {
        let mut c = Canvas::new(2, 2);
        c.pixels[0] = 0xFFFF_0000;
        c.pixels[3] = 0xFF00_00FF;
        let up = stretch_canvas_nearest(&c, 4, 4);
        assert_eq!((up.width, up.height), (4, 4));
        assert_eq!(up.pixels[0], 0xFFFF_0000);
        assert_eq!(up.pixels[1 * 4 + 1], 0xFFFF_0000);
        assert_eq!(up.pixels[3 * 4 + 3], 0xFF00_00FF);
    }
}

/// Pack an ARGB8888 [`Canvas`] into 16-bit RGB565 pixels for embedded/bare-metal LCD framebuffers (Bridge v2.9).
pub fn pack_canvas_rgb565(src: &Canvas) -> Vec<u16> {
    let mut out = Vec::with_capacity(src.pixels.len());
    for &argb in &src.pixels {
        let r = ((argb >> 16) & 0xFF) as u16;
        let g = ((argb >> 8) & 0xFF) as u16;
        let b = (argb & 0xFF) as u16;
        out.push(((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3));
    }
    out
}

#[cfg(test)]
mod v43_bridge_tests {
    use super::*;

    #[test]
    fn v43_pack_canvas_rgb565_encodes_primaries() {
        let mut c = Canvas::new(3, 1);
        c.pixels[0] = 0xFFFF_0000;
        c.pixels[1] = 0xFF00_FF00;
        c.pixels[2] = 0xFF00_00FF;
        assert_eq!(pack_canvas_rgb565(&c), vec![0xF800, 0x07E0, 0x001F]);
    }
}

/// Pack an ARGB8888 [`Canvas`] into tightly packed little-endian BGRA8888 bytes for DRM/Wayland/Win32 scanout (Bridge v3.0).
pub fn pack_canvas_bgra8888(src: &Canvas) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.pixels.len() * 4);
    for &argb in &src.pixels {
        let a = ((argb >> 24) & 0xFF) as u8;
        let r = ((argb >> 16) & 0xFF) as u8;
        let g = ((argb >> 8) & 0xFF) as u8;
        let b = (argb & 0xFF) as u8;
        out.extend_from_slice(&[b, g, r, a]);
    }
    out
}

#[cfg(test)]
mod v44_bridge_tests {
    use super::*;

    #[test]
    fn v44_pack_canvas_bgra8888_swizzles_channels() {
        let mut c = Canvas::new(2, 1);
        c.pixels[0] = 0x80AA_BBCC;
        c.pixels[1] = 0xFF11_2233;
        assert_eq!(
            pack_canvas_bgra8888(&c),
            vec![0xCC, 0xBB, 0xAA, 0x80, 0x33, 0x22, 0x11, 0xFF]
        );
    }
}

/// Pack an ARGB8888 [`Canvas`] into tightly packed RGBA8888 bytes matching HTML5/WebGL/PNG byte order (Bridge v3.1).
pub fn pack_canvas_rgba8888(src: &Canvas) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.pixels.len() * 4);
    for &argb in &src.pixels {
        let a = ((argb >> 24) & 0xFF) as u8;
        let r = ((argb >> 16) & 0xFF) as u8;
        let g = ((argb >> 8) & 0xFF) as u8;
        let b = (argb & 0xFF) as u8;
        out.extend_from_slice(&[r, g, b, a]);
    }
    out
}

#[cfg(test)]
mod v45_bridge_tests {
    use super::*;

    #[test]
    fn v45_pack_canvas_rgba8888_orders_channels() {
        let mut c = Canvas::new(2, 1);
        c.pixels[0] = 0x80AA_BBCC;
        c.pixels[1] = 0xFF11_2233;
        assert_eq!(
            pack_canvas_rgba8888(&c),
            vec![0xAA, 0xBB, 0xCC, 0x80, 0x11, 0x22, 0x33, 0xFF]
        );
    }
}

/// Pack an ARGB8888 [`Canvas`] into compact 24-bit BGR888 bytes for UEFI/VESA/native framebuffers (Bridge v3.2).
pub fn pack_canvas_bgr888(src: &Canvas) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.pixels.len() * 3);
    for &argb in &src.pixels {
        let r = ((argb >> 16) & 0xFF) as u8;
        let g = ((argb >> 8) & 0xFF) as u8;
        let b = (argb & 0xFF) as u8;
        out.extend_from_slice(&[b, g, r]);
    }
    out
}

#[cfg(test)]
mod v46_bridge_tests {
    use super::*;

    #[test]
    fn v46_pack_canvas_bgr888_drops_alpha_and_swizzles() {
        let mut c = Canvas::new(2, 1);
        c.pixels[0] = 0x80AA_BBCC;
        c.pixels[1] = 0xFF11_2233;
        assert_eq!(pack_canvas_bgr888(&c), vec![0xCC, 0xBB, 0xAA, 0x33, 0x22, 0x11]);
    }
}

/// Pack an ARGB8888 [`Canvas`] into compact 24-bit RGB888 bytes for PNG/PPM/display sinks (Bridge v3.3).
pub fn pack_canvas_rgb888(src: &Canvas) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.pixels.len() * 3);
    for &argb in &src.pixels {
        let r = ((argb >> 16) & 0xFF) as u8;
        let g = ((argb >> 8) & 0xFF) as u8;
        let b = (argb & 0xFF) as u8;
        out.extend_from_slice(&[r, g, b]);
    }
    out
}

#[cfg(test)]
mod v47_bridge_tests {
    use super::*;

    #[test]
    fn v47_pack_canvas_rgb888_orders_rgb_bytes() {
        let mut c = Canvas::new(2, 1);
        c.pixels[0] = 0x80AA_BBCC;
        c.pixels[1] = 0xFF11_2233;
        assert_eq!(pack_canvas_rgb888(&c), vec![0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33]);
    }
}

/// Fill an entire [`Canvas`] framebuffer with a single ARGB8888 pixel value (Bridge v3.4).
#[inline]
pub fn fill_canvas_solid(dst: &mut Canvas, argb: u32) {
    dst.pixels.fill(argb);
}

#[cfg(test)]
mod v48_bridge_tests {
    use super::*;

    #[test]
    fn v48_fill_canvas_solid_clears_all_pixels() {
        let mut c = Canvas::new(3, 2);
        fill_canvas_solid(&mut c, 0xFFF4_F6F9);
        assert!(c.pixels.iter().all(|&p| p == 0xFFF4_F6F9));
    }
}

/// Overflow-checked byte size for allocating a packed `width * height * bytes_per_pixel` framebuffer (Bridge v3.5).
#[inline]
pub fn canvas_byte_len(width: u32, height: u32, bytes_per_pixel: usize) -> Option<usize> {
    (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(bytes_per_pixel)
}

#[cfg(test)]
mod v49_bridge_tests {
    use super::*;

    #[test]
    fn v49_canvas_byte_len_checks_overflow() {
        assert_eq!(canvas_byte_len(1280, 720, 4), Some(3_686_400));
        assert_eq!(canvas_byte_len(1280, 720, 3), Some(2_764_800));
        assert_eq!(canvas_byte_len(u32::MAX, u32::MAX, 4), None);
    }
}





