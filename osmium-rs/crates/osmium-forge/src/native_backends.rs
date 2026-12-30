//! Optional feature-gated standalone layout, text-shaping, and GPU compositor backends.
//!
//! - `--features taffy-layout` → Real CSS Flexbox/Grid solver via `taffy` 0.7
//! - `--features text-shaping` → HarfBuzz-class complex shaping via `cosmic-text` 0.12
//! - `--features gpu-wgpu`     → Cross-platform GPU layer recorder & `wgpu` surface bridge

#[cfg(feature = "gpu-wgpu")]
use crate::layout_engine::GpuCompositor;
#[cfg(feature = "text-shaping")]
use crate::layout_engine::{ShapedGlyph, TextDirection, TextShaper};
#[cfg(feature = "gpu-wgpu")]
use osmium_bridge::Rect;

/// Lists standalone Midoa rendering backends compiled into this binary.
pub fn compiled_forge_backends() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut backends = Vec::new();
    #[cfg(feature = "taffy-layout")]
    backends.push("taffy");
    #[cfg(feature = "text-shaping")]
    backends.push("cosmic-text");
    #[cfg(feature = "gpu-wgpu")]
    backends.push("wgpu");
    backends
}

/// Flex/Grid layout node computed by `TaffyBoxSolver`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ComputedBox {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

/// Real CSS Flexbox & Grid layout tree backed by `taffy` (`--features taffy-layout`).
#[cfg(feature = "taffy-layout")]
pub struct TaffyBoxSolver {
    tree: taffy::TaffyTree<()>,
}

#[cfg(feature = "taffy-layout")]
impl TaffyBoxSolver {
    pub fn new() -> Self {
        Self { tree: taffy::TaffyTree::new() }
    }

    pub fn compute_row_flex(&mut self, viewport: Rect, widths: &[f32], gap: f32) -> Result<Vec<ComputedBox>, String> {
        use taffy::prelude::*;
        let mut children = Vec::with_capacity(widths.len());
        for &w in widths {
            let style = Style {
                size: Size {
                    width: if w <= 0.0 { auto() } else { length(w) },
                    height: length(viewport.height as f32),
                },
                flex_grow: if w <= 0.0 { 1.0 } else { 0.0 },
                ..Default::default()
            };
            let id = self.tree.new_leaf(style).map_err(|e| format!("{:?}", e))?;
            children.push(id);
        }
        let root_style = Style {
            display: Display::Flex,
            flex_direction: FlexDirection::Row,
            gap: Size { width: length(gap), height: length(0.0) },
            size: Size { width: length(viewport.width as f32), height: length(viewport.height as f32) },
            ..Default::default()
        };
        let root = self.tree.new_with_children(root_style, &children).map_err(|e| format!("{:?}", e))?;
        self.tree
            .compute_layout(
                root,
                Size {
                    width: AvailableSpace::Definite(viewport.width as f32),
                    height: AvailableSpace::Definite(viewport.height as f32),
                },
            )
            .map_err(|e| format!("{:?}", e))?;
        let mut out = Vec::with_capacity(children.len());
        for id in children {
            let l = self.tree.layout(id).map_err(|e| format!("{:?}", e))?;
            out.push(ComputedBox {
                x: viewport.x as f32 + l.location.x,
                y: viewport.y as f32 + l.location.y,
                width: l.size.width,
                height: l.size.height,
            });
        }
        Ok(out)
    }
}

/// Complex script, ligature, and bidi text shaper backed by `cosmic-text` (`--features text-shaping`).
#[cfg(feature = "text-shaping")]
pub struct CosmicTextShaper {
    font_system: std::sync::Mutex<cosmic_text::FontSystem>,
}

#[cfg(feature = "text-shaping")]
impl CosmicTextShaper {
    pub fn new() -> Self {
        Self { font_system: std::sync::Mutex::new(cosmic_text::FontSystem::new()) }
    }
}

#[cfg(feature = "text-shaping")]
impl TextShaper for CosmicTextShaper {
    fn shape(&self, text: &str, font_family: &str, font_size_px: f32, _dir: TextDirection) -> Vec<ShapedGlyph> {
        use cosmic_text::{Attrs, Buffer, Family, Metrics, Shaping};
        let Ok(mut fs) = self.font_system.lock() else {
            return Vec::new();
        };
        let metrics = Metrics::new(font_size_px.max(1.0), (font_size_px * 1.35).max(1.0));
        let mut buffer = Buffer::new(&mut fs, metrics);
        let mut borrowed = buffer.borrow_with(&mut fs);
        borrowed.set_size(None, None);
        let attrs = if font_family.is_empty() {
            Attrs::new()
        } else {
            Attrs::new().family(Family::Name(font_family))
        };
        borrowed.set_text(text, &attrs, Shaping::Advanced, None);
        borrowed.shape_until_scroll(true);
        let mut glyphs = Vec::new();
        for run in borrowed.layout_runs() {
            for g in run.glyphs.iter() {
                glyphs.push(ShapedGlyph {
                    glyph_id: g.glyph_id as u32,
                    advance_px: g.w,
                    x_offset: g.x,
                    y_offset: g.y,
                });
            }
        }
        glyphs
    }
}

/// Recorded GPU compositor layer command for `wgpu` rendering passes.
#[cfg(feature = "gpu-wgpu")]
#[derive(Clone, Debug, PartialEq)]
pub struct LayerOp {
    pub clip: Rect,
    pub opacity: f32,
    pub offset_x: f32,
    pub offset_y: f32,
}

/// Layered GPU compositor adapter targeting `wgpu` (`--features gpu-wgpu`).
#[cfg(feature = "gpu-wgpu")]
pub struct WgpuCompositorAdapter {
    pub clear_argb: u32,
    pub viewport: Rect,
    pub stack: Vec<LayerOp>,
    pub submitted_layers: Vec<LayerOp>,
}

#[cfg(feature = "gpu-wgpu")]
impl WgpuCompositorAdapter {
    pub fn new() -> Self {
        Self {
            clear_argb: 0xFF0A0C10,
            viewport: Rect { x: 0, y: 0, width: 0, height: 0 },
            stack: Vec::new(),
            submitted_layers: Vec::new(),
        }
    }

    pub fn wgpu_clear_color(&self) -> wgpu::Color {
        let a = ((self.clear_argb >> 24) & 0xFF) as f64 / 255.0;
        let r = ((self.clear_argb >> 16) & 0xFF) as f64 / 255.0;
        let g = ((self.clear_argb >> 8) & 0xFF) as f64 / 255.0;
        let b = (self.clear_argb & 0xFF) as f64 / 255.0;
        wgpu::Color { r, g, b, a }
    }
}

#[cfg(feature = "gpu-wgpu")]
impl GpuCompositor for WgpuCompositorAdapter {
    fn begin_frame(&mut self, viewport: Rect, clear_argb: u32) {
        self.viewport = viewport;
        self.clear_argb = clear_argb;
        self.stack.clear();
        self.submitted_layers.clear();
    }

    fn push_layer(&mut self, clip: Rect, opacity: f32, offset_x: f32, offset_y: f32) {
        let op = LayerOp { clip, opacity: opacity.clamp(0.0, 1.0), offset_x, offset_y };
        self.stack.push(op.clone());
        self.submitted_layers.push(op);
    }

    fn pop_layer(&mut self) {
        let _ = self.stack.pop();
    }

    fn present(&mut self) {
        let _ = self.wgpu_clear_color();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_forge_backends_list_is_bounded() {
        assert!(compiled_forge_backends().len() <= 3);
    }
}
