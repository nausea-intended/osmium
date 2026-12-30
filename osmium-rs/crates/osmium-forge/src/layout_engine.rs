//! CSS Cascading Level 4 priority, Inline Formatting Context (IFC) line-box
//! breaker, and pluggable HarfBuzz (`rustybuzz`/`cosmic-text`) & GPU (`wgpu`) traits.

use osmium_bridge::Rect;

/// W3C CSS Cascading Level 4 origin order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CascadeOrigin {
    UserAgent = 0,
    User = 1,
    Author = 2,
}

/// Complete CSS cascade priority key (higher sorts later and wins).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CascadePriority {
    pub important_tier: u8,
    pub origin: CascadeOrigin,
    pub inline_style: bool,
    pub specificity: (u32, u32, u32),
    pub source_order: usize,
}

impl CascadePriority {
    pub fn new(
        origin: CascadeOrigin,
        important: bool,
        inline_style: bool,
        specificity: (u32, u32, u32),
        source_order: usize,
    ) -> Self {
        let important_tier = match (important, origin) {
            (false, _) => 0,
            (true, CascadeOrigin::Author) => 1,
            (true, CascadeOrigin::User) => 2,
            (true, CascadeOrigin::UserAgent) => 3,
        };
        Self { important_tier, origin, inline_style, specificity, source_order }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextDirection {
    Ltr,
    Rtl,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ShapedGlyph {
    pub glyph_id: u32,
    pub advance_px: f32,
    pub x_offset: f32,
    pub y_offset: f32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct TextRun {
    pub text: String,
    pub font_size_px: f32,
    pub direction: TextDirection,
    pub width_px: f32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct LineBox {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub ascent: f32,
    pub descent: f32,
    pub runs: Vec<TextRun>,
}

/// Break styled inline text runs into positioned `LineBox` rows honoring max line width,
/// oversized-token/CJK wrapping, and basic visual RTL ordering.
pub fn break_inline_runs(
    runs: &[TextRun],
    origin_x: f32,
    origin_y: f32,
    max_width: f32,
    line_height_ratio: f32,
) -> Vec<LineBox> {
    let limit = max_width.max(1.0);
    let mut lines: Vec<LineBox> = Vec::new();
    let mut cur_runs: Vec<TextRun> = Vec::new();
    let mut cur_w = 0.0_f32;
    let mut cur_font = 16.0_f32;
    let mut cursor_y = origin_y;

    let flush_line = |lines: &mut Vec<LineBox>, cur_runs: &mut Vec<TextRun>, cur_w: f32, cur_font: f32, cursor_y: &mut f32| {
        if cur_runs.is_empty() {
            return;
        }
        let mut flushed = std::mem::take(cur_runs);
        if flushed.iter().all(|r| r.direction == TextDirection::Rtl) && flushed.len() > 1 {
            flushed.reverse();
        }
        let ascent = cur_font * 0.8;
        let descent = cur_font * 0.2;
        lines.push(LineBox {
            x: origin_x,
            y: *cursor_y,
            width: cur_w,
            ascent,
            descent,
            runs: flushed,
        });
        *cursor_y += cur_font * line_height_ratio.max(1.0);
    };

    for run in runs {
        let char_count = run.text.chars().count().max(1) as f32;
        let avg_char_w = (run.width_px / char_count).max(1.0);
        cur_font = cur_font.max(run.font_size_px);

        for word in run.text.split_whitespace() {
            let word_w = word.chars().count() as f32 * avg_char_w;
            if word_w > limit {
                if !cur_runs.is_empty() {
                    flush_line(&mut lines, &mut cur_runs, cur_w, cur_font, &mut cursor_y);
                    cur_w = 0.0;
                    cur_font = run.font_size_px;
                }
                let mut piece = String::new();
                let mut piece_w = 0.0_f32;
                for ch in word.chars() {
                    if !piece.is_empty() && piece_w + avg_char_w > limit {
                        cur_runs.push(TextRun {
                            text: std::mem::take(&mut piece),
                            font_size_px: run.font_size_px,
                            direction: run.direction,
                            width_px: piece_w,
                        });
                        flush_line(&mut lines, &mut cur_runs, piece_w, cur_font, &mut cursor_y);
                        piece_w = 0.0;
                        cur_font = run.font_size_px;
                    }
                    piece.push(ch);
                    piece_w += avg_char_w;
                }
                if !piece.is_empty() {
                    cur_runs.push(TextRun {
                        text: piece,
                        font_size_px: run.font_size_px,
                        direction: run.direction,
                        width_px: piece_w,
                    });
                    cur_w = piece_w;
                }
                continue;
            }
            let space_w = if cur_runs.is_empty() { 0.0 } else { avg_char_w };
            if !cur_runs.is_empty() && cur_w + space_w + word_w > limit {
                flush_line(&mut lines, &mut cur_runs, cur_w, cur_font, &mut cursor_y);
                cur_w = 0.0;
                cur_font = run.font_size_px;
            }
            let prefix = if cur_runs.is_empty() { "" } else { " " };
            cur_runs.push(TextRun {
                text: format!("{}{}", prefix, word),
                font_size_px: run.font_size_px,
                direction: run.direction,
                width_px: word_w + space_w,
            });
            cur_w += space_w + word_w;
        }
    }
    flush_line(&mut lines, &mut cur_runs, cur_w, cur_font, &mut cursor_y);
    lines
}

/// Clamp single-line overflow text cleanly with an ellipsis (`…`) when `text-overflow: ellipsis` applies.
pub fn truncate_line_ellipsis(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    if max_chars == 1 {
        return "…".to_string();
    }
    let mut out: String = text.chars().take(max_chars - 1).collect();
    out.push('…');
    out
}

/// Pluggable text shaper interface matching `rustybuzz` / `cosmic-text` (HarfBuzz).
pub trait TextShaper {
    fn shape(&self, text: &str, font_family: &str, font_size_px: f32, dir: TextDirection) -> Vec<ShapedGlyph>;
}

/// Pluggable GPU compositor interface matching `wgpu` layered rendering.
pub trait GpuCompositor {
    fn begin_frame(&mut self, viewport: Rect, clear_argb: u32);
    fn push_layer(&mut self, clip: Rect, opacity: f32, offset_x: f32, offset_y: f32);
    fn pop_layer(&mut self);
    fn present(&mut self);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cascade_level4_priority_orders_important_correctly() {
        let author_normal = CascadePriority::new(CascadeOrigin::Author, false, false, (1, 0, 0), 1);
        let author_important = CascadePriority::new(CascadeOrigin::Author, true, false, (0, 0, 1), 0);
        let ua_important = CascadePriority::new(CascadeOrigin::UserAgent, true, false, (0, 0, 1), 0);
        assert!(author_important > author_normal);
        assert!(ua_important > author_important);
    }

    #[test]
    fn ifc_line_box_breaker_wraps_runs_cleanly() {
        let runs = vec![TextRun {
            text: "Hello Osmium layout engine world".into(),
            font_size_px: 16.0,
            direction: TextDirection::Ltr,
            width_px: 256.0,
        }];
        let lines = break_inline_runs(&runs, 0.0, 0.0, 120.0, 1.4);
        assert!(lines.len() >= 2);
        assert!((lines[0].ascent - 12.8).abs() < 0.01);
        assert!(lines[1].y > lines[0].y);
    }

    #[test]
    fn ifc_breaks_oversized_tokens_and_truncates_ellipsis() {
        let runs = vec![TextRun {
            text: "supercalifragilisticexpialidocious".into(),
            font_size_px: 16.0,
            direction: TextDirection::Ltr,
            width_px: 340.0,
        }];
        let lines = break_inline_runs(&runs, 0.0, 0.0, 100.0, 1.2);
        assert!(lines.len() >= 3);
        assert_eq!(truncate_line_ellipsis("Osmium Browser", 8), "Osmium …");
    }
}
