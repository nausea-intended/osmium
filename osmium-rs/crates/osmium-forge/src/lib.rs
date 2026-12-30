//! Midoa — Custom URL/HTML/CSS engine (specificity, combinators, vars, box model, calc),
//! DOM `query_selector_all`, shorthand edges, entity decoding, URL resolve, srcset,
//! line-clamp wrapping, 1D Flexbox & 2D Grid, Shadow DOM, and Canvas renderer.

use std::collections::HashMap;

use osmium_bridge::{Canvas, FontFamily, Rect};

pub mod layout_engine;
pub mod native_backends;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    Url(String),
    Search(String),
}

pub const SEARCH_ENDPOINT: &str = "https://lite.duckduckgo.com/lite/?q=";

pub fn is_url_like(input: &str) -> bool {
    let t = input.trim();
    if t.is_empty() || t.contains(char::is_whitespace) {
        return false;
    }
    if t.contains("://") || t.starts_with("about:") || t.starts_with("osmium:") {
        return true;
    }
    let host = t.split(['/', '?', '#']).next().unwrap_or(t);
    host.starts_with("localhost") || host.contains('.')
}

pub fn normalize_address(input: &str) -> Address {
    let t = input.trim();
    if t.is_empty() {
        return Address::Url(String::new());
    }
    if t.contains("://") || t.starts_with("about:") || t.starts_with("osmium:") {
        return Address::Url(t.to_string());
    }
    if is_url_like(t) {
        if t.starts_with("localhost") || t.starts_with("127.0.0.1") {
            return Address::Url(format!("http://{}", t));
        }
        return Address::Url(format!("https://{}", t));
    }
    Address::Search(t.to_string())
}

pub type NodeId = usize;

#[derive(Clone, Debug, Default)]
pub struct Node {
    pub tag: String,
    pub attrs: Vec<(String, String)>,
    pub text: Option<String>,
    pub children: Vec<NodeId>,
    pub parent: Option<NodeId>,
    /// Optional Shadow DOM root attached to custom elements (e.g. `<ytd-app>`).
    pub shadow_root: Option<NodeId>,
}

impl Node {
    pub fn is_text(&self) -> bool {
        self.tag.is_empty()
    }

    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    pub fn classes(&self) -> Vec<&str> {
        self.attr("class").map(|c| c.split_whitespace().collect()).unwrap_or_default()
    }
}

#[derive(Clone, Debug, Default)]
pub struct Document {
    pub nodes: Vec<Node>,
    pub roots: Vec<NodeId>,
}

impl Document {
    pub fn find_all(&self, tag: &str) -> Vec<NodeId> {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| !n.is_text() && n.tag.eq_ignore_ascii_case(tag))
            .map(|(i, _)| i)
            .collect()
    }

    pub fn attach_shadow(&mut self, host_id: NodeId) -> Option<NodeId> {
        if host_id >= self.nodes.len() {
            return None;
        }
        let sid = self.nodes.len();
        self.nodes.push(Node { tag: "#shadow-root".into(), parent: Some(host_id), ..Default::default() });
        self.nodes[host_id].shadow_root = Some(sid);
        Some(sid)
    }

    pub fn append_element(&mut self, parent: NodeId, tag: &str, text: Option<&str>) -> NodeId {
        let id = self.nodes.len();
        self.nodes.push(Node { tag: tag.to_ascii_lowercase(), parent: Some(parent), ..Default::default() });
        self.nodes[parent].children.push(id);
        if let Some(t) = text {
            let tid = self.nodes.len();
            self.nodes.push(Node { tag: String::new(), text: Some(t.to_string()), parent: Some(id), ..Default::default() });
            self.nodes[id].children.push(tid);
        }
        id
    }

    pub fn text_of(&self, id: NodeId) -> String {
        let mut out = String::new();
        self.collect_text(id, &mut out);
        out
    }

    fn collect_text(&self, id: NodeId, out: &mut String) {
        let Some(n) = self.nodes.get(id) else { return };
        if n.is_text() {
            if let Some(t) = &n.text {
                out.push_str(t);
            }
            return;
        }
        for &c in &n.children {
            self.collect_text(c, out);
        }
    }

    pub fn title(&self) -> String {
        self.find_all("title").into_iter().next().map(|id| self.text_of(id).trim().to_string()).unwrap_or_default()
    }

    pub fn ancestors(&self, id: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut cur = self.nodes.get(id).and_then(|n| n.parent);
        while let Some(pid) = cur {
            out.push(pid);
            cur = self.nodes.get(pid).and_then(|n| n.parent);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Modern Flexbox & Grid Layout Solvers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlexDirection {
    Row,
    Column,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JustifyContent {
    Start,
    Center,
    End,
    SpaceBetween,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlignItems {
    Start,
    Center,
    End,
    Stretch,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FlexChildSpec {
    pub basis: f32,
    pub grow: f32,
    pub cross_size: f32,
}

/// 1D Flexbox solver distributing remaining main-axis space across `flex-grow`.
pub fn compute_flex_layout(
    container: Rect,
    direction: FlexDirection,
    justify: JustifyContent,
    gap: f32,
    children: &[FlexChildSpec],
) -> Vec<Rect> {
    if children.is_empty() {
        return Vec::new();
    }
    let main_avail = match direction {
        FlexDirection::Row => container.width as f32,
        FlexDirection::Column => container.height as f32,
    };
    let total_gap = gap.max(0.0) * (children.len().saturating_sub(1) as f32);
    let basis_sum: f32 = children.iter().map(|c| c.basis.max(0.0)).sum();
    let free = (main_avail - basis_sum - total_gap).max(0.0);
    let grow_sum: f32 = children.iter().map(|c| c.grow.max(0.0)).sum();

    let sizes: Vec<f32> = children
        .iter()
        .map(|c| {
            let share = if grow_sum > 0.0 { free * (c.grow.max(0.0) / grow_sum) } else { 0.0 };
            (c.basis.max(0.0) + share).max(0.0)
        })
        .collect();
    let used_main: f32 = sizes.iter().sum::<f32>() + total_gap;
    let leftover = (main_avail - used_main).max(0.0);

    let (mut cursor, extra_gap) = match justify {
        JustifyContent::Start => (0.0, gap.max(0.0)),
        JustifyContent::Center => (leftover * 0.5, gap.max(0.0)),
        JustifyContent::End => (leftover, gap.max(0.0)),
        JustifyContent::SpaceBetween if children.len() > 1 => {
            (0.0, gap.max(0.0) + leftover / (children.len() - 1) as f32)
        }
        JustifyContent::SpaceBetween => (0.0, gap.max(0.0)),
    };

    let mut out = Vec::with_capacity(children.len());
    for (spec, size) in children.iter().zip(sizes.into_iter()) {
        match direction {
            FlexDirection::Row => {
                out.push(Rect {
                    x: container.x + cursor.round() as i32,
                    y: container.y,
                    width: size.round() as u32,
                    height: spec.cross_size.max(0.0).round() as u32,
                });
            }
            FlexDirection::Column => {
                out.push(Rect {
                    x: container.x,
                    y: container.y + cursor.round() as i32,
                    width: spec.cross_size.max(0.0).round() as u32,
                    height: size.round() as u32,
                });
            }
        }
        cursor += size + extra_gap;
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GridTrack {
    Px(f32),
    Fr(f32),
}

/// 2D CSS Grid layout solver handling mixed `px` and `fr` tracks + uniform gap.
pub fn compute_grid_layout(
    container: Rect,
    columns: &[GridTrack],
    row_height: u32,
    gap: f32,
    item_count: usize,
) -> Vec<Rect> {
    if columns.is_empty() || item_count == 0 {
        return Vec::new();
    }
    let col_count = columns.len();
    let total_gap = gap.max(0.0) * (col_count.saturating_sub(1) as f32);
    let fixed_sum: f32 = columns
        .iter()
        .filter_map(|t| match t {
            GridTrack::Px(v) => Some(*v),
            GridTrack::Fr(_) => None,
        })
        .sum();
    let fr_sum: f32 = columns
        .iter()
        .filter_map(|t| match t {
            GridTrack::Fr(v) => Some(*v),
            GridTrack::Px(_) => None,
        })
        .sum();
    let free = (container.width as f32 - fixed_sum - total_gap).max(0.0);
    let col_widths: Vec<f32> = columns
        .iter()
        .map(|t| match t {
            GridTrack::Px(v) => (*v).max(0.0),
            GridTrack::Fr(v) if fr_sum > 0.0 => free * (*v / fr_sum),
            GridTrack::Fr(_) => 0.0,
        })
        .collect();

    let mut out = Vec::with_capacity(item_count);
    for idx in 0..item_count {
        let row = idx / col_count;
        let col = idx % col_count;
        let x_off: f32 = col_widths[..col].iter().sum::<f32>() + col as f32 * gap.max(0.0);
        let y_off: f32 = row as f32 * (row_height as f32 + gap.max(0.0));
        out.push(Rect {
            x: container.x + x_off.round() as i32,
            y: container.y + y_off.round() as i32,
            width: col_widths[col].round() as u32,
            height: row_height,
        });
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Position {
    Static,
    Relative,
    Absolute,
    Fixed,
    Sticky,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackedLayer {
    pub node_id: NodeId,
    pub position: Position,
    pub z_index: i32,
    pub tree_order: usize,
}

/// Sort positioned elements into deterministic CSS stacking order (fixed masthead, overlays, flow).
pub fn sort_by_stacking(layers: &mut [StackedLayer]) {
    layers.sort_by_key(|l| {
        let tier = match l.position {
            Position::Static => 0,
            Position::Relative | Position::Sticky => 1,
            Position::Absolute | Position::Fixed => 2,
        };
        (l.z_index, tier, l.tree_order)
    });
}

/// Evaluate responsive `@media` conditions including Level 4 width/height ranges and user preferences.
pub fn eval_media_query(query: &str, viewport_width: u32, prefers_dark: bool) -> bool {
    eval_media_query_with_prefs(query, viewport_width, 0, prefers_dark, false)
}

/// Evaluate responsive `@media` conditions with viewport width, height, color scheme, and reduced-motion preferences.
pub fn eval_media_query_with_prefs(
    query: &str,
    viewport_width: u32,
    viewport_height: u32,
    prefers_dark: bool,
    prefers_reduced_motion: bool,
) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() || q == "all" || q == "screen" {
        return true;
    }
    let parse_px = |raw: &str| -> Option<u32> {
        raw.trim().trim_end_matches("px").parse::<u32>().ok()
    };
    for raw_part in q.split("and") {
        let part = raw_part.trim().trim_start_matches('(').trim_end_matches(')').trim();
        if part.is_empty() || part == "screen" || part == "all" {
            continue;
        }
        if let Some(val) = part.strip_prefix("min-width:") {
            let px = parse_px(val).unwrap_or(0);
            if viewport_width < px {
                return false;
            }
        } else if let Some(val) = part.strip_prefix("max-width:") {
            let px = parse_px(val).unwrap_or(u32::MAX);
            if viewport_width > px {
                return false;
            }
        } else if let Some(val) = part.strip_prefix("min-height:") {
            if viewport_height > 0 {
                let px = parse_px(val).unwrap_or(0);
                if viewport_height < px {
                    return false;
                }
            }
        } else if let Some(val) = part.strip_prefix("max-height:") {
            if viewport_height > 0 {
                let px = parse_px(val).unwrap_or(u32::MAX);
                if viewport_height > px {
                    return false;
                }
            }
        } else if let Some(val) = part.strip_prefix("prefers-color-scheme:") {
            let want_dark = val.trim() == "dark";
            if prefers_dark != want_dark {
                return false;
            }
        } else if let Some(val) = part.strip_prefix("prefers-reduced-motion:") {
            let want_reduce = val.trim() == "reduce";
            if prefers_reduced_motion != want_reduce {
                return false;
            }
        } else if let Some(val) = part.strip_prefix("width >=") {
            if let Some(px) = parse_px(val) {
                if viewport_width < px {
                    return false;
                }
            }
        } else if let Some(val) = part.strip_prefix("width <=") {
            if let Some(px) = parse_px(val) {
                if viewport_width > px {
                    return false;
                }
            }
        } else if let Some(val) = part.strip_prefix("width >") {
            if let Some(px) = parse_px(val) {
                if viewport_width <= px {
                    return false;
                }
            }
        } else if let Some(val) = part.strip_prefix("width <") {
            if let Some(px) = parse_px(val) {
                if viewport_width >= px {
                    return false;
                }
            }
        }
    }
    true
}

/// Parse `translate(x, y)` CSS transform offsets in pixels for compositor layers.
pub fn parse_translate(transform: &str) -> Option<(f32, f32)> {
    let inner = transform.trim().strip_prefix("translate(")?.strip_suffix(')')?;
    let (xs, ys) = inner.split_once(',').unwrap_or((inner, "0px"));
    let parse_px = |s: &str| s.trim().trim_end_matches("px").parse::<f32>().ok();
    Some((parse_px(xs)?, parse_px(ys)?))
}

/// Bitmask tracking incremental invalidation so heavy pages skip redundant passes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirtyFlags(pub u8);

impl DirtyFlags {
    pub const STYLE: u8 = 1 << 0;
    pub const LAYOUT: u8 = 1 << 1;
    pub const PAINT: u8 = 1 << 2;

    pub fn mark(&mut self, flag: u8) {
        self.0 |= flag;
        if flag == Self::STYLE {
            self.0 |= Self::LAYOUT | Self::PAINT;
        } else if flag == Self::LAYOUT {
            self.0 |= Self::PAINT;
        }
    }

    pub fn has(self, flag: u8) -> bool {
        (self.0 & flag) != 0
    }

    pub fn clear(&mut self) {
        self.0 = 0;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayItem {
    pub node_id: NodeId,
    pub rect: Rect,
    pub z_index: i32,
}

/// Cull offscreen display items outside `viewport` expanded by `overscan_px`
/// so long feeds (thousands of rows) only rasterize visible tiles.
pub fn cull_to_viewport(items: &[DisplayItem], viewport: Rect, overscan_px: i32) -> Vec<&DisplayItem> {
    let vx0 = viewport.x - overscan_px;
    let vy0 = viewport.y - overscan_px;
    let vx1 = viewport.x + viewport.width as i32 + overscan_px;
    let vy1 = viewport.y + viewport.height as i32 + overscan_px;
    items
        .iter()
        .filter(|it| {
            let ix1 = it.rect.x + it.rect.width as i32;
            let iy1 = it.rect.y + it.rect.height as i32;
            ix1 >= vx0 && it.rect.x <= vx1 && iy1 >= vy0 && it.rect.y <= vy1
        })
        .collect()
}

/// Bounded measurement cache avoiding repeated text shaping on heavy scroll frames.
#[derive(Clone, Debug)]
pub struct TextMeasureCache {
    capacity: usize,
    entries: HashMap<String, f32>,
    order: Vec<String>,
}

impl TextMeasureCache {
    pub fn new(capacity: usize) -> Self {
        Self { capacity: capacity.max(1), entries: HashMap::new(), order: Vec::new() }
    }

    pub fn get_or_measure<F: FnOnce(&str) -> f32>(&mut self, key: &str, measure: F) -> f32 {
        if let Some(&w) = self.entries.get(key) {
            return w;
        }
        let w = measure(key);
        if self.entries.len() >= self.capacity {
            if let Some(oldest) = self.order.first().cloned() {
                self.order.remove(0);
                self.entries.remove(&oldest);
            }
        }
        let owned = key.to_string();
        self.order.push(owned.clone());
        self.entries.insert(owned, w);
        w
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Extract the best favicon href from parsed `<link>` tags (`icon`, `shortcut icon`, `apple-touch-icon`).
pub fn extract_favicon_href(doc: &Document) -> Option<String> {
    let mut fallback = None;
    for id in doc.find_all("link") {
        let Some(rel) = doc.nodes[id].attr("rel") else { continue };
        let rel_lc = rel.to_ascii_lowercase();
        let Some(href) = doc.nodes[id].attr("href") else { continue };
        if rel_lc == "icon" || rel_lc == "shortcut icon" {
            return Some(href.to_string());
        }
        if fallback.is_none() && rel_lc.contains("apple-touch-icon") {
            fallback = Some(href.to_string());
        }
    }
    fallback
}

/// Compute aspect-preserving `background-size: cover` / `object-fit: cover` crop rectangle
/// for full-bleed wallpapers and crisp 16:9 video thumbnails.
pub fn compute_cover_rect(src_w: f32, src_h: f32, dst: Rect) -> (i32, i32, u32, u32) {
    if src_w <= 0.0 || src_h <= 0.0 || dst.width == 0 || dst.height == 0 {
        return (dst.x, dst.y, dst.width, dst.height);
    }
    let scale = (dst.width as f32 / src_w).max(dst.height as f32 / src_h);
    let w = (src_w * scale).round() as u32;
    let h = (src_h * scale).round() as u32;
    let x = dst.x - ((w as i32 - dst.width as i32) / 2);
    let y = dst.y - ((h as i32 - dst.height as i32) / 2);
    (x, y, w, h)
}

/// Clamp a `position: sticky` header/bar between its natural Y offset and its container bottom.
pub fn compute_sticky_y(natural_y: i32, scroll_y: i32, sticky_top: i32, container_bottom: i32, el_height: i32) -> i32 {
    let min_y = natural_y - scroll_y;
    let max_y = (container_bottom - scroll_y) - el_height;
    sticky_top.max(min_y).min(max_y.max(sticky_top))
}

/// Cubic ease-out interpolator matching smooth browser transitions (collapse, drawer, tabs).
pub fn eval_ease_out_cubic(from: f32, to: f32, t: f32) -> f32 {
    let u = t.clamp(0.0, 1.0);
    let inv = 1.0 - u;
    let eased = 1.0 - (inv * inv * inv);
    from + (to - from) * eased
}

/// Compute `aspect-ratio` box geometry for responsive 16:9 YouTube player containers.
pub fn compute_aspect_rect(x: i32, y: i32, width: u32, ratio_w: f32, ratio_h: f32) -> Rect {
    let h = if ratio_w > 0.0 && ratio_h > 0.0 {
        (width as f32 * (ratio_h / ratio_w)).round().max(1.0) as u32
    } else {
        width
    };
    Rect { x, y, width, height: h }
}

/// Tab-order focus ring manager supporting `tabindex` and keyboard traversal across controls.
#[derive(Clone, Debug, Default)]
pub struct FocusManager {
    pub items: Vec<(String, i32)>,
    pub active_idx: Option<usize>,
}

impl FocusManager {
    pub fn register(&mut self, id: impl Into<String>, tabindex: i32) {
        if tabindex < 0 {
            return;
        }
        self.items.push((id.into(), tabindex));
        self.items.sort_by_key(|(_, idx)| if *idx == 0 { i32::MAX } else { *idx });
    }

    pub fn focus_next(&mut self) -> Option<&str> {
        if self.items.is_empty() {
            return None;
        }
        let next = self.active_idx.map(|i| (i + 1) % self.items.len()).unwrap_or(0);
        self.active_idx = Some(next);
        self.items.get(next).map(|(id, _)| id.as_str())
    }

    pub fn focus_prev(&mut self) -> Option<&str> {
        if self.items.is_empty() {
            return None;
        }
        let prev = match self.active_idx {
            Some(0) | None => self.items.len() - 1,
            Some(i) => i - 1,
        };
        self.active_idx = Some(prev);
        self.items.get(prev).map(|(id, _)| id.as_str())
    }
}

/// Computes `repeat(auto-fill, minmax(min_card_px, 1fr))` column count and card width
/// matching YouTube's responsive home feed grid.
pub fn compute_auto_fit_grid(container_w: u32, min_card_px: u32, gap_px: u32) -> (u32, u32) {
    if container_w == 0 || min_card_px == 0 {
        return (1, container_w);
    }
    let cols = ((container_w + gap_px) / (min_card_px + gap_px)).max(1);
    let total_gap = gap_px.saturating_mul(cols.saturating_sub(1));
    let card_w = container_w.saturating_sub(total_gap) / cols;
    (cols, card_w)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchMode {
    Default,
    Theater,
    Fullscreen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchLayout {
    pub player: Rect,
    pub sidebar: Option<Rect>,
    pub stacked: bool,
}

/// Compute YouTube Watch Flexy responsive layout across Default, Theater, and Fullscreen modes.
pub fn compute_watch_layout(viewport: Rect, mode: WatchMode, sidebar_w: u32, gap: i32) -> WatchLayout {
    if mode == WatchMode::Fullscreen {
        return WatchLayout { player: viewport, sidebar: None, stacked: false };
    }
    let narrow = viewport.width < 1000;
    if mode == WatchMode::Theater {
        let player = compute_aspect_rect(viewport.x, viewport.y, viewport.width, 16.0, 9.0);
        let max_h = (viewport.height as f32 * 0.78).round() as u32;
        let clamped = Rect { height: player.height.min(max_h), ..player };
        let sb = if narrow {
            None
        } else {
            Some(Rect {
                x: viewport.x + viewport.width as i32 - sidebar_w as i32,
                y: clamped.y + clamped.height as i32 + gap,
                width: sidebar_w,
                height: viewport.height.saturating_sub(clamped.height),
            })
        };
        return WatchLayout { player: clamped, sidebar: sb, stacked: narrow };
    }
    if narrow {
        let player = compute_aspect_rect(viewport.x, viewport.y, viewport.width, 16.0, 9.0);
        return WatchLayout { player, sidebar: None, stacked: true };
    }
    let main_w = viewport.width.saturating_sub(sidebar_w).saturating_sub(gap.max(0) as u32).max(320);
    let player = compute_aspect_rect(viewport.x, viewport.y, main_w, 16.0, 9.0);
    let sidebar = Rect {
        x: viewport.x + main_w as i32 + gap.max(0),
        y: viewport.y,
        width: sidebar_w,
        height: viewport.height,
    };
    WatchLayout { player, sidebar: Some(sidebar), stacked: false }
}

/// Compute custom scrollbar thumb `(offset_y, thumb_height)` for long video comment feeds.
pub fn compute_scrollbar_thumb(content_h: f32, viewport_h: f32, scroll_y: f32, min_thumb: f32) -> (f32, f32) {
    if content_h <= viewport_h || viewport_h <= 0.0 {
        return (0.0, viewport_h.max(0.0));
    }
    let thumb_h = ((viewport_h / content_h) * viewport_h).max(min_thumb.min(viewport_h));
    let max_scroll = (content_h - viewport_h).max(1.0);
    let ratio = (scroll_y / max_scroll).clamp(0.0, 1.0);
    let offset = ratio * (viewport_h - thumb_h);
    (offset, thumb_h)
}

/// Decode common named and numeric HTML character entities (`&amp;`, `&#39;`, `&#x27;`, etc.).
pub fn decode_html_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..semi];
        if entity.len() > 10 || entity.contains(char::is_whitespace) {
            out.push('&');
            rest = after;
            continue;
        }
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16).ok().and_then(char::from_u32)
            }
            _ if entity.starts_with('#') => entity[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        if let Some(ch) = decoded {
            out.push(ch);
            rest = &after[semi + 1..];
        } else {
            out.push('&');
            out.push_str(entity);
            out.push(';');
            rest = &after[semi + 1..];
        }
    }
    out.push_str(rest);
    out
}

/// Resolve a relative, root-relative, or protocol-relative href against a base page URL.
pub fn resolve_url(base_url: &str, href: &str) -> String {
    let h = href.trim();
    if h.is_empty() {
        return base_url.to_string();
    }
    if h.contains("://") || h.starts_with("data:") || h.starts_with("mailto:") || h.starts_with("javascript:") {
        return h.to_string();
    }
    let Some((scheme, rest)) = base_url.trim().split_once("://") else {
        return h.to_string();
    };
    if let Some(no_scheme) = h.strip_prefix("//") {
        return format!("{}://{}", scheme, no_scheme);
    }
    let (authority, base_path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let origin = format!("{}://{}", scheme, authority);
    if h.starts_with('/') {
        return format!("{}{}", origin, h);
    }
    if h.starts_with('?') {
        let path_only = base_path_and_query.split(['?', '#']).next().unwrap_or("/");
        return format!("{}{}{}", origin, path_only, h);
    }
    let base_path = base_path_and_query.split(['?', '#']).next().unwrap_or("/");
    let dir = base_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let mut segments: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
    let (rel_path, suffix) = match h.find(['?', '#']) {
        Some(idx) => (&h[..idx], &h[idx..]),
        None => (h, ""),
    };
    for seg in rel_path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    format!("{}/{}{}", origin, segments.join("/"), suffix)
}

/// Parse an HTML `srcset` attribute (`url 320w, url 640w`) and pick the best candidate for `target_px * dpr`.
pub fn pick_srcset_candidate(srcset: &str, target_px: f32, dpr: f32) -> Option<String> {
    let desired = (target_px * dpr.max(1.0)).max(1.0);
    let mut candidates: Vec<(f32, String)> = Vec::new();
    for raw in srcset.split(',') {
        let mut parts = raw.split_whitespace();
        let Some(url) = parts.next() else { continue };
        let desc = parts.next().unwrap_or("1x").to_ascii_lowercase();
        let width_score = if let Some(w) = desc.strip_suffix('w') {
            w.parse::<f32>().unwrap_or(0.0)
        } else if let Some(x) = desc.strip_suffix('x') {
            target_px * x.parse::<f32>().unwrap_or(1.0)
        } else {
            target_px
        };
        if width_score > 0.0 {
            candidates.push((width_score, url.to_string()));
        }
    }
    if candidates.is_empty() {
        return None;
    }
    candidates.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    candidates
        .iter()
        .find(|(w, _)| *w >= desired)
        .or_else(|| candidates.last())
        .map(|(_, u)| u.clone())
}

/// Evaluate CSS `calc()` expressions with `+`, `-`, `*`, `/`, `%`, `px`, `rem`, `em`, `vw`, `vh`,
/// and nested parentheses honoring standard arithmetic precedence and rejecting division by zero.
pub fn eval_css_calc_px(expr: &str, container_px: f32) -> Option<f32> {
    eval_css_calc_with_viewport(expr, container_px, 16.0, 1280.0, 720.0)
}

pub fn eval_css_calc_with_viewport(
    expr: &str,
    container_px: f32,
    root_font_px: f32,
    vw: f32,
    vh: f32,
) -> Option<f32> {
    #[derive(Clone, Copy, Debug)]
    enum Tok {
        Num(f32),
        Plus,
        Minus,
        Star,
        Slash,
        LParen,
        RParen,
    }

    let trimmed = expr.trim();
    let inner = trimmed
        .strip_prefix("calc(")
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(trimmed);
    let bytes = inner.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match ch {
            b'+' => {
                toks.push(Tok::Plus);
                i += 1;
            }
            b'-' => {
                toks.push(Tok::Minus);
                i += 1;
            }
            b'*' => {
                toks.push(Tok::Star);
                i += 1;
            }
            b'/' => {
                toks.push(Tok::Slash);
                i += 1;
            }
            b'(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            b'0'..=b'9' | b'.' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                let num = inner[start..i].parse::<f32>().ok()?;
                let u_start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'%') {
                    i += 1;
                }
                let unit = inner[u_start..i].to_ascii_lowercase();
                let val = match unit.as_str() {
                    "%" => container_px * (num / 100.0),
                    "rem" | "em" => num * root_font_px,
                    "vw" => vw * (num / 100.0),
                    "vh" => vh * (num / 100.0),
                    "px" | "" => num,
                    _ => return None,
                };
                toks.push(Tok::Num(val));
            }
            _ => return None,
        }
    }

    fn parse_expr(toks: &[Tok], pos: &mut usize) -> Option<f32> {
        let mut lhs = parse_term(toks, pos)?;
        while *pos < toks.len() {
            match toks[*pos] {
                Tok::Plus => {
                    *pos += 1;
                    lhs += parse_term(toks, pos)?;
                }
                Tok::Minus => {
                    *pos += 1;
                    lhs -= parse_term(toks, pos)?;
                }
                _ => break,
            }
        }
        Some(lhs)
    }

    fn parse_term(toks: &[Tok], pos: &mut usize) -> Option<f32> {
        let mut lhs = parse_primary(toks, pos)?;
        while *pos < toks.len() {
            match toks[*pos] {
                Tok::Star => {
                    *pos += 1;
                    lhs *= parse_primary(toks, pos)?;
                }
                Tok::Slash => {
                    *pos += 1;
                    let rhs = parse_primary(toks, pos)?;
                    if rhs.abs() < f32::EPSILON {
                        return None;
                    }
                    lhs /= rhs;
                }
                _ => break,
            }
        }
        Some(lhs)
    }

    fn parse_primary(toks: &[Tok], pos: &mut usize) -> Option<f32> {
        match toks.get(*pos)? {
            Tok::Num(v) => {
                *pos += 1;
                Some(*v)
            }
            Tok::Minus => {
                *pos += 1;
                Some(-parse_primary(toks, pos)?)
            }
            Tok::Plus => {
                *pos += 1;
                parse_primary(toks, pos)
            }
            Tok::LParen => {
                *pos += 1;
                let v = parse_expr(toks, pos)?;
                match toks.get(*pos) {
                    Some(Tok::RParen) => {
                        *pos += 1;
                        Some(v)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    if toks.is_empty() {
        return None;
    }
    let mut pos = 0usize;
    let out = parse_expr(&toks, &mut pos)?;
    if pos == toks.len() && out.is_finite() {
        Some(out)
    } else {
        None
    }
}

/// Greedy word-wrapper enforcing optional CSS `-webkit-line-clamp` with trailing ellipsis.
pub fn wrap_text_lines(text: &str, max_chars: usize, max_lines: Option<usize>) -> Vec<String> {
    let cap = max_chars.max(1);
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut truncated = false;
    for (idx, word) in words.iter().enumerate() {
        let needed = if cur.is_empty() { word.chars().count() } else { cur.chars().count() + 1 + word.chars().count() };
        if needed <= cap || cur.is_empty() {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(word);
        } else {
            if let Some(limit) = max_lines {
                if lines.len() + 1 >= limit {
                    truncated = idx < words.len();
                    break;
                }
            }
            lines.push(std::mem::take(&mut cur));
            cur.push_str(word);
        }
    }
    if !cur.is_empty() {
        if truncated || (max_lines.is_some() && cur.chars().count() > cap) {
            let trimmed_len = cap.saturating_sub(1);
            let mut clamped: String = cur.chars().take(trimmed_len).collect();
            while clamped.ends_with(' ') {
                clamped.pop();
            }
            clamped.push('…');
            lines.push(clamped);
        } else {
            lines.push(cur);
        }
    }
    lines
}

fn close_implicit_html_tags(doc: &Document, stack: &mut Vec<NodeId>, next_tag: &str) {
    let close_if_open = |stack: &mut Vec<NodeId>, targets: &[&str], barriers: &[&str]| {
        if let Some(pos) = stack.iter().rposition(|&id| {
            let t = doc.nodes[id].tag.as_str();
            targets.contains(&t) || barriers.contains(&t)
        }) {
            if targets.contains(&doc.nodes[stack[pos]].tag.as_str()) {
                stack.truncate(pos);
            }
        }
    };

    match next_tag {
        "p" | "div" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "ul" | "ol" | "table"
        | "section" | "article" | "header" | "footer" | "main" | "nav" | "pre"
        | "blockquote" | "form" => {
            close_if_open(stack, &["p"], &["div", "section", "article", "main", "table", "td", "th", "li"]);
        }
        "li" => close_if_open(stack, &["li"], &["ul", "ol"]),
        "dt" | "dd" => close_if_open(stack, &["dt", "dd"], &["dl"]),
        "td" | "th" => close_if_open(stack, &["td", "th"], &["tr", "table"]),
        "tr" => close_if_open(stack, &["tr"], &["table", "thead", "tbody", "tfoot"]),
        "thead" | "tbody" | "tfoot" => close_if_open(stack, &["thead", "tbody", "tfoot"], &["table"]),
        "option" => close_if_open(stack, &["option"], &["select", "optgroup"]),
        _ => {}
    }
}

pub fn parse_html(input: &str) -> Document {
    let mut doc = Document::default();
    let mut stack: Vec<NodeId> = Vec::new();
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut text_start = 0usize;

    let push_text = |doc: &mut Document, stack: &[NodeId], raw: &str| {
        if raw.is_empty() {
            return;
        }
        let decoded = if raw.contains('&') {
            decode_html_entities(raw)
        } else {
            raw.to_string()
        };
        let parent = stack.last().copied();
        let id = doc.nodes.len();
        doc.nodes.push(Node { tag: String::new(), text: Some(decoded), parent, ..Default::default() });
        match parent {
            Some(p) => doc.nodes[p].children.push(id),
            None => doc.roots.push(id),
        }
    };

    while i < len {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if input[i..].starts_with("<!--") {
            push_text(&mut doc, &stack, &input[text_start..i]);
            i = input[i + 4..].find("-->").map(|e| i + 4 + e + 3).unwrap_or(len);
            text_start = i;
            continue;
        }
        if i + 1 < len && bytes[i + 1] == b'!' {
            push_text(&mut doc, &stack, &input[text_start..i]);
            i = input[i..].find('>').map(|e| i + e + 1).unwrap_or(len);
            text_start = i;
            continue;
        }
        if i + 1 < len && bytes[i + 1] == b'/' {
            push_text(&mut doc, &stack, &input[text_start..i]);
            let Some(close_rel) = input[i..].find('>') else { break };
            let name = input[i + 2..i + close_rel].trim().to_ascii_lowercase();
            if let Some(pos) = stack.iter().rposition(|&id| doc.nodes[id].tag == name) {
                stack.truncate(pos);
            }
            i += close_rel + 1;
            text_start = i;
            continue;
        }
        if i + 1 >= len || !bytes[i + 1].is_ascii_alphabetic() {
            i += 1;
            continue;
        }
        push_text(&mut doc, &stack, &input[text_start..i]);
        let mut j = i + 1;
        while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'-') {
            j += 1;
        }
        let tag = input[i + 1..j].to_ascii_lowercase();
        close_implicit_html_tags(&doc, &mut stack, &tag);
        let mut attrs = Vec::new();
        let mut self_closing = false;
        while j < len {
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j >= len {
                break;
            }
            if bytes[j] == b'>' {
                j += 1;
                break;
            }
            if bytes[j] == b'/' && j + 1 < len && bytes[j + 1] == b'>' {
                self_closing = true;
                j += 2;
                break;
            }
            let ks = j;
            while j < len && !bytes[j].is_ascii_whitespace() && bytes[j] != b'=' && bytes[j] != b'>' {
                j += 1;
            }
            let key = input[ks..j].to_ascii_lowercase();
            while j < len && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let mut val = String::new();
            if j < len && bytes[j] == b'=' {
                j += 1;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    j += 1;
                    let vs = j;
                    while j < len && bytes[j] != q {
                        j += 1;
                    }
                    let raw_val = &input[vs..j];
                    val = if raw_val.contains('&') {
                        decode_html_entities(raw_val)
                    } else {
                        raw_val.to_string()
                    };
                    if j < len {
                        j += 1;
                    }
                } else {
                    let vs = j;
                    while j < len && !bytes[j].is_ascii_whitespace() && bytes[j] != b'>' {
                        j += 1;
                    }
                    let raw_val = &input[vs..j];
                    val = if raw_val.contains('&') {
                        decode_html_entities(raw_val)
                    } else {
                        raw_val.to_string()
                    };
                }
            }
            if !key.is_empty() {
                attrs.push((key, val));
            }
        }

        let parent = stack.last().copied();
        let id = doc.nodes.len();
        doc.nodes.push(Node { tag: tag.clone(), attrs, text: None, children: Vec::new(), parent, shadow_root: None });
        match parent {
            Some(p) => doc.nodes[p].children.push(id),
            None => doc.roots.push(id),
        }
        i = j;
        text_start = i;

        let void = matches!(
            tag.as_str(),
            "area"
                | "base"
                | "br"
                | "col"
                | "embed"
                | "hr"
                | "img"
                | "input"
                | "link"
                | "meta"
                | "param"
                | "source"
                | "track"
                | "wbr"
        );
        if self_closing || void {
            continue;
        }
        if matches!(tag.as_str(), "script" | "style" | "title") {
            let needle = format!("</{}", tag);
            let lower = input[i..].to_ascii_lowercase();
            if let Some(rel) = lower.find(&needle) {
                let raw_slice = &input[i..i + rel];
                let raw = if tag == "title" && raw_slice.contains('&') {
                    decode_html_entities(raw_slice)
                } else {
                    raw_slice.to_string()
                };
                let tid = doc.nodes.len();
                doc.nodes.push(Node { tag: String::new(), text: Some(raw), parent: Some(id), ..Default::default() });
                doc.nodes[id].children.push(tid);
                i = input[i + rel..].find('>').map(|g| i + rel + g + 1).unwrap_or(len);
                text_start = i;
                continue;
            }
        }
        stack.push(id);
    }
    push_text(&mut doc, &stack, &input[text_start..]);
    doc
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RenderOptions {
    pub background: u32,
    pub text: u32,
    pub link: u32,
    pub muted: u32,
    pub code_bg: u32,
    pub panel: u32,
    pub border: u32,
    pub font_scale: f32,
    pub padding: i32,
}

impl RenderOptions {
    pub fn light() -> Self {
        Self {
            background: 0xFFFF_FFFF,
            text: 0xFF11_1827,
            link: 0xFF25_63EB,
            muted: 0xFF6B_7280,
            code_bg: 0xFFF3_F4F6,
            panel: 0xFFF9_FAFB,
            border: 0xFFE5_E7EB,
            font_scale: 0.78,
            padding: 24,
        }
    }

    pub fn dark() -> Self {
        Self {
            background: 0xFF11_131B,
            text: 0xFFE5_E7EB,
            link: 0xFF7D_B0FF,
            muted: 0xFF9C_A3AF,
            code_bg: 0xFF1D_202B,
            panel: 0xFF1A_1D27,
            border: 0xFF2A_2E3C,
            font_scale: 0.78,
            padding: 24,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkBox {
    pub rect: Rect,
    pub href: String,
}

#[derive(Clone, Debug, Default)]
pub struct PageLayout {
    pub title: String,
    pub links: Vec<LinkBox>,
    pub media_planes: Vec<Rect>,
    pub height: u32,
    pub background: u32,
}

#[derive(Clone, Debug)]
struct CssRule {
    parts: Vec<String>,
    specificity: (u32, u32, u32),
    decls: Vec<(String, String)>,
}

#[derive(Default)]
struct StyleSheetIndex {
    by_id: HashMap<String, Vec<usize>>,
    by_class: HashMap<String, Vec<usize>>,
    by_tag: HashMap<String, Vec<usize>>,
    universal: Vec<usize>,
}

struct StyleSheet {
    rules: Vec<CssRule>,
    vars: HashMap<String, String>,
    index: StyleSheetIndex,
}

fn classify_rule_bucket(last_sel: &str) -> (&'static str, String) {
    // Strip trailing pseudo-classes/attributes when extracting key; play safe on :not/:is/:where or bare [...]
    let trimmed = last_sel.trim();
    if trimmed.is_empty()
        || trimmed == "*"
        || trimmed.starts_with(":not(")
        || trimmed.starts_with(":is(")
        || trimmed.starts_with(":where(")
        || trimmed.starts_with(":has(")
        || trimmed.starts_with('[')
    {
        return ("*", String::new());
    }
    let before_pseudo = trimmed.split(':').next().unwrap_or(trimmed);
    let before_attr = before_pseudo.split('[').next().unwrap_or(before_pseudo);
    if let Some(hash_idx) = before_attr.find('#') {
        let rest = &before_attr[hash_idx + 1..];
        let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')).unwrap_or(rest.len());
        if end > 0 {
            return ("#", rest[..end].to_string());
        }
    }
    if let Some(dot_idx) = before_attr.find('.') {
        let rest = &before_attr[dot_idx + 1..];
        let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_')).unwrap_or(rest.len());
        if end > 0 {
            return (".", rest[..end].to_string());
        }
    }
    if before_attr.bytes().next().map_or(false, |b| b.is_ascii_alphabetic()) {
        let end = before_attr
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .unwrap_or(before_attr.len());
        if end > 0 {
            return ("t", before_attr[..end].to_ascii_lowercase());
        }
    }
    ("*", String::new())
}

impl StyleSheetIndex {
    fn build(rules: &[CssRule]) -> Self {
        let mut idx = Self::default();
        for (i, rule) in rules.iter().enumerate() {
            let Some(last) = rule.parts.last() else {
                idx.universal.push(i);
                continue;
            };
            match classify_rule_bucket(last) {
                ("#", key) => idx.by_id.entry(key).or_default().push(i),
                (".", key) => idx.by_class.entry(key).or_default().push(i),
                ("t", key) => idx.by_tag.entry(key).or_default().push(i),
                _ => idx.universal.push(i),
            }
        }
        idx
    }

    fn shrink_to_fit(&mut self) {
        self.by_id.values_mut().for_each(|v| v.shrink_to_fit());
        self.by_class.values_mut().for_each(|v| v.shrink_to_fit());
        self.by_tag.values_mut().for_each(|v| v.shrink_to_fit());
        self.by_id.shrink_to_fit();
        self.by_class.shrink_to_fit();
        self.by_tag.shrink_to_fit();
        self.universal.shrink_to_fit();
    }
}

/// Evaluate CSS `@container` size queries (`min-width`, `max-width`, `min-height`, `max-height`, and range syntax).
pub fn eval_container_query(query: &str, container_w: u32, container_h: u32) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return true;
    }
    let mut pos = 0usize;
    let bytes = q.as_bytes();
    while let Some(rel_open) = q[pos..].find('(') {
        let open = pos + rel_open;
        let Some(rel_close) = q[open + 1..].find(')') else { break };
        let inner = q[open + 1..open + 1 + rel_close].trim();
        let ok = if let Some((k, v)) = inner.split_once(':') {
            let key = k.trim();
            let val = v.trim().trim_end_matches("px").trim().parse::<f32>().ok();
            match (key, val) {
                ("min-width", Some(px)) => (container_w as f32) >= px,
                ("max-width", Some(px)) => (container_w as f32) <= px,
                ("min-height", Some(px)) => (container_h as f32) >= px,
                ("max-height", Some(px)) => (container_h as f32) <= px,
                ("width", Some(px)) => (container_w as f32) == px,
                ("height", Some(px)) => (container_h as f32) == px,
                _ => true,
            }
        } else {
            let is_height = inner.starts_with("height");
            let actual = if is_height { container_h as f32 } else { container_w as f32 };
            let rest = inner.trim_start_matches("width").trim_start_matches("height").trim();
            if let Some(v) = rest.strip_prefix(">=") {
                v.trim().trim_end_matches("px").trim().parse::<f32>().map_or(true, |px| actual >= px)
            } else if let Some(v) = rest.strip_prefix("<=") {
                v.trim().trim_end_matches("px").trim().parse::<f32>().map_or(true, |px| actual <= px)
            } else if let Some(v) = rest.strip_prefix('>') {
                v.trim().trim_end_matches("px").trim().parse::<f32>().map_or(true, |px| actual > px)
            } else if let Some(v) = rest.strip_prefix('<') {
                v.trim().trim_end_matches("px").trim().parse::<f32>().map_or(true, |px| actual < px)
            } else {
                true
            }
        };
        if !ok {
            return false;
        }
        pos = (open + 1 + rel_close + 1).min(bytes.len());
    }
    true
}

/// Fast zero-allocation visibility test against `viewport` inflated by `overscan_px`.
#[inline]
pub fn is_node_visible_in_rect(node_rect: Rect, viewport: Rect, overscan_px: i32) -> bool {
    let vp_l = viewport.x - overscan_px;
    let vp_t = viewport.y - overscan_px;
    let vp_r = viewport.x + viewport.width as i32 + overscan_px;
    let vp_b = viewport.y + viewport.height as i32 + overscan_px;
    let n_r = node_rect.x + node_rect.width as i32;
    let n_b = node_rect.y + node_rect.height as i32;
    n_r > vp_l && node_rect.x < vp_r && n_b > vp_t && node_rect.y < vp_b
}

impl StyleSheet {
    /// Release excess rule/index capacity after stylesheet parsing to keep memory light.
    #[allow(dead_code)]
    fn shrink_to_fit(&mut self) {
        self.rules.shrink_to_fit();
        self.vars.shrink_to_fit();
        self.index.shrink_to_fit();
    }

    /// Estimate approximate heap footprint in bytes for diagnostics/tests.
    #[allow(dead_code)]
    fn memory_bytes(&self) -> usize {
        self.rules.len() * std::mem::size_of::<CssRule>()
            + self.vars.len() * 64
            + self.index.universal.len() * std::mem::size_of::<usize>()
    }
}

fn strip_css_comments(css: &str) -> String {
    let mut clean = String::with_capacity(css.len());
    let mut rem = css;
    while let Some(cs) = rem.find("/*") {
        clean.push_str(&rem[..cs]);
        if let Some(ce) = rem[cs + 2..].find("*/") {
            rem = &rem[cs + 2 + ce + 2..];
        } else {
            rem = "";
            break;
        }
    }
    clean.push_str(rem);
    clean
}

fn find_matching_brace(bytes: &[u8], open_pos: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_pos;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            depth += 1;
        } else if bytes[i] == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

fn eval_media_range_atom(cond: &str, vw: f32, vh: f32) -> bool {
    let parse_len = |s: &str| -> Option<f32> {
        let t = s.trim();
        let num = t.strip_suffix("px").unwrap_or(t).trim();
        num.parse::<f32>().ok()
    };
    let cmp_dim = |lhs: &str, op: &str, rhs: &str| -> Option<bool> {
        let val = parse_len(rhs)?;
        let actual = match lhs.trim() {
            "width" => vw,
            "height" => vh,
            _ => return None,
        };
        Some(match op {
            ">=" => actual >= val,
            "<=" => actual <= val,
            ">" => actual > val,
            "<" => actual < val,
            "=" => (actual - val).abs() < 0.5,
            _ => return None,
        })
    };
    let c = cond.trim();
    for op in [">=", "<=", ">", "<", "="] {
        if let Some((l, r)) = c.split_once(op) {
            if let Some(res) = cmp_dim(l, op, r) {
                return res;
            }
        }
    }
    true
}

fn media_query_matches(query: &str, viewport_width: u32, prefers_dark: bool) -> bool {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() || q == "all" || q == "screen" {
        return true;
    }
    for branch in q.split(',') {
        let b = branch.trim();
        if b.is_empty() || b == "all" || b == "screen" {
            return true;
        }
        if b == "print" || b.starts_with("print ") {
            continue;
        }
        let mut branch_ok = true;
        let mut rem = b;
        while let Some(lp) = rem.find('(') {
            let Some(rp) = rem[lp + 1..].find(')') else {
                branch_ok = false;
                break;
            };
            let cond = rem[lp + 1..lp + 1 + rp].trim();
            rem = &rem[lp + 1 + rp + 1..];
            if let Some((k_raw, v_raw)) = cond.split_once(':') {
                let k = k_raw.trim();
                let v = v_raw.trim();
                match k {
                    "min-width" => {
                        if let Some(px) = v.strip_suffix("px").and_then(|n| n.trim().parse::<f32>().ok()) {
                            if (viewport_width as f32) < px {
                                branch_ok = false;
                            }
                        }
                    }
                    "max-width" => {
                        if let Some(px) = v.strip_suffix("px").and_then(|n| n.trim().parse::<f32>().ok()) {
                            if (viewport_width as f32) > px {
                                branch_ok = false;
                            }
                        }
                    }
                    "prefers-color-scheme" => {
                        if (v == "dark" && !prefers_dark) || (v == "light" && prefers_dark) {
                            branch_ok = false;
                        }
                    }
                    _ => {}
                }
            } else if !eval_media_range_atom(cond, viewport_width as f32, 720.0) {
                branch_ok = false;
            }
        }
        if branch_ok {
            return true;
        }
    }
    false
}

fn eval_supports_atom(atom: &str) -> bool {
    let mut trimmed = atom.trim();
    while trimmed.starts_with('(') && trimmed.ends_with(')') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut depth = 0i32;
        let mut balanced = true;
        for ch in inner.chars() {
            if ch == '(' {
                depth += 1;
            } else if ch == ')' {
                depth -= 1;
                if depth < 0 {
                    balanced = false;
                    break;
                }
            }
        }
        if balanced && depth == 0 {
            trimmed = inner.trim();
        } else {
            break;
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(sel_inner) = lower.strip_prefix("selector(").and_then(|s| s.strip_suffix(')')) {
        return !sel_inner.trim().is_empty();
    }
    let Some((prop_raw, val_raw)) = lower.split_once(':') else {
        return false;
    };
    let prop = prop_raw.trim();
    let val = val_raw.trim();
    if val.is_empty() {
        return false;
    }
    match prop {
        "display" => matches!(val, "block" | "inline" | "inline-block" | "flex" | "grid" | "none"),
        "position" => matches!(val, "static" | "relative" | "absolute" | "fixed" | "sticky"),
        "box-sizing" => matches!(val, "border-box" | "content-box"),
        "text-overflow" => matches!(val, "clip" | "ellipsis"),
        "aspect-ratio" => val.split('/').all(|p| p.trim().parse::<f32>().map_or(false, |n| n > 0.0)),
        "color" | "background" | "background-color" | "border-color" => parse_color_for_scheme(val, true).is_some(),
        "width" | "max-width" | "min-height" | "padding" | "margin" | "gap" | "font-size" | "border-radius" => {
            eval_css_length_px(val, 512.0, 16.0, 1280.0, 720.0).is_some()
        }
        "flex-wrap" | "justify-content" | "align-items" | "grid-template-columns" | "opacity" | "line-clamp" | "-webkit-line-clamp" => true,
        _ => false,
    }
}

/// Evaluates CSS `@supports (...)` feature queries supporting `not`, `and`, `or`, `selector(...)`, and property checks.
pub fn eval_supports_query(query: &str) -> bool {
    let q = query.trim();
    if q.is_empty() {
        return false;
    }
    let lower = q.to_ascii_lowercase();
    if lower.contains(" or ") {
        return q.split(" or ").any(eval_supports_query);
    }
    if lower.contains(" and ") {
        return q.split(" and ").all(eval_supports_query);
    }
    if let Some(rest) = lower.strip_prefix("not ") {
        return !eval_supports_query(rest.trim());
    }
    eval_supports_atom(q)
}

fn split_important(raw_val: &str) -> (String, bool) {
    let trimmed = raw_val.trim();
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.rfind("!important") {
        if lower[idx + "!important".len()..].trim().is_empty() {
            return (trimmed[..idx].trim().to_string(), true);
        }
    }
    (trimmed.to_string(), false)
}

fn split_selector_parts(sel: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut p_depth = 0usize;
    let mut b_depth = 0usize;
    let mut quote: Option<char> = None;
    let mut prev_escape = false;
    for ch in sel.chars() {
        if let Some(q) = quote {
            cur.push(ch);
            if prev_escape {
                prev_escape = false;
            } else if ch == '\\' {
                prev_escape = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                cur.push(ch);
            }
            '(' => {
                p_depth += 1;
                cur.push(ch);
            }
            ')' => {
                p_depth = p_depth.saturating_sub(1);
                cur.push(ch);
            }
            '[' => {
                b_depth += 1;
                cur.push(ch);
            }
            ']' => {
                b_depth = b_depth.saturating_sub(1);
                cur.push(ch);
            }
            c if p_depth == 0 && b_depth == 0 && c.is_whitespace() => {
                if !cur.is_empty() {
                    parts.push(std::mem::take(&mut cur));
                }
            }
            '>' | '+' | '~' if p_depth == 0 && b_depth == 0 => {
                if !cur.is_empty() {
                    parts.push(std::mem::take(&mut cur));
                }
                parts.push(ch.to_string());
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

impl StyleSheet {
    #[allow(dead_code)]
    fn parse_multiple(sheets: &[&str]) -> Self {
        Self::parse_multiple_for_viewport(sheets, 1280, true)
    }

    fn parse_multiple_for_viewport(sheets: &[&str], viewport_width: u32, prefers_dark: bool) -> Self {
        let mut combined = String::new();
        for s in sheets {
            combined.push_str(s);
            combined.push('\n');
        }
        Self::parse_for_viewport(&combined, viewport_width, prefers_dark)
    }

    #[allow(dead_code)]
    fn parse(css: &str) -> Self {
        Self::parse_for_viewport(css, 1280, true)
    }

    fn parse_for_viewport(css: &str, viewport_width: u32, prefers_dark: bool) -> Self {
        let clean = strip_css_comments(css);
        let mut rules = Vec::new();
        let mut vars = HashMap::new();
        Self::parse_block(&clean, viewport_width, prefers_dark, 0, &mut rules, &mut vars);
        let index = StyleSheetIndex::build(&rules);
        Self { rules, vars, index }
    }

    fn parse_block(
        clean: &str,
        viewport_width: u32,
        prefers_dark: bool,
        depth: usize,
        rules: &mut Vec<CssRule>,
        vars: &mut HashMap<String, String>,
    ) {
        if depth > 8 {
            return;
        }
        let mut pos = 0usize;
        let bytes = clean.as_bytes();
        while let Some(rel_open) = clean[pos..].find('{') {
            let open = pos + rel_open;
            let raw_header = clean[pos..open].trim();
            // Drop preceding `@import ...;` / `@charset ...;` statements before selector
            let sel_raw = if let Some(semi) = raw_header.rfind(';') {
                raw_header[semi + 1..].trim()
            } else {
                raw_header
            };
            let Some(close) = find_matching_brace(bytes, open) else { break };
            let body = &clean[open + 1..close];
            let sel_lower = sel_raw.to_ascii_lowercase();
            if sel_lower.starts_with("@media") {
                let query = sel_raw[6..].trim();
                if media_query_matches(query, viewport_width, prefers_dark) {
                    Self::parse_block(body, viewport_width, prefers_dark, depth + 1, rules, vars);
                }
                pos = close + 1;
                continue;
            }
            if sel_lower.starts_with("@layer") {
                Self::parse_block(body, viewport_width, prefers_dark, depth + 1, rules, vars);
                pos = close + 1;
                continue;
            }
            if sel_lower.starts_with("@supports") {
                let query = sel_raw[9..].trim();
                if eval_supports_query(query) {
                    Self::parse_block(body, viewport_width, prefers_dark, depth + 1, rules, vars);
                }
                pos = close + 1;
                continue;
            }
            if sel_lower.starts_with("@container") {
                let query = sel_raw[10..].trim();
                if eval_container_query(query, viewport_width, 720) {
                    Self::parse_block(body, viewport_width, prefers_dark, depth + 1, rules, vars);
                }
                pos = close + 1;
                continue;
            }
            if sel_lower.starts_with("@keyframes") || sel_lower.starts_with("@font-face") {
                pos = close + 1;
                continue;
            }
            let decls: Vec<(String, String)> = body
                .split(';')
                .filter_map(|p| {
                    let (k, v) = p.split_once(':')?;
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().to_string();
                    if key.starts_with("--") {
                        let (clean_val, _) = split_important(&val);
                        vars.insert(key.clone(), clean_val);
                    }
                    if key.is_empty() || val.is_empty() { None } else { Some((key, val)) }
                })
                .collect();
            for sel in split_top_level_css_args(sel_raw) {
                let parts = split_selector_parts(sel);
                if !parts.is_empty() {
                    let specificity = calc_specificity(&parts);
                    rules.push(CssRule { parts, specificity, decls: decls.clone() });
                }
            }
            pos = close + 1;
        }
    }

    /// Resolve single and embedded CSS custom properties (including nested fallbacks like
    /// `border: 1px solid var(--border, var(--fallback, #333))`).
    fn resolve_var(&self, val: &str) -> String {
        let mut cur = val.trim().to_string();
        for _ in 0..6 {
            let Some(start) = cur.find("var(") else { break };
            let after = &cur[start + 4..];
            let mut depth = 1usize;
            let mut end_rel = None;
            for (idx, ch) in after.char_indices() {
                match ch {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            end_rel = Some(idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let Some(close_rel) = end_rel else { break };
            let inner = &after[..close_rel];
            let (name_raw, fallback_opt) = match inner.split_once(',') {
                Some((n, fb)) => (n.trim(), Some(fb.trim())),
                None => (inner.trim(), None),
            };
            let replacement = if let Some(found) = self.vars.get(name_raw) {
                found.clone()
            } else if let Some(fb) = fallback_opt {
                fb.to_string()
            } else {
                break;
            };
            let end_abs = start + 4 + close_rel + 1;
            cur.replace_range(start..end_abs, &replacement);
        }
        cur
    }

    fn matches(&self, doc: &Document, id: NodeId, parts: &[String]) -> bool {
        let Some((last, rest)) = parts.split_last() else { return false };
        if !node_matches_compound(doc, id, last) {
            return false;
        }
        if rest.is_empty() {
            return true;
        }
        let mut cur_id = id;
        let mut pending_comb: Option<&str> = None;
        for part in rest.iter().rev() {
            if part == ">" || part == "+" || part == "~" {
                pending_comb = Some(part.as_str());
                continue;
            }
            match pending_comb.take() {
                Some(">") => {
                    let Some(pid) = doc.nodes[cur_id].parent else { return false };
                    if !node_matches_compound(doc, pid, part) {
                        return false;
                    }
                    cur_id = pid;
                }
                Some("+") => {
                    let Some(pid) = doc.nodes[cur_id].parent else { return false };
                    let siblings = &doc.nodes[pid].children;
                    let Some(pos) = siblings.iter().position(|&c| c == cur_id) else { return false };
                    let prev_elem = siblings[..pos].iter().rev().copied().find(|&sid| !doc.nodes[sid].is_text());
                    let Some(sid) = prev_elem else { return false };
                    if !node_matches_compound(doc, sid, part) {
                        return false;
                    }
                    cur_id = sid;
                }
                Some("~") => {
                    let Some(pid) = doc.nodes[cur_id].parent else { return false };
                    let siblings = &doc.nodes[pid].children;
                    let Some(pos) = siblings.iter().position(|&c| c == cur_id) else { return false };
                    let matched = siblings[..pos]
                        .iter()
                        .rev()
                        .copied()
                        .find(|&sid| !doc.nodes[sid].is_text() && node_matches_compound(doc, sid, part));
                    let Some(sid) = matched else { return false };
                    cur_id = sid;
                }
                _ => {
                    let mut found = None;
                    let mut walker = doc.nodes[cur_id].parent;
                    while let Some(aid) = walker {
                        if node_matches_compound(doc, aid, part) {
                            found = Some(aid);
                            break;
                        }
                        walker = doc.nodes[aid].parent;
                    }
                    let Some(aid) = found else { return false };
                    cur_id = aid;
                }
            }
        }
        true
    }

    fn decls_for(&self, doc: &Document, id: NodeId) -> Vec<(String, String)> {
        let node = &doc.nodes[id];
        let mut candidate_ids: Vec<usize> = Vec::with_capacity(self.index.universal.len() + 16);
        candidate_ids.extend_from_slice(&self.index.universal);
        if !node.is_text() {
            if let Some(bucket) = self.index.by_tag.get(&node.tag.to_ascii_lowercase()) {
                candidate_ids.extend_from_slice(bucket);
            }
            if let Some(node_id_attr) = node.attr("id") {
                if let Some(bucket) = self.index.by_id.get(node_id_attr) {
                    candidate_ids.extend_from_slice(bucket);
                }
            }
            if let Some(cls_attr) = node.attr("class") {
                let mut seen_cls: Vec<&str> = Vec::new();
                for cls in cls_attr.split_whitespace() {
                    if !seen_cls.contains(&cls) {
                        seen_cls.push(cls);
                        if let Some(bucket) = self.index.by_class.get(cls) {
                            candidate_ids.extend_from_slice(bucket);
                        }
                    }
                }
            }
        }
        let mut matched: Vec<((u32, u32, u32), usize, &Vec<(String, String)>)> = Vec::new();
        for order in candidate_ids {
            let rule = &self.rules[order];
            if self.matches(doc, id, &rule.parts) {
                matched.push((rule.specificity, order, &rule.decls));
            }
        }
        matched.sort_by_key(|(spec, order, _)| (*spec, *order));

        let mut normal_sheet = Vec::new();
        let mut important_sheet = Vec::new();
        for (_, _, decls) in matched {
            for (k, v) in decls {
                let (clean_v, is_imp) = split_important(v);
                let resolved = (k.clone(), self.resolve_var(&clean_v));
                if is_imp {
                    important_sheet.push(resolved);
                } else {
                    normal_sheet.push(resolved);
                }
            }
        }

        // Inline style="" beats normal stylesheet rules; inline !important wins last.
        let mut normal_inline = Vec::new();
        let mut important_inline = Vec::new();
        if let Some(inline) = doc.nodes[id].attr("style") {
            for p in inline.split(';') {
                if let Some((k, v)) = p.split_once(':') {
                    let (clean_v, is_imp) = split_important(v);
                    let resolved = (k.trim().to_ascii_lowercase(), self.resolve_var(&clean_v));
                    if is_imp {
                        important_inline.push(resolved);
                    } else {
                        normal_inline.push(resolved);
                    }
                }
            }
        }

        normal_sheet.extend(normal_inline);
        normal_sheet.extend(important_sheet);
        normal_sheet.extend(important_inline);
        normal_sheet
    }
}

fn calc_specificity(parts: &[String]) -> (u32, u32, u32) {
    let (mut ids, mut classes, mut tags) = (0u32, 0u32, 0u32);
    for part in parts {
        if part == ">" || part == "+" || part == "~" || part == "*" || part.starts_with(":where(") {
            continue;
        }
        ids += part.matches('#').count() as u32;
        classes += part.matches('.').count() as u32;
        classes += part.matches('[').count() as u32;
        // Count pseudo-classes (excluding :not/:is/:where wrapper tokens themselves)
        let stripped = part
            .replace(":not(", "(")
            .replace(":is(", "(")
            .replace(":where(", "(")
            .replace(":has(", "(");
        classes += stripped.matches(':').count() as u32;
        if part.chars().next().map_or(false, |c| c.is_ascii_alphabetic()) {
            tags += 1;
        }
    }
    (ids, classes, tags)
}

fn match_attr_predicate(node: &Node, pred: &str) -> bool {
    let ops = ["~=", "|=", "^=", "$=", "*=", "="];
    for op in ops {
        if let Some((raw_k, raw_v)) = pred.split_once(op) {
            let key = raw_k.trim();
            let mut val_part = raw_v.trim();
            let mut case_insensitive = false;
            if val_part.ends_with(" i") || val_part.ends_with(" I") {
                case_insensitive = true;
                val_part = val_part[..val_part.len() - 2].trim();
            } else if val_part.ends_with(" s") || val_part.ends_with(" S") {
                val_part = val_part[..val_part.len() - 2].trim();
            }
            let want = val_part.trim_matches('"').trim_matches('\'');
            let Some(actual_raw) = node.attr(key) else {
                return false;
            };
            let actual = if case_insensitive { actual_raw.to_ascii_lowercase() } else { actual_raw.to_string() };
            let target = if case_insensitive { want.to_ascii_lowercase() } else { want.to_string() };
            return match op {
                "=" => actual == target,
                "~=" => !target.is_empty() && actual.split_whitespace().any(|w| w == target),
                "|=" => actual == target || actual.starts_with(&format!("{}-", target)),
                "^=" => !target.is_empty() && actual.starts_with(&target),
                "$=" => !target.is_empty() && actual.ends_with(&target),
                "*=" => !target.is_empty() && actual.contains(&target),
                _ => false,
            };
        }
    }
    node.attr(pred.trim()).is_some()
}

fn match_nth_expr(expr: &str, one_based_pos: usize) -> bool {
    let s: String = expr.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_lowercase();
    if s == "odd" {
        return one_based_pos % 2 == 1;
    }
    if s == "even" {
        return one_based_pos % 2 == 0;
    }
    if let Ok(n) = s.parse::<usize>() {
        return one_based_pos == n;
    }
    if let Some((a_raw, b_raw)) = s.split_once('n') {
        let a: i32 = match a_raw {
            "" | "+" => 1,
            "-" => -1,
            v => v.parse().unwrap_or(0),
        };
        let b: i32 = if b_raw.is_empty() { 0 } else { b_raw.parse().unwrap_or(0) };
        let pos = one_based_pos as i32;
        if a == 0 {
            return pos == b;
        }
        let diff = pos - b;
        return diff % a == 0 && (diff / a) >= 0;
    }
    false
}

fn match_pseudo_class(doc: Option<&Document>, id: Option<NodeId>, node: &Node, pseudo: &str) -> bool {
    let p = pseudo.trim().to_ascii_lowercase();
    if p == "empty" {
        if let Some(d) = doc {
            return node.children.iter().all(|&cid| {
                let ch = &d.nodes[cid];
                ch.is_text() && ch.text.as_deref().map_or(true, |t| t.trim().is_empty())
            });
        }
        return node.children.is_empty();
    }
    if p == "root" {
        return node.parent.is_none() || node.tag == "html";
    }
    let (Some(doc), Some(nid)) = (doc, id) else {
        return true;
    };
    let elem_siblings: Vec<NodeId> = match node.parent {
        Some(pid) => doc.nodes[pid]
            .children
            .iter()
            .copied()
            .filter(|&cid| !doc.nodes[cid].is_text())
            .collect(),
        None => doc
            .roots
            .iter()
            .copied()
            .filter(|&cid| !doc.nodes[cid].is_text())
            .collect(),
    };
    let Some(pos) = elem_siblings.iter().position(|&cid| cid == nid) else {
        return false;
    };
    if p == "first-child" {
        return pos == 0;
    }
    if p == "last-child" {
        return pos + 1 == elem_siblings.len();
    }
    if p == "only-child" {
        return elem_siblings.len() == 1 && pos == 0;
    }
    if let Some(arg) = p.strip_prefix("nth-child(").and_then(|s| s.strip_suffix(')')) {
        return match_nth_expr(arg, pos + 1);
    }
    if let Some(arg) = p.strip_prefix("nth-last-child(").and_then(|s| s.strip_suffix(')')) {
        return match_nth_expr(arg, elem_siblings.len() - pos);
    }
    let same_type_siblings: Vec<NodeId> = elem_siblings
        .iter()
        .copied()
        .filter(|&cid| doc.nodes[cid].tag == node.tag)
        .collect();
    if let Some(tpos) = same_type_siblings.iter().position(|&cid| cid == nid) {
        if p == "first-of-type" {
            return tpos == 0;
        }
        if p == "last-of-type" {
            return tpos + 1 == same_type_siblings.len();
        }
        if p == "only-of-type" {
            return same_type_siblings.len() == 1 && tpos == 0;
        }
        if let Some(arg) = p.strip_prefix("nth-of-type(").and_then(|s| s.strip_suffix(')')) {
            return match_nth_expr(arg, tpos + 1);
        }
        if let Some(arg) = p.strip_prefix("nth-last-of-type(").and_then(|s| s.strip_suffix(')')) {
            return match_nth_expr(arg, same_type_siblings.len() - tpos);
        }
    }
    true
}

fn has_descendant_subtree_match(doc: &Document, id: NodeId, sel: &str) -> bool {
    for &cid in &doc.nodes[id].children {
        if !doc.nodes[cid].is_text() && compound_matches_impl(Some(doc), Some(cid), &doc.nodes[cid], sel) {
            return true;
        }
        if has_descendant_subtree_match(doc, cid, sel) {
            return true;
        }
    }
    false
}

fn has_selector_matches(doc: Option<&Document>, id: Option<NodeId>, node: &Node, raw_list: &str) -> bool {
    let (Some(doc), Some(nid)) = (doc, id) else {
        return false;
    };
    for branch in raw_list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(child_sel) = branch.strip_prefix('>').map(str::trim) {
            if node
                .children
                .iter()
                .copied()
                .any(|cid| !doc.nodes[cid].is_text() && compound_matches_impl(Some(doc), Some(cid), &doc.nodes[cid], child_sel))
            {
                return true;
            }
        } else if let Some(adj_sel) = branch.strip_prefix('+').map(str::trim) {
            if let Some(pid) = node.parent {
                let sibs = &doc.nodes[pid].children;
                if let Some(pos) = sibs.iter().position(|&c| c == nid) {
                    if let Some(&next_id) = sibs[pos + 1..].iter().find(|&&cid| !doc.nodes[cid].is_text()) {
                        if compound_matches_impl(Some(doc), Some(next_id), &doc.nodes[next_id], adj_sel) {
                            return true;
                        }
                    }
                }
            }
        } else if let Some(sib_sel) = branch.strip_prefix('~').map(str::trim) {
            if let Some(pid) = node.parent {
                let sibs = &doc.nodes[pid].children;
                if let Some(pos) = sibs.iter().position(|&c| c == nid) {
                    if sibs[pos + 1..]
                        .iter()
                        .copied()
                        .any(|cid| !doc.nodes[cid].is_text() && compound_matches_impl(Some(doc), Some(cid), &doc.nodes[cid], sib_sel))
                    {
                        return true;
                    }
                }
            }
        } else if has_descendant_subtree_match(doc, nid, branch) {
            return true;
        }
    }
    false
}

fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (off, ch) in s[open_idx..].char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(open_idx + off);
                }
            }
            _ => {}
        }
    }
    None
}

fn compound_matches_impl(doc: Option<&Document>, id: Option<NodeId>, node: &Node, sel: &str) -> bool {
    if node.is_text() {
        return false;
    }
    let mut cur = sel.trim().to_string();
    if cur == "*" {
        return true;
    }
    // Functional pseudo-classes: :not(...), :is(...), :where(...), :has(...)
    for func in [":not(", ":is(", ":where(", ":has("] {
        while let Some(idx) = cur.find(func) {
            let open_paren = idx + func.len() - 1;
            let Some(close_paren) = find_matching_paren(&cur, open_paren) else {
                return false;
            };
            let inner = cur[open_paren + 1..close_paren].trim().to_string();
            if func == ":has(" {
                if !has_selector_matches(doc, id, node, &inner) {
                    return false;
                }
            } else {
                let list_matches = inner
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .any(|sub| compound_matches_impl(doc, id, node, sub));
                if func == ":not(" && list_matches {
                    return false;
                }
                if (func == ":is(" || func == ":where(") && !list_matches {
                    return false;
                }
            }
            cur.replace_range(idx..=close_paren, "");
        }
    }
    // Attribute predicates: [attr], [attr=val], [attr^=val], [attr$=val], [attr*=val], [attr~=val], [attr|=val]
    while let Some(attr_start) = cur.find('[') {
        let Some(attr_end_rel) = cur[attr_start + 1..].find(']') else {
            return false;
        };
        let attr_end = attr_start + 1 + attr_end_rel;
        let pred = cur[attr_start + 1..attr_end].trim();
        if !match_attr_predicate(node, pred) {
            return false;
        }
        cur.replace_range(attr_start..=attr_end, "");
    }
    // Remaining structural/state pseudo-classes
    let base_end = cur.find(':').unwrap_or(cur.len());
    if base_end < cur.len() {
        let pseudo_chain = &cur[base_end..];
        let mut i = 0usize;
        while i < pseudo_chain.len() {
            if !pseudo_chain[i..].starts_with(':') {
                break;
            }
            let start = i + 1;
            let mut end = start;
            let mut paren = 0usize;
            for (off, ch) in pseudo_chain[start..].char_indices() {
                match ch {
                    '(' => paren += 1,
                    ')' if paren > 0 => paren -= 1,
                    ':' if paren == 0 => {
                        end = start + off;
                        break;
                    }
                    _ => {}
                }
                end = start + off + ch.len_utf8();
            }
            if !match_pseudo_class(doc, id, node, &pseudo_chain[start..end]) {
                return false;
            }
            i = end;
        }
    }
    let main_sel = cur[..base_end].trim();
    if main_sel.is_empty() || main_sel == "*" {
        return true;
    }

    let mut tag = String::new();
    let mut req_id = None;
    let mut req_classes = Vec::new();
    let b = main_sel.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'#' => {
                let s = i + 1;
                let mut j = s;
                while j < b.len() && b[j] != b'.' && b[j] != b'#' {
                    j += 1;
                }
                req_id = Some(&main_sel[s..j]);
                i = j;
            }
            b'.' => {
                let s = i + 1;
                let mut j = s;
                while j < b.len() && b[j] != b'.' && b[j] != b'#' {
                    j += 1;
                }
                req_classes.push(&main_sel[s..j]);
                i = j;
            }
            _ => {
                let s = i;
                let mut j = s;
                while j < b.len() && b[j] != b'.' && b[j] != b'#' {
                    j += 1;
                }
                tag.push_str(&main_sel[s..j].to_ascii_lowercase());
                i = j;
            }
        }
    }
    if !tag.is_empty() && node.tag != tag {
        return false;
    }
    if let Some(req_id_val) = req_id {
        if node.attr("id") != Some(req_id_val) {
            return false;
        }
    }
    let classes = node.classes();
    for rc in req_classes {
        if !classes.iter().any(|c| *c == rc) {
            return false;
        }
    }
    true
}

fn node_matches_compound(doc: &Document, id: NodeId, sel: &str) -> bool {
    compound_matches_impl(Some(doc), Some(id), &doc.nodes[id], sel)
}

#[allow(dead_code)]
fn compound_matches(node: &Node, sel: &str) -> bool {
    compound_matches_impl(None, None, node, sel)
}

fn hsl_to_rgb(h_deg: f32, s_pct: f32, l_pct: f32) -> (u32, u32, u32) {
    let h = ((h_deg % 360.0) + 360.0) % 360.0;
    let s = (s_pct / 100.0).clamp(0.0, 1.0);
    let l = (l_pct / 100.0).clamp(0.0, 1.0);
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let x = c * (1.0 - ((h / 60.0) % 2.0 - 1.0).abs());
    let m = l - c * 0.5;
    let (r1, g1, b1) = if h < 60.0 {
        (c, x, 0.0)
    } else if h < 120.0 {
        (x, c, 0.0)
    } else if h < 180.0 {
        (0.0, c, x)
    } else if h < 240.0 {
        (0.0, x, c)
    } else if h < 300.0 {
        (x, 0.0, c)
    } else {
        (c, 0.0, x)
    };
    (
        ((r1 + m) * 255.0).round().clamp(0.0, 255.0) as u32,
        ((g1 + m) * 255.0).round().clamp(0.0, 255.0) as u32,
        ((b1 + m) * 255.0).round().clamp(0.0, 255.0) as u32,
    )
}

fn parse_angle_deg(raw: &str) -> Option<f32> {
    let t = raw.trim();
    if let Some(v) = t.strip_suffix("turn") {
        Some(v.trim().parse::<f32>().ok()? * 360.0)
    } else if let Some(v) = t.strip_suffix("grad") {
        Some(v.trim().parse::<f32>().ok()? * 0.9)
    } else if let Some(v) = t.strip_suffix("rad") {
        Some(v.trim().parse::<f32>().ok()?.to_degrees())
    } else {
        t.trim_end_matches("deg").trim().parse::<f32>().ok()
    }
}

fn linear_to_srgb_u8(c: f32) -> u32 {
    let clamped = c.clamp(0.0, 1.0);
    let srgb = if clamped <= 0.0031308 {
        12.92 * clamped
    } else {
        1.055 * clamped.powf(1.0 / 2.4) - 0.055
    };
    (srgb * 255.0).round().clamp(0.0, 255.0) as u32
}

fn oklab_to_srgb(l: f32, a: f32, b: f32) -> (u32, u32, u32) {
    let l_ = l + 0.39633778 * a + 0.21580376 * b;
    let m_ = l - 0.105561346 * a - 0.06385417 * b;
    let s_ = l - 0.08948418 * a - 1.2914855 * b;
    let l3 = l_ * l_ * l_;
    let m3 = m_ * m_ * m_;
    let s3 = s_ * s_ * s_;
    let r = 4.0767417 * l3 - 3.3077116 * m3 + 0.23096993 * s3;
    let g = -1.268438 * l3 + 2.6097574 * m3 - 0.34131938 * s3;
    let bl = -0.0041960863 * l3 - 0.7034186 * m3 + 1.7076147 * s3;
    (linear_to_srgb_u8(r), linear_to_srgb_u8(g), linear_to_srgb_u8(bl))
}

fn parse_alpha_component(raw: &str) -> Option<u32> {
    let t = raw.trim();
    if let Some(pct) = t.strip_suffix('%') {
        let f = pct.trim().parse::<f32>().ok()?.clamp(0.0, 100.0) / 100.0;
        return Some((f * 255.0).round() as u32);
    }
    let f = t.parse::<f32>().ok()?.clamp(0.0, 1.0);
    Some((f * 255.0).round() as u32)
}

fn srgb_u8_to_linear(v: u32) -> f32 {
    let c = (v as f32) / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn srgb_to_oklab(col: u32) -> (f32, f32, f32) {
    let r = srgb_u8_to_linear((col >> 16) & 0xFF);
    let g = srgb_u8_to_linear((col >> 8) & 0xFF);
    let b = srgb_u8_to_linear(col & 0xFF);
    let l = (0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b).cbrt();
    let m = (0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b).cbrt();
    let s = (0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b).cbrt();
    (
        0.2104542553 * l + 0.7936177850 * m - 0.0040720468 * s,
        1.9779984951 * l - 2.4285922050 * m + 0.4505937099 * s,
        0.0259040371 * l + 0.7827717662 * m - 0.8086757660 * s,
    )
}

fn parse_color(value: &str) -> Option<u32> {
    parse_color_for_scheme(value, true)
}

fn parse_color_for_scheme(value: &str, prefers_dark: bool) -> Option<u32> {
    let v = value.trim().to_ascii_lowercase();
    if let Some(inner) = v.strip_prefix("light-dark(").and_then(|s| s.strip_suffix(')')) {
        let args = split_top_level_css_args(inner);
        if args.len() == 2 {
            let chosen = if prefers_dark { args[1] } else { args[0] };
            return parse_color_for_scheme(chosen, prefers_dark);
        }
    }
    if let Some(hex) = v.strip_prefix('#') {
        let expand = |c: u8| -> Option<u32> {
            let n = (c as char).to_digit(16)?;
            Some((n << 4) | n)
        };
        if hex.len() == 3 {
            let b = hex.as_bytes();
            let (r, g, b) = (expand(b[0])?, expand(b[1])?, expand(b[2])?);
            return Some(0xFF00_0000 | (r << 16) | (g << 8) | b);
        }
        if hex.len() == 4 {
            let b = hex.as_bytes();
            let (r, g, b, a) = (expand(b[0])?, expand(b[1])?, expand(b[2])?, expand(b[3])?);
            return Some((a << 24) | (r << 16) | (g << 8) | b);
        }
        if hex.len() == 6 {
            return u32::from_str_radix(hex, 16).ok().map(|rgb| 0xFF00_0000 | rgb);
        }
        if hex.len() == 8 {
            return u32::from_str_radix(hex, 16)
                .ok()
                .map(|rgba| ((rgba & 0xFF) << 24) | (rgba >> 8));
        }
    }
    if let Some(inner) = v.strip_prefix("color-mix(").and_then(|s| s.strip_suffix(')')) {
        let args = split_top_level_css_args(inner);
        if args.len() == 3 && args[0].trim().starts_with("in ") {
            let space = args[0].trim().strip_prefix("in ").unwrap_or("srgb").trim();
            let parse_stop = |raw: &str| -> Option<(u32, Option<f32>)> {
                let s = raw.trim();
                if let Some((color_part, pct_part)) = s.rsplit_once(char::is_whitespace) {
                    if let Some(pct_str) = pct_part.trim().strip_suffix('%') {
                        if let Ok(pct) = pct_str.parse::<f32>() {
                            if let Some(col) = parse_color_for_scheme(color_part.trim(), prefers_dark) {
                                return Some((col, Some((pct / 100.0).clamp(0.0, 1.0))));
                            }
                        }
                    }
                }
                parse_color_for_scheme(s, prefers_dark).map(|col| (col, None))
            };
            let (c1, p1_opt) = parse_stop(args[1])?;
            let (c2, p2_opt) = parse_stop(args[2])?;
            let (w1, w2) = match (p1_opt, p2_opt) {
                (Some(a), Some(b)) => {
                    let sum = a + b;
                    if sum > 0.0 { (a / sum, b / sum) } else { (0.5, 0.5) }
                }
                (Some(a), None) => (a, 1.0 - a),
                (None, Some(b)) => (1.0 - b, b),
                (None, None) => (0.5, 0.5),
            };
            let a1 = ((c1 >> 24) & 0xFF) as f32;
            let a2 = ((c2 >> 24) & 0xFF) as f32;
            let a_out = (a1 * w1 + a2 * w2).round().clamp(0.0, 255.0) as u32;
            if space.starts_with("oklab") || space.starts_with("oklch") {
                let (l1, oa1, ob1) = srgb_to_oklab(c1);
                let (l2, oa2, ob2) = srgb_to_oklab(c2);
                let (r, g, b) = oklab_to_srgb(
                    l1 * w1 + l2 * w2,
                    oa1 * w1 + oa2 * w2,
                    ob1 * w1 + ob2 * w2,
                );
                return Some((a_out << 24) | (r << 16) | (g << 8) | b);
            }
            let chan = |c: u32, shift: u32| ((c >> shift) & 0xFF) as f32;
            let mix_c = |shift: u32| -> u32 {
                (chan(c1, shift) * w1 + chan(c2, shift) * w2).round().clamp(0.0, 255.0) as u32
            };
            return Some((a_out << 24) | (mix_c(16) << 16) | (mix_c(8) << 8) | mix_c(0));
        }
    }
    if let Some(inner) = v.strip_prefix("rgb(").and_then(|s| s.strip_suffix(')')) {
        let (rgb_part, alpha_part) = match inner.split_once('/') {
            Some((c, a)) => (c, Some(a)),
            None => (inner, None),
        };
        let parse_chan = |tok: &str| -> Option<u32> {
            let t = tok.trim();
            if t.is_empty() {
                return None;
            }
            if let Some(pct) = t.strip_suffix('%') {
                let p = pct.parse::<f32>().ok()?;
                Some(((p.clamp(0.0, 100.0) / 100.0) * 255.0).round() as u32)
            } else {
                t.parse::<f32>().ok().map(|n| n.round().clamp(0.0, 255.0) as u32)
            }
        };
        let nums: Vec<u32> = rgb_part
            .split([',', ' '])
            .filter_map(parse_chan)
            .collect();
        if nums.len() >= 3 {
            let a = alpha_part.and_then(parse_alpha_component).unwrap_or(255);
            return Some((a << 24) | (nums[0] << 16) | (nums[1] << 8) | nums[2]);
        }
    }
    if let Some(inner) = v.strip_prefix("rgba(").and_then(|s| s.strip_suffix(')')) {
        let parts: Vec<&str> = inner.split([',', '/', ' ']).filter(|s| !s.trim().is_empty()).collect();
        if parts.len() >= 4 {
            let r = parts[0].trim().parse::<u32>().ok()?.min(255);
            let g = parts[1].trim().parse::<u32>().ok()?.min(255);
            let b = parts[2].trim().parse::<u32>().ok()?.min(255);
            let a = parse_alpha_component(parts[3])?;
            return Some((a << 24) | (r << 16) | (g << 8) | b);
        }
    }
    if let Some(inner) = v.strip_prefix("hsla(").or_else(|| v.strip_prefix("hsl(")).and_then(|s| s.strip_suffix(')')) {
        let (hsl_part, slash_alpha) = match inner.split_once('/') {
            Some((c, a)) => (c, Some(a)),
            None => (inner, None),
        };
        let parts: Vec<&str> = hsl_part.split([',', ' ']).filter(|p| !p.trim().is_empty()).collect();
        if parts.len() >= 3 {
            let h_raw = parts[0].trim();
            let h = if let Some(t) = h_raw.strip_suffix("turn") {
                t.parse::<f32>().ok()? * 360.0
            } else if let Some(grad) = h_raw.strip_suffix("grad") {
                grad.parse::<f32>().ok()? * 0.9
            } else if let Some(rad) = h_raw.strip_suffix("rad") {
                rad.parse::<f32>().ok()?.to_degrees()
            } else {
                h_raw.trim_end_matches("deg").parse::<f32>().ok()?
            };
            let s = parts[1].trim().trim_end_matches('%').parse::<f32>().ok()?;
            let l = parts[2].trim().trim_end_matches('%').parse::<f32>().ok()?;
            let (r, g, b) = hsl_to_rgb(h, s, l);
            let a = slash_alpha
                .or_else(|| parts.get(3).copied())
                .and_then(parse_alpha_component)
                .unwrap_or(255);
            return Some((a << 24) | (r << 16) | (g << 8) | b);
        }
    }
    if let Some(inner) = v.strip_prefix("hwb(").and_then(|s| s.strip_suffix(')')) {
        let (hwb_part, slash_alpha) = match inner.split_once('/') {
            Some((c, a)) => (c, Some(a)),
            None => (inner, None),
        };
        let parts: Vec<&str> = hwb_part.split([',', ' ']).filter(|p| !p.trim().is_empty()).collect();
        if parts.len() >= 3 {
            let h = parse_angle_deg(parts[0])?;
            let w_raw = parts[1].trim().trim_end_matches('%').parse::<f32>().ok()? / 100.0;
            let b_raw = parts[2].trim().trim_end_matches('%').parse::<f32>().ok()? / 100.0;
            let (w, blk) = if w_raw + b_raw > 1.0 {
                let s = w_raw + b_raw;
                (w_raw / s, b_raw / s)
            } else {
                (w_raw.max(0.0), b_raw.max(0.0))
            };
            let (pr, pg, pb) = hsl_to_rgb(h, 100.0, 50.0);
            let scale = 1.0 - w - blk;
            let mix = |c: u32| -> u32 {
                (((c as f32 / 255.0) * scale + w) * 255.0).round().clamp(0.0, 255.0) as u32
            };
            let a = slash_alpha.and_then(parse_alpha_component).unwrap_or(255);
            return Some((a << 24) | (mix(pr) << 16) | (mix(pg) << 8) | mix(pb));
        }
    }
    if let Some(inner) = v.strip_prefix("oklab(").and_then(|s| s.strip_suffix(')')) {
        let (lab_part, slash_alpha) = match inner.split_once('/') {
            Some((c, a)) => (c, Some(a)),
            None => (inner, None),
        };
        let parts: Vec<&str> = lab_part.split([',', ' ']).filter(|p| !p.trim().is_empty()).collect();
        if parts.len() >= 3 {
            let parse_pct_or_unit = |raw: &str, scale: f32| -> Option<f32> {
                if let Some(p) = raw.trim().strip_suffix('%') {
                    Some((p.trim().parse::<f32>().ok()? / 100.0) * scale)
                } else {
                    raw.trim().parse::<f32>().ok()
                }
            };
            let l = parse_pct_or_unit(parts[0], 1.0)?.clamp(0.0, 1.0);
            let ca = parse_pct_or_unit(parts[1], 0.4)?;
            let cb = parse_pct_or_unit(parts[2], 0.4)?;
            let (r, g, b) = oklab_to_srgb(l, ca, cb);
            let a = slash_alpha.and_then(parse_alpha_component).unwrap_or(255);
            return Some((a << 24) | (r << 16) | (g << 8) | b);
        }
    }
    if let Some(inner) = v.strip_prefix("oklch(").and_then(|s| s.strip_suffix(')')) {
        let (lch_part, slash_alpha) = match inner.split_once('/') {
            Some((c, a)) => (c, Some(a)),
            None => (inner, None),
        };
        let parts: Vec<&str> = lch_part.split([',', ' ']).filter(|p| !p.trim().is_empty()).collect();
        if parts.len() >= 3 {
            let l = if let Some(p) = parts[0].trim().strip_suffix('%') {
                p.trim().parse::<f32>().ok()? / 100.0
            } else {
                parts[0].trim().parse::<f32>().ok()?
            }
            .clamp(0.0, 1.0);
            let c = if let Some(p) = parts[1].trim().strip_suffix('%') {
                (p.trim().parse::<f32>().ok()? / 100.0) * 0.4
            } else {
                parts[1].trim().parse::<f32>().ok()?
            }
            .max(0.0);
            let h_rad = parse_angle_deg(parts[2])?.to_radians();
            let (r, g, b) = oklab_to_srgb(l, c * h_rad.cos(), c * h_rad.sin());
            let a = slash_alpha.and_then(parse_alpha_component).unwrap_or(255);
            return Some((a << 24) | (r << 16) | (g << 8) | b);
        }
    }
    match v.as_str() {
        "black" => Some(0xFF00_0000),
        "white" => Some(0xFFFF_FFFF),
        "red" => Some(0xFFEF_4444),
        "green" => Some(0xFF22_C55E),
        "blue" => Some(0xFF3B_82F6),
        "gray" | "grey" => Some(0xFF6B_7280),
        "silver" => Some(0xFFC0_C0C0),
        "navy" => Some(0xFF1E_3A8A),
        "teal" => Some(0xFF14_B8A6),
        "orange" | "amber" => Some(0xFFF5_9E0B),
        "yellow" => Some(0xFFEA_B308),
        "purple" | "indigo" => Some(0xFF63_66F1),
        "pink" => Some(0xFFEC_4899),
        "cyan" => Some(0xFF06_B6D4),
        "transparent" => Some(0x0000_0000),
        _ => {
            if let Some(grad_start) = v.find("gradient(") {
                let inner = &v[grad_start + 9..];
                let inner = inner.strip_suffix(')').unwrap_or(inner);
                for part in inner.split(',') {
                    let cand = part.trim();
                    if cand.starts_with('#')
                        || cand.starts_with("rgb(")
                        || cand.starts_with("rgba(")
                        || cand.starts_with("hsl(")
                        || cand.starts_with("hsla(")
                        || cand.starts_with("hwb(")
                        || cand.starts_with("oklab(")
                        || cand.starts_with("oklch(")
                    {
                        if let Some(c) = parse_color(cand) {
                            return Some(c);
                        }
                    } else if let Some(first_tok) = cand.split_whitespace().next() {
                        if first_tok.starts_with('#') {
                            if let Some(c) = parse_color(first_tok) {
                                return Some(c);
                            }
                        }
                    }
                }
            }
            None
        }
    }
}

/// Expand CSS 1/2/3/4-value edge shorthand (`margin` / `padding`) into `(top, right, bottom, left)`.
pub fn parse_edge_shorthand(value: &str) -> Option<(f32, f32, f32, f32)> {
    let nums: Vec<f32> = value
        .split_whitespace()
        .filter_map(|t| t.trim_end_matches("px").parse::<f32>().ok())
        .collect();
    match nums.as_slice() {
        [a] => Some((*a, *a, *a, *a)),
        [v, h] => Some((*v, *h, *v, *h)),
        [t, h, b] => Some((*t, *h, *b, *h)),
        [t, r, b, l] => Some((*t, *r, *b, *l)),
        _ => None,
    }
}

/// CSS Box Model sizing (`content-box` vs `border-box`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BoxModel {
    pub width: f32,
    pub height: f32,
    pub padding: (f32, f32, f32, f32),
    pub border: (f32, f32, f32, f32),
    pub border_box: bool,
}

impl BoxModel {
    pub fn outer_size(self) -> (f32, f32) {
        if self.border_box {
            (self.width, self.height)
        } else {
            let w = self.width + self.padding.1 + self.padding.3 + self.border.1 + self.border.3;
            let h = self.height + self.padding.0 + self.padding.2 + self.border.0 + self.border.2;
            (w, h)
        }
    }

    pub fn content_size(self) -> (f32, f32) {
        if self.border_box {
            let w = (self.width - self.padding.1 - self.padding.3 - self.border.1 - self.border.3).max(0.0);
            let h = (self.height - self.padding.0 - self.padding.2 - self.border.0 - self.border.2).max(0.0);
            (w, h)
        } else {
            (self.width, self.height)
        }
    }
}

/// Escape text safely for HTML serialization / DOM snapshots.
pub fn escape_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Query all matching element `NodeId`s for a CSS selector (`ytd-watch-flexy #player video`).
pub fn query_selector_all(doc: &Document, selector: &str) -> Vec<NodeId> {
    let parts: Vec<String> = selector.split_whitespace().map(|s| s.to_string()).collect();
    if parts.is_empty() {
        return Vec::new();
    }
    let sheet = StyleSheet {
        rules: Vec::new(),
        vars: HashMap::new(),
        index: StyleSheetIndex::default(),
    };
    doc.nodes
        .iter()
        .enumerate()
        .filter(|(id, node)| !node.is_text() && sheet.matches(doc, *id, &parts))
        .map(|(id, _)| id)
        .collect()
}

/// Script element discovered in an HTML document in document order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScriptTag {
    External(String),
    Inline(String),
}

/// Collect external `<script src="...">` and inline `<script>...</script>` blocks in document order.
pub fn extract_scripts(doc: &Document) -> Vec<ScriptTag> {
    let mut out = Vec::new();
    for id in doc.find_all("script") {
        let node = &doc.nodes[id];
        if let Some(src) = node.attr("src") {
            let trimmed = src.trim();
            if !trimmed.is_empty() {
                out.push(ScriptTag::External(trimmed.to_string()));
                continue;
            }
        }
        let inline = doc.text_of(id);
        if !inline.trim().is_empty() {
            out.push(ScriptTag::Inline(inline));
        }
    }
    out
}

/// Collect `<link rel="stylesheet" href="...">` URLs from a parsed HTML document.
pub fn extract_stylesheets(doc: &Document) -> Vec<String> {
    let mut out = Vec::new();
    for id in doc.find_all("link") {
        let node = &doc.nodes[id];
        let rel = node.attr("rel").unwrap_or("").to_ascii_lowercase();
        if rel.split_whitespace().any(|tok| tok == "stylesheet") {
            if let Some(href) = node.attr("href") {
                let t = href.trim();
                if !t.is_empty() {
                    out.push(t.to_string());
                }
            }
        }
    }
    out
}

fn split_top_level_css_args(input: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, ch) in input.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(input[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if start < input.len() {
        out.push(input[start..].trim());
    }
    out
}

/// Resolve modern responsive CSS math functions (`min(...)`, `max(...)`, `clamp(lo, mid, hi)`, `calc(...)`)
/// plus `px`, `%`, `rem`, `em`, `vw`, and `vh` lengths to pixels.
pub fn eval_css_length_px(val: &str, container_px: f32, root_font_px: f32, vw: f32, vh: f32) -> Option<f32> {
    let t = val.trim().to_ascii_lowercase();
    if let Some(inner) = t.strip_prefix("calc(").and_then(|s| s.strip_suffix(')')) {
        return eval_css_calc_with_viewport(inner, container_px, root_font_px, vw, vh);
    }
    if let Some(inner) = t.strip_prefix("min(").and_then(|s| s.strip_suffix(')')) {
        let mut best: Option<f32> = None;
        for arg in split_top_level_css_args(inner) {
            let v = eval_css_length_px(arg, container_px, root_font_px, vw, vh)?;
            best = Some(best.map_or(v, |b| b.min(v)));
        }
        return best;
    }
    if let Some(inner) = t.strip_prefix("max(").and_then(|s| s.strip_suffix(')')) {
        let mut best: Option<f32> = None;
        for arg in split_top_level_css_args(inner) {
            let v = eval_css_length_px(arg, container_px, root_font_px, vw, vh)?;
            best = Some(best.map_or(v, |b| b.max(v)));
        }
        return best;
    }
    if let Some(inner) = t.strip_prefix("clamp(").and_then(|s| s.strip_suffix(')')) {
        let args = split_top_level_css_args(inner);
        if args.len() != 3 {
            return None;
        }
        let lo = eval_css_length_px(args[0], container_px, root_font_px, vw, vh)?;
        let mid = eval_css_length_px(args[1], container_px, root_font_px, vw, vh)?;
        let hi = eval_css_length_px(args[2], container_px, root_font_px, vw, vh)?;
        return Some(mid.min(hi).max(lo));
    }
    if let Some(n) = t.strip_suffix("px") {
        n.parse::<f32>().ok()
    } else if let Some(n) = t.strip_suffix('%') {
        n.parse::<f32>().ok().map(|p| container_px * (p / 100.0))
    } else if let Some(n) = t.strip_suffix("rem") {
        n.parse::<f32>().ok().map(|r| r * root_font_px)
    } else if let Some(n) = t.strip_suffix("em") {
        n.parse::<f32>().ok().map(|r| r * root_font_px)
    } else if let Some(n) = t.strip_suffix("vw") {
        n.parse::<f32>().ok().map(|p| vw * (p / 100.0))
    } else if let Some(n) = t.strip_suffix("vh") {
        n.parse::<f32>().ok().map(|p| vh * (p / 100.0))
    } else if t.contains('+') || t.contains('*') || t.contains('/') || (t.len() > 1 && t[1..].contains(" - ")) {
        eval_css_calc_with_viewport(&t, container_px, root_font_px, vw, vh)
    } else {
        t.parse::<f32>().ok()
    }
}

/// Hit-test a rendered page layout at window coordinates `(x, y)` to find clicked link target.
pub fn hit_test_link(layout: &PageLayout, x: i32, y: i32) -> Option<&str> {
    layout
        .links
        .iter()
        .find(|lb| {
            x >= lb.rect.x
                && x < lb.rect.x + lb.rect.width as i32
                && y >= lb.rect.y
                && y < lb.rect.y + lb.rect.height as i32
        })
        .map(|lb| lb.href.as_str())
}

pub fn render_document(
    canvas: &mut Canvas,
    doc: &Document,
    viewport: Rect,
    scroll_y: i32,
    opts: &RenderOptions,
) -> PageLayout {
    render_document_with_styles(canvas, doc, &[], viewport, scroll_y, opts)
}

#[derive(Clone)]
struct BoxStyle {
    color: u32,
    bg: Option<u32>,
    bg_gradient_end: Option<u32>,
    border: Option<u32>,
    radius: f32,
    pad: (f32, f32, f32, f32),
    margin: (f32, f32, f32, f32),
    margin_auto_x: bool,
    width_px: Option<f32>,
    max_width_px: Option<f32>,
    min_height_px: Option<f32>,
    aspect_ratio: Option<f32>,
    border_box: bool,
    font_scale: f32,
    flex_row: bool,
    flex_col: bool,
    flex_wrap: bool,
    flex_grow: f32,
    flex_basis: Option<f32>,
    justify: JustifyContent,
    align_items: AlignItems,
    inline_block: bool,
    grid_tracks: Vec<GridTrack>,
    gap: f32,
    opacity_alpha: u8,
    hidden: bool,
    overflow_hidden: bool,
    is_fixed: bool,
    is_sticky: bool,
    fixed_top: Option<f32>,
    text_align: u8,     // 0=left, 1=center, 2=right
    text_transform: u8, // 0=none, 1=upper, 2=lower, 3=capitalize
    font_bold: bool,
    underline: bool,
    nowrap: bool,
    text_ellipsis: bool,
    line_clamp: Option<usize>,
}

#[inline]
fn apply_opacity_argb(color: u32, opacity_alpha: u8) -> u32 {
    if opacity_alpha == 255 {
        return color;
    }
    let base_a = osmium_bridge::alpha_of(color);
    let scaled_a = (base_a * opacity_alpha as u32 + 127) / 255;
    (scaled_a.min(255) << 24) | (color & 0x00FF_FFFF)
}

fn parse_grid_tracks(val: &str, viewport_w: f32) -> Vec<GridTrack> {
    let vl = val.trim().to_ascii_lowercase();
    if let Some(inner) = vl.strip_prefix("repeat(").and_then(|s| s.strip_suffix(')')) {
        if let Some((count_s, track_s)) = inner.split_once(',') {
            let count_trim = count_s.trim();
            if count_trim == "auto-fill" || count_trim == "auto-fit" {
                let min_px = track_s
                    .trim()
                    .strip_prefix("minmax(")
                    .and_then(|m| m.split(',').next())
                    .and_then(|m| eval_css_length_px(m.trim(), viewport_w, 16.0, viewport_w, 720.0))
                    .unwrap_or(180.0)
                    .max(48.0);
                let cols = ((viewport_w / min_px).floor() as usize).clamp(1, 8);
                return vec![GridTrack::Fr(1.0); cols];
            }
            let cnt = count_trim.parse::<usize>().unwrap_or(1).clamp(1, 12);
            let single = parse_grid_tracks(track_s, viewport_w);
            if !single.is_empty() {
                let mut out = Vec::with_capacity(cnt * single.len());
                for _ in 0..cnt {
                    out.extend_from_slice(&single);
                }
                return out;
            }
        }
    }
    let mut tracks = Vec::new();
    let mut normalized = vl.clone();
    while let Some(mstart) = normalized.find("minmax(") {
        if let Some(mend_rel) = normalized[mstart..].find(')') {
            let inner = &normalized[mstart + 7..mstart + mend_rel];
            let max_part = inner.split(',').nth(1).unwrap_or("1fr").trim().to_string();
            normalized.replace_range(mstart..mstart + mend_rel + 1, &max_part);
        } else {
            break;
        }
    }
    for tok in normalized.split_whitespace() {
        if let Some(fr) = tok.strip_suffix("fr").and_then(|n| n.parse::<f32>().ok()) {
            tracks.push(GridTrack::Fr(fr.max(0.1)));
        } else if let Some(px) = eval_css_length_px(tok, viewport_w, 16.0, viewport_w, 720.0) {
            tracks.push(GridTrack::Px(px.max(24.0)));
        } else if tok == "auto" {
            tracks.push(GridTrack::Fr(1.0));
        }
    }
    tracks
}

fn parse_linear_gradient(val: &str) -> Option<(u32, u32)> {
    let vl = val.trim();
    let lower = vl.to_ascii_lowercase();
    let idx = lower.find("linear-gradient(")?;
    let start = idx + "linear-gradient(".len();
    let mut depth = 1usize;
    let mut end = start;
    for (off, ch) in vl[start..].char_indices() {
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 {
                end = start + off;
                break;
            }
        }
    }
    let body = &vl[start..end];
    let mut parts = Vec::new();
    let mut p_start = 0usize;
    let mut p_depth = 0usize;
    for (i, ch) in body.char_indices() {
        match ch {
            '(' => p_depth += 1,
            ')' => p_depth = p_depth.saturating_sub(1),
            ',' if p_depth == 0 => {
                parts.push(body[p_start..i].trim());
                p_start = i + 1;
            }
            _ => {}
        }
    }
    if p_start < body.len() {
        parts.push(body[p_start..].trim());
    }
    let stops: Vec<u32> = parts
        .into_iter()
        .filter_map(|part| {
            parse_color(part).or_else(|| part.split_whitespace().find_map(parse_color))
        })
        .filter(|&c| (c >> 24) > 0)
        .collect();
    match stops.as_slice() {
        [first, .., last] => Some((*first, *last)),
        [single] => Some((*single, *single)),
        [] => None,
    }
}

fn transform_text(raw: &str, mode: u8) -> String {
    let trimmed = raw.trim();
    match mode {
        1 => trimmed.to_uppercase(),
        2 => trimmed.to_lowercase(),
        3 => trimmed
            .split_whitespace()
            .map(|w| {
                let mut ch = w.chars();
                match ch.next() {
                    Some(first) => format!("{}{}", first.to_uppercase(), ch.as_str().to_lowercase()),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" "),
        _ => trimmed.to_string(),
    }
}

fn compute_box_style(sheet: &StyleSheet, doc: &Document, id: NodeId, viewport: Rect, opts: &RenderOptions) -> BoxStyle {
    let mut bs = BoxStyle {
        color: opts.text,
        bg: None,
        bg_gradient_end: None,
        border: None,
        radius: 6.0,
        pad: (0.0, 0.0, 0.0, 0.0),
        margin: (0.0, 0.0, 0.0, 0.0),
        margin_auto_x: false,
        width_px: None,
        max_width_px: None,
        min_height_px: None,
        aspect_ratio: None,
        border_box: false,
        font_scale: opts.font_scale,
        flex_row: false,
        flex_col: false,
        flex_wrap: false,
        flex_grow: 1.0,
        flex_basis: None,
        justify: JustifyContent::Start,
        align_items: AlignItems::Stretch,
        inline_block: false,
        grid_tracks: Vec::new(),
        gap: 12.0,
        opacity_alpha: 255,
        hidden: false,
        overflow_hidden: false,
        is_fixed: false,
        is_sticky: false,
        fixed_top: None,
        text_align: 0,
        text_transform: 0,
        font_bold: false,
        underline: false,
        nowrap: false,
        text_ellipsis: false,
        line_clamp: None,
    };
    let vw = viewport.width as f32;
    let vh = viewport.height as f32;
    let prefers_dark = ((opts.background >> 16) & 0xFF) < 128;
    let mut is_flex = false;
    let mut row_dir = true;
    for (k, v) in sheet.decls_for(doc, id) {
        let vl = v.to_ascii_lowercase();
        match k.as_str() {
            "display" => {
                if vl.starts_with("none") {
                    bs.hidden = true;
                } else if vl.contains("inline-block") {
                    bs.inline_block = true;
                } else if vl.contains("flex") {
                    is_flex = true;
                } else if vl.contains("grid") {
                    if bs.grid_tracks.is_empty() {
                        bs.grid_tracks = vec![GridTrack::Fr(1.0), GridTrack::Fr(1.0)];
                    }
                }
            }
            "visibility" if vl.starts_with("hidden") => bs.hidden = true,
            "opacity" => {
                if let Ok(o) = vl.trim().parse::<f32>() {
                    if o <= 0.01 {
                        bs.hidden = true;
                        bs.opacity_alpha = 0;
                    } else {
                        bs.opacity_alpha = (o.clamp(0.0, 1.0) * 255.0).round() as u8;
                    }
                }
            }
            "overflow" | "overflow-x" | "overflow-y" if vl.contains("hidden") => {
                bs.overflow_hidden = true;
            }
            "position" if vl.contains("fixed") => {
                bs.is_fixed = true;
                bs.is_sticky = false;
            }
            "position" if vl.contains("sticky") => {
                bs.is_sticky = true;
            }
            "top" => {
                if let Some(px) = eval_css_length_px(&vl, vh, 16.0, vw, vh) {
                    bs.fixed_top = Some(px);
                }
            }
            "font-weight" => {
                if vl.contains("bold") || vl.trim().parse::<u32>().map_or(false, |w| w >= 600) {
                    bs.font_bold = true;
                }
            }
            "text-decoration" | "text-decoration-line" => {
                bs.underline = vl.contains("underline");
            }
            "white-space" if vl.contains("nowrap") => {
                bs.nowrap = true;
            }
            "text-overflow" if vl.contains("ellipsis") => {
                bs.text_ellipsis = true;
            }
            "box-sizing" => {
                bs.border_box = vl.contains("border-box");
            }
            "text-align" => {
                if vl.contains("center") {
                    bs.text_align = 1;
                } else if vl.contains("right") || vl.contains("end") {
                    bs.text_align = 2;
                } else {
                    bs.text_align = 0;
                }
            }
            "text-transform" => {
                if vl.contains("uppercase") {
                    bs.text_transform = 1;
                } else if vl.contains("lowercase") {
                    bs.text_transform = 2;
                } else if vl.contains("capitalize") {
                    bs.text_transform = 3;
                }
            }
            "-webkit-line-clamp" | "line-clamp" => {
                if let Ok(n) = vl.trim().parse::<usize>() {
                    if n > 0 {
                        bs.line_clamp = Some(n);
                    }
                }
            }
            "flex-direction" if vl.contains("column") => row_dir = false,
            "flex-direction" if vl.contains("row") => row_dir = true,
            "flex-wrap" if vl.contains("wrap") && !vl.contains("nowrap") => bs.flex_wrap = true,
            "flex-grow" => {
                if let Ok(g) = vl.trim().parse::<f32>() {
                    bs.flex_grow = g.max(0.0);
                }
            }
            "flex-basis" => {
                if let Some(b) = eval_css_length_px(&vl, vw, 16.0, vw, vh) {
                    bs.flex_basis = Some(b.max(0.0));
                }
            }
            "justify-content" => {
                if vl.contains("space-between") {
                    bs.justify = JustifyContent::SpaceBetween;
                } else if vl.contains("center") {
                    bs.justify = JustifyContent::Center;
                } else if vl.contains("end") {
                    bs.justify = JustifyContent::End;
                } else {
                    bs.justify = JustifyContent::Start;
                }
            }
            "align-items" => {
                if vl.contains("center") {
                    bs.align_items = AlignItems::Center;
                } else if vl.contains("end") {
                    bs.align_items = AlignItems::End;
                } else if vl.contains("start") {
                    bs.align_items = AlignItems::Start;
                } else {
                    bs.align_items = AlignItems::Stretch;
                }
            }
            "grid-template-columns" => {
                let tracks = parse_grid_tracks(&vl, vw);
                if tracks.len() >= 2 {
                    bs.grid_tracks = tracks.into_iter().take(8).collect();
                }
            }
            "gap" | "grid-gap" | "column-gap" => {
                if let Some(g) = eval_css_length_px(&vl, vw, 16.0, vw, vh) {
                    bs.gap = g.clamp(0.0, 64.0);
                }
            }
            "width" => {
                if let Some(w) = eval_css_length_px(&vl, vw, 16.0, vw, vh) {
                    bs.width_px = Some(w.clamp(40.0, vw * 2.0));
                }
            }
            "max-width" => {
                if let Some(w) = eval_css_length_px(&vl, vw, 16.0, vw, vh) {
                    bs.max_width_px = Some(w.clamp(40.0, vw * 2.0));
                }
            }
            "min-height" => {
                if let Some(h) = eval_css_length_px(&vl, vh, 16.0, vw, vh) {
                    bs.min_height_px = Some(h.clamp(0.0, vh * 4.0));
                }
            }
            "aspect-ratio" => {
                if let Some((w_part, h_part)) = vl.split_once('/') {
                    if let (Ok(w), Ok(h)) = (w_part.trim().parse::<f32>(), h_part.trim().parse::<f32>()) {
                        if w > 0.0 && h > 0.0 {
                            bs.aspect_ratio = Some((w / h).clamp(0.1, 10.0));
                        }
                    }
                } else if let Ok(r) = vl.trim().parse::<f32>() {
                    if r > 0.0 {
                        bs.aspect_ratio = Some(r.clamp(0.1, 10.0));
                    }
                }
            }
            "color" => {
                if let Some(c) = parse_color_for_scheme(&vl, prefers_dark) {
                    bs.color = c;
                }
            }
            "background-color" | "background" | "background-image" => {
                if let Some((c0, c1)) = parse_linear_gradient(&vl) {
                    bs.bg = Some(c0);
                    bs.bg_gradient_end = Some(c1);
                } else if let Some(c) = parse_color_for_scheme(&vl, prefers_dark) {
                    if (c >> 24) > 0 {
                        bs.bg = Some(c);
                        bs.bg_gradient_end = None;
                    }
                }
            }
            "border-color" => {
                if let Some(c) = parse_color_for_scheme(&vl, prefers_dark) {
                    bs.border = Some(c);
                }
            }
            "border" | "border-top" | "border-right" | "border-bottom" | "border-left"
                if !vl.starts_with("none") && !vl.starts_with("0") =>
            {
                let parsed = vl.split_whitespace().find_map(parse_color);
                bs.border = Some(parsed.unwrap_or(opts.border));
            }
            "border-radius" => {
                if let Some(r) = eval_css_length_px(&vl, vw, 16.0, vw, vh) {
                    bs.radius = r.clamp(0.0, 32.0);
                }
            }
            "padding" => {
                if let Some(p) = parse_edge_shorthand(&vl) {
                    bs.pad = p;
                }
            }
            "padding-top" => {
                if let Some(v) = eval_css_length_px(&vl, vh, 16.0, vw, vh) {
                    bs.pad.0 = v.max(0.0);
                }
            }
            "padding-right" => {
                if let Some(v) = eval_css_length_px(&vl, vw, 16.0, vw, vh) {
                    bs.pad.1 = v.max(0.0);
                }
            }
            "padding-bottom" => {
                if let Some(v) = eval_css_length_px(&vl, vh, 16.0, vw, vh) {
                    bs.pad.2 = v.max(0.0);
                }
            }
            "padding-left" => {
                if let Some(v) = eval_css_length_px(&vl, vw, 16.0, vw, vh) {
                    bs.pad.3 = v.max(0.0);
                }
            }
            "margin" => {
                if vl.split_whitespace().any(|t| t == "auto") {
                    bs.margin_auto_x = true;
                }
                let cleaned = vl.replace("auto", "0px");
                if let Some(m) = parse_edge_shorthand(&cleaned) {
                    bs.margin = (m.0.max(0.0), m.1.max(0.0), m.2.max(0.0), m.3.max(0.0));
                }
            }
            "margin-top" => {
                if let Some(v) = eval_css_length_px(&vl, vh, 16.0, vw, vh) {
                    bs.margin.0 = v.max(0.0);
                }
            }
            "margin-right" => {
                if vl.trim() == "auto" {
                    bs.margin_auto_x = true;
                } else if let Some(v) = eval_css_length_px(&vl, vw, 16.0, vw, vh) {
                    bs.margin.1 = v.max(0.0);
                }
            }
            "margin-bottom" => {
                if let Some(v) = eval_css_length_px(&vl, vh, 16.0, vw, vh) {
                    bs.margin.2 = v.max(0.0);
                }
            }
            "margin-left" => {
                if vl.trim() == "auto" {
                    bs.margin_auto_x = true;
                } else if let Some(v) = eval_css_length_px(&vl, vw, 16.0, vw, vh) {
                    bs.margin.3 = v.max(0.0);
                }
            }
            "font-size" => {
                if let Some(px) = eval_css_length_px(&vl, 16.0, 16.0, vw, vh) {
                    bs.font_scale = (px / 18.0).clamp(0.55, 2.5);
                }
            }
            _ => {}
        }
    }
    bs.color = apply_opacity_argb(bs.color, bs.opacity_alpha);
    bs.bg = bs.bg.map(|c| apply_opacity_argb(c, bs.opacity_alpha));
    bs.bg_gradient_end = bs.bg_gradient_end.map(|c| apply_opacity_argb(c, bs.opacity_alpha));
    bs.border = bs.border.map(|c| apply_opacity_argb(c, bs.opacity_alpha));
    bs.flex_row = is_flex && row_dir;
    bs.flex_col = is_flex && !row_dir;
    bs
}

struct PaintCtx<'a> {
    canvas: &'a mut Canvas,
    doc: &'a Document,
    sheet: &'a StyleSheet,
    viewport: Rect,
    scroll_y: i32,
    opts: &'a RenderOptions,
    text_cache: &'a mut TextMeasureCache,
    links: &'a mut Vec<LinkBox>,
    media_planes: &'a mut Vec<Rect>,
    max_bottom_y: i32,
}

#[allow(clippy::too_many_arguments)]
fn draw_wrapped_text(
    ctx: &mut PaintCtx<'_>,
    x: i32,
    dy: i32,
    avail_w: u32,
    text: &str,
    color: u32,
    scale: f32,
    family: FontFamily,
    align: u8,
    max_lines: Option<usize>,
    on_screen: bool,
    dry_run: bool,
) -> i32 {
    if text.is_empty() {
        return 0;
    }
    let m_w = ctx.text_cache.get_or_measure("M", |s| ctx.canvas.measure_text(s, scale, family));
    let char_w = (m_w * 0.72).max(5.0);
    let max_chars = ((avail_w as f32) / char_w).floor().max(8.0) as usize;
    let lines = wrap_text_lines(text, max_chars, max_lines);
    let line_h = (ctx.canvas.text_line_height(family, scale) * 1.18).ceil().max(18.0) as i32;
    if !dry_run && on_screen {
        for (idx, line) in lines.iter().enumerate() {
            let line_x = if align == 0 {
                x
            } else {
                let lw = ctx
                    .text_cache
                    .get_or_measure(line, |s| ctx.canvas.measure_text(s, scale, family))
                    .ceil() as i32;
                if align == 1 {
                    x + ((avail_w as i32 - lw).max(0) / 2)
                } else {
                    x + (avail_w as i32 - lw).max(0)
                }
            };
            ctx.canvas.draw_text(line_x, dy + idx as i32 * line_h, line, color, scale, family);
        }
    }
    (lines.len().max(1) as i32) * line_h
}

fn paint_subtree(ctx: &mut PaintCtx<'_>, id: NodeId, x: i32, y: i32, avail_w: u32) -> i32 {
    paint_subtree_impl(ctx, id, x, y, avail_w, false)
}

fn paint_subtree_impl(
    ctx: &mut PaintCtx<'_>,
    id: NodeId,
    x: i32,
    mut y: i32,
    avail_w: u32,
    dry_run: bool,
) -> i32 {
    let node = &ctx.doc.nodes[id];
    if node.is_text() {
        return y;
    }
    if matches!(node.tag.as_str(), "head" | "script" | "style" | "meta" | "link" | "title" | "template") {
        return y;
    }
    let st = compute_box_style(ctx.sheet, ctx.doc, id, ctx.viewport, ctx.opts);
    if st.hidden {
        return y;
    }

    let mar_t = st.margin.0.round() as i32;
    let mar_r = st.margin.1.round() as i32;
    let mar_b = st.margin.2.round() as i32;
    let mar_l = st.margin.3.round() as i32;

    let pad_l = st.pad.3.round() as i32;
    let pad_r = st.pad.1.round() as i32;
    let pad_t = st.pad.0.round() as i32;
    let pad_b = st.pad.2.round() as i32;

    let mut box_w = (avail_w as i32 - mar_l - mar_r).max(60) as u32;
    if let Some(w_px) = st.width_px {
        let desired = if st.border_box {
            w_px.round() as i32
        } else {
            w_px.round() as i32 + pad_l + pad_r
        };
        box_w = (desired.max(40) as u32).min(box_w).max(40);
    }
    if let Some(mw_px) = st.max_width_px {
        box_w = box_w.min(mw_px.round() as u32).max(40);
    }
    let box_x = if st.margin_auto_x && box_w < avail_w {
        x + ((avail_w as i32 - box_w as i32) / 2)
    } else {
        x + mar_l
    };

    y += mar_t;
    let vis_top = ctx.viewport.y - 96;
    let vis_bottom = ctx.viewport.y + ctx.viewport.height as i32 + 96;
    let dy = if st.is_fixed {
        ctx.viewport.y + st.fixed_top.unwrap_or(0.0).round() as i32
    } else if st.is_sticky {
        let sticky_min = ctx.viewport.y + st.fixed_top.unwrap_or(0.0).round() as i32;
        (y - ctx.scroll_y).max(sticky_min)
    } else {
        y - ctx.scroll_y
    };
    let on_screen = dy + 420 >= vis_top && dy <= vis_bottom;

    let inner_x = box_x + pad_l;
    let inner_w = (box_w as i32 - pad_l - pad_r).max(40) as u32;
    let box_start_y = y;

    match node.tag.as_str() {
        "h1" => {
            let text = transform_text(&ctx.doc.text_of(id), st.text_transform);
            let th = draw_wrapped_text(
                ctx,
                inner_x,
                dy + pad_t,
                inner_w,
                &text,
                st.color,
                st.font_scale * 1.6,
                FontFamily::Title,
                st.text_align,
                st.line_clamp,
                on_screen,
                dry_run,
            );
            y += th.max(42) + pad_t + pad_b;
        }
        "h2" | "h3" | "h4" | "h5" | "h6" => {
            let text = transform_text(&ctx.doc.text_of(id), st.text_transform);
            let scale = if node.tag == "h2" { 1.3 } else { 1.1 };
            let th = draw_wrapped_text(
                ctx,
                inner_x,
                dy + pad_t,
                inner_w,
                &text,
                st.color,
                st.font_scale * scale,
                FontFamily::Title,
                st.text_align,
                st.line_clamp,
                on_screen,
                dry_run,
            );
            y += th.max(32) + pad_t + pad_b;
        }
        "p" | "li" | "blockquote" => {
            let text = transform_text(&ctx.doc.text_of(id), st.text_transform);
            let x_off = if node.tag == "li" || node.tag == "blockquote" { inner_x + 16 } else { inner_x };
            let text_w = inner_w.saturating_sub(if node.tag == "li" || node.tag == "blockquote" { 16 } else { 0 }).max(40);
            let family = if st.font_bold { FontFamily::Title } else { FontFamily::Ui };
            let clamp = if st.nowrap { Some(1) } else { st.line_clamp };
            let th = draw_wrapped_text(
                ctx,
                x_off,
                dy + pad_t,
                text_w,
                &text,
                st.color,
                st.font_scale,
                family,
                st.text_align,
                clamp,
                on_screen,
                dry_run,
            );
            y += th.max(26) + pad_t + pad_b;
            if !dry_run {
                // Also register clickable hitboxes for inline `<a href>` elements inside paragraphs/lists
                for &cid in &node.children {
                    if ctx.doc.nodes[cid].tag == "a" {
                        if let Some(href) = ctx.doc.nodes[cid].attr("href") {
                            let link_txt = transform_text(&ctx.doc.text_of(cid), st.text_transform);
                            let lw = ctx.text_cache
                                .get_or_measure(&link_txt, |s| ctx.canvas.measure_text(s, st.font_scale, family))
                                .ceil()
                                .max(24.0) as u32;
                            ctx.links.push(LinkBox {
                                rect: Rect { x: x_off, y: dy + pad_t, width: lw.min(text_w), height: 22 },
                                href: href.to_string(),
                            });
                        }
                    }
                }
            }
        }
        "span" | "strong" | "em" | "b" | "i" | "small" | "code" | "label" => {
            let text = transform_text(&ctx.doc.text_of(id), st.text_transform);
            if node.children.iter().all(|&cid| ctx.doc.nodes[cid].is_text()) && !text.is_empty() {
                let family = if node.tag == "code" {
                    FontFamily::Mono
                } else if node.tag == "strong" || node.tag == "b" || st.font_bold {
                    FontFamily::Title
                } else {
                    FontFamily::Ui
                };
                let clamp = if st.nowrap || st.text_ellipsis { st.line_clamp.or(Some(1)) } else { st.line_clamp };
                let th = draw_wrapped_text(
                    ctx,
                    inner_x,
                    dy + pad_t,
                    inner_w,
                    &text,
                    st.color,
                    st.font_scale,
                    family,
                    st.text_align,
                    clamp,
                    on_screen,
                    dry_run,
                );
                if !dry_run && on_screen && st.underline {
                    let lw = ctx.text_cache
                        .get_or_measure(&text, |s| ctx.canvas.measure_text(s, st.font_scale, family))
                        .ceil()
                        .min(inner_w as f32) as i32;
                    ctx.canvas.line(inner_x, dy + pad_t + 17, inner_x + lw, dy + pad_t + 17, 1, st.color);
                }
                y += th.max(22) + pad_t + pad_b;
            } else {
                for &cid in &node.children {
                    y = paint_subtree_impl(ctx, cid, inner_x, y, inner_w, dry_run);
                }
            }
        }
        "hr" => {
            if !dry_run && on_screen {
                ctx.canvas.line(inner_x, dy + 6, inner_x + inner_w as i32, dy + 6, 1, ctx.opts.border);
            }
            y += 16;
        }
        "a" => {
            if let Some(href) = node.attr("href") {
                let trimmed = transform_text(&ctx.doc.text_of(id), st.text_transform);
                let family = if st.font_bold { FontFamily::Title } else { FontFamily::Ui };
                let lw = ctx.text_cache
                    .get_or_measure(&trimmed, |s| ctx.canvas.measure_text(s, st.font_scale, family))
                    .ceil()
                    .max(24.0) as u32;
                if !dry_run {
                    if on_screen && !trimmed.is_empty() {
                        ctx.canvas.draw_text(inner_x, dy + pad_t, &trimmed, ctx.opts.link, st.font_scale, family);
                        if st.underline {
                            let ul_w = lw.min(inner_w) as i32;
                            ctx.canvas.line(inner_x, dy + pad_t + 17, inner_x + ul_w, dy + pad_t + 17, 1, ctx.opts.link);
                        }
                    }
                    ctx.links.push(LinkBox {
                        rect: Rect { x: inner_x, y: dy, width: lw.min(inner_w), height: 22 },
                        href: href.to_string(),
                    });
                }
                y += 26 + pad_t + pad_b;
            }
        }
        "button" | "input" | "textarea" | "select" => {
            let label = if node.tag == "input" || node.tag == "textarea" {
                node.attr("placeholder").or_else(|| node.attr("value")).unwrap_or("Input")
            } else {
                ""
            };
            let raw_text = if label.is_empty() { ctx.doc.text_of(id) } else { label.to_string() };
            let text = transform_text(&raw_text, st.text_transform);
            let bw = inner_w.min(260);
            let bh = if node.tag == "textarea" { 64 } else { 32 };
            if !dry_run && on_screen {
                let box_r = Rect { x: inner_x, y: dy, width: bw, height: bh };
                ctx.canvas.fill_rounded_rect(box_r, st.radius, st.bg.unwrap_or(ctx.opts.panel));
                ctx.canvas.stroke_rect(box_r, 1, st.border.unwrap_or(ctx.opts.border));
                ctx.canvas.draw_text(inner_x + 10, dy + 8, &text, st.color, st.font_scale * 0.9, FontFamily::Ui);
            }
            y += bh as i32 + 8;
        }
        "pre" => {
            let text = ctx.doc.text_of(id);
            let lines = text.lines().count().max(1) as u32;
            let ph = lines * 20 + 16;
            if !dry_run && on_screen {
                let panel = Rect { x: inner_x, y: dy, width: inner_w, height: ph };
                ctx.canvas.fill_rounded_rect(panel, 8.0, st.bg.unwrap_or(ctx.opts.code_bg));
                ctx.canvas.stroke_rect(panel, 1, st.border.unwrap_or(ctx.opts.border));
                for (idx, line) in text.lines().enumerate() {
                    ctx.canvas.draw_text(inner_x + 12, dy + 8 + idx as i32 * 20, line, st.color, st.font_scale, FontFamily::Mono);
                }
            }
            y += ph as i32 + 12;
        }
        "img" => {
            let alt = node.attr("alt").unwrap_or("Image");
            let attr_w = node
                .attr("width")
                .and_then(|s| eval_css_length_px(s, inner_w as f32, 16.0, ctx.viewport.width as f32, ctx.viewport.height as f32))
                .map(|w| w.round() as u32);
            let attr_h = node
                .attr("height")
                .and_then(|s| eval_css_length_px(s, 360.0, 16.0, ctx.viewport.width as f32, ctx.viewport.height as f32))
                .map(|h| h.round() as u32);
            let img_w = st
                .width_px
                .map(|w| w.round() as u32)
                .or(attr_w)
                .unwrap_or_else(|| inner_w.min(480))
                .min(inner_w)
                .max(16);
            let img_h = attr_h
                .or_else(|| st.aspect_ratio.map(|r| ((img_w as f32) / r).round() as u32))
                .unwrap_or_else(|| ((img_w as f32 * 9.0 / 16.0).round() as u32).clamp(24, 360))
                .clamp(16, 480);
            let plane = Rect { x: inner_x, y: dy, width: img_w, height: img_h };
            if !dry_run && on_screen {
                ctx.canvas.fill_rounded_rect(plane, 8.0, st.bg.unwrap_or(ctx.opts.panel));
                ctx.canvas.stroke_rect(plane, 1, st.border.unwrap_or(ctx.opts.border));
                ctx.canvas.draw_text(inner_x + 12, dy + 12, alt, ctx.opts.muted, st.font_scale * 0.9, FontFamily::Small);
            }
            y += img_h as i32 + 12;
        }
        "svg" => {
            let svg_w = node
                .attr("width")
                .and_then(|s| eval_css_length_px(s, inner_w as f32, 16.0, ctx.viewport.width as f32, ctx.viewport.height as f32))
                .map(|w| w.round() as u32)
                .unwrap_or(24)
                .min(inner_w)
                .max(12);
            let svg_h = node
                .attr("height")
                .and_then(|s| eval_css_length_px(s, 360.0, 16.0, ctx.viewport.width as f32, ctx.viewport.height as f32))
                .map(|h| h.round() as u32)
                .unwrap_or(24)
                .clamp(12, 320);
            let icon_box = Rect { x: inner_x, y: dy, width: svg_w, height: svg_h };
            if !dry_run && on_screen {
                ctx.canvas.fill_rounded_rect(icon_box, 4.0, st.bg.unwrap_or(ctx.opts.panel));
                ctx.canvas.stroke_rect(icon_box, 1, st.border.unwrap_or(ctx.opts.border));
            }
            y += svg_h as i32 + 6;
        }
        "video" | "canvas" => {
            let vw = st
                .width_px
                .map(|w| w.round() as u32)
                .or_else(|| {
                    node.attr("width")
                        .and_then(|s| eval_css_length_px(s, inner_w as f32, 16.0, ctx.viewport.width as f32, ctx.viewport.height as f32))
                        .map(|w| w.round() as u32)
                })
                .unwrap_or_else(|| inner_w.min(720))
                .min(inner_w)
                .max(120);
            let vh = node
                .attr("height")
                .and_then(|s| eval_css_length_px(s, 405.0, 16.0, ctx.viewport.width as f32, ctx.viewport.height as f32))
                .map(|h| h.round() as u32)
                .or_else(|| st.aspect_ratio.map(|r| ((vw as f32) / r).round() as u32))
                .unwrap_or_else(|| ((vw as f32 * 9.0 / 16.0).round() as u32).clamp(160, 420))
                .clamp(64, 540);
            let plane = Rect { x: inner_x, y: dy, width: vw, height: vh };
            if !dry_run {
                if on_screen {
                    ctx.canvas.fill_rounded_rect(plane, 10.0, ctx.opts.panel);
                    ctx.canvas.stroke_rect(plane, 1, ctx.opts.border);
                }
                ctx.media_planes.push(plane);
            }
            y += vh as i32 + 14;
        }
        "audio" => {
            let bar_w = inner_w.min(480).max(180);
            let bar_h = 44u32;
            let bar = Rect { x: inner_x, y: dy, width: bar_w, height: bar_h };
            if !dry_run {
                if on_screen {
                    ctx.canvas.fill_rounded_rect(bar, 8.0, st.bg.unwrap_or(ctx.opts.panel));
                    ctx.canvas.stroke_rect(bar, 1, st.border.unwrap_or(ctx.opts.border));
                    ctx.canvas.draw_text(inner_x + 12, dy + 13, "Audio Track", st.color, st.font_scale * 0.9, FontFamily::Ui);
                }
                ctx.media_planes.push(bar);
            }
            y += bar_h as i32 + 10;
        }
        _ => {
            let mut kids: Vec<NodeId> = Vec::new();
            if let Some(sr) = node.shadow_root {
                kids.extend(ctx.doc.nodes[sr].children.iter().copied());
            }
            kids.extend(node.children.iter().copied());

            let elem_kids: Vec<NodeId> = kids
                .iter()
                .copied()
                .filter(|&cid| {
                    let cn = &ctx.doc.nodes[cid];
                    !cn.is_text() && !matches!(cn.tag.as_str(), "script" | "style" | "template")
                })
                .collect();

            // Measure exact container box height before painting background/border so boxes hug children accurately.
            let measured_h = if !dry_run && (st.bg.is_some() || st.border.is_some()) {
                let end_y = paint_subtree_impl(ctx, id, x, box_start_y - mar_t, avail_w, true);
                let content_h = (end_y - box_start_y).max(24) as u32;
                let ratio_h = st
                    .aspect_ratio
                    .map(|r| ((box_w as f32) / r).round().clamp(16.0, 2400.0) as u32)
                    .unwrap_or(0);
                let min_h = st.min_height_px.map(|h| h.round() as u32).unwrap_or(0).max(ratio_h);
                Some(content_h.max(min_h))
            } else {
                None
            };

            if !dry_run {
                if let Some(box_h) = measured_h {
                    if on_screen {
                        let box_r = Rect { x: box_x, y: dy, width: box_w, height: box_h };
                        if let Some(bgc) = st.bg {
                            if let Some(endc) = st.bg_gradient_end {
                                ctx.canvas.fill_rounded_gradient(box_r, st.radius, bgc, endc);
                            } else {
                                ctx.canvas.fill_rounded_rect(box_r, st.radius, bgc);
                            }
                        }
                        if let Some(bdc) = st.border {
                            ctx.canvas.stroke_rounded_rect(box_r, st.radius, 1, bdc);
                        }
                    }
                    if st.overflow_hidden {
                        ctx.canvas.push_clip(Rect { x: box_x, y: dy, width: box_w, height: box_h });
                    }
                }
            }

            y += pad_t;
            let all_inline_block = elem_kids.len() >= 2
                && elem_kids
                    .iter()
                    .all(|&cid| compute_box_style(ctx.sheet, ctx.doc, cid, ctx.viewport, ctx.opts).inline_block);

            if !st.grid_tracks.is_empty() && elem_kids.len() >= 2 {
                let cols = st.grid_tracks.len().max(1);
                let col_rects = compute_grid_layout(
                    Rect { x: inner_x, y, width: inner_w, height: 120 },
                    &st.grid_tracks,
                    40,
                    st.gap,
                    cols,
                );
                let mut cur_y = y;
                let gap_px = st.gap.round() as i32;
                for row_kids in elem_kids.chunks(cols) {
                    let mut row_max_y = cur_y;
                    for (col_idx, &kid) in row_kids.iter().enumerate() {
                        let col_r = &col_rects[col_idx];
                        let end_y = paint_subtree_impl(ctx, kid, col_r.x, cur_y, col_r.width.max(40), dry_run);
                        row_max_y = row_max_y.max(end_y);
                    }
                    cur_y = row_max_y + gap_px;
                }
                y = cur_y.saturating_sub(gap_px);
            } else if st.flex_row && elem_kids.len() >= 2 {
                let child_styles: Vec<BoxStyle> = elem_kids
                    .iter()
                    .map(|&cid| compute_box_style(ctx.sheet, ctx.doc, cid, ctx.viewport, ctx.opts))
                    .collect();
                if st.flex_wrap {
                    let gap_px = st.gap.round() as i32;
                    let mut cur_x = inner_x;
                    let mut cur_y = y;
                    let mut row_max_y = y;
                    let fallback_w = (inner_w / (elem_kids.len() as u32).clamp(2, 4)).max(120);
                    for (idx, &cid) in elem_kids.iter().enumerate() {
                        let item_w = child_styles[idx]
                            .flex_basis
                            .or(child_styles[idx].width_px)
                            .map(|w| (w.round() as u32).clamp(48, inner_w))
                            .unwrap_or(fallback_w);
                        if cur_x + item_w as i32 > inner_x + inner_w as i32 && cur_x > inner_x {
                            cur_x = inner_x;
                            cur_y = row_max_y + gap_px;
                            row_max_y = cur_y;
                        }
                        let end_y = paint_subtree_impl(ctx, cid, cur_x, cur_y, item_w, dry_run);
                        row_max_y = row_max_y.max(end_y);
                        cur_x += item_w as i32 + gap_px;
                    }
                    y = row_max_y;
                } else {
                    let specs: Vec<FlexChildSpec> = child_styles
                        .iter()
                        .map(|cst| {
                            let basis = cst.flex_basis.or(cst.width_px).unwrap_or(0.0);
                            FlexChildSpec {
                                basis,
                                grow: if basis > 0.0 && cst.flex_grow == 1.0 { 0.0 } else { cst.flex_grow },
                                cross_size: 40.0,
                            }
                        })
                        .collect();
                    let boxes = compute_flex_layout(
                        Rect { x: inner_x, y, width: inner_w, height: 40 },
                        FlexDirection::Row,
                        st.justify,
                        st.gap,
                        &specs,
                    );
                    let mut child_heights = vec![0i32; elem_kids.len()];
                    let mut max_h = 0i32;
                    for (i, (&kid, rect)) in elem_kids.iter().zip(boxes.iter()).enumerate() {
                        let end_y = paint_subtree_impl(ctx, kid, rect.x, rect.y, rect.width.max(40), true);
                        let h = (end_y - rect.y).max(0);
                        child_heights[i] = h;
                        max_h = max_h.max(h);
                    }
                    let mut row_max_y = y;
                    for (i, (&kid, rect)) in elem_kids.iter().zip(boxes.iter()).enumerate() {
                        let offset_y = match st.align_items {
                            AlignItems::Center => ((max_h - child_heights[i]).max(0)) / 2,
                            AlignItems::End => (max_h - child_heights[i]).max(0),
                            AlignItems::Start | AlignItems::Stretch => 0,
                        };
                        let end_y = paint_subtree_impl(ctx, kid, rect.x, rect.y + offset_y, rect.width.max(40), dry_run);
                        row_max_y = row_max_y.max(end_y);
                    }
                    y = row_max_y.max(y + max_h);
                }
            } else if all_inline_block {
                let cell_w = (inner_w / (elem_kids.len() as u32).min(4)).max(120);
                let mut cur_x = inner_x;
                let mut cur_y = y;
                let mut row_max_y = y;
                for &cid in &elem_kids {
                    if cur_x + cell_w as i32 > inner_x + inner_w as i32 && cur_x > inner_x {
                        cur_x = inner_x;
                        cur_y = row_max_y + 8;
                        row_max_y = cur_y;
                    }
                    let end_y = paint_subtree_impl(ctx, cid, cur_x, cur_y, cell_w, dry_run);
                    row_max_y = row_max_y.max(end_y);
                    cur_x += cell_w as i32 + st.gap.round() as i32;
                }
                y = row_max_y;
            } else {
                let col_gap = if st.flex_col { st.gap.round() as i32 } else { 0 };
                let mut painted_child = false;
                for &cid in &kids {
                    let cn = &ctx.doc.nodes[cid];
                    if cn.is_text() {
                        let txt = transform_text(cn.text.as_deref().unwrap_or(""), st.text_transform);
                        if !txt.is_empty() {
                            if painted_child && col_gap > 0 {
                                y += col_gap;
                            }
                            let c_dy = y - ctx.scroll_y;
                            let th = draw_wrapped_text(
                                ctx,
                                inner_x,
                                c_dy,
                                inner_w,
                                &txt,
                                st.color,
                                st.font_scale,
                                FontFamily::Ui,
                                st.text_align,
                                st.line_clamp,
                                on_screen,
                                dry_run,
                            );
                            y += th.max(22);
                            painted_child = true;
                        }
                    } else {
                        if painted_child && col_gap > 0 {
                            y += col_gap;
                        }
                        let next_y = paint_subtree_impl(ctx, cid, inner_x, y, inner_w, dry_run);
                        if next_y > y {
                            painted_child = true;
                        }
                        y = next_y;
                    }
                }
            }
            if st.bg.is_some() && y == box_start_y + pad_t {
                y += 32;
            }
            if let Some(min_h) = st.min_height_px {
                let target_end = box_start_y + pad_t + min_h.round() as i32;
                if y < target_end {
                    y = target_end;
                }
            }
            y += pad_b;
            if !dry_run && measured_h.is_some() && st.overflow_hidden {
                ctx.canvas.pop_clip();
            }
        }
    }

    y += mar_b;
    if !dry_run {
        ctx.max_bottom_y = ctx.max_bottom_y.max(y);
    }
    y
}

/// Render an HTML document merged with external `<link rel="stylesheet">` CSS and cosmetic
/// ad-hiding rules, walking light DOM + `ShadowRoot`s with Flexbox/Grid containers and culling.
pub fn render_document_with_styles(
    canvas: &mut Canvas,
    doc: &Document,
    external_css: &[&str],
    viewport: Rect,
    scroll_y: i32,
    opts: &RenderOptions,
) -> PageLayout {
    let mut style_strings: Vec<String> = external_css.iter().map(|s| (*s).to_string()).collect();
    for sid in doc.find_all("style") {
        style_strings.push(doc.text_of(sid));
    }
    let refs: Vec<&str> = style_strings.iter().map(|s| s.as_str()).collect();
    let bg_r = (opts.background >> 16) & 0xFF;
    let bg_g = (opts.background >> 8) & 0xFF;
    let bg_b = opts.background & 0xFF;
    let prefers_dark = (bg_r + bg_g + bg_b) < 384;
    let sheet = StyleSheet::parse_multiple_for_viewport(&refs, viewport.width, prefers_dark);
    canvas.fill(viewport, opts.background);
    canvas.push_clip(viewport);

    let x = viewport.x + opts.padding;
    let w = (viewport.width as i32 - opts.padding * 2).max(80) as u32;
    let mut y = viewport.y + opts.padding;
    let mut text_cache = TextMeasureCache::new(1024);
    let mut links = Vec::new();
    let mut media_planes = Vec::new();

    let mut ctx = PaintCtx {
        canvas,
        doc,
        sheet: &sheet,
        viewport,
        scroll_y,
        opts,
        text_cache: &mut text_cache,
        links: &mut links,
        media_planes: &mut media_planes,
        max_bottom_y: y,
    };

    let roots = doc.roots.clone();
    for root in roots {
        y = paint_subtree(&mut ctx, root, x, y, w);
    }

    let final_h = (ctx.max_bottom_y.max(y) - viewport.y + opts.padding)
        .max(viewport.height as i32) as u32;
    ctx.canvas.pop_clip();
    PageLayout {
        title: doc.title(),
        links,
        media_planes,
        height: final_h,
        background: opts.background,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flex_solver_distributes_free_space_with_gap() {
        let boxes = compute_flex_layout(
            Rect { x: 0, y: 0, width: 1000, height: 60 },
            FlexDirection::Row,
            JustifyContent::Start,
            20.0,
            &[
                FlexChildSpec { basis: 180.0, grow: 0.0, cross_size: 60.0 },
                FlexChildSpec { basis: 0.0, grow: 1.0, cross_size: 60.0 },
            ],
        );
        assert_eq!(boxes[0].width, 180);
        assert_eq!(boxes[1].x, 200);
        assert_eq!(boxes[1].width, 800);
    }

    #[test]
    fn grid_solver_mixes_px_and_fr_columns() {
        let cells = compute_grid_layout(
            Rect { x: 0, y: 0, width: 1020, height: 400 },
            &[GridTrack::Fr(2.0), GridTrack::Px(300.0)],
            120,
            20.0,
            4,
        );
        assert_eq!(cells[0].width, 700);
        assert_eq!(cells[1].x, 720);
        assert_eq!(cells[1].width, 300);
        assert_eq!(cells[2].y, 140);
    }

    #[test]
    fn shadow_root_attaches_to_custom_element() {
        let mut doc = parse_html("<body><ytd-app></ytd-app></body>");
        let host = doc.find_all("ytd-app")[0];
        let sr = doc.attach_shadow(host).unwrap();
        let inner = doc.append_element(sr, "h1", Some("Shadow Watch"));
        assert_eq!(doc.text_of(inner), "Shadow Watch");
        assert_eq!(doc.nodes[host].shadow_root, Some(sr));
    }

    #[test]
    fn specificity_and_direct_child_combinator_win() {
        let doc = parse_html("<body><div id=\"root\"><p>Direct</p><section><p>Deep</p></section></div></body>");
        let sheet = StyleSheet::parse("p { color: #111111; } #root > p { color: #2563eb; }");
        let ps = doc.find_all("p");
        assert_eq!(sheet.decls_for(&doc, ps[0]).last().unwrap().1, "#2563eb");
        assert_eq!(sheet.decls_for(&doc, ps[1]).last().unwrap().1, "#111111");
    }

    #[test]
    fn fixed_scroll_moves_links_upward() {
        let doc = parse_html("<body><h1>Forge</h1><a href=\"/next\">Next</a></body>");
        let mut c0 = Canvas::new(400, 300);
        let mut c1 = Canvas::new(400, 300);
        let vp = Rect { x: 0, y: 0, width: 400, height: 300 };
        let l0 = render_document(&mut c0, &doc, vp, 0, &RenderOptions::light());
        let l1 = render_document(&mut c1, &doc, vp, 40, &RenderOptions::light());
        assert_eq!(l1.links[0].rect.y, l0.links[0].rect.y - 40);
    }

    #[test]
    fn media_query_stacking_and_translate_work() {
        assert!(eval_media_query("(min-width: 1024px) and (prefers-color-scheme: dark)", 1280, true));
        assert!(!eval_media_query("(min-width: 1024px) and (prefers-color-scheme: dark)", 800, true));
        assert_eq!(parse_translate("translate(16px, -8px)"), Some((16.0, -8.0)));
        let mut layers = [
            StackedLayer { node_id: 1, position: Position::Fixed, z_index: 10, tree_order: 0 },
            StackedLayer { node_id: 2, position: Position::Static, z_index: 0, tree_order: 1 },
        ];
        sort_by_stacking(&mut layers);
        assert_eq!(layers[0].node_id, 2);
        assert_eq!(layers[1].node_id, 1);
    }

    #[test]
    fn heavy_site_culling_dirty_flags_and_cache_work() {
        let mut dirty = DirtyFlags::default();
        dirty.mark(DirtyFlags::STYLE);
        assert!(dirty.has(DirtyFlags::LAYOUT) && dirty.has(DirtyFlags::PAINT));
        dirty.clear();
        assert!(!dirty.has(DirtyFlags::PAINT));

        let items = vec![
            DisplayItem { node_id: 0, rect: Rect { x: 0, y: 10, width: 200, height: 100 }, z_index: 0 },
            DisplayItem { node_id: 1, rect: Rect { x: 0, y: 5000, width: 200, height: 100 }, z_index: 0 },
        ];
        let visible = cull_to_viewport(&items, Rect { x: 0, y: 0, width: 1280, height: 720 }, 120);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].node_id, 0);

        let mut cache = TextMeasureCache::new(2);
        assert_eq!(cache.get_or_measure("a", |s| s.len() as f32 * 8.0), 8.0);
        assert_eq!(cache.get_or_measure("bb", |s| s.len() as f32 * 8.0), 16.0);
        assert_eq!(cache.get_or_measure("ccc", |s| s.len() as f32 * 8.0), 24.0);
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn favicon_extract_and_cover_rect_work() {
        let doc = parse_html("<head><link rel=\"apple-touch-icon\" href=\"/a.png\"><link rel=\"icon\" href=\"/f.svg\"></head>");
        assert_eq!(extract_favicon_href(&doc).as_deref(), Some("/f.svg"));
        let (x, y, w, h) = compute_cover_rect(1920.0, 1080.0, Rect { x: 0, y: 0, width: 1000, height: 1000 });
        assert!(w >= 1000 && h >= 1000);
        assert_eq!(y, 0);
        assert!(x < 0);
    }

    #[test]
    fn sticky_transition_aspect_and_focus_manager_work() {
        assert_eq!(compute_sticky_y(120, 200, 48, 900, 56), 48);
        assert_eq!(compute_sticky_y(120, 0, 48, 900, 56), 120);
        assert!((eval_ease_out_cubic(0.0, 100.0, 1.0) - 100.0).abs() < 0.001);
        assert!(eval_ease_out_cubic(0.0, 100.0, 0.5) > 80.0);

        let player = compute_aspect_rect(0, 0, 1280, 16.0, 9.0);
        assert_eq!(player.height, 720);

        let mut fm = FocusManager::default();
        fm.register("search", 0);
        fm.register("skip-nav", 1);
        fm.register("hidden", -1);
        assert_eq!(fm.focus_next(), Some("skip-nav"));
        assert_eq!(fm.focus_next(), Some("search"));
        assert_eq!(fm.focus_prev(), Some("skip-nav"));
    }

    #[test]
    fn youtube_feed_grid_watch_flexy_and_scrollbar_work() {
        let (cols, card_w) = compute_auto_fit_grid(1328, 320, 16);
        assert_eq!(cols, 4);
        assert_eq!(card_w, 320);

        let vp = Rect { x: 0, y: 0, width: 1280, height: 720 };
        let def = compute_watch_layout(vp, WatchMode::Default, 360, 24);
        assert!(!def.stacked && def.sidebar.is_some());
        assert_eq!(def.player.width, 896);
        assert_eq!(def.player.height, 504);

        let fs = compute_watch_layout(vp, WatchMode::Fullscreen, 360, 24);
        assert_eq!(fs.player, vp);
        assert!(fs.sidebar.is_none());

        let (off, h) = compute_scrollbar_thumb(2000.0, 500.0, 750.0, 24.0);
        assert_eq!(h, 125.0);
        assert_eq!(off, 187.5);
    }

    #[test]
    fn v07_entities_url_resolve_srcset_calc_and_wrap_work() {
        assert_eq!(decode_html_entities("Rust &amp; Web&#39;s &#x76;7"), "Rust & Web's v7");
        assert_eq!(
            resolve_url("https://www.youtube.com/watch?v=1", "/results?search_query=osmium"),
            "https://www.youtube.com/results?search_query=osmium"
        );
        assert_eq!(
            resolve_url("https://www.youtube.com/a/b/page.html", "../c.js"),
            "https://www.youtube.com/a/c.js"
        );
        assert_eq!(
            resolve_url("https://www.youtube.com/watch?v=1", "//i.ytimg.com/vi/abc/hq.jpg"),
            "https://i.ytimg.com/vi/abc/hq.jpg"
        );
        assert_eq!(
            pick_srcset_candidate("a.jpg 320w, b.jpg 640w, c.jpg 1280w", 300.0, 2.0).as_deref(),
            Some("b.jpg")
        );
        assert_eq!(eval_css_calc_px("calc(100% - 360px)", 1280.0), Some(920.0));
        assert_eq!(eval_css_calc_px("calc(50% + 16px)", 1000.0), Some(516.0));
        let wrapped = wrap_text_lines("Building a fast custom browser engine in pure Rust", 18, Some(2));
        assert_eq!(wrapped.len(), 2);
        assert!(wrapped[1].ends_with('…'));
    }

    #[test]
    fn v08_query_selector_shorthand_box_model_and_escape_work() {
        let doc = parse_html(
            "<body><ytd-watch-flexy><div id=\"player\"><video></video></div></ytd-watch-flexy><video></video></body>",
        );
        let hits = query_selector_all(&doc, "ytd-watch-flexy #player > video");
        assert_eq!(hits.len(), 1);
        assert_eq!(doc.find_all("video").len(), 2);

        assert_eq!(parse_edge_shorthand("8px 16px"), Some((8.0, 16.0, 8.0, 16.0)));
        assert_eq!(parse_edge_shorthand("4px 8px 12px"), Some((4.0, 8.0, 12.0, 8.0)));

        let bm = BoxModel {
            width: 300.0,
            height: 200.0,
            padding: (10.0, 12.0, 10.0, 12.0),
            border: (1.0, 1.0, 1.0, 1.0),
            border_box: true,
        };
        assert_eq!(bm.outer_size(), (300.0, 200.0));
        assert_eq!(bm.content_size(), (274.0, 178.0));
        assert_eq!(escape_html_text("<b>\"hi\" & 'bye'</b>"), "&lt;b&gt;&quot;hi&quot; &amp; &#39;bye&#39;&lt;/b&gt;");

        let page = parse_html(
            "<html><head><link rel=\"stylesheet\" href=\"/app.css\"><script src=\"/base.js\"></script></head><body><script>var yt = 1;</script></body></html>",
        );
        assert_eq!(extract_stylesheets(&page), vec!["/app.css"]);
        assert_eq!(
            extract_scripts(&page),
            vec![
                ScriptTag::External("/base.js".into()),
                ScriptTag::Inline("var yt = 1;".into()),
            ]
        );
    }

    #[test]
    fn external_css_display_none_attr_selectors_and_hit_testing_work() {
        let doc = parse_html(
            "<body><div data-role=\"ad\">AdSlot</div><a href=\"https://example.org/docs\">Docs</a><button>Watch</button></body>",
        );
        let mut canvas = Canvas::new(800, 600);
        let layout = render_document_with_styles(
            &mut canvas,
            &doc,
            &["[data-role=\"ad\"] { display: none !important; }"],
            Rect { x: 0, y: 0, width: 800, height: 600 },
            0,
            &RenderOptions::dark(),
        );
        assert_eq!(layout.links.len(), 1);
        let lb = &layout.links[0];
        assert_eq!(hit_test_link(&layout, lb.rect.x + 2, lb.rect.y + 2), Some("https://example.org/docs"));
        assert_eq!(eval_css_length_px("2rem", 1000.0, 16.0, 1280.0, 720.0), Some(32.0));
        assert_eq!(eval_css_length_px("50vw", 1000.0, 16.0, 1280.0, 720.0), Some(640.0));
    }

    #[test]
    fn nested_media_shadow_root_and_flex_row_layout_work() {
        let css = r#"
            /* header comment */
            @media (min-width: 900px) { .ignored-nested { color: #123; } }
            .row { display: flex; flex-direction: row; gap: 16px; background-color: rgb(32, 36, 48); }
        "#;
        let mut doc = parse_html(
            "<body><div class=\"row\"><a href=\"https://a.test\">Left</a><a href=\"https://b.test\">Right</a></div><ytd-app></ytd-app></body>",
        );
        // Attach a ShadowRoot with an interactive link to `<ytd-app>`
        let ytd_id = doc.find_all("ytd-app")[0];
        let shadow_root_id = doc.nodes.len();
        doc.nodes.push(Node { tag: "#shadow-root".into(), parent: Some(ytd_id), ..Default::default() });
        let shadow_link_id = doc.nodes.len();
        doc.nodes.push(Node {
            tag: "a".into(),
            attrs: vec![("href".into(), "https://youtube.com/watch?v=shadow".into())],
            parent: Some(shadow_root_id),
            ..Default::default()
        });
        let text_id = doc.nodes.len();
        doc.nodes.push(Node { tag: String::new(), text: Some("Shadow Watch".into()), parent: Some(shadow_link_id), ..Default::default() });
        doc.nodes[shadow_link_id].children.push(text_id);
        doc.nodes[shadow_root_id].children.push(shadow_link_id);
        doc.nodes[ytd_id].shadow_root = Some(shadow_root_id);

        let mut canvas = Canvas::new(900, 600);
        let layout = render_document_with_styles(
            &mut canvas,
            &doc,
            &[css],
            Rect { x: 0, y: 0, width: 900, height: 600 },
            0,
            &RenderOptions::dark(),
        );
        assert_eq!(layout.links.len(), 3);
        assert!(layout.links[1].rect.x > layout.links[0].rect.x, "flex row places second child to the right");
        assert_eq!(layout.links[2].href, "https://youtube.com/watch?v=shadow");
        assert_eq!(parse_color("#fff"), Some(0xFFFF_FFFF));
    }

    #[test]
    fn v17_css_var_fallback_opacity_text_transform_and_grid_render() {
        let css = r#"
            @import url("https://example.org/base.css");
            :root { --accent: #2563eb; }
            .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
            .hidden-by-opacity { opacity: 0; }
            .upper { text-transform: uppercase; color: var(--missing, #16a34a); }
        "#;
        let doc = parse_html(
            "<body><div class=\"hidden-by-opacity\"><a href=\"/secret\">Hidden</a></div><div class=\"grid\"><a class=\"upper\" href=\"/a\">One</a><a href=\"/b\">Two</a></div></body>",
        );
        let sheet = StyleSheet::parse(css);
        assert_eq!(sheet.resolve_var("var(--accent, #000)"), "#2563eb");
        assert_eq!(sheet.resolve_var("var(--missing, #16a34a)"), "#16a34a");
        let mut canvas = Canvas::new(800, 500);
        let layout = render_document_with_styles(
            &mut canvas,
            &doc,
            &[css],
            Rect { x: 0, y: 0, width: 800, height: 500 },
            0,
            &RenderOptions::dark(),
        );
        assert_eq!(layout.links.len(), 2);
        assert!(layout.links[1].rect.x > layout.links[0].rect.x);
    }

    #[test]
    fn v18_entities_implicit_close_media_important_compound_var_and_calc() {
        let doc = parse_html(
            "<html><head><title>A &amp; B</title></head><body><p>One<p>Two<ul><li>First<li>Second</ul><a href=\"/go?a=1&amp;b=2\">Go &quot;Now&quot;</a></body></html>",
        );
        assert_eq!(doc.title(), "A & B");
        let ps = doc.find_all("p");
        assert_eq!(ps.len(), 2);
        assert_eq!(doc.nodes[ps[1]].parent, doc.nodes[ps[0]].parent, "<p> auto-closes previous <p>");
        let lis = doc.find_all("li");
        assert_eq!(lis.len(), 2);
        assert_eq!(doc.nodes[lis[1]].parent, doc.nodes[lis[0]].parent, "<li> auto-closes previous <li>");
        let link = &doc.nodes[doc.find_all("a")[0]];
        assert_eq!(link.attr("href"), Some("/go?a=1&b=2"));

        let css = r#"
            @layer base { :root { --fg: #10b981; --gap: 12px; } }
            @media (min-width: 800px) and (prefers-color-scheme: dark) {
                .box { color: var(--fg) !important; border: 1px solid var(--missing, #2563eb); }
            }
            @media (max-width: 400px) {
                .box { color: #ef4444; }
            }
            #override.box { color: #000000; }
        "#;
        let sheet = StyleSheet::parse_for_viewport(css, 1024, true);
        assert_eq!(sheet.resolve_var("1px solid var(--fg, #000)"), "1px solid #10b981");
        assert_eq!(sheet.resolve_var("var(--missing, var(--fg, #fff))"), "#10b981");

        let box_doc = parse_html("<div id=\"override\" class=\"box\" style=\"color:#111\">Hi</div>");
        let div_id = box_doc.find_all("div")[0];
        let decls = sheet.decls_for(&box_doc, div_id);
        let final_color = decls.iter().rev().find(|(k, _)| k == "color").map(|(_, v)| v.as_str());
        assert_eq!(final_color, Some("#10b981"), "!important beats higher specificity and inline style");

        assert_eq!(eval_css_calc_px("calc(100% / 4 - 10px)", 400.0), Some(90.0));
        assert_eq!(eval_css_calc_px("calc((100% - 20px) / 2)", 220.0), Some(100.0));
        assert_eq!(eval_css_calc_px("calc(10px / 0)", 100.0), None);
    }

    #[test]
    fn v19_sibling_combinators_match_adjacent_and_general_elements() {
        let doc = parse_html("<section><h2>Title</h2> text <p class=\"a\">One</p><p class=\"b\">Two</p></section>");
        let css = "section > h2 + p { color: #22c55e; } h2 ~ p.b { color: #38bdf8; }";
        let sheet = StyleSheet::parse(css);
        let ps = doc.find_all("p");
        assert_eq!(ps.len(), 2);
        let c_a = sheet.decls_for(&doc, ps[0]).into_iter().rev().find(|(k, _)| k == "color").map(|(_, v)| v);
        let c_b = sheet.decls_for(&doc, ps[1]).into_iter().rev().find(|(k, _)| k == "color").map(|(_, v)| v);
        assert_eq!(c_a.as_deref(), Some("#22c55e"), "adjacent sibling skips text node");
        assert_eq!(c_b.as_deref(), Some("#38bdf8"), "general sibling matches later element");
    }

    #[test]
    fn v20_grid_repeat_div_text_margin_justify_and_wrapping_work() {
        let css = r#"
            .grid3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; }
            .card { background: hsl(220, 20%, 16%); padding: 12px; margin: 8px; max-width: 600px; }
            .nav { display: flex; justify-content: space-between; }
        "#;
        let doc = parse_html(
            "<body>\
               <div class=\"nav\"><a href=\"/home\" style=\"width:120px\">Home</a><a href=\"/about\" style=\"width:120px\">About</a></div>\
               <div class=\"grid3\"><a href=\"/1\">One</a><a href=\"/2\">Two</a><a href=\"/3\">Three</a></div>\
               <div class=\"card\">Direct div text wraps across narrow cards when needed.</div>\
             </body>",
        );
        let mut canvas = Canvas::new(900, 600);
        let layout = render_document_with_styles(
            &mut canvas,
            &doc,
            &[css],
            Rect { x: 0, y: 0, width: 900, height: 600 },
            0,
            &RenderOptions::dark(),
        );
        assert_eq!(layout.links.len(), 5);
        assert!(layout.links[1].rect.x > layout.links[0].rect.x + 200, "justify space-between spreads links");
        assert!(layout.links[4].rect.x > layout.links[3].rect.x, "repeat(3, 1fr) places 3 columns horizontally");
        assert!(parse_color("hsl(210, 50%, 50%)").is_some());
        assert_eq!(parse_grid_tracks("repeat(3, 1fr)", 900.0).len(), 3);
    }

    #[test]
    fn v21_multirow_grid_gradient_sticky_and_bold_work() {
        assert_eq!(
            parse_color("linear-gradient(135deg, #0ea5e9, #6366f1)"),
            Some(0xFF0E_A5E9)
        );
        let css = r#"
            .bar { position: sticky; top: 0px; background: linear-gradient(90deg, #1e293b, #0f172a); font-weight: bold; }
            .grid2 { display: grid; grid-template-columns: repeat(2, 1fr); gap: 16px; }
            .tile { padding: 12px; min-height: 90px; background: #111827; }
        "#;
        let doc = parse_html(
            "<body>\
               <div class=\"bar\">Sticky Bar</div>\
               <div class=\"grid2\">\
                 <div class=\"tile\"><a href=\"/1\">Item 1</a></div>\
                 <div class=\"tile\"><a href=\"/2\">Item 2</a></div>\
                 <div class=\"tile\"><a href=\"/3\">Item 3</a></div>\
                 <div class=\"tile\"><a href=\"/4\">Item 4</a></div>\
               </div>\
             </body>",
        );
        let mut canvas = Canvas::new(800, 600);
        let layout = render_document_with_styles(
            &mut canvas,
            &doc,
            &[css],
            Rect { x: 0, y: 0, width: 800, height: 600 },
            0,
            &RenderOptions::dark(),
        );
        assert_eq!(layout.links.len(), 4);
        // Row 2 links must start strictly below Row 1's 90px min-height + 16px gap without overlapping.
        assert!(
            layout.links[2].rect.y >= layout.links[0].rect.y + 100,
            "second grid row must clear first row height ({} vs {})",
            layout.links[2].rect.y,
            layout.links[0].rect.y
        );
    }

    #[test]
    fn v24_indexed_stylesheet_preserves_cascade_with_duplicate_classes() {
        let doc = parse_html(
            "<body><div id=\"hero\" class=\"card card active\"><span>Osmium</span></div></body>",
        );
        let sheet = StyleSheet::parse(
            "div { color: #111111; } \
             .card { color: #222222; background: #000000; } \
             .active { color: #333333; } \
             #hero.card { color: #444444; } \
             .unrelated { color: #ff0000; }",
        );
        let hero = doc.find_all("div")[0];
        let decls = sheet.decls_for(&doc, hero);
        let colors: Vec<&str> = decls.iter().filter(|(k, _)| k == "color").map(|(_, v)| v.as_str()).collect();
        assert_eq!(colors, vec!["#111111", "#222222", "#333333", "#444444"]);
        assert!(sheet.index.by_class.contains_key("unrelated"));
    }

    #[test]
    fn v25_attribute_substrings_structural_pseudos_and_color4_work() {
        let doc = parse_html(
            "<ul><li data-kind=\"nav-link\"><a href=\"https://osmium.dev/docs\">Docs</a></li><li data-kind=\"badge\"></li></ul>",
        );
        let sheet = StyleSheet::parse(
            "li:first-child { color: rgb(16 185 129 / 80%); } \
             li:last-child { color: hsla(210, 90%, 55%, 0.5); } \
             a[href^=\"https://\"][href*=\"osmium\"] { color: #38bdf8cc; } \
             li[data-kind|=\"nav\"] { background: #0f172a; }",
        );
        let lis = doc.find_all("li");
        let a_id = doc.find_all("a")[0];
        let c0 = sheet.decls_for(&doc, lis[0]).into_iter().rev().find(|(k, _)| k == "color").unwrap().1;
        let c1 = sheet.decls_for(&doc, lis[1]).into_iter().rev().find(|(k, _)| k == "color").unwrap().1;
        let ca = sheet.decls_for(&doc, a_id).into_iter().rev().find(|(k, _)| k == "color").unwrap().1;
        assert!(parse_color(&c0).is_some());
        assert!(parse_color(&c1).is_some());
        assert!(parse_color(&ca).is_some());
    }

    #[test]
    fn v26_flex_align_items_opacity_and_rounded_stroke_work() {
        let doc = parse_html(
            "<body><div class=\"bar\" style=\"display:flex;align-items:center;gap:12px;border:1px solid #334155;border-radius:10px;opacity:0.5\">\
             <div style=\"min-height:80px\"><a href=\"/tall\">Tall</a></div>\
             <div><a href=\"/short\">Short</a></div>\
             </div></body>",
        );
        let mut canvas = Canvas::new(800, 300);
        let layout = render_document(
            &mut canvas,
            &doc,
            Rect { x: 0, y: 0, width: 800, height: 300 },
            0,
            &RenderOptions::dark(),
        );
        assert_eq!(layout.links.len(), 2);
        // Short flex item must be vertically centered relative to Tall sibling.
        assert!(layout.links[1].rect.y > layout.links[0].rect.y);
    }

    #[test]
    fn v27_grid_autofit_minmax_and_linear_gradient_work() {
        assert_eq!(parse_grid_tracks("repeat(auto-fit, minmax(220px, 1fr))", 960.0).len(), 4);
        let doc = parse_html(
            "<body><div style=\"display:grid;grid-template-columns:repeat(auto-fill, minmax(250px, 1fr));gap:16px;background:linear-gradient(135deg, #1d4ed8, #7c3aed);padding:12px\">\
             <div><a href=\"/a\">One</a></div>\
             <div><a href=\"/b\">Two</a></div>\
             <div><a href=\"/c\">Three</a></div>\
             </div></body>",
        );
        let mut canvas = Canvas::new(800, 300);
        let layout = render_document(
            &mut canvas,
            &doc,
            Rect { x: 0, y: 0, width: 800, height: 300 },
            0,
            &RenderOptions::dark(),
        );
        assert_eq!(layout.links.len(), 3);
        // All 3 grid columns fit across 800px (min 250px) and align on the first row.
        assert_eq!(layout.links[0].rect.y, layout.links[1].rect.y);
        assert_eq!(layout.links[1].rect.y, layout.links[2].rect.y);
        assert!(layout.links[2].rect.x > layout.links[1].rect.x);
    }

    #[test]
    fn v28_calc_viewport_units_and_pseudo_empty_work() {
        assert_eq!(
            eval_css_length_px("calc(50vw - 2rem)", 1000.0, 16.0, 1280.0, 720.0),
            Some(608.0)
        );
        let doc = parse_html("<div>   </div><div><span>x</span></div>");
        let sheet = StyleSheet::parse("div:empty { color: #10b981; }");
        let divs = doc.find_all("div");
        assert_eq!(sheet.decls_for(&doc, divs[0]).len(), 1);
        assert_eq!(sheet.decls_for(&doc, divs[1]).len(), 0);
    }

    #[test]
    fn v29_css_min_max_clamp_and_nested_calc_work() {
        assert_eq!(eval_css_length_px("min(100%, 600px, 50vw)", 800.0, 16.0, 1000.0, 700.0), Some(500.0));
        assert_eq!(eval_css_length_px("max(12rem, 150px)", 800.0, 16.0, 1000.0, 700.0), Some(192.0));
        assert_eq!(eval_css_length_px("clamp(200px, 50vw, 480px)", 800.0, 16.0, 1200.0, 700.0), Some(480.0));
        assert_eq!(eval_css_length_px("clamp(200px, calc(10vw + 2rem), 480px)", 800.0, 16.0, 2000.0, 700.0), Some(232.0));
        assert_eq!(eval_css_length_px("clamp(200px, 10px, 480px)", 800.0, 16.0, 1200.0, 700.0), Some(200.0));
    }

    #[test]
    fn v30_css_color_mix_rgb_percent_and_hsl_angles_work() {
        assert_eq!(parse_color("rgb(100% 0% 50%)"), Some(0xFFFF_0080));
        assert_eq!(parse_color("hsl(0.5turn 100% 50%)"), Some(0xFF00_FFFF));
        assert_eq!(parse_color("hsl(200grad 100% 50%)"), Some(0xFF00_FFFF));
        assert_eq!(parse_color("color-mix(in srgb, #ff0000 50%, #0000ff 50%)"), Some(0xFF80_0080));
        assert_eq!(parse_color("color-mix(in srgb, #ffffff 25%, #000000)"), Some(0xFF40_4040));
    }

    #[test]
    fn v31_css_oklab_oklch_hwb_and_media_range_queries_work() {
        assert_eq!(parse_color("hwb(0 0% 0%)"), Some(0xFFFF_0000));
        assert_eq!(parse_color("hwb(0 100% 0% / 50%)"), Some(0x80FF_FFFF));
        let white_lab = parse_color("oklab(100% 0 0)").unwrap();
        assert_eq!(white_lab, 0xFFFF_FFFF);
        let red_lch = parse_color("oklch(0.62796 0.25768 29.23389)").unwrap();
        assert!(((red_lch >> 16) & 0xFF) > 240 && ((red_lch >> 8) & 0xFF) < 20);
        assert!(eval_media_query("(width >= 768px) and (width <= 1440px)", 1280, true));
        assert!(!eval_media_query("(width >= 768px) and (width <= 1440px)", 640, true));
        assert!(eval_media_query_with_prefs("(prefers-reduced-motion: reduce)", 1280, 720, true, true));
        assert!(!eval_media_query_with_prefs("(prefers-reduced-motion: reduce)", 1280, 720, true, false));
    }

    #[test]
    fn v32_light_dark_oklab_color_mix_has_of_type_and_aspect_ratio_work() {
        assert_eq!(parse_color_for_scheme("light-dark(#f8fafc, #0f172a)", false), Some(0xFFF8_FAFC));
        assert_eq!(parse_color_for_scheme("light-dark(#f8fafc, #0f172a)", true), Some(0xFF0F_172A));
        let lab_mix = parse_color("color-mix(in oklab, #ffffff 50%, #000000 50%)").unwrap();
        assert_ne!(lab_mix, 0xFF80_8080); // Perceptual L*=0.5 maps brighter in sRGB than linear 0x80
        let doc = parse_html(
            "<body><div class=\"card\"><b>Lead</b><p>A</p><p>B</p></div><div class=\"card\"><span>Other</span></div></body>",
        );
        let sheet = StyleSheet::parse_for_viewport(
            "@media (width >= 1000px) { div.card:has(> b) { color: #38bdf8; } p:nth-of-type(2) { color: #22c55e; } }",
            1280,
            true,
        );
        let divs = doc.find_all("div");
        let ps = doc.find_all("p");
        assert_eq!(sheet.decls_for(&doc, divs[0]).len(), 1);
        assert_eq!(sheet.decls_for(&doc, divs[1]).len(), 0);
        assert_eq!(sheet.decls_for(&doc, ps[0]).len(), 0);
        assert_eq!(sheet.decls_for(&doc, ps[1]).len(), 1);

        let ratio_doc = parse_html(
            "<body><div style=\"width:320px;aspect-ratio:16 / 9;background:#1e293b\">RatioBox</div></body>",
        );
        let bs = compute_box_style(
            &StyleSheet::parse(""),
            &ratio_doc,
            ratio_doc.find_all("div")[0],
            Rect { x: 0, y: 0, width: 800, height: 600 },
            &RenderOptions::dark(),
        );
        assert!((bs.aspect_ratio.unwrap() - (16.0 / 9.0)).abs() < 0.01);
    }

    #[test]
    fn v33_supports_queries_box_sizing_ellipsis_and_aspect_ratio_work() {
        assert!(eval_supports_query("(display: grid) and (selector(:has(*)))"));
        assert!(eval_supports_query("not (display: fake-grid)"));
        assert!(!eval_supports_query("(unknown-prop: 123px)"));

        let sheet = StyleSheet::parse_for_viewport(
            "@supports (color: oklch(0.6 0.2 250)) { .badge { color: #38bdf8; box-sizing: border-box; } }",
            1280,
            true,
        );
        let doc = parse_html("<body><div class=\"badge\" style=\"width:200px;padding:20px\">Badge</div></body>");
        let badge = doc.find_all("div")[0];
        let bs = compute_box_style(&sheet, &doc, badge, Rect { x: 0, y: 0, width: 800, height: 600 }, &RenderOptions::dark());
        assert!(bs.border_box);
        assert_eq!(bs.color, 0xFF38_BDF8);

        let wrapped = wrap_text_lines("Supercalifragilistic", 10, Some(1));
        assert_eq!(wrapped.len(), 1);
        assert!(wrapped[0].ends_with('…'));

        let media_doc = parse_html("<body><video style=\"width:400px;aspect-ratio:4 / 3\"></video></body>");
        let mut canvas = Canvas::new(800, 500);
        let layout = render_document(&mut canvas, &media_doc, Rect { x: 0, y: 0, width: 800, height: 500 }, 0, &RenderOptions::dark());
        assert_eq!(layout.media_planes.len(), 1);
        assert_eq!(layout.media_planes[0].width, 400);
        assert_eq!(layout.media_planes[0].height, 300);
    }

    #[test]
    fn v34_midoa_compact_index_container_queries_and_culling_work() {
        assert!(eval_container_query("(min-width: 400px)", 640, 480));
        assert!(!eval_container_query("(min-width: 800px)", 640, 480));
        assert!(eval_container_query("(width >= 500px) and (max-height: 500px)", 640, 480));
        assert!(!eval_container_query("(height > 600px)", 640, 480));

        let mut sheet = StyleSheet::parse_for_viewport(
            "@container (min-width: 600px) { .card { color: #38bdf8; } } @container (min-width: 1600px) { .card { color: #ef4444; } }",
            800,
            true,
        );
        sheet.shrink_to_fit();
        assert!(sheet.memory_bytes() > 0);
        let doc = parse_html("<body><div class=\"card\">Midoa</div></body>");
        assert_eq!(sheet.decls_for(&doc, doc.find_all("div")[0]).len(), 1);

        let vp = Rect { x: 0, y: 100, width: 800, height: 600 };
        assert!(is_node_visible_in_rect(Rect { x: 10, y: 740, width: 100, height: 50 }, vp, 64));
        assert!(!is_node_visible_in_rect(Rect { x: 10, y: 900, width: 100, height: 50 }, vp, 64));
    }

    #[test]
    fn v35_midoa_style_signature_and_css_clamp_work() {
        let s1 = compute_style_signature("div", "hero", "card active", 1280);
        let s2 = compute_style_signature("div", "hero", "card active", 1280);
        let s3 = compute_style_signature("div", "hero", "card active", 640);
        assert_eq!(s1, s2);
        assert_ne!(s1, s3);

        assert!((eval_css_clamp(12.0, 8.0, 24.0) - 12.0).abs() < 0.001);
        assert!((eval_css_clamp(12.0, 18.0, 24.0) - 18.0).abs() < 0.001);
        assert!((eval_css_clamp(12.0, 32.0, 24.0) - 24.0).abs() < 0.001);
    }
}

/// Fast 64-bit FNV-1a signature for memoizing Midoa computed styles across reflows.
#[inline]
pub fn compute_style_signature(tag: &str, id: &str, classes: &str, viewport_w: u32) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let feed = |state: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *state ^= b as u64;
            *state = state.wrapping_mul(0x0100_0000_01b3);
        }
        *state ^= 0xff;
        *state = state.wrapping_mul(0x0100_0000_01b3);
    };
    feed(&mut h, tag.as_bytes());
    feed(&mut h, id.as_bytes());
    feed(&mut h, classes.as_bytes());
    feed(&mut h, &viewport_w.to_le_bytes());
    h
}

/// Evaluate CSS `clamp(min, preferred, max)` per spec (`max(min, min(preferred, max))`).
#[inline]
pub fn eval_css_clamp(min_val: f32, preferred: f32, max_val: f32) -> f32 {
    preferred.min(max_val).max(min_val)
}

/// Fast 64-bit FNV-1a dirty-tile compositor hash for skipping unchanged viewport tiles (Midoa v2.2).
#[inline]
pub fn compute_layer_tile_hash(
    tile_x: u32,
    tile_y: u32,
    scroll_y: i32,
    viewport_w: u32,
    style_sig: u64,
) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let feed = |state: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *state ^= b as u64;
            *state = state.wrapping_mul(0x0100_0000_01b3);
        }
    };
    feed(&mut h, &tile_x.to_le_bytes());
    feed(&mut h, &tile_y.to_le_bytes());
    feed(&mut h, &scroll_y.to_le_bytes());
    feed(&mut h, &viewport_w.to_le_bytes());
    feed(&mut h, &style_sig.to_le_bytes());
    h
}

/// Linearly blend two RGB triples in sRGB space (`t` clamped to 0..=1) for CSS `color-mix()`.
#[inline]
pub fn mix_colors_rgb(a: [u8; 3], b: [u8; 3], t: f32) -> [u8; 3] {
    let w = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| -> u8 {
        ((x as f32) * (1.0 - w) + (y as f32) * w).round().clamp(0.0, 255.0) as u8
    };
    [mix(a[0], b[0]), mix(a[1], b[1]), mix(a[2], b[2])]
}

#[cfg(test)]
mod v36_midoa_tests {
    use super::*;

    #[test]
    fn v36_midoa_tile_hash_and_color_mix_work() {
        let sig = compute_style_signature("section", "main", "grid", 1280);
        let h1 = compute_layer_tile_hash(0, 1, 120, 1280, sig);
        let h2 = compute_layer_tile_hash(0, 1, 120, 1280, sig);
        let h3 = compute_layer_tile_hash(0, 1, 140, 1280, sig);
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);

        assert_eq!(mix_colors_rgb([0, 0, 0], [200, 100, 50], 0.5), [100, 50, 25]);
        assert_eq!(mix_colors_rgb([10, 20, 30], [200, 210, 220], -1.0), [10, 20, 30]);
        assert_eq!(mix_colors_rgb([10, 20, 30], [200, 210, 220], 2.0), [200, 210, 220]);
    }
}

/// Fast integer AABB viewport intersection with overscan margin (Midoa v2.3).
#[inline]
pub const fn rect_intersects_viewport(
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    vp_y: i32,
    vp_h: u32,
    overscan: i32,
) -> bool {
    let _ = x;
    if w == 0 || h == 0 || vp_h == 0 {
        return false;
    }
    let y1 = y.saturating_add(h as i32);
    let min_y = vp_y.saturating_sub(overscan);
    let max_y = vp_y.saturating_add(vp_h as i32).saturating_add(overscan);
    y1 >= min_y && y <= max_y
}

/// Compute responsive card column count with zero heap allocations (Midoa v2.3).
#[inline]
pub fn compute_flex_grid_columns(container_w: u32, min_item_w: u32, gap: u32) -> u32 {
    if container_w == 0 || min_item_w == 0 {
        return 1;
    }
    let step = min_item_w.saturating_add(gap).max(1);
    ((container_w.saturating_add(gap)) / step).max(1)
}

#[cfg(test)]
mod v37_midoa_tests {
    use super::*;

    #[test]
    fn v37_viewport_cull_and_flex_grid_work() {
        assert!(rect_intersects_viewport(0, 620, 100, 40, 0, 600, 32));
        assert!(!rect_intersects_viewport(0, 700, 100, 40, 0, 600, 32));
        assert_eq!(compute_flex_grid_columns(1000, 220, 20), 4);
        assert_eq!(compute_flex_grid_columns(180, 240, 16), 1);
    }
}

/// Clamp a `position: sticky` box within its parent container bounds (Midoa v2.4).
#[inline]
pub fn compute_sticky_y_offset(
    natural_y: i32,
    scroll_y: i32,
    sticky_top: i32,
    container_bottom_y: i32,
    box_h: i32,
) -> i32 {
    let min_y = natural_y;
    let max_y = container_bottom_y.saturating_sub(box_h).max(min_y);
    scroll_y.saturating_add(sticky_top).clamp(min_y, max_y)
}

#[cfg(test)]
mod v38_midoa_tests {
    use super::*;

    #[test]
    fn v38_sticky_clamp_and_aspect_ratio_work() {
        assert_eq!(compute_sticky_y_offset(100, 0, 16, 600, 50), 100);
        assert_eq!(compute_sticky_y_offset(100, 200, 16, 600, 50), 216);
        assert_eq!(compute_sticky_y_offset(100, 700, 16, 600, 50), 550);
        assert_eq!(resolve_aspect_ratio_height(1280, 16, 9), 720);
        assert_eq!(resolve_aspect_ratio_height(640, 4, 3), 480);
    }
}

/// Deterministic z-index + DOM tree-order sort key for paint layering (Midoa v2.5).
#[inline]
pub const fn compute_stacking_key(z_index: i32, dom_order: u32) -> i64 {
    ((z_index as i64) << 32) | (dom_order as i64)
}

/// Compute max visible character count fitting within `max_width_px` when rendering monospace/UI ellipsis (Midoa v2.5).
#[inline]
pub fn resolve_text_ellipsis_chars(total_chars: usize, max_width_px: u32, avg_char_px: u32) -> usize {
    if total_chars == 0 || max_width_px == 0 || avg_char_px == 0 {
        return 0;
    }
    let cap = (max_width_px / avg_char_px) as usize;
    if total_chars <= cap {
        total_chars
    } else {
        cap.saturating_sub(1)
    }
}

#[cfg(test)]
mod v39_midoa_tests {
    use super::*;

    #[test]
    fn v39_stacking_key_and_ellipsis_budget_work() {
        assert!(compute_stacking_key(10, 1) > compute_stacking_key(2, 999));
        assert!(compute_stacking_key(0, 5) > compute_stacking_key(0, 4));
        assert_eq!(resolve_text_ellipsis_chars(8, 120, 8), 8);
        assert_eq!(resolve_text_ellipsis_chars(24, 80, 8), 9);
        assert_eq!(resolve_text_ellipsis_chars(10, 0, 8), 0);
    }
}

/// Solve CSS auto-fit grid columns `(cols, track_width_px)` cleanly inside `available_px` (Midoa v2.6).
#[inline]
pub fn compute_grid_track_sizes(
    available_px: u32,
    gap_px: u32,
    min_track_px: u32,
    item_count: usize,
) -> (usize, u32) {
    if available_px == 0 || min_track_px == 0 || item_count == 0 {
        return (1, available_px);
    }
    let max_cols = ((available_px + gap_px) / (min_track_px + gap_px)).max(1) as usize;
    let cols = max_cols.min(item_count).max(1);
    let total_gap = gap_px.saturating_mul((cols as u32).saturating_sub(1));
    let track_w = available_px.saturating_sub(total_gap) / (cols as u32);
    (cols, track_w.max(1))
}

/// Clamp vertical scroll offset strictly inside `[0, max(0, content_height - viewport_height)]` (Midoa v2.6).
#[inline]
pub fn clamp_scroll_offset(scroll_y: i32, content_height: u32, viewport_height: u32) -> i32 {
    let max_scroll = content_height.saturating_sub(viewport_height) as i32;
    scroll_y.clamp(0, max_scroll)
}

#[cfg(test)]
mod v40_midoa_tests {
    use super::*;

    #[test]
    fn v40_grid_track_solver_and_scroll_clamp_work() {
        assert_eq!(compute_grid_track_sizes(940, 20, 220, 8), (4, 220));
        assert_eq!(compute_grid_track_sizes(940, 20, 220, 2), (2, 460));
        assert_eq!(clamp_scroll_offset(-40, 2000, 720), 0);
        assert_eq!(clamp_scroll_offset(9999, 2000, 720), 1280);
        assert_eq!(clamp_scroll_offset(300, 500, 720), 0);
    }
}

/// Distribute flex-row positive free space across `(basis_px, flex_grow)` items with exact remainder allocation (Midoa v2.7).
pub fn solve_flex_row_widths(container_px: u32, gap_px: u32, items: &[(u32, u32)]) -> Vec<u32> {
    if items.is_empty() {
        return Vec::new();
    }
    let gaps = gap_px.saturating_mul((items.len() as u32).saturating_sub(1));
    let usable = container_px.saturating_sub(gaps);
    let basis_sum: u32 = items.iter().map(|(b, _)| *b).sum();
    let grow_sum: u32 = items.iter().map(|(_, g)| *g).sum();
    if usable <= basis_sum || grow_sum == 0 {
        return items.iter().map(|(b, _)| *b).collect();
    }
    let free = usable - basis_sum;
    let mut widths: Vec<u32> = Vec::with_capacity(items.len());
    let mut distributed = 0u32;
    for &(basis, grow) in items {
        let extra = ((free as u64 * grow as u64) / (grow_sum as u64)) as u32;
        distributed += extra;
        widths.push(basis.saturating_add(extra));
    }
    let mut rem = free.saturating_sub(distributed);
    for (idx, &(_, grow)) in items.iter().enumerate() {
        if rem == 0 {
            break;
        }
        if grow > 0 {
            widths[idx] += 1;
            rem -= 1;
        }
    }
    widths
}

#[cfg(test)]
mod v41_midoa_tests {
    use super::*;

    #[test]
    fn v41_flex_row_distributes_exact_free_space() {
        // container 320 - gap 20 = 300; bases sum = 100; free = 200; grow weights 1:3 => +50, +150
        let out = solve_flex_row_widths(320, 20, &[(40, 1), (60, 3)]);
        assert_eq!(out, vec![90, 210]);
        assert_eq!(out.iter().sum::<u32>() + 20, 320);

        // Remainder conservation check: 3 equal flex items in 100px
        let tri = solve_flex_row_widths(100, 0, &[(0, 1), (0, 1), (0, 1)]);
        assert_eq!(tri, vec![34, 33, 33]);
    }
}

/// Resolve horizontal block X offset inside `container_width` for CSS `margin-left: auto` / `margin-right: auto` (Midoa v2.8).
#[inline]
pub fn resolve_box_margin_auto_x(
    container_width: u32,
    child_width: u32,
    margin_left_auto: bool,
    margin_right_auto: bool,
) -> i32 {
    if child_width >= container_width {
        return 0;
    }
    let free = (container_width - child_width) as i32;
    match (margin_left_auto, margin_right_auto) {
        (true, true) => free / 2,
        (true, false) => free,
        (false, _) => 0,
    }
}

#[cfg(test)]
mod v42_midoa_tests {
    use super::*;

    #[test]
    fn v42_margin_auto_x_centers_and_right_aligns() {
        assert_eq!(resolve_box_margin_auto_x(1000, 400, true, true), 300);
        assert_eq!(resolve_box_margin_auto_x(1000, 400, true, false), 600);
        assert_eq!(resolve_box_margin_auto_x(1000, 400, false, true), 0);
        assert_eq!(resolve_box_margin_auto_x(300, 400, true, true), 0);
    }
}

/// Fixed-point integer ARGB interpolation for smooth adaptive light/dark theme transitions (Midoa v2.9).
#[inline]
pub fn lerp_argb_color(a: u32, b: u32, t_255: u8) -> u32 {
    let t = t_255 as u32;
    let inv = 255 - t;
    let ch = |shift: u32| -> u32 {
        let ca = (a >> shift) & 0xFF;
        let cb = (b >> shift) & 0xFF;
        ((ca * inv + cb * t + 127) / 255) << shift
    };
    ch(24) | ch(16) | ch(8) | ch(0)
}

#[cfg(test)]
mod v43_midoa_tests {
    use super::*;

    #[test]
    fn v43_lerp_argb_color_interpolates_endpoints_and_midpoint() {
        assert_eq!(lerp_argb_color(0xFF00_0000, 0xFFFF_FFFF, 0), 0xFF00_0000);
        assert_eq!(lerp_argb_color(0xFF00_0000, 0xFFFF_FFFF, 255), 0xFFFF_FFFF);
        assert_eq!(lerp_argb_color(0xFF00_0000, 0xFFFF_FFFF, 128), 0xFF80_8080);
    }
}

/// Compute WCAG 2.1 relative luminance (`0.0` .. `1.0`) for an opaque sRGB ARGB color (Midoa v3.0).
pub fn compute_srgb_relative_luminance(argb: u32) -> f32 {
    let lin = |byte: u32| -> f32 {
        let c = (byte as f32) / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    let r = lin((argb >> 16) & 0xFF);
    let g = lin((argb >> 8) & 0xFF);
    let b = lin(argb & 0xFF);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

/// Compute WCAG 2.1 contrast ratio (`1.0` .. `21.0`) between foreground and background ARGB colors (Midoa v3.0).
pub fn wcag_contrast_ratio(fg_argb: u32, bg_argb: u32) -> f32 {
    let la = compute_srgb_relative_luminance(fg_argb);
    let lb = compute_srgb_relative_luminance(bg_argb);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

#[cfg(test)]
mod v44_midoa_tests {
    use super::*;

    #[test]
    fn v44_wcag_contrast_ratio_matches_black_white_extremes() {
        assert!((wcag_contrast_ratio(0xFF00_0000, 0xFFFF_FFFF) - 21.0).abs() < 0.01);
        assert!((wcag_contrast_ratio(0xFF14_171D, 0xFF14_171D) - 1.0).abs() < 0.01);
        assert!(wcag_contrast_ratio(0xFFF1_F5F9, 0xFF0E_1014) >= 14.0);
    }
}

/// Evaluate CSS `clamp(min, preferred, max)` as `max(min, min(preferred, max))` with NaN safety (Midoa v3.1).
/// Per CSS Values & Units Level 4, `min` wins when `min > max`.
#[inline]
pub fn resolve_clamp_f32(min_val: f32, preferred: f32, max_val: f32) -> f32 {
    if !min_val.is_finite() || !preferred.is_finite() || !max_val.is_finite() {
        return preferred;
    }
    preferred.min(max_val).max(min_val)
}

#[cfg(test)]
mod v45_midoa_tests {
    use super::*;

    #[test]
    fn v45_css_clamp_respects_min_precedence() {
        assert_eq!(resolve_clamp_f32(12.0, 18.0, 24.0), 18.0);
        assert_eq!(resolve_clamp_f32(12.0, 8.0, 24.0), 12.0);
        assert_eq!(resolve_clamp_f32(12.0, 40.0, 24.0), 24.0);
        // CSS rule: min beats max when min > max
        assert_eq!(resolve_clamp_f32(30.0, 20.0, 10.0), 30.0);
    }
}

/// Compute total inter-item CSS Flexbox/Grid gap space with saturating arithmetic (Midoa v3.2).
#[inline]
pub fn resolve_gap_total(item_count: usize, gap_px: u32) -> u32 {
    if item_count <= 1 {
        return 0;
    }
    ((item_count - 1) as u32).saturating_mul(gap_px)
}

#[cfg(test)]
mod v46_midoa_tests {
    use super::*;

    #[test]
    fn v46_resolve_gap_total_handles_empty_single_and_overflow() {
        assert_eq!(resolve_gap_total(0, 16), 0);
        assert_eq!(resolve_gap_total(1, 16), 0);
        assert_eq!(resolve_gap_total(4, 12), 36);
        assert_eq!(resolve_gap_total(usize::MAX, 4), u32::MAX);
    }
}

/// Resolve height in CSS pixels from width and an integer `aspect-ratio: ratio_w / ratio_h` with zero floats (Midoa v3.3).
#[inline]
pub fn resolve_aspect_ratio_height(width_px: u32, ratio_w: u32, ratio_h: u32) -> u32 {
    if width_px == 0 || ratio_w == 0 || ratio_h == 0 {
        return 0;
    }
    let scaled = (width_px as u64).saturating_mul(ratio_h as u64);
    let rounded = scaled.saturating_add((ratio_w as u64) / 2) / (ratio_w as u64);
    rounded.min(u32::MAX as u64) as u32
}

#[cfg(test)]
mod v47_midoa_tests {
    use super::*;

    #[test]
    fn v47_aspect_ratio_height_handles_16_9_and_zero() {
        assert_eq!(resolve_aspect_ratio_height(1280, 16, 9), 720);
        assert_eq!(resolve_aspect_ratio_height(1000, 4, 3), 750);
        assert_eq!(resolve_aspect_ratio_height(1280, 0, 9), 0);
    }
}

/// Validate a CSS hexadecimal color literal (`#rgb`, `#rgba`, `#rrggbb`, or `#rrggbbaa`, Midoa v3.4).
pub fn is_valid_hex_color(value: &str) -> bool {
    let Some(hex) = value.trim().strip_prefix('#') else {
        return false;
    };
    matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod v48_midoa_tests {
    use super::*;

    #[test]
    fn v48_hex_color_validator_accepts_standard_lengths() {
        assert!(is_valid_hex_color("#fff"));
        assert!(is_valid_hex_color("#059669"));
        assert!(is_valid_hex_color("#111318cc"));
        assert!(!is_valid_hex_color("111318"));
        assert!(!is_valid_hex_color("#12345"));
        assert!(!is_valid_hex_color("#gggggg"));
    }
}

/// Clamp a CSS `border-radius` in pixels to at most half of the element's shortest side (Midoa v3.5).
#[inline]
pub fn resolve_border_radius_clamped(radius_px: u32, width_px: u32, height_px: u32) -> u32 {
    let max_r = width_px.min(height_px) / 2;
    radius_px.min(max_r)
}

#[cfg(test)]
mod v49_midoa_tests {
    use super::*;

    #[test]
    fn v49_border_radius_clamps_to_half_shortest_side() {
        assert_eq!(resolve_border_radius_clamped(12, 200, 40), 12);
        assert_eq!(resolve_border_radius_clamped(999, 200, 40), 20);
        assert_eq!(resolve_border_radius_clamped(8, 0, 40), 0);
    }
}





