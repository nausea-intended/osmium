//! Shark — Privacy shield, ThreatGuard (phishing, malware, homograph, download scanner),
//! customizable cookie jar (SameSite send enforcement), CSP, Permissions-Policy,
//! cosmetic stylesheet emitter, Referrer-Policy, and zero-on-drop incognito.

pub mod security;
pub use security::{
    detect_magic_type, fnv1a_64, DownloadScanReport, DownloadVerdict, ThreatGuard, ThreatLevel,
    ThreatReport, EICAR_SIGNATURE,
};

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SameSite {
    Strict,
    Lax,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlobalCookieMode {
    AllowAll,
    BlockThirdParty,
    SessionOnly,
    StrictAllowlist,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginPolicy {
    Allow,
    SessionOnly,
    BlockAll,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SameSite,
    pub expires_unix: Option<u64>,
    pub persistent: bool,
}

impl Cookie {
    pub fn parse_set_cookie(header: &str, origin_domain: &str) -> Option<Self> {
        let mut parts = header.split(';');
        let pair = parts.next()?.trim();
        let (name, value) = pair.split_once('=')?;
        let mut cookie = Cookie {
            name: name.trim().to_string(),
            value: value.trim().to_string(),
            domain: origin_domain.to_ascii_lowercase(),
            path: "/".to_string(),
            secure: false,
            http_only: false,
            same_site: SameSite::Lax,
            expires_unix: None,
            persistent: false,
        };
        for attr in parts {
            let trimmed = attr.trim();
            if trimmed.eq_ignore_ascii_case("secure") {
                cookie.secure = true;
            } else if trimmed.eq_ignore_ascii_case("httponly") {
                cookie.http_only = true;
            } else if let Some((k, v)) = trimmed.split_once('=') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "domain" => {
                        let candidate = v.trim().trim_start_matches('.').to_ascii_lowercase();
                        let origin_lc = origin_domain.to_ascii_lowercase();
                        if !candidate.is_empty()
                            && (origin_lc == candidate || origin_lc.ends_with(&format!(".{}", candidate)))
                        {
                            cookie.domain = candidate;
                        }
                    }
                    "path" => {
                        let p = v.trim();
                        if p.starts_with('/') {
                            cookie.path = p.to_string();
                        }
                    }
                    "max-age" => {
                        if let Ok(sec) = v.trim().parse::<i64>() {
                            if sec <= 0 {
                                cookie.expires_unix = Some(0);
                                cookie.persistent = false;
                            } else {
                                cookie.expires_unix = Some(sec as u64);
                                cookie.persistent = true;
                            }
                        }
                    }
                    "samesite" => {
                        cookie.same_site = match v.trim().to_ascii_lowercase().as_str() {
                            "strict" => SameSite::Strict,
                            "none" => SameSite::None,
                            _ => SameSite::Lax,
                        };
                    }
                    _ => {}
                }
            }
        }
        if cookie.name.is_empty() { None } else { Some(cookie) }
    }

    pub fn matches_domain(&self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        let d = self.domain.to_ascii_lowercase();
        h == d || h.ends_with(&format!(".{}", d))
    }
}

pub struct CookieJar {
    pub incognito: bool,
    pub mode: GlobalCookieMode,
    pub origin_policies: BTreeMap<String, OriginPolicy>,
    cookies: Vec<Cookie>,
}

impl CookieJar {
    pub fn new(incognito: bool, mode: GlobalCookieMode) -> Self {
        Self { incognito, mode, origin_policies: BTreeMap::new(), cookies: Vec::new() }
    }

    pub fn set_origin_policy(&mut self, origin: &str, policy: OriginPolicy) {
        self.origin_policies.insert(origin.to_ascii_lowercase(), policy);
    }

    pub fn store(&mut self, mut cookie: Cookie, is_third_party: bool) -> bool {
        let domain_key = cookie.domain.to_ascii_lowercase();
        if let Some(&policy) = self.origin_policies.get(&domain_key) {
            match policy {
                OriginPolicy::BlockAll => return false,
                OriginPolicy::SessionOnly => cookie.persistent = false,
                OriginPolicy::Allow => {}
            }
        } else {
            match self.mode {
                GlobalCookieMode::BlockThirdParty if is_third_party => return false,
                GlobalCookieMode::StrictAllowlist => return false,
                GlobalCookieMode::SessionOnly => cookie.persistent = false,
                _ => {}
            }
        }
        if self.incognito {
            cookie.persistent = false;
        }
        if cookie.expires_unix == Some(0) {
            self.cookies.retain(|c| {
                !(c.domain == cookie.domain && c.name == cookie.name && c.path == cookie.path)
            });
            return true;
        }
        if let Some(existing) = self.cookies.iter_mut().find(|c| c.domain == cookie.domain && c.name == cookie.name && c.path == cookie.path) {
            *existing = cookie;
        } else {
            self.cookies.push(cookie);
        }
        true
    }

    pub fn header_for(&self, host: &str, is_https: bool) -> Option<String> {
        self.header_for_request(host, "/", is_https, true, true)
    }

    /// Build a `Cookie` request header enforcing domain, `Secure`, `SameSite`, and RFC 6265 path rules.
    pub fn header_for_request(
        &self,
        host: &str,
        request_path: &str,
        is_https: bool,
        is_same_site: bool,
        is_top_level_safe_nav: bool,
    ) -> Option<String> {
        let items: Vec<String> = self
            .cookies
            .iter()
            .filter(|c| {
                should_send_cookie(c, host, is_https, is_same_site, is_top_level_safe_nav)
                    && cookie_path_matches(&c.path, request_path)
            })
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        if items.is_empty() { None } else { Some(items.join("; ")) }
    }

    pub fn all(&self) -> &[Cookie] {
        &self.cookies
    }

    pub fn clear_domain(&mut self, domain: &str) {
        let d = domain.to_ascii_lowercase();
        self.cookies.retain(|c| !c.matches_domain(&d));
    }

    pub fn wipe(&mut self) {
        for c in &mut self.cookies {
            c.value.clear();
        }
        self.cookies.clear();
    }

    /// Remove cookies whose explicit expiry timestamp is at or before `now_unix`.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        let before = self.cookies.len();
        self.cookies.retain(|c| match c.expires_unix {
            Some(exp) => exp > now_unix,
            None => true,
        });
        before.saturating_sub(self.cookies.len())
    }
}

impl Drop for CookieJar {
    fn drop(&mut self) {
        if self.incognito {
            self.wipe();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterRule {
    pub pattern: String,
    pub is_exception: bool,
    pub enabled: bool,
    pub hits: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CosmeticRule {
    pub host: Option<String>,
    pub selector: String,
}

pub struct AdBlocker {
    pub enabled: bool,
    pub allowlisted_sites: Vec<String>,
    pub rules: Vec<FilterRule>,
    pub cosmetic_rules: Vec<CosmeticRule>,
    host_buckets: BTreeMap<String, Vec<usize>>,
    fallback_indices: Vec<usize>,
    indexed_len: usize,
}

const TRACKING_PARAMS: [&str; 25] = [
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "msclkid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "yclid",
    "ttclid",
    "si",
    "gbraid",
    "wbraid",
    "mkt_tok",
    "_hsenc",
    "_hsmi",
    "oly_enc_id",
    "oly_anon_id",
    "vero_id",
    "wickedid",
    "s_kwcid",
];

/// Remove common cross-site tracking query parameters from navigation URLs.
pub fn strip_tracking_params(url: &str) -> String {
    let (before_frag, frag) = match url.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (url, None),
    };
    let Some((base, query)) = before_frag.split_once('?') else {
        return url.to_string();
    };
    let kept: Vec<&str> = query
        .split('&')
        .filter(|pair| {
            let key = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
            !key.is_empty() && !TRACKING_PARAMS.contains(&key.as_str())
        })
        .collect();
    let mut out = if kept.is_empty() {
        base.to_string()
    } else {
        format!("{}?{}", base, kept.join("&"))
    };
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

/// Detect known YouTube ad-serving, midroll, and telemetry endpoints cleanly.
pub fn is_youtube_ad_endpoint(url: &str) -> bool {
    let u = url.to_ascii_lowercase();
    const PATTERNS: [&str; 8] = [
        "/pagead/",
        "/ptracking",
        "/api/stats/ads",
        "/get_midroll_info",
        "/youtubei/v1/log_event",
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
    ];
    PATTERNS.iter().any(|p| u.contains(p))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Unwrap YouTube description redirect URLs (`https://www.youtube.com/redirect?...&q=<target>`).
pub fn strip_youtube_redirect(url: &str) -> String {
    let lower = url.to_ascii_lowercase();
    if !lower.contains("youtube.com/redirect?") {
        return url.to_string();
    }
    let Some((_, query)) = url.split_once('?') else {
        return url.to_string();
    };
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("q") {
                let decoded = percent_decode(v);
                if decoded.starts_with("https://") || decoded.starts_with("http://") {
                    return strip_tracking_params(&decoded);
                }
            }
        }
    }
    url.to_string()
}

/// Standard browser privacy headers attached when Shark Shield is active.
pub const PRIVACY_HEADERS: [(&str, &str); 2] = [("Sec-GPC", "1"), ("DNT", "1")];

fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.trim().split_once("://")?;
    let host_port = rest.split(['/', '?', '#']).next()?;
    if host_port.is_empty() {
        return None;
    }
    Some(format!("{}://{}", scheme.to_ascii_lowercase(), host_port.to_ascii_lowercase()))
}

/// Compute the outbound `Referer` header safely without leaking watch paths cross-origin.
pub fn compute_referrer(from_url: &str, to_url: &str, policy: ReferrerPolicy) -> Option<String> {
    apply_referrer_policy(policy, from_url, to_url)
}

/// CHIPS-style storage partition key isolating third-party frames by top-level site.
pub fn storage_partition_key(top_level_origin: &str, frame_origin: &str) -> String {
    format!("{}|{}", top_level_origin.trim().to_ascii_lowercase(), frame_origin.trim().to_ascii_lowercase())
}

/// Lightweight Content-Security-Policy parser and source checker.
#[derive(Clone, Debug, Default)]
pub struct CspPolicy {
    pub directives: BTreeMap<String, Vec<String>>,
}

impl CspPolicy {
    pub fn parse(header: &str) -> Self {
        let mut directives = BTreeMap::new();
        for part in header.split(';') {
            let mut tokens = part.split_whitespace();
            let Some(name) = tokens.next() else { continue };
            let values: Vec<String> = tokens.map(|t| t.to_ascii_lowercase()).collect();
            directives.insert(name.to_ascii_lowercase(), values);
        }
        Self { directives }
    }

    pub fn allows_source(&self, directive: &str, target_url: &str, page_origin: &str) -> bool {
        let dir = directive.to_ascii_lowercase();
        let sources = self
            .directives
            .get(&dir)
            .or_else(|| self.directives.get("default-src"));
        let Some(list) = sources else {
            return true;
        };
        if list.iter().any(|s| s == "'none'") {
            return false;
        }
        let target_lc = target_url.to_ascii_lowercase();
        let target_origin = origin_of(&target_lc).unwrap_or_default();
        let target_host = target_origin
            .split_once("://")
            .map(|(_, h)| h.split(':').next().unwrap_or(h))
            .unwrap_or("");
        let page_lc = page_origin.to_ascii_lowercase();
        for src in list {
            if src == "*" {
                return true;
            }
            if src == "'self'" && target_origin == page_lc {
                return true;
            }
            if src == "https:" && target_lc.starts_with("https://") {
                return true;
            }
            if src == "http:" && target_lc.starts_with("http://") {
                return true;
            }
            if (src == "data:" && target_lc.starts_with("data:"))
                || (src == "blob:" && target_lc.starts_with("blob:"))
                || (src == "wss:" && target_lc.starts_with("wss://"))
                || (src == "ws:" && target_lc.starts_with("ws://"))
            {
                return true;
            }
            if let Some(wild) = src.strip_prefix("*.") {
                if target_host == wild || target_host.ends_with(&format!(".{}", wild)) {
                    return true;
                }
            }
            if let Some(stripped) = src.strip_prefix("https://") {
                if let Some(wild) = stripped.strip_prefix("*.") {
                    if target_lc.starts_with("https://")
                        && (target_host == wild || target_host.ends_with(&format!(".{}", wild)))
                    {
                        return true;
                    }
                } else if target_origin == *src || target_host == stripped {
                    return true;
                }
            } else if target_host == *src {
                return true;
            }
        }
        false
    }

    /// Evaluate CSP `frame-ancestors` directive to determine whether `ancestor_origin` may embed `page_origin`.
    pub fn allows_frame_ancestor(&self, ancestor_origin: &str, page_origin: &str) -> bool {
        let Some(list) = self.directives.get("frame-ancestors") else {
            return true;
        };
        if list.iter().any(|s| s == "'none'") {
            return false;
        }
        let anc_lc = ancestor_origin.to_ascii_lowercase();
        let page_lc = page_origin.to_ascii_lowercase();
        let anc_host = anc_lc
            .split_once("://")
            .map(|(_, h)| h.split(':').next().unwrap_or(h))
            .unwrap_or("");
        for src in list {
            if src == "*" || (src == "'self'" && anc_lc == page_lc) {
                return true;
            }
            if src == "https:" && anc_lc.starts_with("https://") {
                return true;
            }
            if let Some(stripped) = src.strip_prefix("https://") {
                if let Some(wild) = stripped.strip_prefix("*.") {
                    if anc_lc.starts_with("https://")
                        && (anc_host == wild || anc_host.ends_with(&format!(".{}", wild)))
                    {
                        return true;
                    }
                } else if anc_lc == *src || anc_host == stripped {
                    return true;
                }
            } else if anc_host == *src {
                return true;
            }
        }
        false
    }
}

/// Upgrade `http://` URLs to `https://` for non-loopback hosts when CSP `upgrade-insecure-requests`
/// or Osmium HTTPS-First mode is enabled, while preserving local development endpoints.
pub fn upgrade_insecure_request(url: &str, csp: Option<&CspPolicy>, https_first: bool) -> String {
    let should_upgrade = https_first
        || csp.map_or(false, |c| c.directives.contains_key("upgrade-insecure-requests"));
    if !should_upgrade {
        return url.to_string();
    }
    let trimmed = url.trim();
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return url.to_string();
    };
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host_port
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| host_port.split(':').next().unwrap_or(host_port))
        .to_ascii_lowercase();
    if host.is_empty() || host == "localhost" || host == "127.0.0.1" || host == "::1" {
        return url.to_string();
    }
    format!("https://{}", rest)
}

/// RFC 6265 §5.1.4 cookie path-match algorithm.
pub fn cookie_path_matches(cookie_path: &str, request_path: &str) -> bool {
    let cp = if cookie_path.is_empty() { "/" } else { cookie_path };
    let rp = request_path.split(['?', '#']).next().unwrap_or("/");
    let rp = if rp.is_empty() { "/" } else { rp };
    if rp == cp {
        return true;
    }
    if let Some(rest) = rp.strip_prefix(cp) {
        return cp.ends_with('/') || rest.starts_with('/');
    }
    false
}

/// Evaluate whether a cookie may be sent on a request honoring `SameSite` & `Secure`.
pub fn should_send_cookie(
    cookie: &Cookie,
    request_host: &str,
    is_https: bool,
    is_same_site: bool,
    is_top_level_safe_nav: bool,
) -> bool {
    if !cookie.matches_domain(request_host) {
        return false;
    }
    if cookie.secure && !is_https {
        return false;
    }
    match cookie.same_site {
        SameSite::Strict => is_same_site,
        SameSite::Lax => is_same_site || is_top_level_safe_nav,
        SameSite::None => cookie.secure && is_https,
    }
}

/// Parsed HTTP `Permissions-Policy` allowlist (e.g. `fullscreen=(self), autoplay=()`).
#[derive(Clone, Debug, Default)]
pub struct PermissionsPolicy {
    features: BTreeMap<String, Vec<String>>,
}

impl PermissionsPolicy {
    pub fn parse(header: &str) -> Self {
        let mut features = BTreeMap::new();
        for item in header.split(',') {
            let Some((feat, raw_list)) = item.split_once('=') else { continue };
            let inner = raw_list.trim().trim_start_matches('(').trim_end_matches(')');
            let list: Vec<String> = inner
                .split_whitespace()
                .map(|s| s.trim_matches('"').to_ascii_lowercase())
                .collect();
            features.insert(feat.trim().to_ascii_lowercase(), list);
        }
        Self { features }
    }

    pub fn allows(&self, feature: &str, is_same_origin: bool, origin: &str) -> bool {
        let Some(allowlist) = self.features.get(&feature.to_ascii_lowercase()) else {
            return true;
        };
        if allowlist.is_empty() {
            return false;
        }
        let o_lc = origin.to_ascii_lowercase();
        allowlist.iter().any(|entry| {
            entry == "*" || (entry == "self" && is_same_origin) || *entry == o_lc
        })
    }
}

impl AdBlocker {
    pub fn with_defaults() -> Self {
        let default_patterns = [
            "||doubleclick.net^",
            "||googlesyndication.com^",
            "||googleadservices.com^",
            "||adservice.google.com^",
            "||youtube.com/pagead/",
            "||youtube.com/api/stats/ads",
            "||youtube.com/ptracking",
            "||google-analytics.com^",
            "||facebook.com/tr",
        ];
        let cosmetic_rules = vec![
            CosmeticRule { host: Some("youtube.com".into()), selector: ".ytp-ad-module".into() },
            CosmeticRule { host: Some("youtube.com".into()), selector: "ytd-ad-slot-renderer".into() },
            CosmeticRule { host: Some("youtube.com".into()), selector: "#masthead-ad".into() },
        ];
        let mut blocker = Self {
            enabled: true,
            allowlisted_sites: Vec::new(),
            rules: default_patterns
                .iter()
                .map(|p| FilterRule { pattern: (*p).to_string(), is_exception: false, enabled: true, hits: 0 })
                .collect(),
            cosmetic_rules,
            host_buckets: BTreeMap::new(),
            fallback_indices: Vec::new(),
            indexed_len: 0,
        };
        blocker.rebuild_index();
        blocker
    }

    pub fn rebuild_index(&mut self) {
        self.host_buckets.clear();
        self.fallback_indices.clear();
        for (idx, rule) in self.rules.iter().enumerate() {
            if let Some(host_key) = extract_rule_host_bucket(&rule.pattern) {
                self.host_buckets.entry(host_key).or_default().push(idx);
            } else {
                self.fallback_indices.push(idx);
            }
        }
        self.indexed_len = self.rules.len();
    }

    pub fn add_rule(&mut self, raw: &str) -> Result<(), &'static str> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("Rule pattern cannot be empty");
        }
        if let Some((host, selector)) = trimmed.split_once("##") {
            let sel = selector.trim();
            if sel.is_empty() {
                return Err("Cosmetic selector missing after ##");
            }
            self.cosmetic_rules.push(CosmeticRule {
                host: if host.trim().is_empty() { None } else { Some(host.trim().to_ascii_lowercase()) },
                selector: sel.to_string(),
            });
            return Ok(());
        }
        let (is_exception, pattern) = if let Some(rest) = trimmed.strip_prefix("@@") {
            (true, rest.trim())
        } else {
            (false, trimmed)
        };
        if pattern.is_empty() {
            return Err("Rule pattern missing after @@");
        }
        self.rules.push(FilterRule { pattern: pattern.to_string(), is_exception, enabled: true, hits: 0 });
        self.rebuild_index();
        Ok(())
    }

    pub fn cosmetic_selectors_for(&self, page_host: &str) -> Vec<&str> {
        if !self.enabled {
            return Vec::new();
        }
        let h = page_host.to_ascii_lowercase();
        if self.allowlisted_sites.iter().any(|s| s.eq_ignore_ascii_case(&h)) {
            return Vec::new();
        }
        self.cosmetic_rules
            .iter()
            .filter(|r| match &r.host {
                None => true,
                Some(rh) => h == *rh || h.ends_with(&format!(".{}", rh)),
            })
            .map(|r| r.selector.as_str())
            .collect()
    }

    /// Compile active cosmetic element-hiding selectors into a single CSS block for Midoa.
    pub fn cosmetic_stylesheet_for(&self, page_host: &str) -> String {
        let sels = self.cosmetic_selectors_for(page_host);
        if sels.is_empty() {
            String::new()
        } else {
            format!("{} {{ display: none !important; }}", sels.join(", "))
        }
    }

    pub fn should_block(&mut self, request_url: &str, page_host: &str) -> bool {
        if !self.enabled {
            return false;
        }
        let host_lc = page_host.to_ascii_lowercase();
        if self.allowlisted_sites.iter().any(|s| s.eq_ignore_ascii_case(&host_lc)) {
            return false;
        }
        if self.indexed_len != self.rules.len() {
            self.rebuild_index();
        }
        let url_lc = request_url.to_ascii_lowercase();
        let mut candidate_indices: Vec<usize> = self.fallback_indices.clone();
        if let Some(req_host) = extract_url_host(&url_lc) {
            let mut slice: &str = req_host;
            loop {
                if let Some(bucket) = self.host_buckets.get(slice) {
                    candidate_indices.extend_from_slice(bucket);
                }
                let Some(dot) = slice.find('.') else { break };
                slice = &slice[dot + 1..];
                if slice.is_empty() {
                    break;
                }
            }
        } else {
            candidate_indices.extend(0..self.rules.len());
        }
        for &idx in &candidate_indices {
            let rule = &mut self.rules[idx];
            if rule.enabled && rule.is_exception && rule_matches(&rule.pattern, &url_lc) {
                rule.hits += 1;
                return false;
            }
        }
        for &idx in &candidate_indices {
            let rule = &mut self.rules[idx];
            if rule.enabled && !rule.is_exception && rule_matches(&rule.pattern, &url_lc) {
                rule.hits += 1;
                return true;
            }
        }
        false
    }

    pub fn total_hits(&self) -> u64 {
        self.rules.iter().filter(|r| !r.is_exception).map(|r| r.hits).sum()
    }
}

fn extract_url_host(url_lc: &str) -> Option<&str> {
    let after_scheme = url_lc.split_once("://").map(|(_, rest)| rest).unwrap_or(url_lc);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = host.split(':').next().unwrap_or(host);
    if host.is_empty() { None } else { Some(host) }
}

fn extract_rule_host_bucket(pattern: &str) -> Option<String> {
    let raw = pattern.trim().to_ascii_lowercase();
    let p = raw.strip_prefix("||")?;
    let host = p.split(['/', '^', '?', '#']).next().unwrap_or(p);
    if host.is_empty() || host.contains('*') {
        None
    } else {
        Some(host.to_string())
    }
}

fn is_separator_byte(b: u8) -> bool {
    matches!(b, b'/' | b'?' | b'#' | b':' | b'&' | b'=' | b'%')
}

fn rule_matches(pattern: &str, url_lc: &str) -> bool {
    let raw = pattern.trim().to_ascii_lowercase();
    if raw.is_empty() {
        return false;
    }
    let anchor_host = raw.starts_with("||");
    let mut p = raw.strip_prefix("||").unwrap_or(&raw);
    let anchor_sep = p.ends_with('^');
    p = p.trim_end_matches('^');
    if p.is_empty() {
        return false;
    }

    if !anchor_host && !anchor_sep {
        return url_lc.contains(p);
    }

    let bytes = url_lc.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = url_lc[search_from..].find(p) {
        let start = search_from + rel;
        let end = start + p.len();
        let host_ok = if anchor_host {
            start == 0
                || bytes[start - 1] == b'.'
                || (start >= 3 && &bytes[start - 3..start] == b"://")
        } else {
            true
        };
        let sep_ok = if anchor_sep {
            end == bytes.len() || is_separator_byte(bytes[end])
        } else {
            true
        };
        if host_ok && sep_ok {
            return true;
        }
        search_from = start + 1;
        if search_from >= url_lc.len() {
            break;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cosmetic_rules_and_tracking_param_stripper_work() {
        let mut ab = AdBlocker::with_defaults();
        ab.add_rule("example.com##.sponsored-banner").unwrap();
        let yt = ab.cosmetic_selectors_for("www.youtube.com");
        assert!(yt.contains(&"ytd-ad-slot-renderer"));
        assert_eq!(
            strip_tracking_params("https://youtube.com/watch?v=abc123&si=xyz&utm_source=share#t=10"),
            "https://youtube.com/watch?v=abc123#t=10"
        );
    }

    #[test]
    fn cookie_jar_enforces_third_party_and_incognito() {
        let mut jar = CookieJar::new(true, GlobalCookieMode::BlockThirdParty);
        let first = Cookie::parse_set_cookie("SID=abc; Secure; HttpOnly; SameSite=Strict; Max-Age=3600", "youtube.com").unwrap();
        assert!(jar.store(first, false));
        let third = Cookie::parse_set_cookie("ad=1; Max-Age=3600", "doubleclick.net").unwrap();
        assert!(!jar.store(third, true));
        assert_eq!(jar.header_for("www.youtube.com", true), Some("SID=abc".into()));
        assert_eq!(jar.header_for("www.youtube.com", false), None);
        assert!(!jar.all()[0].persistent);
    }

    #[test]
    fn youtube_ad_endpoint_and_redirect_unwrapper_work() {
        assert!(is_youtube_ad_endpoint("https://www.youtube.com/get_midroll_info?v=abc"));
        assert!(is_youtube_ad_endpoint("https://www.youtube.com/youtubei/v1/log_event"));
        assert!(!is_youtube_ad_endpoint("https://www.youtube.com/watch?v=abc"));

        let wrapped = "https://www.youtube.com/redirect?event=video_description&q=https%3A%2F%2Fgithub.com%2Fosmium%3Futm_source%3Dyt";
        assert_eq!(strip_youtube_redirect(wrapped), "https://github.com/osmium");
    }

    #[test]
    fn v07_csp_referrer_prune_and_partition_key_work() {
        let csp = CspPolicy::parse("default-src 'self'; media-src 'self' https://*.googlevideo.com; script-src 'none'");
        assert!(csp.allows_source("media-src", "https://rr2.googlevideo.com/videoplayback", "https://www.youtube.com"));
        assert!(!csp.allows_source("media-src", "https://evil.example/video.mp4", "https://www.youtube.com"));
        assert!(!csp.allows_source("script-src", "https://www.youtube.com/a.js", "https://www.youtube.com"));

        assert_eq!(
            compute_referrer(
                "https://www.youtube.com/watch?v=abc",
                "https://rr1.googlevideo.com/videoplayback",
                ReferrerPolicy::StrictOriginWhenCrossOrigin
            ),
            Some("https://www.youtube.com/".into())
        );
        assert_eq!(
            compute_referrer(
                "https://www.youtube.com/watch?v=abc",
                "http://insecure.example/",
                ReferrerPolicy::StrictOriginWhenCrossOrigin
            ),
            None
        );

        let mut jar = CookieJar::new(false, GlobalCookieMode::AllowAll);
        jar.store(Cookie::parse_set_cookie("A=1; Max-Age=100", "youtube.com").unwrap(), false);
        jar.store(Cookie::parse_set_cookie("B=2; Max-Age=500", "youtube.com").unwrap(), false);
        assert_eq!(jar.prune_expired(200), 1);
        assert_eq!(jar.all().len(), 1);
        assert_eq!(PRIVACY_HEADERS[0], ("Sec-GPC", "1"));
        assert_eq!(
            storage_partition_key("https://youtube.com", "https://accounts.google.com"),
            "https://youtube.com|https://accounts.google.com"
        );
    }

    #[test]
    fn v08_samesite_permissions_policy_and_cosmetic_css_work() {
        let strict = Cookie::parse_set_cookie("S=1; Secure; SameSite=Strict", "youtube.com").unwrap();
        let lax = Cookie::parse_set_cookie("L=1; Secure; SameSite=Lax", "youtube.com").unwrap();
        assert!(should_send_cookie(&strict, "www.youtube.com", true, true, true));
        assert!(!should_send_cookie(&strict, "www.youtube.com", true, false, true));
        assert!(should_send_cookie(&lax, "www.youtube.com", true, false, true));
        assert!(!should_send_cookie(&lax, "www.youtube.com", true, false, false));

        let pp = PermissionsPolicy::parse("fullscreen=(self), autoplay=(), camera=(self \"https://meet.example\")");
        assert!(pp.allows("fullscreen", true, "https://www.youtube.com"));
        assert!(!pp.allows("autoplay", true, "https://www.youtube.com"));
        assert!(pp.allows("camera", false, "https://meet.example"));

        let ab = AdBlocker::with_defaults();
        let css = ab.cosmetic_stylesheet_for("www.youtube.com");
        assert!(css.contains("ytd-ad-slot-renderer") && css.ends_with("display: none !important; }"));
    }

    #[test]
    fn v09_cookie_jar_enforces_samesite_and_path_matching() {
        assert!(cookie_path_matches("/api", "/api"));
        assert!(cookie_path_matches("/api", "/api/v1"));
        assert!(!cookie_path_matches("/api", "/apiv2"));
        assert!(cookie_path_matches("/", "/watch"));

        let mut jar = CookieJar::new(false, GlobalCookieMode::AllowAll);
        jar.store(Cookie::parse_set_cookie("S=1; Path=/app; Secure; SameSite=Strict", "example.com").unwrap(), false);
        jar.store(Cookie::parse_set_cookie("L=2; Path=/; Secure; SameSite=Lax", "example.com").unwrap(), false);
        jar.store(Cookie::parse_set_cookie("N=3; Path=/; Secure; SameSite=None", "example.com").unwrap(), false);

        assert_eq!(
            jar.header_for_request("example.com", "/app/home", true, true, true),
            Some("S=1; L=2; N=3".into())
        );
        assert_eq!(
            jar.header_for_request("example.com", "/app/home", true, false, true),
            Some("L=2; N=3".into())
        );
        assert_eq!(
            jar.header_for_request("example.com", "/app/home", true, false, false),
            Some("N=3".into())
        );
        assert_eq!(
            jar.header_for_request("example.com", "/app2", true, true, true),
            Some("L=2; N=3".into())
        );
        assert_eq!(jar.header_for_request("example.com", "/app/home", false, true, true), None);
    }

    #[test]
    fn v22_domain_spoof_max_age_delete_csp_schemes_and_easylist_boundaries() {
        // Reject cross-domain cookie spoofing
        let spoof = Cookie::parse_set_cookie("evil=1; Domain=youtube.com", "attacker.example").unwrap();
        assert_eq!(spoof.domain, "attacker.example");
        let valid_sub = Cookie::parse_set_cookie("ok=1; Domain=.youtube.com", "www.youtube.com").unwrap();
        assert_eq!(valid_sub.domain, "youtube.com");

        // Max-Age=0 / negative deletes existing cookie
        let mut jar = CookieJar::new(false, GlobalCookieMode::AllowAll);
        jar.store(Cookie::parse_set_cookie("tok=abc; Max-Age=600", "example.org").unwrap(), false);
        assert_eq!(jar.header_for("example.org", true), Some("tok=abc".into()));
        jar.store(Cookie::parse_set_cookie("tok=; Max-Age=-1", "example.org").unwrap(), false);
        assert_eq!(jar.header_for("example.org", true), None);

        // Tracking parameters stripped cleanly
        assert_eq!(
            strip_tracking_params("https://example.org/p?a=1&msclkid=xyz&ttclid=9&utm_term=rust"),
            "https://example.org/p?a=1"
        );

        // CSP scheme tokens
        let csp = CspPolicy::parse("img-src data: blob:; connect-src wss:");
        assert!(csp.allows_source("img-src", "data:image/png;base64,AA", "https://example.org"));
        assert!(csp.allows_source("img-src", "blob:https://example.org/123", "https://example.org"));
        assert!(csp.allows_source("connect-src", "wss://stream.example.org/ws", "https://example.org"));

        // EasyList ||domain^ host & separator boundary accuracy
        let mut ab = AdBlocker::with_defaults();
        assert!(ab.should_block("https://stats.doubleclick.net/pixel", "example.org"));
        assert!(!ab.should_block("https://notdoubleclick.net/ok", "example.org"));
        assert!(!ab.should_block("https://example.org/search?q=doubleclick.net", "example.org"));
        assert!(ab.host_buckets.contains_key("doubleclick.net"));
    }

    #[test]
    fn v28_upgrade_insecure_and_frame_ancestors_work() {
        let csp = CspPolicy::parse("upgrade-insecure-requests; frame-ancestors 'self' https://*.youtube.com");
        assert_eq!(
            upgrade_insecure_request("http://example.org/docs", Some(&csp), false),
            "https://example.org/docs"
        );
        assert_eq!(
            upgrade_insecure_request("http://localhost:3000/dev", Some(&csp), true),
            "http://localhost:3000/dev"
        );
        assert!(csp.allows_frame_ancestor("https://www.youtube.com", "https://studio.youtube.com"));
        assert!(!csp.allows_frame_ancestor("https://evil.example", "https://studio.youtube.com"));
    }

    #[test]
    fn v29_hsts_header_parsing_and_subdomain_upgrade_work() {
        let entry = parse_hsts_header("max-age=31536000; includeSubDomains; preload", "Example.ORG", 1000).unwrap();
        assert_eq!(entry.domain, "example.org");
        assert!(entry.include_subdomains);
        assert!(entry.preload);
        assert_eq!(entry.expires_at_sec, 1000 + 31_536_000);
        assert_eq!(
            apply_hsts_upgrade("http://sub.example.org/app", &[entry.clone()], 2000),
            "https://sub.example.org/app"
        );
        assert_eq!(
            apply_hsts_upgrade("http://other.org/app", &[entry.clone()], 2000),
            "http://other.org/app"
        );
        assert_eq!(
            apply_hsts_upgrade("http://example.org/app", &[entry], 99_999_999),
            "http://example.org/app"
        );
        assert!(parse_hsts_header("max-age=0", "example.org", 1000).is_none());
    }

    #[test]
    fn v30_referrer_policy_parsing_and_trimming_work() {
        let p_strict = parse_referrer_policy("no-referrer, strict-origin-when-cross-origin");
        assert_eq!(p_strict, ReferrerPolicy::StrictOriginWhenCrossOrigin);
        assert_eq!(
            apply_referrer_policy(p_strict, "https://www.youtube.com/watch?v=123", "https://www.youtube.com/api"),
            Some("https://www.youtube.com/watch?v=123".to_string())
        );
        assert_eq!(
            apply_referrer_policy(p_strict, "https://www.youtube.com/watch?v=123", "https://i.ytimg.com/vi/x.jpg"),
            Some("https://www.youtube.com/".to_string())
        );
        assert_eq!(
            apply_referrer_policy(p_strict, "https://www.youtube.com/watch?v=123", "http://example.org/"),
            None
        );
        assert_eq!(
            apply_referrer_policy(ReferrerPolicy::SameOrigin, "https://a.example/p", "https://b.example/q"),
            None
        );
        assert_eq!(
            apply_referrer_policy(ReferrerPolicy::NoReferrer, "https://a.example/p", "https://a.example/q"),
            None
        );
    }

    #[test]
    fn v31_cross_origin_isolation_and_clear_site_data_work() {
        let coop = parse_coop("same-origin");
        let coep = parse_coep("require-corp");
        let corp = parse_corp("same-site");
        assert_eq!(coop, CoopPolicy::SameOrigin);
        assert_eq!(coep, CoepPolicy::RequireCorp);
        assert_eq!(corp, CorpPolicy::SameSite);
        assert!(is_cross_origin_isolated(coop, coep));
        assert!(!is_cross_origin_isolated(parse_coop("same-origin-allow-popups"), coep));
        assert!(!is_cross_origin_isolated(coop, CoepPolicy::UnsafeNone));

        let clear = parse_clear_site_data(r#""cache", "cookies", "storage""#);
        assert!(clear.cache && clear.cookies && clear.storage && !clear.execution_contexts);

        let wildcard = parse_clear_site_data(r#""*""#);
        assert!(wildcard.cache && wildcard.cookies && wildcard.storage && wildcard.execution_contexts);
    }

    #[test]
    fn v32_sri_sha256_corp_fetch_metadata_and_tracking_work() {
        // SHA-256("abc") Base64 = "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0="
        let attr = "sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";
        assert!(verify_sri_sha256(b"abc", attr));
        assert!(!verify_sri_sha256(b"abd", attr));
        assert_eq!(parse_sri_hashes(attr).len(), 1);

        assert!(evaluate_corp(CorpPolicy::SameOrigin, "https://a.test", "https://a.test", true));
        assert!(!evaluate_corp(CorpPolicy::SameOrigin, "https://a.test", "https://sub.a.test", true));
        assert!(evaluate_corp(CorpPolicy::SameSite, "https://a.test", "https://sub.a.test", true));
        assert!(!evaluate_corp(CorpPolicy::SameSite, "https://a.test", "https://evil.test", false));

        assert!(is_safe_fetch_metadata("same-origin", "cors", "script"));
        assert!(is_safe_fetch_metadata("cross-site", "navigate", "document"));
        assert!(!is_safe_fetch_metadata("cross-site", "cors", "script"));

        let cleaned = strip_tracking_params("https://shop.example/item?id=7&gbraid=abc&_hsenc=xyz&mkt_tok=99");
        assert_eq!(cleaned, "https://shop.example/item?id=7");
    }

    #[test]
    fn v33_mixed_content_csp_nonce_hash_and_beacon_checks_work() {
        assert_eq!(
            evaluate_mixed_content("https://app.osmium.dev/page", "https://cdn.osmium.dev/app.js", "script"),
            MixedContentDecision::Allow
        );
        assert_eq!(
            evaluate_mixed_content("https://app.osmium.dev/page", "http://cdn.osmium.dev/hero.png", "image"),
            MixedContentDecision::Upgradeable
        );
        assert_eq!(
            evaluate_mixed_content("https://app.osmium.dev/page", "http://cdn.osmium.dev/app.js", "script"),
            MixedContentDecision::Block
        );
        assert_eq!(
            evaluate_mixed_content("https://app.osmium.dev/page", "http://localhost:3000/dev.js", "script"),
            MixedContentDecision::Allow
        );

        let csp = "default-src 'none'; script-src 'nonce-OsMiUm42' 'sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0='";
        assert!(verify_csp_script_nonce(csp, "OsMiUm42"));
        assert!(!verify_csp_script_nonce(csp, "osmium42")); // case-sensitive Base64 check
        assert!(verify_csp_script_hash(csp, b"abc"));
        assert!(!verify_csp_script_hash(csp, b"xyz"));

        assert!(is_tracker_beacon_url("https://metrics.example.com/collect?v=1&tid=UA-1"));
        assert!(!is_tracker_beacon_url("https://cdn.example.com/assets/logo.svg"));
    }

    #[test]
    fn v34_shark_zero_alloc_host_icase_and_compact_domain_set_work() {
        assert!(contains_ascii_icase("https://Ads.DoubleClick.Net/pagead/view", "doubleclick.net"));
        assert!(!contains_ascii_icase("https://osmium.dev/docs", "tracker.net"));
        assert_eq!(host_slice("https://Sub.Example.COM:8443/path?q=1"), "Sub.Example.COM");
        assert_eq!(host_slice("http://localhost:3000/"), "localhost");

        let set = CompactDomainSet::from_domains(&["doubleclick.net", "Analytics.Google.com", "doubleclick.net"]);
        assert_eq!(set.len(), 2);
        assert!(set.matches_host("stats.g.doubleclick.net"));
        assert!(set.matches_host("analytics.google.com"));
        assert!(!set.matches_host("notdoubleclick.net"));
    }
}

/// Parsed HTTP `Strict-Transport-Security` policy entry for transport pinning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HstsEntry {
    pub domain: String,
    pub expires_at_sec: u64,
    pub include_subdomains: bool,
    pub preload: bool,
}

/// Parse a `Strict-Transport-Security` header; returns `None` when `max-age=0` (clear) or invalid.
pub fn parse_hsts_header(header: &str, host: &str, now_sec: u64) -> Option<HstsEntry> {
    let domain = host.trim().to_ascii_lowercase();
    if domain.is_empty() || domain == "localhost" || domain == "127.0.0.1" {
        return None;
    }
    let mut max_age: Option<u64> = None;
    let mut include_subdomains = false;
    let mut preload = false;
    for part in header.split(';') {
        let p = part.trim();
        let lower = p.to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix("max-age=") {
            max_age = val.trim().trim_matches('"').parse::<u64>().ok();
        } else if lower == "includesubdomains" {
            include_subdomains = true;
        } else if lower == "preload" {
            preload = true;
        }
    }
    let age = max_age?;
    if age == 0 {
        return None;
    }
    Some(HstsEntry {
        domain,
        expires_at_sec: now_sec.saturating_add(age),
        include_subdomains,
        preload,
    })
}

/// Upgrade an `http://` URL to `https://` when matched by a fresh HSTS policy entry.
pub fn apply_hsts_upgrade(url: &str, entries: &[HstsEntry], now_sec: u64) -> String {
    let Some(rest) = url.strip_prefix("http://") else {
        return url.to_string();
    };
    let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("").to_ascii_lowercase();
    let matched = entries.iter().any(|e| {
        now_sec < e.expires_at_sec
            && (host == e.domain || (e.include_subdomains && host.ends_with(&format!(".{}", e.domain))))
    });
    if matched {
        format!("https://{}", rest)
    } else {
        url.to_string()
    }
}

/// W3C `Referrer-Policy` directives supported by Osmium Shark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReferrerPolicy {
    NoReferrer,
    NoReferrerWhenDowngrade,
    Origin,
    OriginWhenCrossOrigin,
    SameOrigin,
    StrictOrigin,
    StrictOriginWhenCrossOrigin,
    UnsafeUrl,
}

/// Parse a comma-separated `Referrer-Policy` header; per spec the last recognized token wins.
pub fn parse_referrer_policy(header: &str) -> ReferrerPolicy {
    let mut resolved = ReferrerPolicy::StrictOriginWhenCrossOrigin;
    for tok in header.split(',') {
        match tok.trim().to_ascii_lowercase().as_str() {
            "no-referrer" => resolved = ReferrerPolicy::NoReferrer,
            "no-referrer-when-downgrade" => resolved = ReferrerPolicy::NoReferrerWhenDowngrade,
            "origin" => resolved = ReferrerPolicy::Origin,
            "origin-when-cross-origin" => resolved = ReferrerPolicy::OriginWhenCrossOrigin,
            "same-origin" => resolved = ReferrerPolicy::SameOrigin,
            "strict-origin" => resolved = ReferrerPolicy::StrictOrigin,
            "strict-origin-when-cross-origin" => resolved = ReferrerPolicy::StrictOriginWhenCrossOrigin,
            "unsafe-url" => resolved = ReferrerPolicy::UnsafeUrl,
            _ => {}
        }
    }
    resolved
}

fn split_scheme_and_origin(raw: &str) -> Option<(&str, String)> {
    let (scheme, rest) = raw.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    Some((scheme, format!("{}://{}/", scheme.to_ascii_lowercase(), authority.to_ascii_lowercase())))
}

/// Compute the outbound `Referer` header value per W3C `Referrer-Policy` rules.
pub fn apply_referrer_policy(policy: ReferrerPolicy, from_url: &str, to_url: &str) -> Option<String> {
    let (from_scheme, from_origin) = split_scheme_and_origin(from_url)?;
    let (to_scheme, to_origin) = split_scheme_and_origin(to_url)?;
    let clean_from = from_url.split('#').next().unwrap_or(from_url).to_string();
    let is_downgrade = from_scheme.eq_ignore_ascii_case("https") && to_scheme.eq_ignore_ascii_case("http");
    let same_origin = from_origin == to_origin;
    match policy {
        ReferrerPolicy::NoReferrer => None,
        ReferrerPolicy::UnsafeUrl => Some(clean_from),
        ReferrerPolicy::NoReferrerWhenDowngrade => {
            if is_downgrade { None } else { Some(clean_from) }
        }
        ReferrerPolicy::Origin => Some(from_origin),
        ReferrerPolicy::StrictOrigin => {
            if is_downgrade { None } else { Some(from_origin) }
        }
        ReferrerPolicy::SameOrigin => {
            if same_origin { Some(clean_from) } else { None }
        }
        ReferrerPolicy::OriginWhenCrossOrigin => {
            if same_origin { Some(clean_from) } else { Some(from_origin) }
        }
        ReferrerPolicy::StrictOriginWhenCrossOrigin => {
            if is_downgrade {
                None
            } else if same_origin {
                Some(clean_from)
            } else {
                Some(from_origin)
            }
        }
    }
}

/// `Cross-Origin-Opener-Policy` directives enforced by Osmium Shark process isolation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoopPolicy {
    UnsafeNone,
    SameOriginAllowPopups,
    SameOrigin,
}

/// `Cross-Origin-Embedder-Policy` directives for gating cross-origin subresources.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoepPolicy {
    UnsafeNone,
    RequireCorp,
    Credentialless,
}

/// `Cross-Origin-Resource-Policy` directives protecting embedded media/script payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CorpPolicy {
    CrossOrigin,
    SameSite,
    SameOrigin,
}

pub fn parse_coop(header: &str) -> CoopPolicy {
    match header.trim().split(';').next().unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "same-origin" => CoopPolicy::SameOrigin,
        "same-origin-allow-popups" => CoopPolicy::SameOriginAllowPopups,
        _ => CoopPolicy::UnsafeNone,
    }
}

pub fn parse_coep(header: &str) -> CoepPolicy {
    match header.trim().split(';').next().unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "require-corp" => CoepPolicy::RequireCorp,
        "credentialless" => CoepPolicy::Credentialless,
        _ => CoepPolicy::UnsafeNone,
    }
}

pub fn parse_corp(header: &str) -> CorpPolicy {
    match header.trim().to_ascii_lowercase().as_str() {
        "same-origin" => CorpPolicy::SameOrigin,
        "same-site" => CorpPolicy::SameSite,
        _ => CorpPolicy::CrossOrigin,
    }
}

/// Returns true when response headers grant W3C `crossOriginIsolated` execution context.
pub fn is_cross_origin_isolated(coop: CoopPolicy, coep: CoepPolicy) -> bool {
    coop == CoopPolicy::SameOrigin && matches!(coep, CoepPolicy::RequireCorp | CoepPolicy::Credentialless)
}

/// Parsed HTTP `Clear-Site-Data` header flags for Osmium Shark instant site purge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClearSiteData {
    pub cache: bool,
    pub cookies: bool,
    pub storage: bool,
    pub execution_contexts: bool,
}

pub fn parse_clear_site_data(header: &str) -> ClearSiteData {
    let mut data = ClearSiteData::default();
    for raw in header.split(',') {
        match raw.trim().trim_matches('"').to_ascii_lowercase().as_str() {
            "*" => {
                return ClearSiteData {
                    cache: true,
                    cookies: true,
                    storage: true,
                    execution_contexts: true,
                };
            }
            "cache" => data.cache = true,
            "cookies" => data.cookies = true,
            "storage" => data.storage = true,
            "executioncontexts" => data.execution_contexts = true,
            _ => {}
        }
    }
    data
}

/// Supported W3C Subresource Integrity (SRI) digest algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SriAlgo {
    Sha256,
    Sha384,
    Sha512,
}

/// Parsed W3C Subresource Integrity token (`sha256-<base64>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SriIntegrity {
    pub algo: SriAlgo,
    pub digest_b64: String,
}

/// Compute FIPS 180-4 SHA-256 digest over arbitrary payload bytes.
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (idx, word) in h.iter().enumerate() {
        out[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Encode bytes as RFC 4648 standard Base64 with `=` padding.
pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((bytes.len() + 2) / 3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((triple >> 6) & 0x3F) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(triple & 0x3F) as usize] as char } else { '=' });
    }
    out
}

/// Parse space-separated W3C Subresource Integrity attribute metadata (`integrity="sha256-... sha384-..."`).
pub fn parse_sri_hashes(attr: &str) -> Vec<SriIntegrity> {
    let mut out = Vec::new();
    for tok in attr.split_whitespace() {
        if let Some((prefix, digest)) = tok.split_once('-') {
            if digest.is_empty() {
                continue;
            }
            let algo = match prefix.to_ascii_lowercase().as_str() {
                "sha256" => Some(SriAlgo::Sha256),
                "sha384" => Some(SriAlgo::Sha384),
                "sha512" => Some(SriAlgo::Sha512),
                _ => None,
            };
            if let Some(a) = algo {
                out.push(SriIntegrity { algo: a, digest_b64: digest.to_string() });
            }
        }
    }
    out
}

/// Verify fetched script/stylesheet bytes against W3C Subresource Integrity `sha256-...` hashes.
pub fn verify_sri_sha256(payload: &[u8], integrity_attr: &str) -> bool {
    let hashes = parse_sri_hashes(integrity_attr);
    if hashes.is_empty() {
        return true;
    }
    let actual_b64 = base64_encode(&sha256_digest(payload));
    hashes.iter().any(|h| h.algo == SriAlgo::Sha256 && h.digest_b64 == actual_b64)
}

/// Enforce `Cross-Origin-Resource-Policy` (`same-origin`, `same-site`, `cross-origin`).
pub fn evaluate_corp(policy: CorpPolicy, resource_origin: &str, requester_origin: &str, is_same_site: bool) -> bool {
    match policy {
        CorpPolicy::CrossOrigin => true,
        CorpPolicy::SameSite => is_same_site || resource_origin.eq_ignore_ascii_case(requester_origin),
        CorpPolicy::SameOrigin => resource_origin.eq_ignore_ascii_case(requester_origin),
    }
}

/// Enforce W3C Fetch Metadata (`Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest`) against cross-site subresource CSRF.
pub fn is_safe_fetch_metadata(sec_fetch_site: &str, sec_fetch_mode: &str, sec_fetch_dest: &str) -> bool {
    let site = sec_fetch_site.trim().to_ascii_lowercase();
    let mode = sec_fetch_mode.trim().to_ascii_lowercase();
    let dest = sec_fetch_dest.trim().to_ascii_lowercase();
    if site == "same-origin" || site == "same-site" || site == "none" {
        return true;
    }
    if mode == "navigate" && matches!(dest.as_str(), "document" | "nested-document") {
        return true;
    }
    false
}

/// W3C Mixed Content enforcement outcome for subresources loaded by an HTTPS document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MixedContentDecision {
    Allow,
    Upgradeable,
    Block,
}

/// Evaluate whether a subresource request from `page_url` should be allowed, upgraded, or blocked as mixed content.
pub fn evaluate_mixed_content(page_url: &str, subresource_url: &str, resource_kind: &str) -> MixedContentDecision {
    let page_lc = page_url.trim().to_ascii_lowercase();
    if !page_lc.starts_with("https://") {
        return MixedContentDecision::Allow;
    }
    let sub_lc = subresource_url.trim().to_ascii_lowercase();
    if sub_lc.starts_with("https://")
        || sub_lc.starts_with("wss://")
        || sub_lc.starts_with("data:")
        || sub_lc.starts_with("blob:")
        || sub_lc.starts_with("about:")
    {
        return MixedContentDecision::Allow;
    }
    if let Some(rest) = sub_lc.strip_prefix("http://") {
        let host_port = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = host_port.split(':').next().unwrap_or("");
        if host == "localhost" || host == "127.0.0.1" || host == "[::1]" {
            return MixedContentDecision::Allow;
        }
        return match resource_kind.trim().to_ascii_lowercase().as_str() {
            "image" | "audio" | "video" | "media" => MixedContentDecision::Upgradeable,
            _ => MixedContentDecision::Block,
        };
    }
    MixedContentDecision::Allow
}

fn csp_script_tokens(csp_header: &str) -> Vec<&str> {
    let mut script_src: Option<Vec<&str>> = None;
    let mut default_src: Option<Vec<&str>> = None;
    for dir in csp_header.split(';') {
        let mut toks = dir.split_whitespace();
        let Some(name) = toks.next() else { continue };
        let lower = name.to_ascii_lowercase();
        if lower == "script-src" {
            script_src = Some(toks.collect());
        } else if lower == "default-src" {
            default_src = Some(toks.collect());
        }
    }
    script_src.or(default_src).unwrap_or_default()
}

/// Verify an inline or external script's `nonce="..."` attribute against case-sensitive CSP `'nonce-<val>'` tokens.
pub fn verify_csp_script_nonce(csp_header: &str, script_nonce: &str) -> bool {
    if script_nonce.is_empty() {
        return false;
    }
    let needle = format!("'nonce-{}'", script_nonce.trim());
    csp_script_tokens(csp_header).into_iter().any(|tok| tok == needle)
}

/// Verify inline script bytes against CSP `'sha256-<base64>'` hash allowances (case-sensitive Base64).
pub fn verify_csp_script_hash(csp_header: &str, script_bytes: &[u8]) -> bool {
    let digest = base64_encode(&sha256_digest(script_bytes));
    let needle = format!("'sha256-{}'", digest);
    csp_script_tokens(csp_header).into_iter().any(|tok| tok == needle)
}

/// Heuristic detector for telemetry / pixel / analytics beacon endpoints.
pub fn is_tracker_beacon_url(url: &str) -> bool {
    let lc = url.trim().to_ascii_lowercase();
    let path_and_query = lc.split("://").nth(1).and_then(|s| s.split_once('/')).map(|(_, p)| p).unwrap_or("");
    let path = path_and_query.split('?').next().unwrap_or("");
    matches!(
        path.rsplit('/').next().unwrap_or(""),
        "collect" | "beacon" | "pixel" | "telemetry" | "track" | "events" | "ping" | "stats"
    ) || path_and_query.contains("/g/collect")
        || path_and_query.contains("/pagead/")
}

/// Zero-allocation ASCII case-insensitive substring check.
#[inline]
pub fn contains_ascii_icase(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|win| win.eq_ignore_ascii_case(n))
}

/// Extract the host slice from a URL without allocating a `String`.
#[inline]
pub fn host_slice(url: &str) -> &str {
    let trimmed = url.trim();
    let after_scheme = trimmed.split_once("://").map(|(_, r)| r).unwrap_or(trimmed);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let no_user = authority.rsplit_once('@').map(|(_, h)| h).unwrap_or(authority);
    if no_user.starts_with('[') {
        no_user
    } else {
        no_user.split(':').next().unwrap_or("")
    }
}

/// Lightweight sorted domain set using boxed slices + binary search (`O(log n)` lookup, minimal RAM).
#[derive(Clone, Debug, Default)]
pub struct CompactDomainSet {
    domains: Vec<Box<str>>,
}

impl CompactDomainSet {
    pub fn from_domains(raw: &[&str]) -> Self {
        let mut domains: Vec<Box<str>> = raw
            .iter()
            .map(|d| d.trim().trim_start_matches('.').to_ascii_lowercase().into_boxed_str())
            .filter(|d| !d.is_empty())
            .collect();
        domains.sort();
        domains.dedup();
        domains.shrink_to_fit();
        Self { domains }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.domains.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Returns `true` when `host` equals or is a subdomain of any domain in the compact set.
    pub fn matches_host(&self, host: &str) -> bool {
        let mut cur = host.trim().to_ascii_lowercase();
        let mut slice = cur.as_str();
        while !slice.is_empty() {
            if self.domains.binary_search_by(|d| d.as_ref().cmp(slice)).is_ok() {
                return true;
            }
            match slice.split_once('.') {
                Some((_, rest)) => slice = rest,
                None => break,
            }
        }
        cur.clear();
        false
    }
}

/// Detect likely CNAME-cloaked first-party tracker subdomains (Shark v2.1).
pub fn is_cname_cloaked_tracker(host: &str) -> bool {
    let lc = host.trim().to_ascii_lowercase();
    let mut labels = lc.split('.');
    let Some(first) = labels.next() else { return false };
    let rest_count = labels.count();
    if rest_count < 2 {
        return false;
    }
    matches!(
        first,
        "metrics" | "track" | "tracker" | "telemetry" | "analytics" | "pixel" | "events" | "beacon" | "collect" | "adtrack"
    )
}

/// Detect high-entropy browser fingerprinting probes in inline/external script snippets.
pub fn detect_fingerprint_probe(snippet: &str) -> Option<&'static str> {
    if contains_ascii_icase(snippet, "toDataURL") && contains_ascii_icase(snippet, "canvas") {
        return Some("canvas_readback");
    }
    if contains_ascii_icase(snippet, "UNMASKED_RENDERER_WEBGL") || contains_ascii_icase(snippet, "getParameter") {
        return Some("webgl_renderer");
    }
    if contains_ascii_icase(snippet, "OfflineAudioContext") || contains_ascii_icase(snippet, "createOscillator") {
        return Some("audio_entropy");
    }
    if contains_ascii_icase(snippet, "hardwareConcurrency") && contains_ascii_icase(snippet, "deviceMemory") {
        return Some("hardware_profile");
    }
    None
}

/// Strip leak-prone tracking headers and enforce privacy headers (`Sec-GPC`, `DNT`, `Referrer-Policy`).
pub fn sanitize_outbound_headers(headers: &mut Vec<(String, String)>) -> usize {
    const STRIP_HEADERS: &[&str] = &[
        "x-client-data",
        "x-requested-with",
        "ping-from",
        "ping-to",
        "x-forwarded-for",
        "nel",
    ];
    let before = headers.len();
    headers.retain(|(k, _)| !STRIP_HEADERS.iter().any(|s| k.eq_ignore_ascii_case(s)));
    let stripped = before.saturating_sub(headers.len());

    let upsert = |list: &mut Vec<(String, String)>, name: &str, val: &str| {
        if let Some((_, existing)) = list.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
            *existing = val.to_string();
        } else {
            list.push((name.to_string(), val.to_string()));
        }
    };
    upsert(headers, "Sec-GPC", "1");
    upsert(headers, "DNT", "1");
    upsert(headers, "Referrer-Policy", "strict-origin-when-cross-origin");
    stripped
}

/// Extract clean destination URL from common bounce-tracking redirect chains (`?redirect=`, `?goto=`, `?url=`, `?next=`).
pub fn unwrap_bounce_tracker_url(raw_url: &str) -> Option<String> {
    let lc_host = host_slice(raw_url).to_ascii_lowercase();
    let is_bounce_host = ["click.", "track.", "redir.", "l.", "out.", "go.", "doubleclick.net", "googleadservices.com"]
        .iter()
        .any(|p| lc_host.starts_with(p) || lc_host.contains(p));
    if !is_bounce_host {
        return None;
    }
    let query = raw_url.split_once('?')?.1.split('#').next().unwrap_or("");
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else { continue };
        let kl = k.trim().to_ascii_lowercase();
        if matches!(kl.as_str(), "url" | "redirect" | "redirect_uri" | "goto" | "dest" | "next" | "target") {
            let decoded = percent_decode_simple(v);
            if decoded.starts_with("https://") || decoded.starts_with("http://") {
                return Some(decoded);
            }
        }
    }
    None
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod v35_shark_tests {
    use super::*;

    #[test]
    fn v35_shark_cname_fingerprint_bounce_and_header_sanitizer_work() {
        assert!(is_cname_cloaked_tracker("metrics.example.com"));
        assert!(is_cname_cloaked_tracker("telemetry.news.org"));
        assert!(!is_cname_cloaked_tracker("docs.example.com"));
        assert!(!is_cname_cloaked_tracker("metrics.com"));

        assert_eq!(
            detect_fingerprint_probe("const d = canvas.toDataURL('image/png');"),
            Some("canvas_readback")
        );
        assert_eq!(
            detect_fingerprint_probe("gl.getParameter(UNMASKED_RENDERER_WEBGL)"),
            Some("webgl_renderer")
        );
        assert_eq!(detect_fingerprint_probe("console.log('clean')"), None);

        let mut hdrs = vec![
            ("X-Client-Data".into(), "abc".into()),
            ("Ping-From".into(), "https://ad.example".into()),
            ("Accept".into(), "text/html".into()),
        ];
        assert_eq!(sanitize_outbound_headers(&mut hdrs), 2);
        assert!(hdrs.iter().any(|(k, v)| k == "Sec-GPC" && v == "1"));
        assert!(hdrs.iter().any(|(k, v)| k == "DNT" && v == "1"));

        let unwrapped = unwrap_bounce_tracker_url(
            "https://click.tracker.example/r?url=https%3A%2F%2Fexample.org%2Farticle",
        );
        assert_eq!(unwrapped.as_deref(), Some("https://example.org/article"));
        assert_eq!(unwrap_bounce_tracker_url("https://example.org/login?next=https%3A%2F%2Fexample.org%2Fapp"), None);
    }
}

/// Partition HTTP cache / ETag keys by top-level site to defeat cross-site cache supercookies (Shark v2.2).
pub fn partition_cache_key(top_site: &str, resource_url: &str) -> String {
    let site = top_site.trim().to_ascii_lowercase();
    let res = resource_url.trim();
    format!("{site}::{res}")
}

/// Detect opaque high-entropy tracking tokens (`>= 24` chars with mixed character classes) in query parameters.
pub fn has_tracking_id_entropy(value: &str) -> bool {
    let v = value.trim();
    if v.len() < 24 {
        return false;
    }
    let mut digits = false;
    let mut upper = false;
    let mut lower = false;
    for b in v.bytes() {
        if b.is_ascii_digit() {
            digits = true;
        } else if b.is_ascii_uppercase() {
            upper = true;
        } else if b.is_ascii_lowercase() {
            lower = true;
        } else if b != b'-' && b != b'_' && b != b'.' {
            return false;
        }
    }
    let classes = (digits as u8) + (upper as u8) + (lower as u8);
    classes >= 2
}

/// Decide whether a cookie must be isolated into a CHIPS top-site partition (Shark v2.2).
#[inline]
pub fn should_isolate_cookie_partition(top_site: &str, cookie_domain: &str, partitioned: bool) -> bool {
    if partitioned {
        return true;
    }
    let top = top_site.trim().trim_start_matches('.').to_ascii_lowercase();
    let dom = cookie_domain.trim().trim_start_matches('.').to_ascii_lowercase();
    !top.is_empty() && !dom.is_empty() && top != dom && !top.ends_with(&format!(".{dom}"))
}

#[cfg(test)]
mod v36_shark_tests {
    use super::*;

    #[test]
    fn v36_shark_cache_partition_entropy_and_chips_work() {
        assert_eq!(
            partition_cache_key("Example.COM", "https://cdn.example.net/app.js"),
            "example.com::https://cdn.example.net/app.js"
        );
        assert!(has_tracking_id_entropy("aB9cD0eF1gH2iJ3kL4mN5oP6qR"));
        assert!(!has_tracking_id_entropy("short123"));
        assert!(!has_tracking_id_entropy("documentation-page-title-slug"));
        assert!(should_isolate_cookie_partition("news.example", "ads.tracker", false));
        assert!(should_isolate_cookie_partition("news.example", "news.example", true));
        assert!(!should_isolate_cookie_partition("sub.example.com", "example.com", false));
    }
}

/// Constant-time slice equality check for session tokens, CSP nonces, and SRI digests (Shark v2.3).
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Lightweight zero-regex Content-Security-Policy source check (`self`, `none`, `*`, host match) (Shark v2.3).
pub fn csp_allows_origin(policy_sources: &str, page_origin: &str, request_origin: &str) -> bool {
    let req = request_origin.trim().to_ascii_lowercase();
    let page = page_origin.trim().to_ascii_lowercase();
    for raw_tok in policy_sources.split_whitespace() {
        let tok = raw_tok.trim().to_ascii_lowercase();
        if tok == "'none'" {
            return false;
        }
        if tok == "*" {
            return true;
        }
        if tok == "'self'" && !page.is_empty() && req == page {
            return true;
        }
        if tok == req || (tok.starts_with("*.") && req.ends_with(&tok[1..])) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod v37_shark_tests {
    use super::*;

    #[test]
    fn v37_constant_time_and_csp_work() {
        assert!(constant_time_eq(b"nonce-abc123", b"nonce-abc123"));
        assert!(!constant_time_eq(b"nonce-abc123", b"nonce-abc124"));
        assert!(!constant_time_eq(b"short", b"longer"));

        assert!(csp_allows_origin("'self' https://cdn.example.org", "https://app.test", "https://app.test"));
        assert!(csp_allows_origin("'self' *.example.org", "https://app.test", "https://static.example.org"));
        assert!(!csp_allows_origin("'none' https://cdn.example.org", "https://app.test", "https://cdn.example.org"));
    }
}

/// Block unsafe top-level URI schemes (`javascript:`, `vbscript:`, `data:text/html`) before parsing or network access (Shark v2.4).
pub fn is_safe_navigation_scheme(raw_url: &str, custom_scheme: Option<&str>) -> bool {
    let trimmed = raw_url.trim().to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.starts_with("javascript:")
        || trimmed.starts_with("vbscript:")
        || trimmed.starts_with("data:text/html")
    {
        return false;
    }
    if trimmed.starts_with("https://")
        || trimmed.starts_with("http://")
        || trimmed.starts_with("about:")
        || trimmed.starts_with("osmium://")
    {
        return true;
    }
    if let Some(cs) = custom_scheme.map(str::trim).filter(|s| !s.is_empty()) {
        let prefix = format!("{}://", cs.to_ascii_lowercase());
        if trimmed.starts_with(&prefix) {
            return true;
        }
    }
    !trimmed.contains(':')
}

/// Zero-allocation 64-bit FNV-1a fingerprint over raw bytes for fast cache/allowlist keys (Shark v2.4).
#[inline]
pub fn fnv1a64_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod v38_shark_tests {
    use super::*;

    #[test]
    fn v38_navigation_scheme_guard_and_fnv1a_work() {
        assert!(!is_safe_navigation_scheme("javascript:alert(1)", Some("nova")));
        assert!(!is_safe_navigation_scheme("data:text/html,<script>evil()</script>", None));
        assert!(is_safe_navigation_scheme("nova://home", Some("nova")));
        assert!(is_safe_navigation_scheme("https://example.org", None));
        assert_eq!(fnv1a64_bytes(b"osmo"), fnv1a64_bytes(b"osmo"));
        assert_ne!(fnv1a64_bytes(b"osmo"), fnv1a64_bytes(b"osmium-sys"));
    }
}

/// Validate a Subresource Integrity metadata token (`sha256-`, `sha384-`, `sha512-`) (Shark v2.5).
pub fn parse_sri_token(token: &str) -> Option<(&str, &str)> {
    let t = token.trim();
    for alg in ["sha256", "sha384", "sha512"] {
        if let Some(rest) = t.strip_prefix(alg).and_then(|r| r.strip_prefix('-')) {
            if !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
            {
                return Some((alg, rest));
            }
        }
    }
    None
}

/// Return true when an `<link>` or `<script integrity="...">` attribute contains at least one valid SHA-256/384/512 digest (Shark v2.5).
pub fn has_supported_sri(integrity_attr: &str) -> bool {
    integrity_attr.split_whitespace().any(|tok| parse_sri_token(tok).is_some())
}

/// Extract strict `(scheme, host, port)` tuple for zero-alloc Same-Origin / CORS enforcement (Shark v2.5).
pub fn extract_origin_tuple(raw_url: &str) -> Option<(String, String, u16)> {
    let trimmed = raw_url.trim();
    let (scheme_raw, after) = trimmed.split_once("://")?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "https" | "wss" => 443,
        "http" | "ws" => 80,
        _ => return None,
    };
    let authority = after.split(&['/', '?', '#'][..]).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.is_empty() {
        return None;
    }
    if let Some((h, p)) = host_port.rsplit_once(':') {
        let port = p.parse::<u16>().ok()?;
        Some((scheme, h.to_ascii_lowercase(), port))
    } else {
        Some((scheme, host_port.to_ascii_lowercase(), default_port))
    }
}

#[cfg(test)]
mod v39_shark_tests {
    use super::*;

    #[test]
    fn v39_sri_validator_and_origin_tuple_work() {
        assert_eq!(parse_sri_token("sha256-AbC123+/="), Some(("sha256", "AbC123+/=")));
        assert_eq!(parse_sri_token("md5-deadbeef"), None);
        assert!(has_supported_sri("md5-bad sha384-xyz123=="));
        assert!(!has_supported_sri("sha1-legacy=="));

        assert_eq!(
            extract_origin_tuple("https://Example.ORG/watch?v=1"),
            Some(("https".into(), "example.org".into(), 443))
        );
        assert_eq!(
            extract_origin_tuple("http://localhost:3000/api"),
            Some(("http".into(), "localhost".into(), 3000))
        );
        assert_ne!(
            extract_origin_tuple("https://example.org"),
            extract_origin_tuple("http://example.org")
        );
    }
}

fn registrable_root_host(host: &str) -> &str {
    let trimmed = host.trim_end_matches('.');
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() <= 2 {
        return trimmed;
    }
    let idx = trimmed.len() - parts[parts.len() - 1].len() - parts[parts.len() - 2].len() - 1;
    &trimmed[idx..]
}

/// Check whether two URLs share a scheme and registrable site suffix for strict SameSite cookie checks (Shark v2.6).
pub fn is_same_site_url(a: &str, b: &str) -> bool {
    let Some((sa, ha, _)) = extract_origin_tuple(a) else { return false };
    let Some((sb, hb, _)) = extract_origin_tuple(b) else { return false };
    sa == sb && registrable_root_host(&ha) == registrable_root_host(&hb)
}

/// Block active/passive insecure `http:`/`ws:` subresources loaded from `https:` top-level origins (allows loopback) (Shark v2.6).
pub fn is_mixed_content_blocked(page_url: &str, subresource_url: &str) -> bool {
    let Some((page_scheme, _, _)) = extract_origin_tuple(page_url) else { return false };
    if page_scheme != "https" && page_scheme != "wss" {
        return false;
    }
    let Some((sub_scheme, sub_host, _)) = extract_origin_tuple(subresource_url) else { return false };
    if sub_scheme != "http" && sub_scheme != "ws" {
        return false;
    }
    !matches!(sub_host.as_str(), "localhost" | "127.0.0.1" | "[::1]")
}

#[cfg(test)]
mod v40_shark_tests {
    use super::*;

    #[test]
    fn v40_same_site_and_mixed_content_work() {
        assert!(is_same_site_url("https://www.youtube.com/watch", "https://m.youtube.com/feed"));
        assert!(!is_same_site_url("https://www.youtube.com", "https://evil.example"));
        assert!(!is_same_site_url("https://youtube.com", "http://youtube.com"));

        assert!(is_mixed_content_blocked("https://example.org", "http://cdn.example.org/app.js"));
        assert!(is_mixed_content_blocked("https://example.org", "ws://stream.example.org"));
        assert!(!is_mixed_content_blocked("https://example.org", "https://cdn.example.org/app.js"));
        assert!(!is_mixed_content_blocked("https://example.org", "http://localhost:3000/dev.js"));
    }
}

/// Extract a case-insensitive directive value from a Content-Security-Policy header (Shark v2.7).
pub fn parse_csp_directive<'a>(header: &'a str, directive: &str) -> Option<&'a str> {
    let target = directive.trim();
    for segment in header.split(';') {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let name = parts.next().unwrap_or("");
        if name.eq_ignore_ascii_case(target) {
            return Some(parts.next().unwrap_or("").trim());
        }
    }
    None
}

/// Enforce CSP `frame-ancestors` against clickjacking across `'none'`, `'self'`, and explicit origins (Shark v2.7).
pub fn is_csp_frame_ancestors_allowed(header: &str, page_url: &str, parent_origin: Option<&str>) -> bool {
    let Some(policy) = parse_csp_directive(header, "frame-ancestors") else {
        return true;
    };
    let tokens: Vec<&str> = policy.split_whitespace().collect();
    if tokens.is_empty() || tokens.iter().any(|t| t.eq_ignore_ascii_case("'none'")) {
        return false;
    }
    let Some(parent) = parent_origin else {
        return true;
    };
    let page_origin = extract_origin_tuple(page_url);
    let parent_tuple = extract_origin_tuple(parent);
    for tok in tokens {
        if tok == "*" {
            return true;
        }
        if tok.eq_ignore_ascii_case("'self'") && page_origin.is_some() && page_origin == parent_tuple {
            return true;
        }
        if let (Some(tok_tuple), Some(ref p_tuple)) = (extract_origin_tuple(tok), &parent_tuple) {
            if &tok_tuple == p_tuple {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod v41_shark_tests {
    use super::*;

    #[test]
    fn v41_csp_directive_and_frame_ancestors_work() {
        let csp = "default-src 'self'; frame-ancestors 'self' https://embed.example.org; script-src 'unsafe-inline'";
        assert_eq!(parse_csp_directive(csp, "SCRIPT-SRC"), Some("'unsafe-inline'"));
        assert!(is_csp_frame_ancestors_allowed(csp, "https://app.org/v", Some("https://app.org")));
        assert!(is_csp_frame_ancestors_allowed(csp, "https://app.org/v", Some("https://embed.example.org")));
        assert!(!is_csp_frame_ancestors_allowed(csp, "https://app.org/v", Some("https://evil.example")));
        assert!(!is_csp_frame_ancestors_allowed("frame-ancestors 'none'", "https://app.org/v", Some("https://app.org")));
    }
}

/// Apply `strict-origin-when-cross-origin` Referer scrubbing across origins and HTTPS->HTTP downgrades (Shark v2.8).
pub fn sanitize_referrer_for_origin(page_url: &str, target_url: &str) -> String {
    let Some(page_origin) = extract_origin_tuple(page_url) else {
        return String::new();
    };
    let Some(target_origin) = extract_origin_tuple(target_url) else {
        return String::new();
    };
    if page_origin.0 == "https" && target_origin.0 == "http" {
        return String::new();
    }
    if page_origin == target_origin {
        return page_url.split('#').next().unwrap_or(page_url).to_string();
    }
    let default_port = if page_origin.0 == "https" { 443 } else { 80 };
    if page_origin.2 == default_port {
        format!("{}://{}/", page_origin.0, page_origin.1)
    } else {
        format!("{}://{}:{}/", page_origin.0, page_origin.1, page_origin.2)
    }
}

#[cfg(test)]
mod v42_shark_tests {
    use super::*;

    #[test]
    fn v42_referrer_sanitizer_protects_cross_origin_paths() {
        assert_eq!(
            sanitize_referrer_for_origin("https://app.org/private/doc?token=secret#frag", "https://app.org/api"),
            "https://app.org/private/doc?token=secret"
        );
        assert_eq!(
            sanitize_referrer_for_origin("https://app.org/private/doc?token=secret", "https://cdn.other.org/a.js"),
            "https://app.org/"
        );
        assert_eq!(
            sanitize_referrer_for_origin("https://app.org/private", "http://insecure.other.org/"),
            ""
        );
    }
}

/// Evaluate an HTTP `Permissions-Policy` header for `feature` on `request_origin` relative to `document_url` (Shark v2.9).
/// Supports empty allowlists `()`, wildcard `*`, `self`, and quoted origin literals.
pub fn is_permissions_policy_allowed(
    header: &str,
    feature: &str,
    document_url: &str,
    request_origin: &str,
) -> bool {
    let target_feature = feature.trim().to_ascii_lowercase();
    let Some(doc_tuple) = extract_origin_tuple(document_url) else {
        return false;
    };
    let Some(req_tuple) = extract_origin_tuple(request_origin) else {
        return false;
    };
    for directive in header.split(',') {
        let Some((name, raw_value)) = directive.split_once('=') else {
            continue;
        };
        if name.trim().to_ascii_lowercase() != target_feature {
            continue;
        }
        let val = raw_value.trim();
        if val == "*" {
            return true;
        }
        let inner = val
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .unwrap_or(val)
            .trim();
        if inner.is_empty() {
            return false;
        }
        for token in inner.split_whitespace() {
            if token == "*" {
                return true;
            }
            if token.eq_ignore_ascii_case("self") && req_tuple == doc_tuple {
                return true;
            }
            let unquoted = token.trim_matches('"');
            if let Some(allowed) = extract_origin_tuple(unquoted) {
                if allowed == req_tuple {
                    return true;
                }
            }
        }
        return false;
    }
    true
}

#[cfg(test)]
mod v43_shark_tests {
    use super::*;

    #[test]
    fn v43_permissions_policy_enforces_hardware_allowlists() {
        let policy = r#"camera=(), microphone=(self), geolocation=(self "https://maps.example.org"), payment=*"#;
        assert!(!is_permissions_policy_allowed(policy, "camera", "https://app.org/", "https://app.org/"));
        assert!(is_permissions_policy_allowed(policy, "microphone", "https://app.org/", "https://app.org/"));
        assert!(!is_permissions_policy_allowed(policy, "microphone", "https://app.org/", "https://evil.org/"));
        assert!(is_permissions_policy_allowed(policy, "geolocation", "https://app.org/", "https://maps.example.org/"));
        assert!(is_permissions_policy_allowed(policy, "payment", "https://app.org/", "https://pay.other.org/"));
        assert!(is_permissions_policy_allowed(policy, "fullscreen", "https://app.org/", "https://other.org/"));
    }
}

/// Validate a CHIPS partitioned cookie boundary: requires secure HTTPS origins and valid hostnames (Shark v3.0).
pub fn is_cookie_partition_key_valid(top_level_site: &str, embedded_origin: &str) -> bool {
    let Some(top) = extract_origin_tuple(top_level_site) else {
        return false;
    };
    let Some(emb) = extract_origin_tuple(embedded_origin) else {
        return false;
    };
    if top.0 != "https" || emb.0 != "https" {
        return false;
    }
    !top.1.is_empty() && !emb.1.is_empty() && !top.1.contains(' ') && !emb.1.contains(' ')
}

#[cfg(test)]
mod v44_shark_tests {
    use super::*;

    #[test]
    fn v44_cookie_partition_key_requires_secure_origins() {
        assert!(is_cookie_partition_key_valid("https://news.example.org/", "https://cdn.other.org/"));
        assert!(!is_cookie_partition_key_valid("http://news.example.org/", "https://cdn.other.org/"));
        assert!(!is_cookie_partition_key_valid("https://news.example.org/", "http://cdn.other.org/"));
        assert!(!is_cookie_partition_key_valid("not-a-url", "https://cdn.other.org/"));
    }
}

/// Extract numeric `max-age` seconds from an HTTP `Strict-Transport-Security` header (Shark v3.1).
pub fn parse_hsts_max_age(header: &str) -> Option<u64> {
    for part in header.split(';') {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim().eq_ignore_ascii_case("max-age") {
            let cleaned = v.trim().trim_matches('"');
            return cleaned.parse::<u64>().ok();
        }
    }
    None
}

/// Return true if an HSTS header meets preload requirements (`max-age >= 31536000`, `includeSubDomains`, `preload`, Shark v3.1).
pub fn is_hsts_preload_candidate(header: &str) -> bool {
    let Some(max_age) = parse_hsts_max_age(header) else {
        return false;
    };
    if max_age < 31_536_000 {
        return false;
    }
    let mut has_subdomains = false;
    let mut has_preload = false;
    for part in header.split(';') {
        let token = part.trim();
        if token.eq_ignore_ascii_case("includesubdomains") {
            has_subdomains = true;
        } else if token.eq_ignore_ascii_case("preload") {
            has_preload = true;
        }
    }
    has_subdomains && has_preload
}

#[cfg(test)]
mod v45_shark_tests {
    use super::*;

    #[test]
    fn v45_hsts_parser_and_preload_check_work() {
        let strict = "max-age=63072000; includeSubDomains; preload";
        assert_eq!(parse_hsts_max_age(strict), Some(63_072_000));
        assert!(is_hsts_preload_candidate(strict));
        assert!(!is_hsts_preload_candidate("max-age=86400; includeSubDomains; preload"));
        assert!(!is_hsts_preload_candidate("max-age=63072000; preload"));
    }
}

/// Validate a CSP `nonce-<value>` token for base64/base64url alphabet and minimum 128-bit length (>= 22 chars, Shark v3.2).
pub fn is_csp_nonce_valid(nonce: &str) -> bool {
    if nonce.len() < 22 || nonce.len() > 256 {
        return false;
    }
    nonce
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

#[cfg(test)]
mod v46_shark_tests {
    use super::*;

    #[test]
    fn v46_csp_nonce_validator_checks_length_and_charset() {
        assert!(is_csp_nonce_valid("rAnd0mN0nceValue123456=="));
        assert!(!is_csp_nonce_valid("shortNonce"));
        assert!(!is_csp_nonce_valid("bad nonce with spaces 12345"));
    }
}

/// Return true if `method` is a Fetch-spec CORS-safelisted HTTP method (`GET`, `HEAD`, `POST`, Shark v3.3).
#[inline]
pub fn is_cors_method_safelisted(method: &str) -> bool {
    let m = method.trim();
    m.eq_ignore_ascii_case("GET")
        || m.eq_ignore_ascii_case("HEAD")
        || m.eq_ignore_ascii_case("POST")
}

#[cfg(test)]
mod v47_shark_tests {
    use super::*;

    #[test]
    fn v47_cors_method_safelist_matches_fetch_spec() {
        assert!(is_cors_method_safelisted("GET"));
        assert!(is_cors_method_safelisted("head"));
        assert!(is_cors_method_safelisted("POST"));
        assert!(!is_cors_method_safelisted("DELETE"));
        assert!(!is_cors_method_safelisted("PATCH"));
    }
}

/// Check whether a MIME `Content-Type` is safe for passive subresources under `X-Content-Type-Options: nosniff` (Shark v3.4).
/// Rejects active executable/markup types like HTML, JavaScript, XML, and SVG.
pub fn is_content_type_nosniff_safe(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if essence.is_empty() {
        return false;
    }
    !matches!(
        essence.as_str(),
        "text/html"
            | "application/xhtml+xml"
            | "text/xml"
            | "application/xml"
            | "image/svg+xml"
            | "text/javascript"
            | "application/javascript"
            | "application/x-javascript"
    )
}

#[cfg(test)]
mod v48_shark_tests {
    use super::*;

    #[test]
    fn v48_nosniff_passive_mime_filter_blocks_active_types() {
        assert!(is_content_type_nosniff_safe("image/png"));
        assert!(is_content_type_nosniff_safe("application/octet-stream; charset=binary"));
        assert!(!is_content_type_nosniff_safe("text/html; charset=utf-8"));
        assert!(!is_content_type_nosniff_safe("image/svg+xml"));
        assert!(!is_content_type_nosniff_safe("application/javascript"));
    }
}

/// Validate an HTTP cookie name per RFC 6265 token rules (rejects empty, controls, and delimiters, Shark v3.5).
pub fn is_valid_cookie_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    name.bytes().all(|b| {
        b.is_ascii_graphic()
            && !matches!(
                b,
                b'(' | b')' | b'<' | b'>' | b'@' | b',' | b';' | b':' | b'\\' | b'"' | b'/' | b'[' | b']' | b'?' | b'=' | b'{' | b'}'
            )
    })
}

#[cfg(test)]
mod v49_shark_tests {
    use super::*;

    #[test]
    fn v49_cookie_name_validator_enforces_token_chars() {
        assert!(is_valid_cookie_name("__Host-session"));
        assert!(is_valid_cookie_name("osmium_theme"));
        assert!(!is_valid_cookie_name(""));
        assert!(!is_valid_cookie_name("bad;name"));
        assert!(!is_valid_cookie_name("has space"));
    }
}





