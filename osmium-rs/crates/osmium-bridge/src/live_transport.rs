//! Feature-gated (`--features live-net`) host TLS 1.3 + HTTP/2 (+ optional HTTP/3 QUIC)
//! socket transport backed by `reqwest` + `rustls`.
//!
//! Redirects are disabled inside `reqwest` so Osmium's `RedirectGuard`, Aegis rules,
//! CSP checks, and `HttpCache` run on every navigation hop.

use std::io::Read;
use std::time::Duration;

use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use reqwest::redirect::Policy;

use crate::net::{Method, NetTransport, Request, Response, TransportCapabilities};

pub struct LiveNetTransport {
    client: Client,
    http3_enabled: bool,
}

impl LiveNetTransport {
    pub fn new(user_agent: &str) -> Result<Self, String> {
        let client = Client::builder()
            .user_agent(user_agent)
            .redirect(Policy::none())
            .tcp_nodelay(true)
            .pool_max_idle_per_host(12)
            .http2_adaptive_window(true)
            .gzip(true)
            .brotli(true)
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| format!("failed to initialize rustls/http2 client: {e}"))?;
        Ok(Self { client, http3_enabled: cfg!(feature = "http3") })
    }
}

impl NetTransport for LiveNetTransport {
    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities {
            http1_1: true,
            http2: true,
            http3_quic: self.http3_enabled,
            tls1_3: true,
            brotli: true,
            websocket: false,
        }
    }

    fn fetch(&self, req: &Request) -> Result<Response, String> {
        let mut headers = HeaderMap::new();
        for (k, v) in &req.headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| format!("invalid header name: {e}"))?;
            let val = HeaderValue::from_str(v).map_err(|e| format!("invalid header value: {e}"))?;
            headers.insert(name, val);
        }

        let mut builder = match req.method {
            Method::Get => self.client.get(&req.url),
            Method::Post => self.client.post(&req.url),
            Method::Head => self.client.head(&req.url),
        };
        builder = builder
            .headers(headers)
            .timeout(Duration::from_millis(req.timeout_ms as u64));

        if let Some(body) = &req.body {
            builder = builder.body(body.clone());
        }

        let resp = builder.send().map_err(|e| format!("network request failed: {e}"))?;
        let final_url = resp.url().to_string();
        let status = resp.status().as_u16();
        let reason = resp.status().canonical_reason().unwrap_or("").to_string();
        let resp_headers = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.as_str().to_string(), s.to_string())))
            .collect();

        let limit = req.max_bytes.saturating_add(1);
        let mut body = Vec::with_capacity(limit.min(64 * 1024));
        resp.take(limit as u64)
            .read_to_end(&mut body)
            .map_err(|e| format!("failed reading response body: {e}"))?;
        let truncated = body.len() > req.max_bytes;
        if truncated {
            body.truncate(req.max_bytes);
        }

        Ok(Response {
            url: final_url,
            status,
            reason,
            headers: resp_headers,
            body,
            truncated,
        })
    }
}
