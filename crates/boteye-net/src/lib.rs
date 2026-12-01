#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use boteye_core::arena::MAX_RAW_HTML_BYTES;
use futures_util::StreamExt;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::lookup_host;
use tokio::process::Command;
use tokio::sync::Semaphore;
use url::Url;

pub const HONEST_USER_AGENT: &str = "boteye/0.1 (+https://github.com/wndi1130-dot/boteye)";

#[derive(Debug, Error)]
pub enum FetchError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("unsupported URL scheme (only http/https allowed): {0}")]
    UnsupportedScheme(String),
    #[error("SSRF guard blocked private/loopback address {ip} for host {host}")]
    SsrfBlocked { host: String, ip: IpAddr },
    #[error(
        "Chesterton Fence C5: custom bot-UA probe requires explicit --i-own-this-domain confirmation"
    )]
    OwnershipGateRequired,
    #[error("payload exceeded post-decompression hard cap ({cap} bytes)")]
    PayloadTooLarge { cap: usize },
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("DNS lookup failed for {host}: {reason}")]
    Dns { host: String, reason: String },
    #[error("external Chrome render failed: {0}")]
    ChromeRender(String),
}

#[derive(Debug, Clone)]
pub struct FetchConfig {
    pub max_inflight: usize,
    pub max_per_host: usize,
    pub max_raw_bytes: usize,
    pub connect_timeout: Duration,
    pub total_timeout: Duration,
    pub max_redirects: usize,
    pub allow_local: bool,
    pub i_own_this_domain: bool,
    pub probe_user_agent: Option<String>,
}

impl Default for FetchConfig {
    fn default() -> Self {
        Self {
            max_inflight: 16,
            max_per_host: 2,
            max_raw_bytes: MAX_RAW_HTML_BYTES,
            connect_timeout: Duration::from_secs(4),
            total_timeout: Duration::from_secs(15),
            max_redirects: 5,
            allow_local: false,
            i_own_this_domain: false,
            probe_user_agent: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchedBundle {
    pub requested_url: String,
    pub final_url: String,
    pub target_path: String,
    pub http_status: u16,
    pub raw_html: Vec<u8>,
    pub rendered_html: Option<Vec<u8>>,
    pub robots_txt: Option<String>,
    pub llms_txt_exists: Option<bool>,
    pub llms_txt_content_type: Option<String>,
    pub response_x_robots_tag: Option<String>,
    pub response_vary: Option<String>,
    pub response_content_signal: Option<String>,
    pub ip_verification_note: String,
}

pub struct BoundedFetcher {
    client: reqwest::Client,
    config: FetchConfig,
    global_sem: Arc<Semaphore>,
    host_sems: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl BoundedFetcher {
    pub fn new(config: FetchConfig) -> Result<Self, FetchError> {
        if config.probe_user_agent.is_some() && !config.i_own_this_domain {
            return Err(FetchError::OwnershipGateRequired);
        }

        let max_hops = config.max_redirects.clamp(1, 10);
        let redirect_policy = Policy::custom(move |attempt| {
            if attempt.previous().len() >= max_hops {
                return attempt.error("redirect hop cap exceeded");
            }
            let next_str = attempt.url().as_str();
            let mut seen = HashSet::new();
            for prev in attempt.previous() {
                seen.insert(prev.as_str());
            }
            if seen.contains(next_str) {
                return attempt.error("redirect loop detected");
            }
            attempt.follow()
        });

        let ua = config
            .probe_user_agent
            .clone()
            .unwrap_or_else(|| HONEST_USER_AGENT.to_string());

        let client = reqwest::Client::builder()
            .user_agent(ua)
            .connect_timeout(config.connect_timeout)
            .timeout(config.total_timeout)
            .pool_max_idle_per_host(16)
            .redirect(redirect_policy)
            .build()?;

        let inflight = config.max_inflight.clamp(1, 64);
        Ok(Self {
            client,
            config,
            global_sem: Arc::new(Semaphore::new(inflight)),
            host_sems: Mutex::new(HashMap::new()),
        })
    }

    fn host_semaphore(&self, host: &str) -> Arc<Semaphore> {
        let per_host = self.config.max_per_host.clamp(1, 4);
        let mut guard = self
            .host_sems
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .entry(host.to_ascii_lowercase())
            .or_insert_with(|| Arc::new(Semaphore::new(per_host)))
            .clone()
    }

    async fn check_ssrf(&self, url: &Url) -> Result<(), FetchError> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(FetchError::UnsupportedScheme(url.scheme().to_string()));
        }
        let host = url
            .host_str()
            .ok_or_else(|| FetchError::InvalidUrl(url.to_string()))?;
        if self.config.allow_local {
            return Ok(());
        }
        let port = url.port_or_known_default().unwrap_or(80);
        let addrs = lookup_host((host, port))
            .await
            .map_err(|e| FetchError::Dns {
                host: host.to_string(),
                reason: e.to_string(),
            })?;
        for sock in addrs {
            let ip = sock.ip();
            if is_disallowed_ip(ip) {
                return Err(FetchError::SsrfBlocked {
                    host: host.to_string(),
                    ip,
                });
            }
        }
        Ok(())
    }

    async fn get_bounded_bytes(
        &self,
        url: &Url,
        max_bytes: usize,
    ) -> Result<(u16, Url, reqwest::header::HeaderMap, Vec<u8>), FetchError> {
        self.check_ssrf(url).await?;
        let host = url.host_str().unwrap_or("unknown");
        let _global = self
            .global_sem
            .acquire()
            .await
            .map_err(|_| FetchError::InvalidUrl("semaphore closed".to_string()))?;
        let h_sem = self.host_semaphore(host);
        let _per_host = h_sem
            .acquire()
            .await
            .map_err(|_| FetchError::InvalidUrl("host semaphore closed".to_string()))?;

        let resp = self
            .client
            .get(url.clone())
            .header(
                reqwest::header::ACCEPT,
                "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
            )
            .send()
            .await?;

        let status = resp.status().as_u16();
        let final_url = resp.url().clone();
        let headers = resp.headers().clone();

        // Stream chunks and enforce strict post-decompression cap against zip/Brotli bombs.
        let mut buf = Vec::with_capacity(64 * 1024);
        let mut stream = resp.bytes_stream();
        while let Some(item) = stream.next().await {
            let chunk = item?;
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(FetchError::PayloadTooLarge { cap: max_bytes });
            }
            buf.extend_from_slice(&chunk);
        }

        Ok((status, final_url, headers, buf))
    }

    /// Fetches target page HTML, origin /robots.txt, /llms.txt (checked for non-HTML content-type),
    /// and optionally rendered DOM via external local Chrome (--headless=new --dump-dom).
    pub async fn fetch_bundle(
        &self,
        raw_url: &str,
        render_chrome: bool,
    ) -> Result<FetchedBundle, FetchError> {
        let parsed = Url::parse(raw_url).map_err(|e| FetchError::InvalidUrl(e.to_string()))?;
        let (status, final_url, headers, raw_html) = self
            .get_bounded_bytes(&parsed, self.config.max_raw_bytes)
            .await?;

        let header_str = |name: &str| -> Option<String> {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string)
        };
        let response_x_robots_tag = header_str("x-robots-tag");
        let response_vary = header_str("vary");
        let response_content_signal = header_str("content-signal");

        let origin = format!(
            "{}://{}",
            final_url.scheme(),
            final_url.host_str().unwrap_or_default()
        );
        let origin_with_port = match final_url.port() {
            Some(p) => format!("{origin}:{p}"),
            None => origin,
        };

        // Fetch /robots.txt (capped at 256 KiB)
        let robots_txt = match Url::parse(&format!("{origin_with_port}/robots.txt")) {
            Ok(ru) => match self.get_bounded_bytes(&ru, 256 * 1024).await {
                Ok((200..=299, _, _, bytes)) => Some(String::from_utf8_lossy(&bytes).into_owned()),
                _ => None,
            },
            Err(_) => None,
        };

        // Check /llms.txt (and subpath /<first-seg>/llms.txt for GitHub Pages project sites)
        let (llms_txt_exists, llms_txt_content_type) =
            self.check_llms_txt(&origin_with_port, &final_url).await;

        let rendered_html = if render_chrome && (200..=299).contains(&status) {
            render_dom_via_chrome(final_url.as_str(), self.config.max_raw_bytes)
                .await
                .ok()
        } else {
            None
        };

        let ip_verification_note = if self.config.probe_user_agent.is_some() {
            "unverified-local-probe: confirm WAF/403 behavior against server/CDN bot IP logs (rDNS/IP ranges)".to_string()
        } else {
            "honest-ua-fetch: robots.txt simulated deterministically per RFC 9309 without UA spoofing".to_string()
        };

        Ok(FetchedBundle {
            requested_url: raw_url.to_string(),
            target_path: final_url.path().to_string(),
            final_url: final_url.to_string(),
            http_status: status,
            raw_html,
            rendered_html,
            robots_txt,
            llms_txt_exists: Some(llms_txt_exists),
            llms_txt_content_type,
            response_x_robots_tag,
            response_vary,
            response_content_signal,
            ip_verification_note,
        })
    }

    async fn check_llms_txt(&self, origin: &str, final_url: &Url) -> (bool, Option<String>) {
        let mut candidates = vec![format!("{origin}/llms.txt")];
        let mut segs = final_url.path().split('/').filter(|s| !s.is_empty());
        if let Some(first) = segs.next()
            && !first.contains('.')
        {
            candidates.push(format!("{origin}/{first}/llms.txt"));
        }

        for cand in candidates {
            if let Ok(u) = Url::parse(&cand)
                && let Ok((200..=299, _, hdrs, bytes)) =
                    self.get_bounded_bytes(&u, 256 * 1024).await
            {
                let ct = hdrs
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(ToString::to_string);
                let looks_html = bytes.iter().take(128).copied().collect::<Vec<_>>();
                let head_lc = String::from_utf8_lossy(&looks_html).to_ascii_lowercase();
                if head_lc.contains("<!doctype html") || head_lc.contains("<html") {
                    return (true, Some("text/html (SPA fallback)".to_string()));
                }
                return (true, ct);
            }
        }
        (false, None)
    }
}

fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (oct[0] == 100 && (64..=127).contains(&oct[1])) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

pub fn find_local_chrome() -> Option<PathBuf> {
    let candidates = [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ];
    for c in candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

/// Captures JS-rendered DOM using an existing system Chrome/Edge binary (never bundles Chromium).
/// Enforces kill_on_drop(true), 18s wall timeout, and max_bytes output cap.
pub async fn render_dom_via_chrome(url: &str, max_bytes: usize) -> Result<Vec<u8>, FetchError> {
    let chrome = find_local_chrome()
        .ok_or_else(|| FetchError::ChromeRender("no local Chrome/Edge binary found".to_string()))?;

    let mut cmd = Command::new(chrome);
    cmd.args([
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--virtual-time-budget=5000",
        "--dump-dom",
        url,
    ])
    .kill_on_drop(true)
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::null());

    let output = tokio::time::timeout(Duration::from_secs(18), cmd.output())
        .await
        .map_err(|_| {
            FetchError::ChromeRender("Chrome headless render timed out (18s)".to_string())
        })?
        .map_err(|e| FetchError::ChromeRender(e.to_string()))?;

    if !output.status.success() || output.stdout.is_empty() {
        return Err(FetchError::ChromeRender(format!(
            "Chrome exited with status {:?}",
            output.status.code()
        )));
    }
    if output.stdout.len() > max_bytes {
        Ok(output.stdout[..max_bytes].to_vec())
    } else {
        Ok(output.stdout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ownership_gate_blocks_bot_ua_probe_without_flag() {
        let cfg = FetchConfig {
            probe_user_agent: Some("OAI-SearchBot/1.0".to_string()),
            i_own_this_domain: false,
            ..FetchConfig::default()
        };
        let res = BoundedFetcher::new(cfg);
        assert!(matches!(res, Err(FetchError::OwnershipGateRequired)));
    }

    #[test]
    fn ssrf_guard_identifies_private_and_loopback_ips() {
        assert!(is_disallowed_ip(IpAddr::V4(std::net::Ipv4Addr::new(
            127, 0, 0, 1
        ))));
        assert!(is_disallowed_ip(IpAddr::V4(std::net::Ipv4Addr::new(
            10, 0, 0, 5
        ))));
        assert!(is_disallowed_ip(IpAddr::V4(std::net::Ipv4Addr::new(
            169, 254, 169, 254
        ))));
        assert!(is_disallowed_ip(IpAddr::V4(std::net::Ipv4Addr::new(
            100, 64, 1, 1
        ))));
        assert!(!is_disallowed_ip(IpAddr::V4(std::net::Ipv4Addr::new(
            1, 1, 1, 1
        ))));
    }
}
