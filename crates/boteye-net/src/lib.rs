#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boteye_core::arena::MAX_RAW_HTML_BYTES;
use futures_util::StreamExt;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout, timeout_at};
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
    #[error("render output exceeded hard cap ({cap} bytes)")]
    TooLarge { cap: usize },
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("DNS lookup failed for {host}: {reason}")]
    Dns { host: String, reason: String },
    #[error("request timed out")]
    Timeout,
    #[error("redirect chain exceeded configured max of {0} hops")]
    TooManyRedirects(usize),
    #[error("redirect loop detected at {0}")]
    RedirectLoop(String),
    #[error("invalid redirect target: {0}")]
    InvalidRedirect(String),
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

/// Distinguishes "robots.txt says allow all / disallow all" (a real 2xx body)
/// from "there is no robots.txt" (404/410) and "we could not tell" (5xx,
/// transport error, timeout, size cap). Masking the last class as `Absent`
/// would silently flip the audit verdict, so it is carried explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RobotsFetchStatus {
    Fetched,
    Absent,
    Unavailable(String),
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
    pub robots_status: RobotsFetchStatus,
    pub llms_txt_exists: Option<bool>,
    pub llms_txt_content_type: Option<String>,
    pub response_x_robots_tag: Option<String>,
    pub response_vary: Option<String>,
    pub response_content_signal: Option<String>,
    pub ip_verification_note: String,
}

pub struct BoundedFetcher {
    config: FetchConfig,
    user_agent: String,
    global_sem: Arc<Semaphore>,
    host_sems: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl BoundedFetcher {
    pub fn new(config: FetchConfig) -> Result<Self, FetchError> {
        if config.probe_user_agent.is_some() && !config.i_own_this_domain {
            return Err(FetchError::OwnershipGateRequired);
        }

        let ua = config
            .probe_user_agent
            .clone()
            .unwrap_or_else(|| HONEST_USER_AGENT.to_string());

        let inflight = config.max_inflight.clamp(1, 64);
        Ok(Self {
            config,
            user_agent: ua,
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

    /// Validates the scheme and resolves + SSRF-checks every address for one hop.
    /// Returns the host key and the exact validated address list to pin.
    async fn resolve_hop(
        &self,
        url: &Url,
        deadline: Instant,
    ) -> Result<(String, Vec<SocketAddr>), FetchError> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(FetchError::UnsupportedScheme(url.scheme().to_string()));
        }
        let host = url
            .host_str()
            .ok_or_else(|| FetchError::InvalidUrl(url.to_string()))?
            .to_string();
        let port = url.port_or_known_default().unwrap_or(80);
        let addrs = resolve_and_validate(&host, port, self.config.allow_local, deadline).await?;
        Ok((host, addrs))
    }

    /// Resolves a `Location` header value, joins it against the current URL,
    /// enforces an http(s)-only policy, and re-runs the full SSRF + DNS check
    /// BEFORE any bytes are sent to the redirect target.
    async fn follow_redirect(
        &self,
        base: &Url,
        location: &str,
        deadline: Instant,
    ) -> Result<(Url, String, Vec<SocketAddr>), FetchError> {
        let next = base.join(location).map_err(|e| {
            FetchError::InvalidRedirect(format!("{location} (relative to {base}): {e}"))
        })?;
        if !matches!(next.scheme(), "http" | "https") {
            return Err(FetchError::UnsupportedScheme(next.scheme().to_string()));
        }
        let (host, addrs) = self.resolve_hop(&next, deadline).await?;
        Ok((next, host, addrs))
    }

    /// Builds a one-hop client whose DNS resolver is pre-seeded with exactly the
    /// addresses we validated. Any lookup for a different name fails closed, so
    /// reqwest can never perform an unpinned second resolution (DNS rebinding).
    fn build_pinned_client(
        &self,
        host: &str,
        addrs: &[SocketAddr],
    ) -> Result<reqwest::Client, FetchError> {
        let resolver = PinningResolver {
            host: host.to_string(),
            addrs: addrs.to_vec(),
        };
        reqwest::Client::builder()
            .user_agent(self.user_agent.clone())
            .connect_timeout(self.config.connect_timeout)
            .pool_max_idle_per_host(4)
            .redirect(Policy::none())
            // Never let HTTP(S)_PROXY/ALL_PROXY from the environment route
            // traffic through an unvalidated intermediary.
            .no_proxy()
            .dns_resolver(Arc::new(resolver))
            .build()
            .map_err(FetchError::Http)
    }

    async fn get_bounded_bytes(
        &self,
        url: &Url,
        max_bytes: usize,
    ) -> Result<(u16, Url, reqwest::header::HeaderMap, Vec<u8>), FetchError> {
        self.get_bounded_bytes_with_first_hop(url, max_bytes, None)
            .await
    }

    async fn get_bounded_bytes_with_first_hop(
        &self,
        url: &Url,
        max_bytes: usize,
        initial_pinned: Option<(String, Vec<SocketAddr>)>,
    ) -> Result<(u16, Url, reqwest::header::HeaderMap, Vec<u8>), FetchError> {
        let deadline = Instant::now() + self.config.total_timeout;

        let _global = timeout_at(deadline, self.global_sem.acquire())
            .await
            .map_err(|_| FetchError::Timeout)?
            .map_err(|_| FetchError::InvalidUrl("global semaphore closed".to_string()))?;

        let mut current = url.clone();
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(current.as_str().to_string());
        let mut hops = 0usize;
        let mut pinned: Option<(String, Vec<SocketAddr>)> = initial_pinned;

        loop {
            let (host, addrs) = match pinned.take() {
                Some(hop) => hop,
                None => self.resolve_hop(&current, deadline).await?,
            };

            let host_sem = self.host_semaphore(&host);
            let _per_host = timeout_at(deadline, host_sem.acquire_owned())
                .await
                .map_err(|_| FetchError::Timeout)?
                .map_err(|_| FetchError::InvalidUrl("host semaphore closed".to_string()))?;

            let client = self.build_pinned_client(&host, &addrs)?;
            let resp = timeout_at(
                deadline,
                client
                    .get(current.clone())
                    .header(
                        reqwest::header::ACCEPT,
                        "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
                    )
                    .send(),
            )
            .await
            .map_err(|_| FetchError::Timeout)??;

            let status = resp.status().as_u16();
            let headers = resp.headers().clone();

            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hops >= self.config.max_redirects {
                    return Err(FetchError::TooManyRedirects(self.config.max_redirects));
                }
                let location = headers
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| {
                        FetchError::InvalidRedirect(
                            "redirect response had missing or non-ASCII Location header"
                                .to_string(),
                        )
                    })?
                    .to_string();
                let (next, next_host, next_addrs) =
                    self.follow_redirect(&current, &location, deadline).await?;
                if !visited.insert(next.as_str().to_string()) {
                    return Err(FetchError::RedirectLoop(next.to_string()));
                }
                hops += 1;
                current = next;
                pinned = Some((next_host, next_addrs));
                continue;
            }

            // Stream chunks and enforce a strict post-decompression cap against
            // zip/Brotli bombs, bounded by the same end-to-end deadline.
            let mut buf = Vec::with_capacity(64 * 1024);
            let mut stream = resp.bytes_stream();
            loop {
                match timeout_at(deadline, stream.next())
                    .await
                    .map_err(|_| FetchError::Timeout)?
                {
                    Some(Ok(chunk)) => {
                        if buf.len().saturating_add(chunk.len()) > max_bytes {
                            return Err(FetchError::PayloadTooLarge { cap: max_bytes });
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    Some(Err(e)) => return Err(FetchError::Http(e)),
                    None => break,
                }
            }

            return Ok((status, current, headers, buf));
        }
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
            let vals: Vec<String> = headers
                .get_all(name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if vals.is_empty() {
                None
            } else {
                Some(vals.join("\n"))
            }
        };
        let response_x_robots_tag = header_str("x-robots-tag");
        let response_vary = header_str("vary");
        let response_content_signal = header_str("content-signal");

        let origin_with_port = final_url.origin().ascii_serialization();

        // Fetch /robots.txt (capped at 256 KiB). 404/410 means "absent", while
        // everything else non-2xx is "unavailable" and must not be mistaken for
        // a permissive file.
        let (robots_txt, robots_status) =
            match Url::parse(&format!("{origin_with_port}/robots.txt")) {
                Ok(ru) => match self.get_bounded_bytes(&ru, 256 * 1024).await {
                    Ok((200..=299, _, _, bytes)) => (
                        Some(String::from_utf8_lossy(&bytes).into_owned()),
                        RobotsFetchStatus::Fetched,
                    ),
                    Ok((404 | 410, _, _, _)) => (None, RobotsFetchStatus::Absent),
                    Ok((other, _, _, _)) => (
                        None,
                        RobotsFetchStatus::Unavailable(format!(
                            "unexpected HTTP status {other} for /robots.txt"
                        )),
                    ),
                    Err(e) => (None, RobotsFetchStatus::Unavailable(e.to_string())),
                },
                Err(e) => (
                    None,
                    RobotsFetchStatus::Unavailable(format!("invalid /robots.txt URL: {e}")),
                ),
            };

        // Check /llms.txt (and subpath /<first-seg>/llms.txt for GitHub Pages project sites)
        let (llms_txt_exists, llms_txt_content_type) =
            self.check_llms_txt(&origin_with_port, &final_url).await;

        let rendered_html = if render_chrome && (200..=299).contains(&status) {
            Some(render_dom_via_chrome(final_url.as_str(), &self.config).await?)
        } else {
            None
        };

        let ip_verification_note = if self.config.probe_user_agent.is_some() {
            "unverified-local-probe: confirm WAF/403 behavior against server/CDN bot IP logs (rDNS/IP ranges)".to_string()
        } else {
            "honest-ua-fetch: robots.txt simulated deterministically per RFC 9309 without UA spoofing".to_string()
        };

        // RFC 9309 matches `/path?query`; stripping the query would make rules
        // such as `Disallow: /*.pdf$` miss `/docs/report.pdf?v=2`.
        let mut target_path = final_url.path().to_string();
        if let Some(query) = final_url.query() {
            target_path.push('?');
            target_path.push_str(query);
        }

        Ok(FetchedBundle {
            requested_url: raw_url.to_string(),
            target_path,
            final_url: final_url.to_string(),
            http_status: status,
            raw_html,
            rendered_html,
            robots_txt,
            robots_status,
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

/// A `reqwest::dns::Resolve` that only ever returns the addresses validated for
/// one host. A lookup for any other name fails closed instead of falling back to
/// the system resolver.
struct PinningResolver {
    host: String,
    addrs: Vec<SocketAddr>,
}

impl Resolve for PinningResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let want = self.host.trim_end_matches('.').to_ascii_lowercase();
        let got = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        let addrs = self.addrs.clone();
        Box::pin(async move {
            if got == want {
                Ok(Box::new(addrs.into_iter()) as Addrs)
            } else {
                let err: Box<dyn std::error::Error + Send + Sync> = Box::new(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("host {got} was not pinned for this hop"),
                ));
                Err(err)
            }
        })
    }
}

/// Resolves a host and rejects it if *any* returned address is private/loopback.
/// Literal IPs are validated without a lookup. Every network wait is bounded by
/// the caller's end-to-end deadline.
async fn resolve_and_validate(
    host: &str,
    port: u16,
    allow_local: bool,
    deadline: Instant,
) -> Result<Vec<SocketAddr>, FetchError> {
    // `Url::host_str` keeps the brackets of an IPv6 literal. Windows resolves them,
    // glibc does not, so parse the bare address instead of asking the resolver.
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if !allow_local && is_disallowed_ip(ip) {
            return Err(FetchError::SsrfBlocked {
                host: host.to_string(),
                ip,
            });
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let lookup = timeout_at(deadline, lookup_host((host, port)))
        .await
        .map_err(|_| FetchError::Timeout)?
        .map_err(|e| FetchError::Dns {
            host: host.to_string(),
            reason: e.to_string(),
        })?;
    let addrs: Vec<SocketAddr> = lookup.collect();
    if addrs.is_empty() {
        return Err(FetchError::Dns {
            host: host.to_string(),
            reason: "no addresses returned".to_string(),
        });
    }
    if !allow_local {
        for addr in &addrs {
            if is_disallowed_ip(addr.ip()) {
                return Err(FetchError::SsrfBlocked {
                    host: host.to_string(),
                    ip: addr.ip(),
                });
            }
        }
    }
    Ok(addrs)
}

fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_v4(v4),
        IpAddr::V6(v6) => {
            // IPv4-mapped (::ffff:a.b.c.d) must be judged on the embedded v4.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_disallowed_v4(v4);
            }

            let seg = v6.segments();

            // Deprecated IPv4-compatible form (::a.b.c.d), excluding :: and ::1
            // which are handled by the unspecified/loopback checks below.
            if seg[0..6].iter().all(|s| *s == 0) && !(seg[6] == 0 && seg[7] <= 1) {
                let v4 = Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    seg[6] as u8,
                    (seg[7] >> 8) as u8,
                    seg[7] as u8,
                );
                if is_disallowed_v4(v4) {
                    return true;
                }
            }

            // 6to4 (2002::/16) embeds an IPv4 address in its next 32 bits.
            if seg[0] == 0x2002 {
                let v4 = Ipv4Addr::new(
                    (seg[1] >> 8) as u8,
                    seg[1] as u8,
                    (seg[2] >> 8) as u8,
                    seg[2] as u8,
                );
                if is_disallowed_v4(v4) {
                    return true;
                }
            }

            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (seg[0] == 0x0064 && seg[1] == 0xff9b) // NAT64 64:ff9b::/96 and 64:ff9b:1::/48
                || (seg[0] == 0x2001 && seg[1] == 0x0000) // Teredo 2001::/32
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation 2001:db8::/32
                || (seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0) // benchmarking 2001:2::/48
        }
    }
}

fn is_disallowed_v4(v4: Ipv4Addr) -> bool {
    let oct = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || oct[0] == 0 // 0.0.0.0/8 ("this" network)
        || (oct[0] == 100 && (64..=127).contains(&oct[1])) // CGNAT 100.64.0.0/10
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)) // benchmarking 198.18.0.0/15
        || (oct[0] == 192 && oct[1] == 0 && (oct[2] == 0 || oct[2] == 2)) // IETF protocol / TEST-NET-1
        || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100) // TEST-NET-2
        || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113) // TEST-NET-3
        || oct[0] >= 240 // reserved 240.0.0.0/4 including broadcast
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

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// In-process localhost forward proxy used to sandbox Chrome's subresource
/// fetches. Every CONNECT / absolute-URI request is re-validated against the
/// same SSRF policy as the main fetcher, and the proxy only dials the validated
/// addresses itself (Chrome never talks to the origin directly).
pub(crate) struct ChromeProxy {
    port: u16,
    handle: Option<tokio::task::JoinHandle<()>>,
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl ChromeProxy {
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// Signals the accept loop to stop and waits (bounded) for already-spawned
    /// connection tasks to drain. Without this, dropping the proxy would abort
    /// the listener and silently detach in-flight `handle_proxy_conn` tasks.
    pub(crate) async fn shutdown(mut self) {
        let _ = self.shutdown.send(true);
        if let Some(handle) = self.handle.take() {
            let _ = timeout(Duration::from_secs(3), handle).await;
        }
    }
}

impl Drop for ChromeProxy {
    fn drop(&mut self) {
        // Signal a graceful drain. The accept loop observes this, stops
        // accepting, then joins (bounded) or aborts its connection tasks.
        let _ = self.shutdown.send(true);
        if let Some(handle) = self.handle.take() {
            // Detach rather than abort so graceful drain can complete; the
            // loop itself is bounded by the shutdown grace period.
            drop(handle);
        }
    }
}

async fn start_gating_proxy(allow_local: bool) -> Result<ChromeProxy, FetchError> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| FetchError::ChromeRender(format!("gating proxy bind failed: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| FetchError::ChromeRender(format!("gating proxy addr failed: {e}")))?
        .port();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    // Sender dropped also means we should stop.
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
                        break;
                    };
                    conns.spawn(handle_proxy_conn(stream, allow_local));
                }
            }
        }
        // Bounded grace: let in-flight connections finish, then abort stragglers.
        let drain = async { while conns.join_next().await.is_some() {} };
        if timeout(Duration::from_secs(3), drain).await.is_err() {
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        }
    });
    Ok(ChromeProxy {
        port,
        handle: Some(handle),
        shutdown: shutdown_tx,
    })
}

async fn handle_proxy_conn(mut client: TcpStream, allow_local: bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    let Some((head, leftover)) = read_http_head(&mut client).await else {
        return;
    };
    let Some((method, target, _version)) = parse_request_line(&head) else {
        write_http_error(&mut client, 400, "Bad Request").await;
        return;
    };

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = split_authority(&target) else {
            write_http_error(&mut client, 400, "Bad Request").await;
            return;
        };
        let addrs = match resolve_and_validate(&host, port, allow_local, deadline).await {
            Ok(addrs) => addrs,
            Err(FetchError::SsrfBlocked { .. }) => {
                write_http_error(&mut client, 403, "Forbidden").await;
                return;
            }
            Err(_) => {
                write_http_error(&mut client, 502, "Bad Gateway").await;
                return;
            }
        };
        let Some(mut upstream) = connect_any(&addrs).await else {
            write_http_error(&mut client, 502, "Bad Gateway").await;
            return;
        };
        if write_all_deadline(
            &mut client,
            b"HTTP/1.1 200 Connection Established\r\n\r\n",
            deadline,
        )
        .await
        .is_err()
        {
            return;
        }
        // Any bytes Chrome already sent past the CONNECT head (early TLS
        // ClientHello) must reach upstream, not be dropped with the head buffer.
        if !leftover.is_empty()
            && write_all_deadline(&mut upstream, &leftover, deadline)
                .await
                .is_err()
        {
            return;
        }
        let _ = timeout(
            Duration::from_secs(60),
            tokio::io::copy_bidirectional(&mut client, &mut upstream),
        )
        .await;
        return;
    }

    // Plain forward-proxy request in absolute form, e.g. `GET http://host/p`.
    let Ok(url) = Url::parse(&target) else {
        write_http_error(&mut client, 400, "Bad Request").await;
        return;
    };
    if url.scheme() != "http" {
        // https must use CONNECT; we cannot terminate TLS here.
        write_http_error(&mut client, 400, "Bad Request").await;
        return;
    }
    let Some(host) = url.host_str().map(ToString::to_string) else {
        write_http_error(&mut client, 400, "Bad Request").await;
        return;
    };
    let port = url.port_or_known_default().unwrap_or(80);
    let addrs = match resolve_and_validate(&host, port, allow_local, deadline).await {
        Ok(addrs) => addrs,
        Err(FetchError::SsrfBlocked { .. }) => {
            write_http_error(&mut client, 403, "Forbidden").await;
            return;
        }
        Err(_) => {
            write_http_error(&mut client, 502, "Bad Gateway").await;
            return;
        }
    };
    let Some(mut upstream) = connect_any(&addrs).await else {
        write_http_error(&mut client, 502, "Bad Gateway").await;
        return;
    };

    let mut path = url.path().to_string();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let rewritten = rewrite_absolute_head(&head, &method, &path);
    // P0-04: the rewritten origin-form request must go to the *upstream* server,
    // never back to Chrome. Writing it to `client` looped the request into the
    // browser and no request ever reached the origin.
    if write_all_deadline(&mut upstream, rewritten.as_bytes(), deadline)
        .await
        .is_err()
    {
        return;
    }
    // Forward request body bytes that arrived in the same read as the head.
    // `read_http_head` previously truncated them away.
    if !leftover.is_empty()
        && write_all_deadline(&mut upstream, &leftover, deadline)
            .await
            .is_err()
    {
        return;
    }
    let _ = timeout(
        Duration::from_secs(60),
        tokio::io::copy_bidirectional(&mut client, &mut upstream),
    )
    .await;
}

/// Reads one HTTP request head, returning `(head, leftover)` where `leftover` is
/// every byte read past the terminating `\r\n\r\n` (request body / early TLS
/// data). Callers MUST forward `leftover` to the upstream peer; dropping it
/// silently loses request bodies and breaks CONNECT tunneling.
async fn read_http_head(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find_header_end(&buf) {
            let head_end = pos + 4;
            let leftover = buf[head_end..].to_vec();
            buf.truncate(head_end);
            let head = String::from_utf8(buf).ok()?;
            return Some((head, leftover));
        }
        if buf.len() > 16 * 1024 {
            return None;
        }
        let n = match timeout_at(deadline, stream.read(&mut chunk)).await {
            Ok(Ok(n)) => n,
            _ => return None,
        };
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_request_line(head: &str) -> Option<(String, String, String)> {
    let line = head.split("\r\n").next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    Some((method, target, version))
}

fn split_authority(authority: &str) -> Option<(String, u16)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?.parse().ok()?;
        Some((host.to_string(), port))
    } else {
        let (host, port) = authority.rsplit_once(':')?;
        Some((host.to_string(), port.parse().ok()?))
    }
}

fn rewrite_absolute_head(head: &str, method: &str, path: &str) -> String {
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    for line in head.split("\r\n").skip(1) {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") || lower.starts_with("proxy-authorization:") {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out
}

async fn connect_any(addrs: &[SocketAddr]) -> Option<TcpStream> {
    for addr in addrs {
        match timeout(Duration::from_secs(10), TcpStream::connect(*addr)).await {
            Ok(Ok(stream)) => return Some(stream),
            _ => continue,
        }
    }
    None
}

async fn write_all_deadline(
    stream: &mut TcpStream,
    bytes: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    timeout_at(deadline, stream.write_all(bytes))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timed out"))?
}

async fn write_http_error(stream: &mut TcpStream, code: u16, reason: &str) {
    let msg = format!("HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let deadline = Instant::now() + Duration::from_secs(5);
    let _ = write_all_deadline(stream, msg.as_bytes(), deadline).await;
    let _ = stream.shutdown().await;
}

/// Captures JS-rendered DOM using an existing system Chrome/Edge binary (never bundles Chromium).
/// Chrome is forced through an in-process SSRF-gating proxy so subresources, iframes and JS
/// fetches are validated too. Enforces kill_on_drop(true), the configured total deadline,
/// streaming reads, and a hard max_bytes cap.
pub async fn render_dom_via_chrome(url: &str, config: &FetchConfig) -> Result<Vec<u8>, FetchError> {
    let chrome = find_local_chrome()
        .ok_or_else(|| FetchError::ChromeRender("no local Chrome/Edge binary found".to_string()))?;

    let proxy = start_gating_proxy(config.allow_local).await?;

    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let profile_dir =
        std::env::temp_dir().join(format!("boteye-chrome-{}-{unique}", std::process::id()));
    std::fs::create_dir_all(&profile_dir)
        .map_err(|e| FetchError::ChromeRender(format!("temp profile dir: {e}")))?;
    let _profile_guard = TempDirGuard(profile_dir.clone());

    let proxy_arg = format!(
        "--proxy-server=http=127.0.0.1:{port};https=127.0.0.1:{port}",
        port = proxy.port()
    );

    let mut cmd = Command::new(chrome);
    cmd.args([
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--disable-background-networking",
        "--disable-sync",
        "--disable-quic",
        "--no-first-run",
        "--no-default-browser-check",
        "--virtual-time-budget=5000",
    ])
    .arg(proxy_arg)
    // `<-loopback>` removes Chrome's implicit localhost bypass so loopback
    // subresource requests also hit the gating proxy.
    .arg("--proxy-bypass-list=<-loopback>")
    .arg(format!("--user-data-dir={}", profile_dir.display()))
    .arg("--dump-dom")
    .arg(url)
    .kill_on_drop(true)
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::null());

    let mut child = cmd
        .spawn()
        .map_err(|e| FetchError::ChromeRender(format!("failed to spawn Chrome: {e}")))?;

    let deadline = Instant::now() + config.total_timeout;
    let Some(mut stdout) = child.stdout.take() else {
        kill_and_reap(&mut child).await;
        return Err(FetchError::ChromeRender(
            "Chrome stdout was not captured".to_string(),
        ));
    };

    let mut out: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let read = match timeout_at(deadline, stdout.read(&mut chunk)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                kill_and_reap(&mut child).await;
                return Err(FetchError::ChromeRender(format!(
                    "reading Chrome stdout: {e}"
                )));
            }
            Err(_) => {
                kill_and_reap(&mut child).await;
                return Err(FetchError::ChromeRender(
                    "Chrome headless render timed out".to_string(),
                ));
            }
        };
        if read == 0 {
            break;
        }
        if out.len().saturating_add(read) > config.max_raw_bytes {
            kill_and_reap(&mut child).await;
            return Err(FetchError::TooLarge {
                cap: config.max_raw_bytes,
            });
        }
        out.extend_from_slice(&chunk[..read]);
    }

    let status = match timeout_at(deadline, child.wait()).await {
        Ok(Ok(status)) => status,
        Ok(Err(e)) => {
            return Err(FetchError::ChromeRender(format!("waiting for Chrome: {e}")));
        }
        Err(_) => {
            kill_and_reap(&mut child).await;
            return Err(FetchError::ChromeRender(
                "Chrome headless render timed out".to_string(),
            ));
        }
    };

    if !status.success() || out.is_empty() {
        return Err(FetchError::ChromeRender(format!(
            "Chrome exited with status {:?}",
            status.code()
        )));
    }

    // P1-03: `--dump-dom` exits 0 even when navigation failed, dumping the
    // Chrome neterror interstitial. Grading that DOM would silently treat an
    // error page as the rendered site, so fail explicitly.
    if let Some(marker) = chrome_error_page_marker(&out) {
        proxy.shutdown().await;
        return Err(FetchError::ChromeRender(format!(
            "Chrome rendered an error page ({marker}); navigation failed"
        )));
    }

    // Join spawned proxy connection tasks (bounded grace) instead of leaking
    // detached tasks after Chrome exits.
    proxy.shutdown().await;
    Ok(out)
}

/// Returns the Chrome error-page marker found in `html`, if any. Covers the
/// `chrome-error://` origin, the neterror interstitial container, and Chromium's
/// `net::ERR_*` diagnostics so a failed navigation is never graded as content.
pub(crate) fn chrome_error_page_marker(html: &[u8]) -> Option<&'static str> {
    const MARKERS: [&[u8]; 5] = [
        b"chrome-error://",
        b"id=\"main-frame-error\"",
        b"class=\"neterror\"",
        b"neterror",
        b"net::ERR_",
    ];
    MARKERS
        .iter()
        .find(|m| contains_ascii_case_insensitive(html, m))
        .map(|m| match *m {
            b"chrome-error://" => "chrome-error:// origin",
            b"id=\"main-frame-error\"" => "main-frame-error interstitial",
            b"class=\"neterror\"" => "neterror class",
            b"neterror" => "neterror marker",
            _ => "net::ERR_ diagnostic",
        })
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

async fn kill_and_reap(child: &mut tokio::process::Child) {
    let _ = child.kill().await;
    let _ = child.wait().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deadline_in(secs: u64) -> Instant {
        Instant::now() + Duration::from_secs(secs)
    }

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
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(
            169, 254, 169, 254
        ))));
        assert!(is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 1))));
        assert!(!is_disallowed_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
    }

    /// Parses a test IP literal strictly: an invalid literal is a broken test,
    /// not something to mask behind a fallback value.
    fn must_parse_ip(raw: &str) -> IpAddr {
        match raw.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(e) => panic!("test IP literal {raw:?} must parse: {e}"),
        }
    }

    #[test]
    fn ssrf_guard_rejects_ipv4_mapped_and_special_ipv6() {
        let mapped_loopback = must_parse_ip("::ffff:127.0.0.1");
        assert!(is_disallowed_ip(mapped_loopback));

        let mapped_metadata = must_parse_ip("::ffff:169.254.169.254");
        assert!(is_disallowed_ip(mapped_metadata));

        let mapped_public = must_parse_ip("::ffff:8.8.8.8");
        assert!(!is_disallowed_ip(mapped_public));

        for raw in [
            "::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "64:ff9b::7f00:1",
            "2001::1",
            "2002:7f00:1::",
        ] {
            let ip = must_parse_ip(raw);
            assert!(is_disallowed_ip(ip), "{raw} should be rejected");
        }

        for raw in ["2606:4700::1111", "2a00:1450:4001:81b::200e"] {
            let ip = must_parse_ip(raw);
            assert!(!is_disallowed_ip(ip), "{raw} should be allowed");
        }
    }

    #[test]
    fn chrome_error_pages_are_detected() {
        assert_eq!(
            chrome_error_page_marker(
                b"<html><body><div id=\"main-frame-error\"></div></body></html>"
            ),
            Some("main-frame-error interstitial")
        );
        assert!(chrome_error_page_marker(b"<p>chrome-error://chromewebdata/</p>").is_some());
        assert!(chrome_error_page_marker(b"<span>net::ERR_CONNECTION_REFUSED</span>").is_some());
        assert!(chrome_error_page_marker(b"<div class=\"neterror\"></div>").is_some());
        assert!(
            chrome_error_page_marker(b"<html><body><main><h1>Real page</h1></main></body></html>")
                .is_none()
        );
    }

    /// P0-01 end-to-end: a real HTTP `302` whose `Location` points at loopback
    /// must be refused by the SSRF gate when it follows the redirect through the
    /// actual fetch path (not just `follow_redirect` in isolation).
    #[tokio::test]
    async fn real_302_to_loopback_redirect_is_blocked_by_ssrf_gate() {
        // Target "secret" server on loopback: must never be contacted.
        let secret_listener = match TcpListener::bind(("127.0.0.1", 0)).await {
            Ok(l) => l,
            Err(e) => panic!("secret listener bind failed: {e}"),
        };
        let secret_port = match secret_listener.local_addr() {
            Ok(a) => a.port(),
            Err(e) => panic!("secret listener addr failed: {e}"),
        };
        let secret_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let secret_hits_task = Arc::clone(&secret_hits);
        let secret_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = secret_listener.accept().await {
                secret_hits_task.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret",
                    )
                    .await;
            }
        });

        // Redirector also on loopback, but the *redirect target* is what must be
        // blocked. Use `allow_local: true` so the first hop is reachable, then
        // flip the config to reject the loopback second hop: the fetcher
        // re-validates every hop, so we assert the second hop is rejected.
        let redirector = match TcpListener::bind(("127.0.0.1", 0)).await {
            Ok(l) => l,
            Err(e) => panic!("redirector bind failed: {e}"),
        };
        let redirector_port = match redirector.local_addr() {
            Ok(a) => a.port(),
            Err(e) => panic!("redirector addr failed: {e}"),
        };
        let redirector_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let redirector_hits_task = Arc::clone(&redirector_hits);
        let location = format!("http://127.0.0.1:{secret_port}/secret");
        let redirect_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = redirector.accept().await {
                redirector_hits_task.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        // First-hop pinning lets hop 0 genuinely reach our local redirector with
        // `allow_local: false` active, receive a real wire `302 Found`, and then fail
        // on production `follow_redirect` SSRF validation for the loopback Location.
        let fetcher = match BoundedFetcher::new(FetchConfig {
            allow_local: false,
            total_timeout: Duration::from_secs(5),
            ..FetchConfig::default()
        }) {
            Ok(f) => f,
            Err(e) => panic!("fetcher build failed: {e}"),
        };
        let target = format!("http://127.0.0.1:{redirector_port}/start");
        let direct_res = fetcher.fetch_bundle(&target, false).await;
        assert!(
            matches!(direct_res, Err(FetchError::SsrfBlocked { .. })),
            "direct loopback hop must also remain blocked under allow_local=false: {direct_res:?}"
        );
        assert_eq!(
            redirector_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "direct loopback request must be blocked before contacting socket"
        );

        let start_url = match Url::parse(&format!("http://origin.example:{redirector_port}/start"))
        {
            Ok(u) => u,
            Err(e) => panic!("start url parse failed: {e}"),
        };
        let first_hop = vec![SocketAddr::from(([127, 0, 0, 1], redirector_port))];
        let res = fetcher
            .get_bounded_bytes_with_first_hop(
                &start_url,
                256 * 1024,
                Some(("origin.example".to_string(), first_hop)),
            )
            .await;
        assert_eq!(
            redirector_hits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "first hop must actually receive the HTTP 302 response before redirect SSRF check"
        );
        assert!(
            matches!(res, Err(FetchError::SsrfBlocked { .. })),
            "loopback redirect chain must be SSRF-blocked after real 302 hop, got {res:?}"
        );
        assert_eq!(
            secret_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the redirect target must never be contacted"
        );

        secret_task.abort();
        redirect_task.abort();
    }

    /// P0-04 end-to-end: a real `GET` through the Chrome forward proxy must be
    /// delivered to the upstream server and the upstream's bytes returned to the
    /// client. The previous bug wrote the rewritten head back to the browser,
    /// so the origin saw nothing and the client got its own request echoed.
    #[tokio::test]
    async fn chrome_proxy_forwards_get_to_upstream_and_returns_body() {
        let listener = match TcpListener::bind(("127.0.0.1", 0)).await {
            Ok(l) => l,
            Err(e) => panic!("upstream bind failed: {e}"),
        };
        let upstream_port = match listener.local_addr() {
            Ok(a) => a.port(),
            Err(e) => panic!("upstream addr failed: {e}"),
        };
        let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let seen_task = Arc::clone(&seen);
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = match sock.read(&mut buf).await {
                    Ok(n) => n,
                    Err(_) => continue,
                };
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                if let Ok(mut s) = seen_task.lock() {
                    s.push(req.clone());
                }
                let body = "UPSTREAM-OK-BODY";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });

        let proxy = match start_gating_proxy(true).await {
            Ok(p) => p,
            Err(e) => panic!("proxy start failed: {e}"),
        };

        let mut client = match TcpStream::connect(("127.0.0.1", proxy.port())).await {
            Ok(s) => s,
            Err(e) => panic!("client connect failed: {e}"),
        };
        let request = format!(
            "GET http://127.0.0.1:{upstream_port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nConnection: close\r\n\r\n"
        );
        if let Err(e) = client.write_all(request.as_bytes()).await {
            panic!("client write failed: {e}");
        }
        let mut resp = Vec::new();
        if let Err(e) = timeout(Duration::from_secs(5), client.read_to_end(&mut resp)).await {
            panic!("client read timed out: {e}");
        }
        let resp_text = String::from_utf8_lossy(&resp).to_string();
        assert!(
            resp_text.contains("200 OK") && resp_text.contains("UPSTREAM-OK-BODY"),
            "client must receive the upstream response, got {resp_text:?}"
        );

        let requests = match seen.lock() {
            Ok(s) => s.clone(),
            Err(p) => p.into_inner().clone(),
        };
        assert!(
            requests
                .iter()
                .any(|r| r.starts_with("GET /hello HTTP/1.1")),
            "upstream must receive an origin-form request, got {requests:?}"
        );

        // The proxy must reject a private target when loopback mode is off.
        proxy.shutdown().await;
        server.abort();

        let strict = match start_gating_proxy(false).await {
            Ok(p) => p,
            Err(e) => panic!("strict proxy start failed: {e}"),
        };
        let mut blocked = match TcpStream::connect(("127.0.0.1", strict.port())).await {
            Ok(s) => s,
            Err(e) => panic!("blocked client connect failed: {e}"),
        };
        let blocked_req = format!(
            "GET http://127.0.0.1:{upstream_port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
        );
        if let Err(e) = blocked.write_all(blocked_req.as_bytes()).await {
            panic!("blocked write failed: {e}");
        }
        let mut blocked_resp = [0u8; 256];
        let n = match timeout(Duration::from_secs(5), blocked.read(&mut blocked_resp)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => panic!("blocked read failed: {e}"),
            Err(_) => panic!("strict proxy did not answer in time"),
        };
        let blocked_text = String::from_utf8_lossy(&blocked_resp[..n]).to_string();
        assert!(
            blocked_text.starts_with("HTTP/1.1 403"),
            "private target must be 403 when loopback mode is off, got {blocked_text:?}"
        );
        strict.shutdown().await;
    }

    #[tokio::test]
    async fn bracketed_ipv6_literals_never_reach_the_resolver() {
        for host in ["[::1]", "[::ffff:7f00:1]", "[fd00::1]"] {
            let res = resolve_and_validate(host, 80, false, deadline_in(1)).await;
            assert!(
                matches!(res, Err(FetchError::SsrfBlocked { .. })),
                "{host} should be blocked, got {res:?}"
            );
        }
        // An expired deadline proves that a public literal needs no lookup.
        let public =
            resolve_and_validate("[2606:4700:4700::1111]", 443, false, Instant::now()).await;
        assert!(
            matches!(&public, Ok(addrs) if addrs.len() == 1 && addrs[0].port() == 443),
            "public IPv6 literal should resolve to itself, got {public:?}"
        );
    }

    #[tokio::test]
    async fn redirect_hop_to_loopback_is_blocked_by_ssrf_gate() {
        let fetcher = match BoundedFetcher::new(FetchConfig::default()) {
            Ok(f) => f,
            Err(e) => panic!("fetcher build failed: {e}"),
        };
        let base = match Url::parse("https://example.com/landing") {
            Ok(u) => u,
            Err(e) => panic!("url parse failed: {e}"),
        };

        for target in [
            "http://127.0.0.1:9/secret",
            "http://[::ffff:127.0.0.1]:9/secret",
        ] {
            let res = fetcher.follow_redirect(&base, target, deadline_in(5)).await;
            assert!(
                matches!(res, Err(FetchError::SsrfBlocked { .. })),
                "{target} should be blocked, got {res:?}"
            );
        }
    }

    #[tokio::test]
    async fn gating_proxy_rejects_loopback_connect() {
        let proxy = match start_gating_proxy(false).await {
            Ok(p) => p,
            Err(e) => panic!("proxy start failed: {e}"),
        };

        for target in ["127.0.0.1:80", "[::ffff:127.0.0.1]:80"] {
            let mut sock = match TcpStream::connect(("127.0.0.1", proxy.port())).await {
                Ok(s) => s,
                Err(e) => panic!("connect failed: {e}"),
            };
            let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            if let Err(e) = sock.write_all(request.as_bytes()).await {
                panic!("write failed: {e}");
            }
            let mut buf = [0u8; 256];
            let n = match timeout(Duration::from_secs(5), sock.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => panic!("read failed: {e}"),
                Err(_) => panic!("proxy did not answer in time"),
            };
            let text = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(
                text.starts_with("HTTP/1.1 403"),
                "{target} should be rejected with 403, got {text:?}"
            );
        }
    }

    async fn spawn_static_server(
        robots_status: u16,
    ) -> Result<(u16, tokio::task::JoinHandle<()>), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let port = listener.local_addr()?.port();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _peer)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_string();
                    let (status, ctype, body): (u16, &str, &str) =
                        if path.starts_with("/robots.txt") {
                            if robots_status == 200 {
                                (200, "text/plain", "User-agent: *\nAllow: /")
                            } else {
                                (robots_status, "text/plain", "robots-error")
                            }
                        } else if path.starts_with("/llms.txt") {
                            (404, "text/plain", "not found")
                        } else {
                            (200, "text/html", "<html><body>hello</body></html>")
                        };
                    let resp = format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        Ok((port, handle))
    }

    #[tokio::test]
    async fn query_preserved_and_robots_status_distinguishes_absent_from_unavailable() {
        let cfg = FetchConfig {
            allow_local: true,
            ..FetchConfig::default()
        };
        let fetcher = match BoundedFetcher::new(cfg) {
            Ok(f) => f,
            Err(e) => panic!("fetcher build failed: {e}"),
        };

        let (port404, handle404) = match spawn_static_server(404).await {
            Ok(v) => v,
            Err(e) => panic!("server failed: {e}"),
        };
        let bundle404 = match fetcher
            .fetch_bundle(
                &format!("http://127.0.0.1:{port404}/docs/report.pdf?v=2"),
                false,
            )
            .await
        {
            Ok(b) => b,
            Err(e) => panic!("fetch failed: {e}"),
        };
        assert_eq!(bundle404.target_path, "/docs/report.pdf?v=2");
        assert_eq!(bundle404.robots_status, RobotsFetchStatus::Absent);
        assert!(bundle404.robots_txt.is_none());
        handle404.abort();

        let (port500, handle500) = match spawn_static_server(500).await {
            Ok(v) => v,
            Err(e) => panic!("server failed: {e}"),
        };
        let bundle500 = match fetcher
            .fetch_bundle(
                &format!("http://127.0.0.1:{port500}/docs/report.pdf?v=2"),
                false,
            )
            .await
        {
            Ok(b) => b,
            Err(e) => panic!("fetch failed: {e}"),
        };
        assert_eq!(bundle500.target_path, "/docs/report.pdf?v=2");
        assert!(matches!(
            bundle500.robots_status,
            RobotsFetchStatus::Unavailable(_)
        ));
        assert!(bundle500.robots_txt.is_none());
        handle500.abort();

        let (port200, handle200) = match spawn_static_server(200).await {
            Ok(v) => v,
            Err(e) => panic!("server failed: {e}"),
        };
        let bundle200 = match fetcher
            .fetch_bundle(
                &format!("http://127.0.0.1:{port200}/docs/report.pdf"),
                false,
            )
            .await
        {
            Ok(b) => b,
            Err(e) => panic!("fetch failed: {e}"),
        };
        assert_eq!(bundle200.robots_status, RobotsFetchStatus::Fetched);
        assert!(
            bundle200
                .robots_txt
                .as_deref()
                .is_some_and(|t| t.contains("User-agent: *"))
        );
        handle200.abort();
    }
}
