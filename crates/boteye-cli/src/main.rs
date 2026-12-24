#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use boteye_core::{
    AuditConfig, AuditInput, BotEyeReport, CrawlerRegistry, RobotsFetchOutcome, Verdict,
    WorkerScratch, audit_page, format_xray_text, to_sarif,
};
use boteye_net::{BoundedFetcher, FetchConfig, RobotsFetchStatus};
use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Semaphore;
use walkdir::WalkDir;

#[derive(Parser)]
#[command(
    name = "boteye",
    version = "0.1.0",
    about = "Zero-unsafe Rust deterministic AI Crawler Reachability Gate & Multilingual Extractability Verifier"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Subcommand)]
enum Commands {
    /// 5-second split-screen X-Ray showing what non-JS AI search crawlers actually see
    Xray {
        /// Target HTTP(S) URL or local HTML file
        target: String,
        /// Compare raw HTML against local Chrome headless rendered DOM to compute exact BVR
        #[arg(long)]
        render_chrome: bool,
        /// Canary fact assertion that MUST exist in raw bot-eye HTML (repeatable)
        #[arg(long = "expect")]
        expect: Vec<String>,
        /// Minimum Bot-Eye Visibility Ratio (0.0..=1.0)
        #[arg(long, default_value_t = 0.85)]
        min_bvr: f64,
        /// Maximum raw <script> ratio allowed before flagging CSR risk (0.0..=1.0)
        #[arg(long, default_value_t = 0.85)]
        max_script_ratio: f64,
        /// Output format
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Reference ISO date (YYYY-MM-DD) for deterministic 90-day registry TTL check
        #[arg(long, default_value = "2026-12-01")]
        ref_date: String,
        /// Explicit confirmation that you own the target domain (required for --probe-ua)
        #[arg(long)]
        i_own_this_domain: bool,
        /// Optional custom bot User-Agent probe (ONLY allowed with --i-own-this-domain)
        #[arg(long)]
        probe_ua: Option<String>,
        /// Allow fetching localhost/private IPs (local dev only)
        #[arg(long)]
        allow_local: bool,
    },
    /// Deterministic CI gate for a live URL, single HTML file, or static build directory (e.g. ./dist)
    Check {
        /// HTTP(S) URL, HTML file, or build directory
        target: String,
        /// Compare raw HTML against local Chrome headless DOM (URL mode only)
        #[arg(long)]
        render_chrome: bool,
        /// Canary fact assertion (repeatable)
        #[arg(long = "expect")]
        expect: Vec<String>,
        /// Minimum BVR threshold
        #[arg(long, default_value_t = 0.85)]
        min_bvr: f64,
        /// Maximum script ratio threshold
        #[arg(long, default_value_t = 0.85)]
        max_script_ratio: f64,
        /// Output format (text, json, sarif)
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
        /// Optional file path to write output report atomically
        #[arg(long)]
        out: Option<PathBuf>,
        /// Reference ISO date (YYYY-MM-DD)
        #[arg(long, default_value = "2026-12-01")]
        ref_date: String,
        /// Allow fetching localhost/private IPs
        #[arg(long)]
        allow_local: bool,
    },
    /// Polite, memory-bounded batch scanner for H1 empirical multi-site benchmarks
    Batch {
        /// Text file containing one HTTP(S) URL per line (# comments ignored)
        urls_file: PathBuf,
        /// JSON output file path
        #[arg(long)]
        out: PathBuf,
        /// Optional Markdown benchmark summary output path
        #[arg(long)]
        markdown_out: Option<PathBuf>,
        /// Max concurrent fetches (1..=16)
        #[arg(long, default_value_t = 4)]
        concurrency: usize,
        /// Delay between launching requests in milliseconds (polite pacing)
        #[arg(long, default_value_t = 400)]
        delay_ms: u64,
        /// Compare against local Chrome headless DOM (slower, computes exact BVR)
        #[arg(long)]
        render_chrome: bool,
        /// Reference ISO date (YYYY-MM-DD)
        #[arg(long, default_value = "2026-12-01")]
        ref_date: String,
        /// Exit non-zero when any target fails or any task panics (`P2-10`)
        #[arg(long)]
        strict: bool,
    },
    /// Inspect verified official AI crawler registry and 90-day TTL freshness
    Registry {
        #[arg(long, default_value = "2026-12-01")]
        ref_date: String,
    },
    /// Run stdio JSON-RPC 2.0 MCP server exposing boteye_xray and boteye_check
    Mcp,
}

#[derive(Debug, Serialize, Deserialize)]
struct BatchItem {
    url: String,
    ok: bool,
    error: Option<String>,
    /// True when the worker task panicked or was cancelled (`P2-07`), distinct from a fetch error.
    #[serde(default)]
    panicked: bool,
    report: Option<BotEyeReport>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BatchSummary {
    total_urls: usize,
    fetched_ok: usize,
    fetch_errors: usize,
    gate_pass: usize,
    gate_fail: usize,
    csr_empty_shell_count: usize,
    blocked_search_bot_sites: usize,
    cloudflare_managed_sites: usize,
    missing_jsonld_sites: usize,
    llms_txt_valid_sites: usize,
    llms_txt_spa_false_positive_sites: usize,
    items: Vec<BatchItem>,
}

fn write_atomic(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Validates a probability-like CLI threshold (`P2-08`): must be finite and within 0..=1.
fn validate_threshold(flag: &str, v: f64) -> Result<(), String> {
    if (0.0..=1.0).contains(&v) && v.is_finite() {
        Ok(())
    } else {
        Err(format!(
            "invalid {flag}={v}: must be a finite number in 0.0..=1.0"
        ))
    }
}

/// Maps the transport-level robots outcome onto the Sans-I/O core enum (`P1-04`).
fn map_robots_status(status: &RobotsFetchStatus) -> RobotsFetchOutcome {
    match status {
        RobotsFetchStatus::Fetched => RobotsFetchOutcome::FetchedOrOptional,
        RobotsFetchStatus::Absent => RobotsFetchOutcome::Absent,
        RobotsFetchStatus::Unavailable(_) => RobotsFetchOutcome::Unavailable,
    }
}

/// Converts a local OS path into a URL-style, site-relative path (`P1-19`).
/// `base` is the directory the URL space is rooted at; when `path` is not under `base`
/// (single-file mode) the file name alone is used. Always `/`-separated.
fn site_relative_path(path: &Path, base: Option<&Path>) -> String {
    let rel = match base {
        Some(b) => path.strip_prefix(b).unwrap_or(path),
        None => path.file_name().map(Path::new).unwrap_or(path),
    };
    let joined: Vec<String> = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(seg) => Some(seg.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    format!("/{}", joined.join("/"))
}

fn audit_local_file(
    path: &Path,
    base_dir: Option<&Path>,
    robots_txt: Option<&str>,
    registry: &CrawlerRegistry,
    cfg: &AuditConfig,
    scratch: &mut WorkerScratch,
) -> Result<BotEyeReport, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let path_str = path.to_string_lossy().replace('\\', "/");
    let url = format!("file:///{path_str}");
    let target_path = site_relative_path(path, base_dir);
    let input = AuditInput {
        url: &url,
        target_path: &target_path,
        http_status: 200,
        raw_html: &bytes,
        rendered_html: None,
        robots_txt,
        llms_txt_exists: None,
        llms_txt_content_type: None,
        response_x_robots_tag: None,
        response_vary: None,
        response_content_signal: None,
        robots_status: RobotsFetchOutcome::FetchedOrOptional,
    };
    audit_page(&input, registry, cfg, scratch).map_err(|e| e.to_string())
}

async fn audit_url_target(
    url: &str,
    fetcher: &BoundedFetcher,
    registry: &CrawlerRegistry,
    cfg: &AuditConfig,
    render_chrome: bool,
) -> Result<BotEyeReport, String> {
    let bundle = fetcher
        .fetch_bundle(url, render_chrome)
        .await
        .map_err(|e| e.to_string())?;
    let mut scratch = WorkerScratch::new();
    let input = AuditInput {
        url: &bundle.final_url,
        target_path: &bundle.target_path,
        http_status: bundle.http_status,
        raw_html: &bundle.raw_html,
        rendered_html: bundle.rendered_html.as_deref(),
        robots_txt: bundle.robots_txt.as_deref(),
        llms_txt_exists: bundle.llms_txt_exists,
        llms_txt_content_type: bundle.llms_txt_content_type.as_deref(),
        response_x_robots_tag: bundle.response_x_robots_tag.as_deref(),
        response_vary: bundle.response_vary.as_deref(),
        response_content_signal: bundle.response_content_signal.as_deref(),
        robots_status: map_robots_status(&bundle.robots_status),
    };
    audit_page(&input, registry, cfg, &mut scratch).map_err(|e| e.to_string())
}

/// Collects one report per target page. Shared by `boteye check` and the MCP `boteye_check`
/// tool so both audit exactly the same set of pages. Every `Err` holds the full line the CLI
/// prints to stderr before exiting 1.
async fn collect_check_reports(
    target: &str,
    render_chrome: bool,
    cfg: &AuditConfig,
    allow_local: bool,
    registry: &CrawlerRegistry,
) -> Result<Vec<BotEyeReport>, String> {
    let mut reports = Vec::new();
    if target.starts_with("http://") || target.starts_with("https://") {
        let fcfg = FetchConfig {
            allow_local,
            ..FetchConfig::default()
        };
        let fetcher = BoundedFetcher::new(fcfg).map_err(|e| format!("error: {e}"))?;
        let report = audit_url_target(target, &fetcher, registry, cfg, render_chrome)
            .await
            .map_err(|e| format!("error: {e}"))?;
        reports.push(report);
        return Ok(reports);
    }

    let p = Path::new(target);
    let mut scratch = WorkerScratch::new();
    if !p.is_dir() {
        let report = audit_local_file(p, None, None, registry, cfg, &mut scratch)
            .map_err(|e| format!("error: {e}"))?;
        reports.push(report);
        return Ok(reports);
    }

    let robots_path = p.join("robots.txt");
    // A missing robots.txt is optional (allow-all); any *other* I/O
    // or UTF-8 error (permission denied, corrupt encoding) must abort
    // instead of being masked as "no robots.txt".
    let robots_str = match std::fs::read_to_string(&robots_path) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            // PowerShell 5.1 `>` writes UTF-16, which is not decodable as UTF-8.
            let hint = if e.kind() == std::io::ErrorKind::InvalidData {
                " -- save it as UTF-8"
            } else {
                ""
            };
            return Err(format!(
                "error reading {}: {e}{hint}",
                robots_path.display()
            ));
        }
    };
    let mut html_files: Vec<PathBuf> = Vec::new();
    // P1-20: traversal errors must propagate instead of being silently dropped.
    for entry in WalkDir::new(p) {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => return Err(format!("error walking {}: {e}", p.display())),
        };
        let fp = entry.into_path();
        let is_html = fp.is_file()
            && fp
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm"))
                .unwrap_or(false);
        if is_html {
            html_files.push(fp);
        }
    }
    // P1-21: zero HTML files is an operator error, never a vacuous pass.
    if html_files.is_empty() {
        return Err(format!(
            "error: no .html/.htm files found under {}",
            p.display()
        ));
    }
    // Deterministic lexical ordering
    html_files.sort();
    for fp in html_files {
        match audit_local_file(
            &fp,
            Some(p),
            robots_str.as_deref(),
            registry,
            cfg,
            &mut scratch,
        ) {
            Ok(r) => reports.push(r),
            Err(e) => return Err(format!("error auditing {}: {e}", fp.display())),
        }
    }
    Ok(reports)
}

fn render_output(reports: &[BotEyeReport], format: OutputFormat) -> Result<String, String> {
    match format {
        OutputFormat::Text => {
            let mut out = String::new();
            for r in reports {
                out.push_str(&format_xray_text(r));
                out.push('\n');
            }
            Ok(out)
        }
        OutputFormat::Json => {
            if reports.len() == 1 {
                serde_json::to_string_pretty(&reports[0]).map_err(|e| e.to_string())
            } else {
                serde_json::to_string_pretty(reports).map_err(|e| e.to_string())
            }
        }
        OutputFormat::Sarif => {
            let sarif = to_sarif(reports);
            serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string())
        }
    }
}

fn format_batch_markdown(summary: &BatchSummary) -> String {
    let mut md = String::new();
    md.push_str("# boteye H1 Empirical Benchmark — State of the Agentic Web\n\n");
    let denom = summary.fetched_ok.max(1) as f64;
    md.push_str(&format!("- **Total URLs**: {}\n", summary.total_urls));
    md.push_str(&format!(
        "- **Fetched OK**: {} (Errors: {})\n",
        summary.fetched_ok, summary.fetch_errors
    ));
    md.push_str(&format!(
        "- **RLVR Gate Fail**: {} / {} ({:.1}%)\n",
        summary.gate_fail,
        summary.fetched_ok,
        (summary.gate_fail as f64 / denom) * 100.0
    ));
    md.push_str(&format!(
        "- **CSR Empty Shell / >85% Script**: {} ({:.1}%)\n",
        summary.csr_empty_shell_count,
        (summary.csr_empty_shell_count as f64 / denom) * 100.0
    ));
    md.push_str(&format!(
        "- **Search/Retrieval Bots Blocked in robots.txt**: {} ({:.1}%)\n",
        summary.blocked_search_bot_sites,
        (summary.blocked_search_bot_sites as f64 / denom) * 100.0
    ));
    md.push_str(&format!(
        "- **Cloudflare Managed robots.txt Detected**: {}\n",
        summary.cloudflare_managed_sites
    ));
    md.push_str(&format!(
        "- **Missing JSON-LD (`0` blocks)**: {} ({:.1}%)\n",
        summary.missing_jsonld_sites,
        (summary.missing_jsonld_sites as f64 / denom) * 100.0
    ));
    md.push_str(&format!(
        "- **Valid `/llms.txt` Present**: {} (SPA HTML False-Positives: {})\n\n",
        summary.llms_txt_valid_sites, summary.llms_txt_spa_false_positive_sites
    ));

    md.push_str("| URL | HTTP | Verdict | Raw KB | Script % | Visible KB | BVR | Facts | Search Blocked | JSON-LD | llms.txt | Failed Gates |\n");
    md.push_str("|---|---:|:---:|---:|---:|---:|---:|---:|---:|---:|---|---|\n");
    for item in &summary.items {
        if let Some(r) = &item.report {
            let v = match r.verdict {
                Verdict::Pass => "PASS",
                Verdict::Fail => "FAIL",
            };
            let bvr_s = match r.metrics.bvr {
                Some(b) => format!("{:.1}%", b * 100.0),
                None => "-".to_string(),
            };
            let fails = if r.failed_gates.is_empty() {
                "-".to_string()
            } else {
                r.failed_gates.join(", ")
            };
            md.push_str(&format!(
                "| {} | {} | {} | {:.1} | {:.1}% | {:.1} | {} | {} | {} | {} | {} | {} |\n",
                item.url,
                r.http_status,
                v,
                r.metrics.raw_html_bytes as f64 / 1024.0,
                r.metrics.script_ratio * 100.0,
                r.metrics.clean_text_bytes as f64 / 1024.0,
                bvr_s,
                r.metrics.total_fact_atoms,
                r.robots.blocked_search_bots.len(),
                r.entity_graph.total_blocks,
                r.experimental.llms_txt_status,
                fails
            ));
        } else {
            let err = item.error.as_deref().unwrap_or("unknown");
            md.push_str(&format!(
                "| {} | ERR | ERR | - | - | - | - | - | - | - | - | {} |\n",
                item.url,
                err.replace('|', "/")
            ));
        }
    }
    md
}

/// MCP `boteye_check`: runs the same gate as `boteye check` and returns a JSON summary.
/// Lists the failed gates of at most `MAX_FAILED_PAGES` pages, without evidence or full reports, so a
/// large build directory cannot flood the context.
async fn run_mcp_check(id: &Value, args: &Value, registry: &CrawlerRegistry) -> Value {
    const MAX_FAILED_PAGES: usize = 20;
    const MAX_OBSERVED_CHARS: usize = 200;
    let invalid_params = |msg: String| {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32602, "message": msg }
        })
    };

    let Some(target) = args.get("target").and_then(Value::as_str) else {
        return invalid_params("`target` is required and must be a string".to_string());
    };
    if target.trim().is_empty() {
        return invalid_params("`target` must not be empty".to_string());
    }
    // Anything not understood is refused: ignoring it would run a weaker gate than asked for.
    if args.get("min_bvr").is_some() {
        return invalid_params(
            "`min_bvr` needs a Chrome render, which this tool does not run; use `boteye xray <url> --render-chrome`"
                .to_string(),
        );
    }
    let known = ["target", "expect", "max_script_ratio"];
    if let Some(name) = args
        .as_object()
        .and_then(|map| map.keys().find(|key| !known.contains(&key.as_str())))
    {
        return invalid_params(format!("unknown argument `{name}`"));
    }
    let mut cfg = AuditConfig::default();
    if let Some(v) = args.get("expect") {
        let Ok(expect) = serde_json::from_value(v.clone()) else {
            return invalid_params("`expect` must be an array of strings".to_string());
        };
        cfg.expected_canaries = expect;
    }
    if let Some(v) = args.get("max_script_ratio") {
        let Some(v) = v.as_f64() else {
            return invalid_params("`max_script_ratio` must be a number".to_string());
        };
        if let Err(e) = validate_threshold("max_script_ratio", v) {
            return invalid_params(e);
        }
        cfg.max_script_ratio = v;
    }

    // `allow_local` stays false: MCP callers never get the localhost/private-IP bypass.
    let reports = match collect_check_reports(target, false, &cfg, false, registry).await {
        Ok(r) => r,
        Err(e) => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "isError": true, "content": [{ "type": "text", "text": e.strip_prefix("error: ").unwrap_or(&e) }] }
            });
        }
    };
    if reports.is_empty() {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "isError": true, "content": [{ "type": "text", "text": "no pages audited" }] }
        });
    }

    let failing: Vec<&BotEyeReport> = reports
        .iter()
        .filter(|r| r.verdict != Verdict::Pass)
        .collect();
    let failed: Vec<Value> = failing
        .iter()
        .take(MAX_FAILED_PAGES)
        .map(|r| {
            let gates: Vec<Value> = r
                .gates
                .iter()
                .filter(|gate| !gate.passed)
                .map(|gate| {
                    let observed: String = gate.observed.chars().take(MAX_OBSERVED_CHARS).collect();
                    json!({ "id": gate.id, "observed": observed, "threshold": gate.threshold })
                })
                .collect();
            json!({ "url": r.url, "failed_gates": r.failed_gates, "gates": gates })
        })
        .collect();
    let verdict = if failing.is_empty() { "pass" } else { "fail" };
    let summary = json!({
        "verdict": verdict,
        "checked": reports.len(),
        "failed_count": failing.len(),
        "omitted_pages": failing.len() - failed.len(),
        "failed": failed,
    });
    match serde_json::to_string_pretty(&summary) {
        Ok(body) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "content": [{ "type": "text", "text": body }] }
        }),
        Err(e) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "isError": true, "content": [{ "type": "text", "text": format!("serialization error: {e}") }] }
        }),
    }
}

async fn run_mcp_stdio(registry: CrawlerRegistry) -> ExitCode {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let fetcher = match BoundedFetcher::new(FetchConfig::default()) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("failed to init MCP fetcher: {e}");
            return ExitCode::from(1);
        }
    };

    for line_res in stdin.lock().lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                eprintln!("mcp stdin read error: {e}");
                return ExitCode::from(1);
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let req = match serde_json::from_str::<Value>(&line) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                let text = match serde_json::to_string(&err_resp) {
                    Ok(t) => t,
                    Err(se) => {
                        eprintln!("mcp error serialization failed: {se}");
                        return ExitCode::from(1);
                    }
                };
                if let Err(we) = writeln!(stdout, "{text}").and_then(|()| stdout.flush()) {
                    eprintln!("mcp stdout write error: {we}");
                    return ExitCode::from(1);
                }
                continue;
            }
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");

        let resp = match method {
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "boteye", "version": "0.1.0" }
                }
            })),
            "notifications/initialized" => None,
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [
                        {
                            "name": "boteye_xray",
                            "description": "Run a deterministic non-JS AI crawler X-Ray audit on a public URL or local HTML file.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "target": { "type": "string", "description": "HTTP(S) URL or local HTML path" },
                                    "render_chrome": { "type": "boolean", "default": false },
                                    "expect": { "type": "array", "items": { "type": "string" }, "default": [] }
                                },
                                "required": ["target"]
                            }
                        },
                        {
                            "name": "boteye_check",
                            "description": "Run the deterministic CI gate over a directory, an HTML file, or a URL and summarize pass/fail with the failed gates.",
                            "inputSchema": {
                                "type": "object",
                                "properties": {
                                    "target": { "type": "string", "description": "Local directory, HTML file, or HTTP(S) URL" },
                                    "expect": { "type": "array", "items": { "type": "string" }, "default": [] },
                                    "max_script_ratio": { "type": "number", "description": "0.0..=1.0" }
                                },
                                "required": ["target"],
                                "additionalProperties": false
                            }
                        }
                    ]
                }
            })),
            "tools/call" => {
                let params = req.get("params").cloned().unwrap_or(Value::Null);
                let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(Value::Null);
                if tool_name == "boteye_xray" {
                    let target = args.get("target").and_then(Value::as_str).unwrap_or("");
                    let render_chrome = args
                        .get("render_chrome")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let expect: Vec<String> = args
                        .get("expect")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(ToString::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let cfg = AuditConfig {
                        expected_canaries: expect,
                        ..AuditConfig::default()
                    };
                    let res = if target.starts_with("http://") || target.starts_with("https://") {
                        audit_url_target(target, &fetcher, &registry, &cfg, render_chrome).await
                    } else {
                        let mut scratch = WorkerScratch::new();
                        audit_local_file(
                            Path::new(target),
                            None,
                            None,
                            &registry,
                            &cfg,
                            &mut scratch,
                        )
                    };
                    match res {
                        Ok(rep) => match serde_json::to_string_pretty(&rep) {
                            Ok(body) => Some(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": { "content": [{ "type": "text", "text": body }] }
                            })),
                            Err(e) => {
                                eprintln!("mcp report serialization failed: {e}");
                                return ExitCode::from(1);
                            }
                        },
                        Err(e) => Some(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "isError": true, "content": [{ "type": "text", "text": e }] }
                        })),
                    }
                } else if tool_name == "boteye_check" {
                    Some(run_mcp_check(&id, &args, &registry).await)
                } else {
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("unknown tool: {tool_name}") }
                    }))
                }
            }
            _ => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("method not found: {method}") }
            })),
        };

        if let Some(payload) = resp {
            let text = match serde_json::to_string(&payload) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("mcp response serialization failed: {e}");
                    return ExitCode::from(1);
                }
            };
            if let Err(e) = writeln!(stdout, "{text}").and_then(|()| stdout.flush()) {
                eprintln!("mcp stdout write error: {e}");
                return ExitCode::from(1);
            }
        }
    }
    ExitCode::SUCCESS
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let registry = match CrawlerRegistry::embedded() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error loading embedded crawler registry: {e}");
            return ExitCode::from(1);
        }
    };

    match cli.command {
        Commands::Registry { ref_date } => {
            let stale = match registry.check_staleness(&ref_date) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: invalid --ref-date {ref_date:?}: {e}");
                    return ExitCode::from(1);
                }
            };
            println!(
                "boteye Official Crawler Registry (schema {}, TTL {}d, ref_date={})",
                registry.schema_version, registry.ttl_days, ref_date
            );
            for c in &registry.crawlers {
                println!(
                    "- {:<20} | {:<10} | {:<22} | JS={:<5} | verified={} | {}",
                    c.name,
                    c.operator,
                    format!("{:?}", c.class),
                    c.executes_js,
                    c.verified_date,
                    c.source_url
                );
            }
            if !stale.is_empty() {
                eprintln!("WARNING: {} entries exceeded TTL!", stale.len());
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Commands::Mcp => run_mcp_stdio(registry).await,
        Commands::Xray {
            target,
            render_chrome,
            expect,
            min_bvr,
            max_script_ratio,
            format,
            ref_date,
            i_own_this_domain,
            probe_ua,
            allow_local,
        } => {
            if let Err(e) = validate_threshold("--min-bvr", min_bvr)
                .and_then(|()| validate_threshold("--max-script-ratio", max_script_ratio))
            {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
            if let Err(e) = registry.check_staleness(&ref_date) {
                eprintln!("error: invalid --ref-date {ref_date:?}: {e}");
                return ExitCode::from(1);
            }
            let cfg = AuditConfig {
                reference_date: ref_date,
                min_bvr,
                max_script_ratio,
                expected_canaries: expect,
                ..AuditConfig::default()
            };
            let report = if target.starts_with("http://") || target.starts_with("https://") {
                let fcfg = FetchConfig {
                    allow_local,
                    i_own_this_domain,
                    probe_user_agent: probe_ua,
                    ..FetchConfig::default()
                };
                let fetcher = match BoundedFetcher::new(fcfg) {
                    Ok(f) => f,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(1);
                    }
                };
                match audit_url_target(&target, &fetcher, &registry, &cfg, render_chrome).await {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                let mut scratch = WorkerScratch::new();
                match audit_local_file(
                    Path::new(&target),
                    None,
                    None,
                    &registry,
                    &cfg,
                    &mut scratch,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(1);
                    }
                }
            };

            let passed = report.verdict == Verdict::Pass;
            match render_output(&[report], format) {
                Ok(out) => println!("{out}"),
                Err(e) => {
                    eprintln!("serialization error: {e}");
                    return ExitCode::from(1);
                }
            }
            if passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Commands::Check {
            target,
            render_chrome,
            expect,
            min_bvr,
            max_script_ratio,
            format,
            out,
            ref_date,
            allow_local,
        } => {
            if let Err(e) = validate_threshold("--min-bvr", min_bvr)
                .and_then(|()| validate_threshold("--max-script-ratio", max_script_ratio))
            {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
            if let Err(e) = registry.check_staleness(&ref_date) {
                eprintln!("error: invalid --ref-date {ref_date:?}: {e}");
                return ExitCode::from(1);
            }
            let cfg = AuditConfig {
                reference_date: ref_date,
                min_bvr,
                max_script_ratio,
                expected_canaries: expect,
                ..AuditConfig::default()
            };
            let reports =
                match collect_check_reports(&target, render_chrome, &cfg, allow_local, &registry)
                    .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(1);
                    }
                };

            if reports.is_empty() {
                eprintln!("error: no pages audited; refusing to exit 0 vacuously");
                return ExitCode::from(1);
            }
            let all_passed = reports.iter().all(|r| r.verdict == Verdict::Pass);
            let rendered = match render_output(&reports, format) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("serialization error: {e}");
                    return ExitCode::from(1);
                }
            };
            if let Some(out_path) = out {
                if let Err(e) = write_atomic(&out_path, rendered.as_bytes()) {
                    eprintln!("failed writing {}: {e}", out_path.display());
                    return ExitCode::from(1);
                }
            } else {
                println!("{rendered}");
            }

            if all_passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Commands::Batch {
            urls_file,
            out,
            markdown_out,
            concurrency,
            delay_ms,
            render_chrome,
            ref_date,
            strict,
        } => {
            if let Err(e) = registry.check_staleness(&ref_date) {
                eprintln!("error: invalid --ref-date {ref_date:?}: {e}");
                return ExitCode::from(1);
            }
            let raw = match std::fs::read_to_string(&urls_file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("failed reading {}: {e}", urls_file.display());
                    return ExitCode::from(1);
                }
            };
            let urls: Vec<String> = raw
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(ToString::to_string)
                .collect();

            let conc = concurrency.clamp(1, 16);
            let fetcher = match BoundedFetcher::new(FetchConfig {
                max_inflight: conc,
                max_per_host: 2,
                ..FetchConfig::default()
            }) {
                Ok(f) => Arc::new(f),
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(1);
                }
            };
            let reg_arc = Arc::new(registry);
            let cfg_arc = Arc::new(AuditConfig {
                reference_date: ref_date,
                ..AuditConfig::default()
            });
            let sem = Arc::new(Semaphore::new(conc));

            let mut handles = Vec::with_capacity(urls.len());
            for (idx, u) in urls.iter().cloned().enumerate() {
                if idx > 0 && delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                let f = Arc::clone(&fetcher);
                let r = Arc::clone(&reg_arc);
                let c = Arc::clone(&cfg_arc);
                let s = Arc::clone(&sem);
                handles.push((
                    u.clone(),
                    tokio::spawn(async move {
                        let _permit = s.acquire().await;
                        match audit_url_target(&u, &f, &r, &c, render_chrome).await {
                            Ok(rep) => BatchItem {
                                url: u,
                                ok: true,
                                error: None,
                                panicked: false,
                                report: Some(rep),
                            },
                            Err(e) => BatchItem {
                                url: u,
                                ok: false,
                                error: Some(e),
                                panicked: false,
                                report: None,
                            },
                        }
                    }),
                ));
            }

            let mut items = Vec::with_capacity(handles.len());
            let mut join_errors = 0usize;
            for (url, h) in handles {
                match h.await {
                    Ok(item) => items.push(item),
                    // P2-07: a panicked/aborted task is recorded, never silently dropped.
                    Err(join_err) => {
                        join_errors += 1;
                        items.push(BatchItem {
                            url,
                            ok: false,
                            error: Some(format!("task join error: {join_err}")),
                            panicked: true,
                            report: None,
                        });
                    }
                }
            }
            // Deterministic sort by URL
            items.sort_by(|a, b| a.url.cmp(&b.url));

            let mut summary = BatchSummary {
                total_urls: items.len(),
                fetched_ok: 0,
                fetch_errors: 0,
                gate_pass: 0,
                gate_fail: 0,
                csr_empty_shell_count: 0,
                blocked_search_bot_sites: 0,
                cloudflare_managed_sites: 0,
                missing_jsonld_sites: 0,
                llms_txt_valid_sites: 0,
                llms_txt_spa_false_positive_sites: 0,
                items,
            };

            for item in &summary.items {
                if let Some(r) = &item.report {
                    summary.fetched_ok += 1;
                    match r.verdict {
                        Verdict::Pass => summary.gate_pass += 1,
                        Verdict::Fail => summary.gate_fail += 1,
                    }
                    if is_csr_or_high_script(r) {
                        summary.csr_empty_shell_count += 1;
                    }
                    if !r.robots.blocked_search_bots.is_empty() {
                        summary.blocked_search_bot_sites += 1;
                    }
                    if r.robots.cloudflare_managed_detected {
                        summary.cloudflare_managed_sites += 1;
                    }
                    if r.entity_graph.total_blocks == 0 {
                        summary.missing_jsonld_sites += 1;
                    }
                    if r.experimental.llms_txt_status.starts_with("present") {
                        summary.llms_txt_valid_sites += 1;
                    } else if r
                        .experimental
                        .llms_txt_status
                        .starts_with("spa_html_fallback")
                    {
                        summary.llms_txt_spa_false_positive_sites += 1;
                    }
                } else {
                    summary.fetch_errors += 1;
                }
            }

            let json_bytes = match serde_json::to_vec_pretty(&summary) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("serialization error: {e}");
                    return ExitCode::from(1);
                }
            };
            if let Err(e) = write_atomic(&out, &json_bytes) {
                eprintln!("failed writing {}: {e}", out.display());
                return ExitCode::from(1);
            }
            if let Some(md_path) = markdown_out {
                let md = format_batch_markdown(&summary);
                if let Err(e) = write_atomic(&md_path, md.as_bytes()) {
                    eprintln!("failed writing {}: {e}", md_path.display());
                    return ExitCode::from(1);
                }
            }
            println!(
                "Batch complete: total={} ok={} err={} join_err={} pass={} fail={} csr={} blocked_search={} no_jsonld={} valid_llms={}",
                summary.total_urls,
                summary.fetched_ok,
                summary.fetch_errors,
                join_errors,
                summary.gate_pass,
                summary.gate_fail,
                summary.csr_empty_shell_count,
                summary.blocked_search_bot_sites,
                summary.missing_jsonld_sites,
                summary.llms_txt_valid_sites
            );

            // P2-10: never exit 0 when every target failed or any task panicked.
            if summary.total_urls == 0 {
                eprintln!("error: no URLs to scan in {}", urls_file.display());
                return ExitCode::from(1);
            }
            if join_errors > 0 {
                eprintln!("error: {join_errors} batch task(s) panicked or were cancelled");
                return ExitCode::from(1);
            }
            if summary.fetched_ok == 0 {
                eprintln!(
                    "error: all {} targets failed ({} fetch errors)",
                    summary.total_urls, summary.fetch_errors
                );
                return ExitCode::from(1);
            }
            // P2-10 --strict: any fetch failure or gate failure is a non-zero exit.
            if strict && (summary.fetch_errors > 0 || summary.gate_fail > 0) {
                eprintln!(
                    "error: --strict: {} fetch error(s), {} gate failure(s)",
                    summary.fetch_errors, summary.gate_fail
                );
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
    }
}

/// Counts a page toward `CSR Empty Shell / >85% Script` strictly from `csr_empty_shell_suspected`
/// or unrounded `script_bytes / raw_html_bytes > 0.85`, separating it from unrelated
/// `G_NON_JS_VISIBILITY` failures such as sieve truncation or low BVR (R5-03).
fn is_csr_or_high_script(report: &BotEyeReport) -> bool {
    let exact_script_ratio = if report.metrics.raw_html_bytes == 0 {
        0.0
    } else {
        report.metrics.script_bytes as f64 / report.metrics.raw_html_bytes as f64
    };
    report.metrics.csr_empty_shell_suspected || exact_script_ratio > 0.85
}

#[cfg(test)]
mod tests {
    use super::is_csr_or_high_script;
    use boteye_core::{
        AuditConfig, AuditInput, CrawlerRegistry, RobotsFetchOutcome, WorkerScratch, audit_page,
    };

    fn reg() -> CrawlerRegistry {
        match CrawlerRegistry::embedded() {
            Ok(r) => r,
            Err(e) => panic!("embedded registry: {e}"),
        }
    }

    #[test]
    fn csr_batch_counter_uses_unrounded_script_ratio_and_excludes_non_csr_visibility_failures() {
        let mut scratch = WorkerScratch::new();
        let cfg = AuditConfig::default();

        // 1) Non-CSR punctuation-only page: fails G_NON_JS_VISIBILITY, script_ratio=0, csr_empty_shell=false.
        let punct = b"<html><body><main><p>!!! ??? ...</p></main></body></html>";
        let punct_rep = match audit_page(
            &AuditInput {
                url: "https://example.com/punct",
                target_path: "/punct",
                http_status: 200,
                raw_html: punct,
                rendered_html: None,
                robots_txt: None,
                llms_txt_exists: Some(false),
                llms_txt_content_type: None,
                response_x_robots_tag: None,
                response_vary: None,
                response_content_signal: None,
                robots_status: RobotsFetchOutcome::FetchedOrOptional,
            },
            &reg(),
            &cfg,
            &mut scratch,
        ) {
            Ok(r) => r,
            Err(e) => panic!("audit punct: {e}"),
        };
        assert!(
            punct_rep
                .failed_gates
                .iter()
                .any(|g| g == "G_NON_JS_VISIBILITY")
        );
        assert!(!is_csr_or_high_script(&punct_rep));

        // 2) Unrounded script_ratio = 85001 / 100000 = 0.85001 (> 0.85 despite round4 == 0.8500).
        let mut high_script_rep = punct_rep;
        high_script_rep.metrics.raw_html_bytes = 100_000;
        high_script_rep.metrics.script_bytes = 85_001;
        high_script_rep.metrics.script_ratio = 0.85;
        assert!(is_csr_or_high_script(&high_script_rep));

        // 3) Exact 0.85 must NOT exceed > 0.85.
        let mut exact_85_rep = high_script_rep;
        exact_85_rep.metrics.script_bytes = 85_000;
        assert!(!is_csr_or_high_script(&exact_85_rep));
    }
}
