#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::arena::{MAX_JSONLD_BYTES, WorkerScratch};
use crate::entity_graph::{EntityGraphAudit, audit_entity_graph};
use crate::fact_atom::{EquivalenceProof, FactSet, prove_operational_equivalence};
use crate::fact_atom::{
    FactAtom, char_bigram_overlap, compute_bvr, estimate_tokens_multilingual, extract_fact_atoms,
    extract_visibility_tokens, normalize_text, registered_host, split_sentence_spans_uax29,
    token_denominator,
};
use crate::ontology_rules::{G_ANTI_CLOAKING_EQUIVALENCE, verified_ruleset_hash};
use crate::registry::{CrawlerRegistry, StaleCrawlerWarning};
use crate::robots::{RobotsAnalysis, analyze_robots};
use crate::sieve::{
    SieveError, SievedDocument, is_search_bot_meta_name, is_training_bot_meta_name, sieve_html,
};
use thiserror::Error;

/// How the `/robots.txt` fetch concluded, decoupled from `boteye-net`'s transport type so
/// the core crate stays Sans-I/O. The CLI maps `boteye_net::RobotsFetchStatus` onto this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RobotsFetchOutcome {
    /// robots.txt was fetched successfully, or no HTTP robots check applies (local file/offline).
    #[default]
    FetchedOrOptional,
    /// The origin returned 404/410: absence of robots.txt means "allow all".
    Absent,
    /// 5xx, timeout, transport error, or size cap: permission cannot be verified.
    Unavailable,
}

#[derive(Debug, Error)]
pub enum AuditError {
    #[error(transparent)]
    Sieve(#[from] SieveError),
    #[error("ruleset integrity failure: {0}")]
    Ruleset(String),
    #[error("invalid reference_date: {0}")]
    InvalidReferenceDate(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditConfig {
    pub reference_date: String,
    pub min_bvr: f64,
    pub max_script_ratio: f64,
    pub min_visible_bytes_if_large_html: usize,
    pub expected_canaries: Vec<String>,
    pub fail_on_blocked_search_bot: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            reference_date: "2026-12-01".to_string(),
            min_bvr: 0.85,
            max_script_ratio: 0.85,
            min_visible_bytes_if_large_html: 256,
            expected_canaries: Vec::new(),
            fail_on_blocked_search_bot: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditInput<'a> {
    pub url: &'a str,
    pub target_path: &'a str,
    pub http_status: u16,
    pub raw_html: &'a [u8],
    pub rendered_html: Option<&'a [u8]>,
    pub robots_txt: Option<&'a str>,
    pub llms_txt_exists: Option<bool>,
    pub llms_txt_content_type: Option<&'a str>,
    pub response_x_robots_tag: Option<&'a str>,
    pub response_vary: Option<&'a str>,
    pub response_content_signal: Option<&'a str>,
    /// Outcome of the robots.txt fetch. Local file audits pass `Absent`/`FetchedOrOptional`.
    #[serde(default)]
    pub robots_status: RobotsFetchOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateResult {
    pub id: String,
    pub passed: bool,
    pub observed: String,
    pub threshold: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanaryResult {
    pub expected: String,
    pub found_in_raw: bool,
    pub found_in_rendered: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QscMetrics {
    pub statistics_count: usize,
    pub quotations_count: usize,
    pub external_links_count: usize,
    pub distinct_external_domains: usize,
    pub claim_cite_adjacency_ratio: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtractabilityMetrics {
    pub raw_html_bytes: usize,
    pub script_bytes: usize,
    /// Number of `<script src=...>` tags (external bundle bytes are NOT measured sans-I/O).
    pub external_script_tags: usize,
    /// Number of `<link rel="stylesheet">` tags (external CSS is NOT evaluated sans-I/O).
    pub external_stylesheets_count: usize,
    pub style_bytes: usize,
    pub svg_bytes: usize,
    pub clean_text_bytes: usize,
    /// Inline `<script>` body bytes / raw HTML bytes. External bundles are excluded.
    pub script_ratio: f64,
    /// Explicit alias of [`Self::script_ratio`] making the inline-only scope unambiguous.
    pub inline_script_ratio: f64,
    pub sbr_bytes: f64,
    pub raw_tokens_est: usize,
    pub visible_tokens_est: usize,
    pub sbr_tokens: f64,
    pub bvr: Option<f64>,
    pub js_blind_loss_pct: Option<f64>,
    pub js_gated_fact_ratio: Option<f64>,
    pub csr_empty_shell_suspected: bool,
    pub total_chunks: usize,
    pub total_fact_atoms: usize,
    pub fact_density_per_100_tokens_median: f64,
    pub fact_density_per_100_tokens_mean: f64,
    pub unsourced_stat_ratio: f64,
    pub answer_first_ratio: f64,
    pub orphan_chunk_ratio: f64,
    pub structured_fact_ratio: f64,
    pub qsc: QscMetrics,
}

/// Non-gating diagnostic counters surfaced verbatim so operators are not misled about
/// what a Sans-I/O sieve can and cannot measure (see `P2-06`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Diagnostics {
    /// Visible text hit the clean-buffer cap; downstream ratios are lower bounds.
    pub visible_text_truncated: bool,
    pub clean_truncated: bool,
    pub node_cap_hit: bool,
    /// A JSON-LD block exceeded `MAX_JSONLD_BYTES` and was cut.
    pub jsonld_truncated: bool,
    /// JSON-LD blocks silently dropped after the per-page cap was consumed.
    pub jsonld_dropped_blocks: usize,
    pub jsonld_byte_cap: usize,
    pub noscript_text_bytes: usize,
    /// Count of `<script src=...>` tags. External bundle byte sizes are NOT measured.
    pub external_script_tags: usize,
    /// Count of `<link rel="stylesheet">` tags. External CSS is NOT evaluated.
    pub external_stylesheets_count: usize,
    /// Inline `<script>` body bytes / raw HTML bytes; external bundles are excluded.
    pub inline_script_ratio: f64,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExperimentalSignals {
    pub llms_txt_status: String,
    pub alternate_markdown_links: Vec<String>,
    pub describedby_links: Vec<String>,
    pub response_vary_includes_accept: bool,
    pub response_content_signal: Option<String>,
    pub note: String,
}

/// Deterministic Bot-Eye Audit Report (NO wall-clock timestamps inside report -> byte-exact reproducible JSON).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BotEyeReport {
    pub schema_version: String,
    pub ruleset_hash: String,
    pub url: String,
    pub http_status: u16,
    pub title: Option<String>,
    pub canonical_url: Option<String>,
    pub verdict: Verdict,
    pub failed_gates: Vec<String>,
    pub gates: Vec<GateResult>,
    pub metrics: ExtractabilityMetrics,
    pub canaries: Vec<CanaryResult>,
    pub robots: RobotsAnalysis,
    pub entity_graph: EntityGraphAudit,
    /// `Some` only when a rendered DOM was supplied; proves the raw/human FactAtom equivalence.
    pub equivalence: Option<EquivalenceProof>,
    pub diagnostics: Diagnostics,
    pub experimental: ExperimentalSignals,
    pub stale_registry_warnings: Vec<StaleCrawlerWarning>,
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn starts_with_orphan_pronoun(sentence: &str) -> bool {
    let norm = normalize_text(sentence);
    let ko_ja_zh_prefixes = [
        "이것은",
        "이것을",
        "이 기능은",
        "이 도구는",
        "이 방법은",
        "그것은",
        "그들은",
        "위 ",
        "위의 ",
        "앞서 ",
        "これは",
        "それは",
        "これらは",
        "この機能は",
        "上記",
        "这是",
        "它是",
        "这个",
        "这些",
        "上述",
    ];
    if ko_ja_zh_prefixes.iter().any(|p| norm.starts_with(p)) {
        return true;
    }
    let first_word = norm.split_whitespace().next().unwrap_or("");
    matches!(
        first_word,
        "it" | "its" | "this" | "that" | "these" | "those" | "they" | "them" | "their"
    )
}

/// Multilingual attribution cues that mark a sentence as citing an outside source.
/// Consumed only when the enclosing chunk carries at least one external link.
const ATTRIBUTION_CUES: [&str; 14] = [
    "source",
    "according to",
    "data from",
    "report",
    "출처",
    "에 따르면",
    "조사",
    "발표",
    "によると",
    "出典",
    "根據",
    "根据",
    "据",
    "資料",
];

fn link_is_external(href: &str, page_host: Option<&str>) -> bool {
    match registered_host(href) {
        Some(host) => Some(host.as_str()) != page_host,
        None => false,
    }
}

/// A sentence is sourced (`P2-04`) only when *that sentence* carries an off-site anchor or,
/// failing that, when it names an attribution cue AND an external anchor is attached to the
/// same sentence. A link sitting in an unrelated sentence of the same heading-bounded chunk
/// must NOT credit the statistic.
fn sentence_is_sourced(
    sentence: &str,
    sentence_span: (usize, usize),
    chunk: &crate::sieve::ContentChunk,
    page_host: Option<&str>,
) -> bool {
    // 1. The sentence inlines a bare external URL.
    let norm = normalize_text(sentence);
    for word in norm.split_whitespace() {
        let candidate = word.trim_end_matches([',', '.', ')', ']', ';', ':']);
        if (candidate.starts_with("http://") || candidate.starts_with("https://"))
            && link_is_external(candidate, page_host)
        {
            return true;
        }
    }
    if !ATTRIBUTION_CUES.iter().any(|cue| norm.contains(cue)) {
        return false;
    }
    // 2. An external anchor contributes text inside this sentence's byte range.
    if chunk.link_spans.iter().any(|(start, end, href)| {
        *start < sentence_span.1 && sentence_span.0 < *end && link_is_external(href, page_host)
    }) {
        return true;
    }
    // 3. Fallback for chunks assembled without span data: attribute only when the sentence
    //    embeds its own cue and the chunk holds exactly one external link in the text.
    chunk.link_spans.is_empty()
        && chunk
            .links
            .iter()
            .filter(|l| link_is_external(l, page_host))
            .count()
            == 1
}

fn is_robots_directive_param(name: &str) -> bool {
    matches!(
        name,
        "unavailable_after" | "max-snippet" | "max-image-preview" | "max-video-preview"
    )
}

fn has_noindex(meta_robots: &[String], x_robots_tag: Option<&str>) -> Option<String> {
    for m in meta_robots {
        if m.to_ascii_lowercase().contains("noindex") {
            return Some(format!("meta {m}"));
        }
    }
    if let Some(hdr) = x_robots_tag {
        for raw_line in hdr.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            let mut current_bot: Option<String> = None;
            for seg in line.split(',') {
                let seg_lc = seg.trim().to_ascii_lowercase();
                if seg_lc.is_empty() {
                    continue;
                }
                let directives = if let Some((lhs, rhs)) = seg_lc.split_once(':') {
                    let prefix = lhs.trim();
                    if !prefix.is_empty()
                        && !prefix.contains(char::is_whitespace)
                        && !is_robots_directive_param(prefix)
                    {
                        current_bot = Some(prefix.to_string());
                        rhs.trim()
                    } else {
                        seg_lc.as_str()
                    }
                } else {
                    seg_lc.as_str()
                };
                let applies_to_search = match current_bot.as_deref() {
                    None | Some("*" | "all") => true,
                    Some(bot) => is_search_bot_meta_name(bot) && !is_training_bot_meta_name(bot),
                };
                if applies_to_search
                    && directives
                        .split(|c: char| c.is_ascii_whitespace() || c == ';')
                        .map(|tok| tok.trim())
                        .any(|tok| matches!(tok, "noindex" | "none"))
                {
                    return Some(format!("X-Robots-Tag: {line}"));
                }
            }
        }
    }
    None
}

fn compute_extractability(
    url: &str,
    raw_html: &[u8],
    raw_doc: &SievedDocument,
    rendered_doc: Option<&SievedDocument>,
) -> (ExtractabilityMetrics, f64, Option<f64>) {
    let raw_html_bytes = raw_doc.raw_html_bytes;
    let script_ratio = if raw_html_bytes == 0 {
        0.0
    } else {
        raw_doc.script_bytes as f64 / raw_html_bytes as f64
    };
    let sbr_bytes = if raw_html_bytes == 0 {
        0.0
    } else {
        raw_doc.clean_text_bytes as f64 / raw_html_bytes as f64
    };

    // SBR uses the multilingual estimator for numerator AND denominator (`P2-05`). Both
    // sides are the same tokenizer over the same kind of input: the numerator estimates
    // visible text, the denominator estimates the entire raw document (markup, script and
    // style included). Summing a multilingual count with a bytes/4 proxy would mix two
    // different tokenizers and penalize CJK-heavy HTML.
    let visible_tokens_est = token_denominator(&raw_doc.visible_text);
    let raw_tokens_est = token_denominator(&String::from_utf8_lossy(raw_html))
        .max(visible_tokens_est)
        .max(1);
    let sbr_tokens = (visible_tokens_est as f64 / raw_tokens_est as f64).clamp(0.0, 1.0);

    let raw_facts = extract_fact_atoms(
        &raw_doc.visible_text,
        &raw_doc.external_links,
        &raw_doc.code_blocks,
    );

    let (bvr_raw, bvr, js_blind_loss_pct, js_gated_fact_ratio) = if let Some(rend) = rendered_doc {
        let ratio = compute_bvr(&raw_doc.visible_text, &rend.visible_text);
        let loss = (1.0 - ratio) * 100.0;
        let rend_facts =
            extract_fact_atoms(&rend.visible_text, &rend.external_links, &rend.code_blocks);
        let gated_ratio = if rend_facts.is_empty() {
            0.0
        } else {
            let missing_in_raw = rend_facts.difference(&raw_facts).count();
            missing_in_raw as f64 / rend_facts.len() as f64
        };
        (
            Some(ratio),
            Some(round4(ratio)),
            Some(round4(loss)),
            Some(round4(gated_ratio)),
        )
    } else {
        (None, None, None, None)
    };

    let csr_empty_shell_suspected = (!raw_doc.csr_root_markers.is_empty()
        && raw_doc.clean_text_bytes < 64)
        || (raw_html_bytes > 2048
            && raw_doc.clean_text_bytes < 256
            && (!raw_doc.csr_root_markers.is_empty() || script_ratio > 0.65))
        || (raw_html_bytes > 4096 && script_ratio > 0.85 && raw_doc.clean_text_bytes < 4096);

    let page_host = registered_host(url);
    let mut external_domains: BTreeSet<String> = BTreeSet::new();
    let mut external_link_count: usize = 0;
    for link in &raw_doc.external_links {
        if let Some(h) = registered_host(link)
            && page_host.as_deref() != Some(h.as_str())
        {
            external_domains.insert(h);
            external_link_count += 1;
        }
    }

    let mut chunk_fds: Vec<f64> = Vec::with_capacity(raw_doc.chunks.len());
    let mut answer_first_hits: usize = 0;
    let mut orphan_hits: usize = 0;
    let mut h2_h3_chunks: usize = 0;
    let mut total_qty_in_chunks: usize = 0;
    let mut sourced_qty_in_chunks: usize = 0;
    let mut structured_fact_count: usize = 0;
    let mut total_chunk_fact_count: usize = 0;

    for chunk in &raw_doc.chunks {
        let c_tok = estimate_tokens_multilingual(&chunk.text).max(1);
        let c_facts = extract_fact_atoms(&chunk.text, &chunk.links, &chunk.code_blocks);
        let s_facts = extract_fact_atoms(&chunk.structured_text, &[], &[]);
        total_chunk_fact_count += c_facts.len();
        structured_fact_count += s_facts.len().min(c_facts.len());

        let fd = (c_facts.len() as f64 / c_tok as f64) * 100.0;
        chunk_fds.push(fd);

        // Sentence-level attribution: only quantities in an actually-citing sentence count
        // as sourced, rather than every number in a chunk that happens to hold one link.
        let span_sentences = split_sentence_spans_uax29(&chunk.text);
        for (span, sentence) in &span_sentences {
            let qty_cnt = extract_fact_atoms(sentence, &[], &[])
                .iter()
                .filter(|f| matches!(f, FactAtom::Quantity { .. }))
                .count();
            if qty_cnt == 0 {
                continue;
            }
            total_qty_in_chunks += qty_cnt;
            if sentence_is_sourced(sentence, *span, chunk, page_host.as_deref()) {
                sourced_qty_in_chunks += qty_cnt;
            }
        }

        let sentences: Vec<String> = span_sentences.into_iter().map(|(_, s)| s).collect();
        if let Some(first_sent) = sentences.first() {
            let first_60: String = first_sent.chars().take(240).collect();
            let first_facts = extract_fact_atoms(&first_60, &[], &[]);
            if !first_facts.is_empty() || char_bigram_overlap(&chunk.heading, &first_60) >= 0.30 {
                answer_first_hits += 1;
            }
            if chunk.heading_level >= 2 {
                h2_h3_chunks += 1;
                if starts_with_orphan_pronoun(first_sent) {
                    orphan_hits += 1;
                }
            }
        }
    }

    let (fd_median, fd_mean) = if chunk_fds.is_empty() {
        (0.0, 0.0)
    } else {
        let sum: f64 = chunk_fds.iter().sum();
        let mean = sum / chunk_fds.len() as f64;
        chunk_fds.sort_by(|a, b| a.total_cmp(b));
        let mid = chunk_fds.len() / 2;
        let median = if chunk_fds.len() % 2 == 1 {
            chunk_fds[mid]
        } else {
            (chunk_fds[mid - 1] + chunk_fds[mid]) / 2.0
        };
        (round4(median), round4(mean))
    };

    let unsourced_stat_ratio = if total_qty_in_chunks == 0 {
        0.0
    } else {
        (total_qty_in_chunks - sourced_qty_in_chunks) as f64 / total_qty_in_chunks as f64
    };
    let claim_cite_adjacency_ratio = if total_qty_in_chunks == 0 {
        0.0
    } else {
        sourced_qty_in_chunks as f64 / total_qty_in_chunks as f64
    };
    let answer_first_ratio = if raw_doc.chunks.is_empty() {
        0.0
    } else {
        answer_first_hits as f64 / raw_doc.chunks.len() as f64
    };
    let orphan_chunk_ratio = if h2_h3_chunks == 0 {
        0.0
    } else {
        orphan_hits as f64 / h2_h3_chunks as f64
    };
    let structured_fact_ratio = if total_chunk_fact_count == 0 {
        0.0
    } else {
        structured_fact_count as f64 / total_chunk_fact_count as f64
    };

    let statistics_count = raw_facts
        .iter()
        .filter(|f| matches!(f, FactAtom::Quantity { .. }))
        .count();
    let quotations_count = raw_facts
        .iter()
        .filter(|f| matches!(f, FactAtom::Quote { .. }))
        .count();

    let metrics = ExtractabilityMetrics {
        raw_html_bytes,
        script_bytes: raw_doc.script_bytes,
        external_script_tags: raw_doc.external_script_tags,
        external_stylesheets_count: raw_doc.external_stylesheets_count,
        style_bytes: raw_doc.style_bytes,
        svg_bytes: raw_doc.svg_bytes,
        clean_text_bytes: raw_doc.clean_text_bytes,
        script_ratio: round4(script_ratio),
        inline_script_ratio: round4(script_ratio),
        sbr_bytes: round4(sbr_bytes),
        raw_tokens_est,
        visible_tokens_est,
        sbr_tokens: round4(sbr_tokens),
        bvr,
        js_blind_loss_pct,
        js_gated_fact_ratio,
        csr_empty_shell_suspected,
        total_chunks: raw_doc.chunks.len(),
        total_fact_atoms: raw_facts.len(),
        fact_density_per_100_tokens_median: fd_median,
        fact_density_per_100_tokens_mean: fd_mean,
        unsourced_stat_ratio: round4(unsourced_stat_ratio),
        answer_first_ratio: round4(answer_first_ratio),
        orphan_chunk_ratio: round4(orphan_chunk_ratio),
        structured_fact_ratio: round4(structured_fact_ratio),
        qsc: QscMetrics {
            statistics_count,
            quotations_count,
            external_links_count: external_link_count,
            distinct_external_domains: external_domains.len(),
            claim_cite_adjacency_ratio: round4(claim_cite_adjacency_ratio),
        },
    };
    (metrics, script_ratio, bvr_raw)
}

/// Core Sans-I/O Bot-Eye Audit Function:
/// Identical bytes in -> byte-exact identical BotEyeReport out.
pub fn audit_page(
    input: &AuditInput<'_>,
    registry: &CrawlerRegistry,
    config: &AuditConfig,
    scratch: &mut WorkerScratch,
) -> Result<BotEyeReport, AuditError> {
    let ruleset_hash = verified_ruleset_hash().map_err(AuditError::Ruleset)?;
    let raw_doc = sieve_html(input.raw_html, scratch)?;
    let rendered_doc = match input.rendered_html {
        Some(bytes) => Some(sieve_html(bytes, scratch)?),
        None => None,
    };

    let robots = analyze_robots(input.robots_txt, input.target_path, registry);
    let entity_graph = audit_entity_graph(
        &raw_doc.jsonld_blocks,
        &raw_doc.visible_text,
        raw_doc.title.as_deref(),
        raw_doc.meta_description.as_deref(),
    );
    let (metrics, raw_script_ratio, raw_bvr) =
        compute_extractability(input.url, input.raw_html, &raw_doc, rendered_doc.as_ref());

    // Canary assertions (RLVR exact binary oracle)
    let raw_norm = normalize_text(&raw_doc.visible_text);
    let rend_norm = rendered_doc
        .as_ref()
        .map(|d| normalize_text(&d.visible_text));
    let mut canaries = Vec::with_capacity(config.expected_canaries.len());
    for exp in &config.expected_canaries {
        let needle = normalize_text(exp);
        let found_in_raw = !needle.is_empty() && raw_norm.contains(&needle);
        let found_in_rendered = rend_norm
            .as_ref()
            .map(|r| !needle.is_empty() && r.contains(&needle));
        canaries.push(CanaryResult {
            expected: exp.clone(),
            found_in_raw,
            found_in_rendered,
        });
    }

    // Evaluate LoadBearing RLVR Gates (strict AND combination)
    let mut gates = Vec::new();

    // 1. G_HTTP_OK
    let http_ok = (200..300).contains(&input.http_status);
    gates.push(GateResult {
        id: "G_HTTP_OK".to_string(),
        passed: http_ok,
        observed: format!("HTTP {}", input.http_status),
        threshold: "200..299".to_string(),
        evidence: if http_ok {
            Vec::new()
        } else {
            vec![format!(
                "Target returned HTTP {} to honest fetcher",
                input.http_status
            )]
        },
    });

    // 2. G_ROBOTS_SEARCH_ACCESS
    // Fail-closed: an unreachable /robots.txt (5xx/timeout/size-cap) means search crawler
    // permission could not be verified. Local/offline files pass FetchedOrOptional/Absent.
    let robots_unavailable = input.robots_status == RobotsFetchOutcome::Unavailable;
    let robots_pass = !robots_unavailable
        && (!config.fail_on_blocked_search_bot || robots.blocked_search_bots.is_empty());
    let mut robots_ev = Vec::new();
    if robots_unavailable {
        robots_ev.push(
            "robots.txt was unreachable (5xx/timeout/size-cap); search crawler permission could not be verified (fail-closed)"
                .to_string(),
        );
    }
    if !robots.blocked_search_bots.is_empty() {
        robots_ev.push(format!(
            "Blocked search/retrieval crawlers: {}",
            robots.blocked_search_bots.join(", ")
        ));
    }
    if robots.cloudflare_managed_detected {
        robots_ev.push("Cloudflare Managed robots.txt block detected".to_string());
    }
    robots_ev.extend(robots.policy_conflicts.clone());
    gates.push(GateResult {
        id: "G_ROBOTS_SEARCH_ACCESS".to_string(),
        passed: robots_pass,
        observed: if robots_unavailable {
            "robots.txt unavailable".to_string()
        } else {
            format!(
                "{} search/retrieval bots blocked",
                robots.blocked_search_bots.len()
            )
        },
        threshold: "0 search/retrieval bots blocked and robots.txt verifiable".to_string(),
        evidence: robots_ev,
    });

    // 3. G_INDEXABLE_META
    // Only search/retrieval crawler directives count: `gptbot: noindex` must not fail a
    // page's search indexability, while `robots`/`googlebot`/`oai-searchbot`/`claude-searchbot`/
    // `perplexitybot` noindex must. Training-only names live in `meta_robots_training`.
    let noindex_hit = has_noindex(&raw_doc.meta_robots_search, input.response_x_robots_tag);
    gates.push(GateResult {
        id: "G_INDEXABLE_META".to_string(),
        passed: noindex_hit.is_none(),
        observed: noindex_hit
            .clone()
            .unwrap_or_else(|| "indexable".to_string()),
        threshold: "no noindex directive".to_string(),
        evidence: noindex_hit.into_iter().collect(),
    });

    // 4. G_NON_JS_VISIBILITY
    // P1-11/P1-15: a rendered DOM or raw document yielding zero real visibility tokens (e.g.
    // punctuation-only `"!!!"` even under `--min-bvr 0`) cannot pass visibility, nor may a
    // sieve-truncated document (`clean_truncated`, `visible_text_truncated`, `node_cap_hit`) pass.
    let raw_vis_token_count: usize = extract_visibility_tokens(&raw_doc.visible_text)
        .values()
        .sum();
    let rendered_vis_token_count = rendered_doc.as_ref().map(|d| {
        extract_visibility_tokens(&d.visible_text)
            .values()
            .sum::<usize>()
    });
    let rendered_zero_human_tokens = rendered_vis_token_count == Some(0)
        || rendered_doc
            .as_ref()
            .is_some_and(|d| estimate_tokens_multilingual(&d.visible_text) == 0);
    let html_has_zero_visible_tokens = raw_vis_token_count == 0
        || (raw_doc.clean_text_bytes == 0 && raw_doc.visible_text.trim().is_empty());
    let sieve_truncated = raw_doc.visible_text_truncated
        || raw_doc.clean_truncated
        || raw_doc.node_cap_hit
        || rendered_doc
            .as_ref()
            .is_some_and(|d| d.visible_text_truncated || d.clean_truncated || d.node_cap_hit);
    let (vis_pass, vis_obs, vis_thr, vis_ev) = if sieve_truncated {
        (
            false,
            format!(
                "truncated sieve output (visible_truncated={}, clean_truncated={}, node_cap_hit={})",
                raw_doc.visible_text_truncated, raw_doc.clean_truncated, raw_doc.node_cap_hit
            ),
            "untruncated raw and rendered visibility extraction (fail-closed)".to_string(),
            vec![
                "Sieve buffer or node cap truncated content; visibility completeness cannot be verified (fail-closed)"
                    .to_string(),
            ],
        )
    } else if rendered_zero_human_tokens {
        (
            false,
            format!(
                "rendered DOM produced 0 human tokens (raw tokens={}, bvr={})",
                metrics.visible_tokens_est,
                metrics.bvr.unwrap_or(0.0)
            ),
            "rendered human tokens > 0 when --render-chrome is used".to_string(),
            vec![
                "Rendered HTML yielded 0 human tokens; BVR is undefined and must not be reported as 1.0 (fail-closed)"
                    .to_string(),
            ],
        )
    } else if html_has_zero_visible_tokens {
        (
            false,
            format!(
                "raw={}B, script={:.1}%, visible={}B (0 visibility tokens)",
                metrics.raw_html_bytes,
                metrics.script_ratio * 100.0,
                metrics.clean_text_bytes
            ),
            "visible visibility tokens > 0 on an HTML document".to_string(),
            vec![
                "Sieve extracted 0 visible visibility tokens from the HTML document (fail-closed)"
                    .to_string(),
            ],
        )
    } else if let Some(bvr) = raw_bvr {
        let ok = bvr >= config.min_bvr && !metrics.csr_empty_shell_suspected;
        let mut ev = Vec::new();
        if bvr < config.min_bvr {
            ev.push(format!(
                "Non-JS Bot-Eye Visibility Ratio BVR={:.4}% < {:.4}% (JS-blind loss {:.4}%)",
                bvr * 100.0,
                config.min_bvr * 100.0,
                (1.0 - bvr) * 100.0
            ));
        }
        if metrics.csr_empty_shell_suspected {
            ev.push(format!(
                "CSR empty shell suspected (script_ratio={:.4}%, clean_bytes={}, markers={:?})",
                raw_script_ratio * 100.0,
                metrics.clean_text_bytes,
                raw_doc.csr_root_markers
            ));
        }
        (
            ok,
            format!(
                "BVR={:.4}%, script_ratio={:.4}%",
                bvr * 100.0,
                raw_script_ratio * 100.0
            ),
            format!(
                "BVR >= {:.4}% and no CSR empty shell",
                config.min_bvr * 100.0
            ),
            ev,
        )
    } else {
        let script_fail =
            raw_script_ratio > config.max_script_ratio && metrics.raw_html_bytes > 4096;
        let tiny_fail = metrics.raw_html_bytes > 2048
            && metrics.clean_text_bytes < config.min_visible_bytes_if_large_html;
        let ok = !metrics.csr_empty_shell_suspected && !script_fail && !tiny_fail;
        let mut ev = Vec::new();
        if metrics.csr_empty_shell_suspected {
            ev.push(format!(
                "CSR empty shell suspected: raw={}B, script={:.4}%, visible={}B, markers={:?}",
                metrics.raw_html_bytes,
                raw_script_ratio * 100.0,
                metrics.clean_text_bytes,
                raw_doc.csr_root_markers
            ));
        } else if script_fail {
            ev.push(format!(
                "Raw HTML is {:.4}% <script> (exceeds {:.4}% cap); non-JS crawlers likely miss JS-rendered data",
                raw_script_ratio * 100.0,
                config.max_script_ratio * 100.0
            ));
        } else if tiny_fail {
            ev.push(format!(
                "Raw HTML is {}B but visible text is only {}B (< {}B)",
                metrics.raw_html_bytes,
                metrics.clean_text_bytes,
                config.min_visible_bytes_if_large_html
            ));
        }
        (
            ok,
            format!(
                "raw={}B, script={:.4}%, visible={}B",
                metrics.raw_html_bytes,
                raw_script_ratio * 100.0,
                metrics.clean_text_bytes
            ),
            format!(
                "script_ratio <= {:.4}% and visible >= {}B (pass --render-chrome for exact BVR)",
                config.max_script_ratio * 100.0,
                config.min_visible_bytes_if_large_html
            ),
            ev,
        )
    };
    gates.push(GateResult {
        id: "G_NON_JS_VISIBILITY".to_string(),
        passed: vis_pass,
        observed: vis_obs,
        threshold: vis_thr,
        evidence: vis_ev,
    });

    // 5. G_CANARY_FACTS
    let missing_canaries: Vec<String> = canaries
        .iter()
        .filter(|c| !c.found_in_raw)
        .map(|c| match c.found_in_rendered {
            Some(true) => format!(
                "JS-ONLY CANARY (invisible to non-JS bots): \"{}\"",
                c.expected
            ),
            _ => format!("Missing canary fact in raw HTML: \"{}\"", c.expected),
        })
        .collect();
    gates.push(GateResult {
        id: "G_CANARY_FACTS".to_string(),
        passed: missing_canaries.is_empty(),
        observed: format!(
            "{}/{} found in raw HTML",
            canaries.len() - missing_canaries.len(),
            canaries.len()
        ),
        threshold: "100% expected canaries present in raw HTML".to_string(),
        evidence: missing_canaries,
    });

    // 6. G_JSONLD_GROUNDING
    let mut jsonld_issues = Vec::new();
    jsonld_issues.extend(entity_graph.parse_errors.clone());
    for d in &entity_graph.dangling_refs {
        jsonld_issues.push(format!("O1 dangling @id ref: {d}"));
    }
    jsonld_issues.extend(entity_graph.type_conflicts.clone());
    for u in &entity_graph.ungrounded_literals {
        jsonld_issues.push(format!(
            "G8 ungrounded JSON-LD literal (not in visible text): {u}"
        ));
    }
    for dep in &entity_graph.deprecated_types {
        jsonld_issues.push(format!("Deprecated Schema.org type: {dep}"));
    }
    // P1-08/P1-09: truncated or dropped JSON-LD means grounding was never fully evaluated,
    // so the gate fails closed rather than silently vouching for unexamined blocks.
    let jsonld_incomplete = raw_doc.jsonld_truncated || raw_doc.jsonld_dropped_blocks > 0;
    if raw_doc.jsonld_truncated {
        jsonld_issues.push(format!(
            "JSON-LD block exceeded {} KiB cap and was truncated; grounding is incomplete (fail-closed)",
            MAX_JSONLD_BYTES / 1024
        ));
    }
    if raw_doc.jsonld_dropped_blocks > 0 {
        jsonld_issues.push(format!(
            "{} JSON-LD block(s) dropped after the {} KiB per-page cap; grounding is incomplete (fail-closed)",
            raw_doc.jsonld_dropped_blocks,
            MAX_JSONLD_BYTES / 1024
        ));
    }
    let jsonld_pass = jsonld_issues.is_empty() && !jsonld_incomplete;
    gates.push(GateResult {
        id: "G_JSONLD_GROUNDING".to_string(),
        passed: jsonld_pass,
        observed: format!(
            "{} blocks ({} nodes), {} issues{}",
            entity_graph.total_blocks,
            entity_graph.total_nodes,
            jsonld_issues.len(),
            if jsonld_incomplete {
                ", incomplete (truncated/dropped)"
            } else {
                ""
            }
        ),
        threshold: "0 parse/dangling/cloaking JSON-LD errors and no truncation".to_string(),
        evidence: jsonld_issues,
    });

    // 7. G_NO_HIDDEN_INJECTION
    let inj_ok = raw_doc.hidden_injection_signals.is_empty();
    gates.push(GateResult {
        id: "G_NO_HIDDEN_INJECTION".to_string(),
        passed: inj_ok,
        observed: format!(
            "{} hidden prompt-injection snippets",
            raw_doc.hidden_injection_signals.len()
        ),
        threshold: "0 hidden LLM prompt-injection snippets".to_string(),
        evidence: raw_doc.hidden_injection_signals.clone(),
    });

    // 8. G_ANTI_CLOAKING_EQUIVALENCE
    // Source = what the non-JS bot sees (raw HTML); derived = what a human sees (rendered DOM).
    // A "phantom" FactAtom present in the human DOM but absent from the raw HTML is cloaking:
    // the crawler is shown different (or less) data than the user.
    let raw_fact_set = extract_fact_atoms(
        &raw_doc.visible_text,
        &raw_doc.external_links,
        &raw_doc.code_blocks,
    );
    let equivalence = rendered_doc.as_ref().map(|rend| {
        let rendered_fact_set =
            extract_fact_atoms(&rend.visible_text, &rend.external_links, &rend.code_blocks);
        let _: &FactSet = &raw_fact_set;
        prove_operational_equivalence(&raw_fact_set, &rendered_fact_set)
    });
    if let Some(eq) = &equivalence {
        let mut eq_ev = Vec::new();
        if !eq.passes_anti_cloaking {
            for atom in eq.phantom_atoms.iter().take(10) {
                eq_ev.push(format!(
                    "Phantom FactAtom (in human DOM, absent from raw): {atom:?}"
                ));
            }
            if eq.phantom_atoms.len() > 10 {
                eq_ev.push(format!(
                    "... and {} more phantom FactAtoms",
                    eq.phantom_atoms.len() - 10
                ));
            }
        }
        gates.push(GateResult {
            id: G_ANTI_CLOAKING_EQUIVALENCE.to_string(),
            passed: eq.passes_anti_cloaking,
            observed: format!(
                "precision P_F={:.3}, recall R_F={:.3}, matched={}/{}, phantom={}",
                eq.precision_pf,
                eq.recall_rf,
                eq.matched_atoms,
                eq.derived_atoms,
                eq.phantom_atoms.len()
            ),
            threshold: "F(human DOM) subset of F(raw HTML): 0 phantom FactAtoms".to_string(),
            evidence: eq_ev,
        });
    }

    let failed_gates: Vec<String> = gates
        .iter()
        .filter(|g| !g.passed)
        .map(|g| g.id.clone())
        .collect();
    let verdict = if failed_gates.is_empty() {
        Verdict::Pass
    } else {
        Verdict::Fail
    };

    let llms_txt_status = match (input.llms_txt_exists, input.llms_txt_content_type) {
        (Some(true), Some(ct)) if ct.to_ascii_lowercase().contains("text/html") => {
            "spa_html_fallback_false_positive (200 text/html is NOT valid llms.txt)".to_string()
        }
        (Some(true), Some(ct)) => format!("present ({ct})"),
        (Some(true), None) => "present".to_string(),
        (Some(false), _) => "absent (404)".to_string(),
        (None, _) => "not_checked".to_string(),
    };

    let vary_accept = input
        .response_vary
        .map(|v| v.to_ascii_lowercase().contains("accept"))
        .unwrap_or(false);

    let stale_registry_warnings = registry
        .check_staleness(&config.reference_date)
        .map_err(|e| AuditError::InvalidReferenceDate(e.to_string()))?;

    let diagnostics = Diagnostics {
        visible_text_truncated: raw_doc.visible_text_truncated,
        clean_truncated: raw_doc.clean_truncated,
        node_cap_hit: raw_doc.node_cap_hit,
        jsonld_truncated: raw_doc.jsonld_truncated,
        jsonld_dropped_blocks: raw_doc.jsonld_dropped_blocks,
        jsonld_byte_cap: MAX_JSONLD_BYTES,
        noscript_text_bytes: raw_doc.noscript_text.len(),
        external_script_tags: raw_doc.external_script_tags,
        external_stylesheets_count: raw_doc.external_stylesheets_count,
        inline_script_ratio: round4(metrics.script_ratio),
        note: "External <script src> / <link rel=stylesheet> byte sizes are NOT measured sans-I/O; script_ratio covers inline <script> bodies only.".to_string(),
    };

    Ok(BotEyeReport {
        schema_version: "0.1.0".to_string(),
        ruleset_hash,
        url: input.url.to_string(),
        http_status: input.http_status,
        title: raw_doc.title,
        canonical_url: raw_doc.canonical_url,
        verdict,
        failed_gates,
        gates,
        metrics,
        canaries,
        robots,
        entity_graph,
        equivalence,
        diagnostics,
        experimental: ExperimentalSignals {
            llms_txt_status,
            alternate_markdown_links: raw_doc.alternate_markdown_urls,
            describedby_links: raw_doc.describedby_urls,
            response_vary_includes_accept: vary_accept,
            response_content_signal: input.response_content_signal.map(ToString::to_string),
            note: "Experimental signals (llms.txt, Accept: text/markdown) carry 0 weight in Pass/Fail until empirically promoted via DiD.".to_string(),
        },
        stale_registry_warnings,
    })
}
