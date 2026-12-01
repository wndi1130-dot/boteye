#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::arena::WorkerScratch;
use crate::entity_graph::{EntityGraphAudit, audit_entity_graph};
use crate::fact_atom::{
    FactAtom, char_bigram_overlap, compute_bvr, estimate_tokens_multilingual, extract_fact_atoms,
    normalize_text, registered_host, split_sentences_uax29,
};
use crate::ontology_rules::verified_ruleset_hash;
use crate::registry::{CrawlerRegistry, StaleCrawlerWarning};
use crate::robots::{RobotsAnalysis, analyze_robots};
use crate::sieve::{SieveError, SievedDocument, sieve_html};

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
    pub style_bytes: usize,
    pub svg_bytes: usize,
    pub clean_text_bytes: usize,
    pub script_ratio: f64,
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

fn has_noindex(meta_robots: &[String], x_robots_tag: Option<&str>) -> Option<String> {
    for m in meta_robots {
        if m.to_ascii_lowercase().contains("noindex") {
            return Some(format!("meta {m}"));
        }
    }
    if let Some(hdr) = x_robots_tag
        && hdr.to_ascii_lowercase().contains("noindex")
    {
        return Some(format!("X-Robots-Tag: {hdr}"));
    }
    None
}

fn compute_extractability(
    url: &str,
    raw_doc: &SievedDocument,
    rendered_doc: Option<&SievedDocument>,
) -> ExtractabilityMetrics {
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

    let raw_html_str_est = raw_html_bytes.div_ceil(4).max(1);
    let visible_tokens_est = estimate_tokens_multilingual(&raw_doc.visible_text);
    let sbr_tokens = (visible_tokens_est as f64 / raw_html_str_est as f64).clamp(0.0, 1.0);

    let raw_facts = extract_fact_atoms(
        &raw_doc.visible_text,
        &raw_doc.external_links,
        &raw_doc.code_blocks,
    );

    let (bvr, js_blind_loss_pct, js_gated_fact_ratio) = if let Some(rend) = rendered_doc {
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
            Some(round4(ratio)),
            Some(round4(loss)),
            Some(round4(gated_ratio)),
        )
    } else {
        (None, None, None)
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

        let qty_cnt = c_facts
            .iter()
            .filter(|f| matches!(f, FactAtom::Quantity { .. }))
            .count();
        let has_ext_cite = chunk.links.iter().any(|l| {
            registered_host(l).as_deref().is_some()
                && registered_host(l).as_deref() != page_host.as_deref()
        });
        total_qty_in_chunks += qty_cnt;
        if has_ext_cite {
            sourced_qty_in_chunks += qty_cnt;
        }

        let sentences = split_sentences_uax29(&chunk.text);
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

    ExtractabilityMetrics {
        raw_html_bytes,
        script_bytes: raw_doc.script_bytes,
        style_bytes: raw_doc.style_bytes,
        svg_bytes: raw_doc.svg_bytes,
        clean_text_bytes: raw_doc.clean_text_bytes,
        script_ratio: round4(script_ratio),
        sbr_bytes: round4(sbr_bytes),
        raw_tokens_est: raw_html_str_est,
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
    }
}

/// Core Sans-I/O Bot-Eye Audit Function:
/// Identical bytes in -> byte-exact identical BotEyeReport out.
pub fn audit_page(
    input: &AuditInput<'_>,
    registry: &CrawlerRegistry,
    config: &AuditConfig,
    scratch: &mut WorkerScratch,
) -> Result<BotEyeReport, SieveError> {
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
    let metrics = compute_extractability(input.url, &raw_doc, rendered_doc.as_ref());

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
    let robots_pass = !config.fail_on_blocked_search_bot || robots.blocked_search_bots.is_empty();
    let mut robots_ev = Vec::new();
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
        observed: format!(
            "{} search/retrieval bots blocked",
            robots.blocked_search_bots.len()
        ),
        threshold: "0 search/retrieval bots blocked".to_string(),
        evidence: robots_ev,
    });

    // 3. G_INDEXABLE_META
    let noindex_hit = has_noindex(&raw_doc.meta_robots, input.response_x_robots_tag);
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
    let (vis_pass, vis_obs, vis_thr, vis_ev) = if let Some(bvr) = metrics.bvr {
        let ok = bvr >= config.min_bvr && !metrics.csr_empty_shell_suspected;
        let mut ev = Vec::new();
        if bvr < config.min_bvr {
            ev.push(format!(
                "Non-JS Bot-Eye Visibility Ratio BVR={:.1}% < {:.1}% (JS-blind loss {:.1}%)",
                bvr * 100.0,
                config.min_bvr * 100.0,
                metrics.js_blind_loss_pct.unwrap_or(0.0)
            ));
        }
        if metrics.csr_empty_shell_suspected {
            ev.push(format!(
                "CSR empty shell suspected (script_ratio={:.1}%, clean_bytes={}, markers={:?})",
                metrics.script_ratio * 100.0,
                metrics.clean_text_bytes,
                raw_doc.csr_root_markers
            ));
        }
        (
            ok,
            format!(
                "BVR={:.1}%, script_ratio={:.1}%",
                bvr * 100.0,
                metrics.script_ratio * 100.0
            ),
            format!(
                "BVR >= {:.1}% and no CSR empty shell",
                config.min_bvr * 100.0
            ),
            ev,
        )
    } else {
        let script_fail =
            metrics.script_ratio > config.max_script_ratio && metrics.raw_html_bytes > 4096;
        let tiny_fail = metrics.raw_html_bytes > 2048
            && metrics.clean_text_bytes < config.min_visible_bytes_if_large_html;
        let ok = !metrics.csr_empty_shell_suspected && !script_fail && !tiny_fail;
        let mut ev = Vec::new();
        if metrics.csr_empty_shell_suspected {
            ev.push(format!(
                "CSR empty shell suspected: raw={}B, script={:.1}%, visible={}B, markers={:?}",
                metrics.raw_html_bytes,
                metrics.script_ratio * 100.0,
                metrics.clean_text_bytes,
                raw_doc.csr_root_markers
            ));
        } else if script_fail {
            ev.push(format!(
                "Raw HTML is {:.1}% <script> (exceeds {:.1}% cap); non-JS crawlers likely miss JS-rendered data",
                metrics.script_ratio * 100.0,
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
                "raw={}B, script={:.1}%, visible={}B",
                metrics.raw_html_bytes,
                metrics.script_ratio * 100.0,
                metrics.clean_text_bytes
            ),
            format!(
                "script_ratio <= {:.1}% and visible >= {}B (pass --render-chrome for exact BVR)",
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
    gates.push(GateResult {
        id: "G_JSONLD_GROUNDING".to_string(),
        passed: jsonld_issues.is_empty(),
        observed: format!(
            "{} blocks ({} nodes), {} issues",
            entity_graph.total_blocks,
            entity_graph.total_nodes,
            jsonld_issues.len()
        ),
        threshold: "0 parse/dangling/cloaking JSON-LD errors".to_string(),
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
        .unwrap_or_default();

    let ruleset_hash = verified_ruleset_hash().unwrap_or_else(|e| format!("ERR:{e}"));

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
