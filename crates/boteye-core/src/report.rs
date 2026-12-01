#![forbid(unsafe_code)]

use serde_json::{Value, json};

use crate::metrics::BotEyeReport;

/// Renders a SARIF 2.1.0 document for GitHub Code Scanning / Pull Request blocking gates.
pub fn to_sarif(reports: &[BotEyeReport]) -> Value {
    let mut results = Vec::new();
    for report in reports {
        for gate in &report.gates {
            if gate.passed {
                continue;
            }
            let msg = if gate.evidence.is_empty() {
                format!(
                    "{} failed on {} (observed: {}, expected: {})",
                    gate.id, report.url, gate.observed, gate.threshold
                )
            } else {
                format!("{} failed: {}", gate.id, gate.evidence.join(" | "))
            };
            results.push(json!({
                "ruleId": gate.id,
                "level": "error",
                "message": { "text": msg },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": report.url }
                    }
                }]
            }));
        }
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "boteye",
                    "version": "0.1.0",
                    "informationUri": "https://github.com/wndi1130-dot/boteye"
                }
            },
            "results": results
        }]
    })
}

/// Renders a crisp terminal X-Ray summary showing Bot-Eye vs Human visibility and RLVR gates.
pub fn format_xray_text(report: &BotEyeReport) -> String {
    let mut out = String::new();
    let verdict_tag = match report.verdict {
        crate::metrics::Verdict::Pass => "PASS",
        crate::metrics::Verdict::Fail => "FAIL",
    };

    out.push_str(&format!("=== boteye X-Ray [{}] ===\n", verdict_tag));
    out.push_str(&format!(
        "Target       : {} (HTTP {})\n",
        report.url, report.http_status
    ));
    if let Some(t) = &report.title {
        out.push_str(&format!("Title        : {t}\n"));
    }
    if let Some(c) = &report.canonical_url {
        out.push_str(&format!("Canonical    : {c}\n"));
    }
    out.push_str(&format!(
        "Ruleset Hash : {}\n",
        &report.ruleset_hash[..report.ruleset_hash.len().min(16)]
    ));
    out.push_str("--------------------------------------------------------------------------\n");
    out.push_str(&format!(
        "[Payload]      Raw HTML: {} B | <script>: {} B ({:.1}%) | Clean Visible: {} B\n",
        report.metrics.raw_html_bytes,
        report.metrics.script_bytes,
        report.metrics.script_ratio * 100.0,
        report.metrics.clean_text_bytes
    ));
    out.push_str(&format!(
        "[Tokens]       Raw Est: ~{} tok | Visible Est: ~{} tok | SBR(tok): {:.1}%\n",
        report.metrics.raw_tokens_est,
        report.metrics.visible_tokens_est,
        report.metrics.sbr_tokens * 100.0
    ));
    if let Some(bvr) = report.metrics.bvr {
        out.push_str(&format!(
            "[Bot-Eye BVR]  {:.1}% visible without JS (JS-blind loss: {:.1}%, JS-gated facts: {:.1}%)\n",
            bvr * 100.0,
            report.metrics.js_blind_loss_pct.unwrap_or(0.0),
            report.metrics.js_gated_fact_ratio.unwrap_or(0.0) * 100.0
        ));
    } else if report.metrics.csr_empty_shell_suspected {
        out.push_str(
            "[Bot-Eye BVR]  CSR EMPTY SHELL SUSPECTED (pass --render-chrome for exact BVR)\n",
        );
    }
    out.push_str(&format!(
        "[Extract]      Facts: {} (FD median {:.2}/100tok) | QSC(stat={}, quote={}, ext_domains={}) | AnswerFirst: {:.0}% | OrphanH2: {:.0}%\n",
        report.metrics.total_fact_atoms,
        report.metrics.fact_density_per_100_tokens_median,
        report.metrics.qsc.statistics_count,
        report.metrics.qsc.quotations_count,
        report.metrics.qsc.distinct_external_domains,
        report.metrics.answer_first_ratio * 100.0,
        report.metrics.orphan_chunk_ratio * 100.0
    ));
    out.push_str(&format!(
        "[Robots Axis]  Search/Retrieval blocked: {} ({}) | Training blocked: {} | CF Managed: {}\n",
        report.robots.blocked_search_bots.len(),
        if report.robots.blocked_search_bots.is_empty() {
            "none".to_string()
        } else {
            report.robots.blocked_search_bots.join(", ")
        },
        report.robots.blocked_training_bots.len(),
        report.robots.cloudflare_managed_detected
    ));
    out.push_str(&format!(
        "[Entity Graph] JSON-LD blocks: {} (nodes: {}) | sameAs: {} | grounding errors: {}\n",
        report.entity_graph.total_blocks,
        report.entity_graph.total_nodes,
        report.entity_graph.same_as_urls.len(),
        report.entity_graph.ungrounded_literals.len() + report.entity_graph.dangling_refs.len()
    ));
    out.push_str(&format!(
        "[Experimental] llms.txt: {} | <link rel=alternate md>: {} | Vary:Accept: {}\n",
        report.experimental.llms_txt_status,
        report.experimental.alternate_markdown_links.len(),
        report.experimental.response_vary_includes_accept
    ));
    out.push_str("--------------------------------------------------------------------------\n");
    out.push_str("RLVR Gates:\n");
    for g in &report.gates {
        let icon = if g.passed { "PASS" } else { "FAIL" };
        out.push_str(&format!(
            "  [{icon}] {:<24} observed: {}\n",
            g.id, g.observed
        ));
        for ev in &g.evidence {
            out.push_str(&format!("         -> {ev}\n"));
        }
    }
    if !report.stale_registry_warnings.is_empty() {
        out.push_str(&format!(
            "WARNING: {} crawler registry entries exceeded 90-day TTL!\n",
            report.stale_registry_warnings.len()
        ));
    }
    out
}
