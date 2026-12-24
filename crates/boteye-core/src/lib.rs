#![forbid(unsafe_code)]

pub mod arena;
pub mod entity_graph;
pub mod fact_atom;
pub mod metrics;
pub mod ontology_rules;
pub mod registry;
pub mod report;
pub mod robots;
pub mod sieve;

pub use arena::WorkerScratch;
pub use metrics::{
    AuditConfig, AuditError, AuditInput, BotEyeReport, Diagnostics, RobotsFetchOutcome, Verdict,
    audit_page,
};
pub use registry::CrawlerRegistry;
pub use report::{format_xray_text, to_sarif};

#[cfg(test)]
mod tests {
    use super::*;

    /// Metamorphic Language-Invariance Test (I-Meta):
    /// Identical semantic facts in Korean, Japanese, Chinese, and English must produce
    /// identical FactAtom sets and closely aligned Fact Density (unlike geo-seo-claude).
    #[test]
    fn metamorphic_language_invariance_ko_ja_zh_en() {
        let html_ko = r#"<html><head><title>AI 보고서</title></head><body><main>
            <h1>2026년 6월 웹 트래픽 실측</h1>
            <p>2026년 6월 자동화 트래픽은 57.5%를 기록했고 유료 도구는 $165입니다. 출처는 <a href="https://cloudflare.com/report">Cloudflare</a>입니다.</p>
        </main></body></html>"#.as_bytes();
        let html_en = r#"<html><head><title>AI Report</title></head><body><main>
            <h1>June 2026 Web Traffic Measurement</h1>
            <p>In June 2026 automated traffic reached 57.5% and paid tools cost $165. Source: <a href="https://cloudflare.com/report">Cloudflare</a>.</p>
        </main></body></html>"#.as_bytes();
        let html_ja = r#"<html><head><title>AIレポート</title></head><body><main>
            <h1>2026年6月ウェブトラフィック実測</h1>
            <p>2026年6月の自動化トラフィックは57.5%で有料ツールは$165です。出典は<a href="https://cloudflare.com/report">Cloudflare</a>です。</p>
        </main></body></html>"#.as_bytes();
        let html_zh = r#"<html><head><title>AI报告</title></head><body><main>
            <h1>2026年6月网络流量实测</h1>
            <p>2026年6月自动化流量达到57.5%，付费工具为$165。来源为<a href="https://cloudflare.com/report">Cloudflare</a>。</p>
        </main></body></html>"#.as_bytes();

        let Ok(reg) = CrawlerRegistry::embedded() else {
            panic!("embedded registry must load");
        };
        let cfg = AuditConfig::default();
        let mut scratch = WorkerScratch::new();

        let mut reports = Vec::new();
        for raw in [html_ko, html_en, html_ja, html_zh] {
            let input = AuditInput {
                url: "https://example.com/report",
                target_path: "/report",
                http_status: 200,
                raw_html: raw,
                rendered_html: None,
                robots_txt: Some("User-agent: *\nAllow: /"),
                llms_txt_exists: Some(false),
                llms_txt_content_type: None,
                response_x_robots_tag: None,
                response_vary: None,
                response_content_signal: None,
                robots_status: RobotsFetchOutcome::FetchedOrOptional,
            };
            let rep = audit_page(&input, &reg, &cfg, &mut scratch)
                .unwrap_or_else(|e| panic!("audit should succeed: {e}"));
            reports.push(rep);
        }
        assert_eq!(reports.len(), 4);
        let base_atoms = reports[0].metrics.total_fact_atoms;
        assert!(base_atoms >= 4);
        for r in &reports {
            assert_eq!(r.verdict, Verdict::Pass);
            assert_eq!(r.metrics.total_fact_atoms, base_atoms);
            assert_eq!(r.metrics.qsc.distinct_external_domains, 1);
            assert_eq!(r.metrics.qsc.statistics_count, 2);
        }
    }

    /// Determinism Test (I-Det): Identical input must produce byte-for-byte identical JSON.
    #[test]
    fn byte_exact_determinism_across_runs() {
        let html = br#"<html><head><title>Test</title></head><body><main><h1>Title</h1><p>Latency 15ms on 2026-12-01.</p></main></body></html>"#;
        let Ok(reg) = CrawlerRegistry::embedded() else {
            panic!("embedded registry must load");
        };
        let cfg = AuditConfig::default();
        let mut s1 = WorkerScratch::new();
        let mut s2 = WorkerScratch::new();
        let input = AuditInput {
            url: "https://example.com/test",
            target_path: "/test",
            http_status: 200,
            raw_html: html,
            rendered_html: None,
            robots_txt: Some(
                "User-agent: GPTBot\nDisallow: /\nUser-agent: OAI-SearchBot\nAllow: /",
            ),
            llms_txt_exists: Some(false),
            llms_txt_content_type: None,
            response_x_robots_tag: None,
            response_vary: None,
            response_content_signal: None,
            robots_status: RobotsFetchOutcome::FetchedOrOptional,
        };
        let r1 = audit_page(&input, &reg, &cfg, &mut s1)
            .unwrap_or_else(|e| panic!("audit should succeed: {e}"));
        let r2 = audit_page(&input, &reg, &cfg, &mut s2)
            .unwrap_or_else(|e| panic!("audit should succeed: {e}"));
        let j1 =
            serde_json::to_string(&r1).unwrap_or_else(|e| panic!("serialize should succeed: {e}"));
        let j2 =
            serde_json::to_string(&r2).unwrap_or_else(|e| panic!("serialize should succeed: {e}"));
        assert_eq!(j1, j2);
    }

    /// Detects JS-only SPA invisibility via BVR + Canary Gate.
    #[test]
    fn detects_csr_empty_shell_and_js_only_canary() {
        let raw_spa = br#"<html><head><title>Atlas</title><script>var data = [1,2,3];</script></head><body><div id="root">Loading...</div></body></html>"#;
        let rendered_spa = br#"<html><head><title>Atlas</title></head><body><main><h1>Open Source AI Atlas</h1><p>210 university models benchmarked in 2026-11.</p></main></body></html>"#;
        let Ok(reg) = CrawlerRegistry::embedded() else {
            panic!("embedded registry must load");
        };
        let cfg = AuditConfig {
            expected_canaries: vec!["210 university models".to_string()],
            ..AuditConfig::default()
        };
        let mut scratch = WorkerScratch::new();
        let input = AuditInput {
            url: "https://example.com/atlas",
            target_path: "/atlas",
            http_status: 200,
            raw_html: raw_spa,
            rendered_html: Some(rendered_spa),
            robots_txt: None,
            llms_txt_exists: Some(false),
            llms_txt_content_type: None,
            response_x_robots_tag: None,
            response_vary: None,
            response_content_signal: None,
            robots_status: RobotsFetchOutcome::FetchedOrOptional,
        };
        let rep = audit_page(&input, &reg, &cfg, &mut scratch)
            .unwrap_or_else(|e| panic!("audit should succeed: {e}"));
        assert_eq!(rep.verdict, Verdict::Fail);
        assert!(
            rep.failed_gates
                .contains(&"G_NON_JS_VISIBILITY".to_string())
        );
        assert!(rep.failed_gates.contains(&"G_CANARY_FACTS".to_string()));
        assert!(!rep.canaries[0].found_in_raw);
        assert_eq!(rep.canaries[0].found_in_rendered, Some(true));
        assert!(rep.metrics.bvr.unwrap_or(1.0) < 0.2);
    }
}
