#![forbid(unsafe_code)]

use boteye_core::arena::MAX_RAW_HTML_BYTES;
use boteye_core::fact_atom::{extract_fact_atoms, prove_operational_equivalence};
use boteye_core::robots::{AccessDecision, analyze_robots, pattern_matches};
use boteye_core::sieve::{SieveError, sieve_html};
use boteye_core::{
    AuditConfig, AuditInput, CrawlerRegistry, Verdict, WorkerScratch, audit_page, to_sarif,
};

fn reg() -> CrawlerRegistry {
    match CrawlerRegistry::embedded() {
        Ok(r) => r,
        Err(e) => panic!("embedded registry failed: {e}"),
    }
}

#[test]
fn void_element_with_aria_hidden_does_not_suppress_subsequent_text() {
    // Regression test: <img aria-hidden="true"> has no end tag; it must NOT permanently stick hidden_depth > 0.
    let html = r#"<html><head><title>Void Test</title></head><body>
        <main>
            <img src="icon.png" aria-hidden="true">
            <input type="text" hidden>
            <h1>Real Visible Heading</h1>
            <p>2026년 12월 1일 실측 본문 100% 정상 추출됩니다.</p>
        </main>
    </body></html>"#
        .as_bytes();
    let mut scratch = WorkerScratch::new();
    let doc = match sieve_html(html, &mut scratch) {
        Ok(d) => d,
        Err(e) => panic!("sieve failed: {e}"),
    };
    assert!(doc.visible_text.contains("Real Visible Heading"));
    assert!(doc.visible_text.contains("100%"));
}

#[test]
fn rejects_raw_html_exceeding_2mib_hard_cap() {
    let oversized = vec![b'a'; MAX_RAW_HTML_BYTES + 1];
    let mut scratch = WorkerScratch::new();
    let res = sieve_html(&oversized, &mut scratch);
    assert!(matches!(res, Err(SieveError::RawHtmlTooLarge { .. })));
}

#[test]
fn worker_scratch_reuses_buffers_across_1000_pages_without_unbounded_growth() {
    let page = r#"<html><head><title>Benchmark Page</title><script>var junk = "xxxxxxxxxxxxxxxxxxxx";</script></head>
        <body><main><h1>Section</h1><p>Latency 12ms with 99.5% recall on 2026-12-01.</p></main></body></html>"#
        .as_bytes();
    let mut scratch = WorkerScratch::new();
    let r = reg();
    let cfg = AuditConfig::default();

    let mut cap_after_warmup = 0usize;
    for i in 0..1000 {
        let input = AuditInput {
            url: "https://example.com/p",
            target_path: "/p",
            http_status: 200,
            raw_html: page,
            rendered_html: None,
            robots_txt: None,
            llms_txt_exists: Some(false),
            llms_txt_content_type: None,
            response_x_robots_tag: None,
            response_vary: None,
            response_content_signal: None,
        };
        let rep = match audit_page(&input, &r, &cfg, &mut scratch) {
            Ok(v) => v,
            Err(e) => panic!("audit failed at {i}: {e}"),
        };
        assert_eq!(rep.verdict, Verdict::Pass);
        if i == 1 {
            cap_after_warmup = scratch.clean_buf.capacity() + scratch.nodes.capacity();
        }
    }
    let cap_after_1000 = scratch.clean_buf.capacity() + scratch.nodes.capacity();
    assert_eq!(cap_after_warmup, cap_after_1000);
}

#[test]
fn rfc9309_wildcard_and_empty_disallow_semantics() {
    assert!(pattern_matches("/*.pdf$", "/docs/report.pdf"));
    assert!(!pattern_matches("/*.pdf$", "/docs/report.pdf?v=2"));
    assert!(pattern_matches("/api/*/v2", "/api/public/v2/items"));

    let robots = "User-agent: OAI-SearchBot\nDisallow:\n";
    let res = analyze_robots(Some(robots), "/anything", &reg());
    let oai = res
        .search_and_retrieval_axis
        .iter()
        .find(|c| c.crawler == "OAI-SearchBot");
    assert_eq!(
        oai.map(|c| c.decision),
        Some(AccessDecision::AllowedExplicit)
    );
    assert!(res.blocked_search_bots.is_empty());
}

#[test]
fn detects_x_robots_tag_noindex_and_emits_valid_sarif_210() {
    let html = b"<html><head><title>Hidden</title></head><body><main><h1>Docs</h1><p>Public docs text 2026.</p></main></body></html>";
    let mut scratch = WorkerScratch::new();
    let input = AuditInput {
        url: "https://example.com/docs",
        target_path: "/docs",
        http_status: 200,
        raw_html: html,
        rendered_html: None,
        robots_txt: None,
        llms_txt_exists: Some(true),
        llms_txt_content_type: Some("text/html; charset=utf-8"),
        response_x_robots_tag: Some("noindex, nofollow"),
        response_vary: Some("Accept-Encoding"),
        response_content_signal: None,
    };
    let rep = match audit_page(&input, &reg(), &AuditConfig::default(), &mut scratch) {
        Ok(v) => v,
        Err(e) => panic!("audit failed: {e}"),
    };
    assert_eq!(rep.verdict, Verdict::Fail);
    assert!(rep.failed_gates.contains(&"G_INDEXABLE_META".to_string()));
    assert!(
        rep.experimental
            .llms_txt_status
            .starts_with("spa_html_fallback")
    );

    let sarif = to_sarif(&[rep]);
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array();
    assert!(results.map(|a| !a.is_empty()).unwrap_or(false));
}

#[test]
fn korean_orphan_chunk_and_structured_table_detection() {
    let html = r#"<html><head><title>가이드</title></head><body><main>
        <h1>엔진 벤치마크</h1>
        <h2>성능 비교</h2>
        <p>이것은 매우 빠릅니다.</p>
        <h2>실측 수치</h2>
        <table>
            <thead><tr><th>항목</th><th>값</th></tr></thead>
            <tbody><tr><td>피크 힙</td><td>85.9 MiB</td></tr></tbody>
        </table>
    </main></body></html>"#
        .as_bytes();
    let mut scratch = WorkerScratch::new();
    let input = AuditInput {
        url: "https://example.com/ko",
        target_path: "/ko",
        http_status: 200,
        raw_html: html,
        rendered_html: None,
        robots_txt: None,
        llms_txt_exists: Some(false),
        llms_txt_content_type: None,
        response_x_robots_tag: None,
        response_vary: None,
        response_content_signal: None,
    };
    let rep = match audit_page(&input, &reg(), &AuditConfig::default(), &mut scratch) {
        Ok(v) => v,
        Err(e) => panic!("audit failed: {e}"),
    };
    assert_eq!(rep.verdict, Verdict::Pass);
    assert!(rep.metrics.orphan_chunk_ratio >= 0.49);
    assert!(rep.metrics.structured_fact_ratio > 0.0);
}

#[test]
fn anti_cloaking_equivalence_handles_korean_man_and_eok_scaling() {
    let html_facts = extract_fact_atoms("별 1.2만 개, 시장 규모 12억 원, 응답 500ms", &[], &[]);
    let md_facts = extract_fact_atoms("12000개, 1200000000원, 0.5초", &[], &[]);
    let proof = prove_operational_equivalence(&html_facts, &md_facts);
    assert!(proof.passes_anti_cloaking);
    assert_eq!(proof.precision_pf, 1.0);
    assert_eq!(proof.recall_rf, 1.0);
}

#[test]
fn catches_small_vite_style_empty_csr_shell_without_chrome() {
    let vite_shell = br#"<!doctype html><html lang="en"><head><title>Vite SPA</title><script type="module" src="/assets/index.js"></script></head><body><div id="root"></div></body></html>"#;
    let reg = reg();
    let cfg = AuditConfig::default();
    let mut scratch = WorkerScratch::new();
    let rep = match audit_page(
        &AuditInput {
            url: "file:///dist/index.html",
            target_path: "/index.html",
            http_status: 200,
            raw_html: vite_shell,
            rendered_html: None,
            robots_txt: None,
            llms_txt_exists: None,
            llms_txt_content_type: None,
            response_x_robots_tag: None,
            response_vary: None,
            response_content_signal: None,
        },
        &reg,
        &cfg,
        &mut scratch,
    ) {
        Ok(r) => r,
        Err(e) => panic!("audit failed: {e}"),
    };

    assert_eq!(rep.verdict, Verdict::Fail);
    assert!(rep.metrics.csr_empty_shell_suspected);
    assert!(
        rep.failed_gates
            .contains(&"G_NON_JS_VISIBILITY".to_string())
    );
}
