---
name: boteye-xray
description: >-
  Diagnose what non-JS AI search crawlers (`OAI-SearchBot`, `Claude-SearchBot`,
  `PerplexityBot`, `ChatGPT-User`) actually receive on any live URL, local build
  directory, or multi-site batch using the deterministic zero-unsafe Rust `boteye`
  CLI and MCP server. Computes exact Bot-Eye Visibility Ratio (`BVR`), JS-gated
  fact loss, Signal-to-Boilerplate Ratio (`SBR`), multilingual CJK/EN `FactAtoms`,
  2-axis `robots.txt` search vs training separation, grounded `JSON-LD @graph`,
  and SPA `200 text/html` `llms.txt` false positives. Use on "boteye", "boteye xray",
  "AI 크롤러 진단", "크롤러 눈으로 봐줘", "BVR 측정", "robots.txt AI 점검",
  "llms.txt 검사", "GEO 진단", or "AI bot audit". Not for editing/shipping fixes
  (use `boteye-public-ship`).
---

# `boteye-xray` — Deterministic AI Crawler Visibility Diagnosis & Batch Audit

Use `boteye` to inspect how non-JS AI search crawlers actually see a web page, build artifact, or set of URLs. `boteye` makes **0 LLM calls**, uses **0 `unsafe` Rust**, and outputs **byte-exact JSON / SARIF 2.1.0 / terminal X-Ray**.

## 1. Command Reference

```bash
# 1. Single-URL live X-Ray (add --render-chrome for exact raw-vs-Chrome BVR)
boteye xray https://example.com --render-chrome --expect "Key Fact 2026"

# 2. Local static build / HTML file CI gate (JSON or SARIF 2.1.0; exit 2 on FAIL)
boteye check ./dist --min-bvr 0.85 --max-script-ratio 0.85 --format sarif --out boteye.sarif

# 3. Local dev server X-Ray (explicit loopback opt-in)
boteye xray http://127.0.0.1:8080/ --allow-local --render-chrome

# 4. Polite multi-site benchmark (bounded concurrency + pacing + Markdown report)
boteye batch urls.txt --concurrency 4 --delay-ms 400 --out results.json --markdown-out report.md

# 5. Inspect official AI crawler registry and 90-day verification TTL
boteye registry

# 6. Run built-in JSON-RPC 2.0 stdio MCP server (exposes boteye_xray & boteye_check)
boteye mcp
```

If `boteye` is not on `PATH`, install it once from source:
```bash
cargo install --git https://github.com/wndi1130-dot/boteye boteye-cli
```

---

## 2. How to Interpret Output (7 RLVR Gates + 2 Axes)

`boteye` never emits a fuzzy "0–100 GEO score". It evaluates **7 strict AND-combined Pass/Fail gates** plus an unaggregated diagnostic vector:

| Gate | Pass Condition | Common Failure Cause |
|---|---|---|
| `G_HTTP_OK` | HTTP `200..299` | WAF/CDN challenge (403/429) or broken route |
| `G_ROBOTS_SEARCH_ACCESS` | `0` Search/Retrieval bots blocked | `robots.txt` blocks `OAI-SearchBot` / `Claude-SearchBot` / `PerplexityBot` |
| `G_INDEXABLE_META` | No `noindex` in `<meta>` or `X-Robots-Tag` | Staging `noindex` leaked to prod |
| `G_NON_JS_VISIBILITY` | `BVR >= 85%` (with Chrome) and no CSR empty shell | Vite/React/SPA empty `<div id="root">`, or `>85%` `<script>` hydration blob |
| `G_CANARY_FACTS` | `100%` of `--expect` strings present in raw HTML | Core facts only appear after client-side JS fetch |
| `G_JSONLD_GROUNDING` | `0` parse errors, `0` dangling `@id`, `0` ungrounded literals | Cloaked/mismatched `headline`/`price` or broken `#author` `@id` ref |
| `G_NO_HIDDEN_INJECTION` | `0` hidden prompt-injection phrases | Adversarial instructions inside `display:none` / `aria-hidden` / `hidden` |

### Key Diagnostic Distinctions
- **2-Axis `robots.txt`**: Blocking `GPTBot`/`ClaudeBot` (Training Consent Axis) is **not** a failure if `OAI-SearchBot`/`Claude-SearchBot` (Search & Retrieval Axis) remain allowed. Always report both axes separately.
- **`llms.txt` is `Experimental` (0 gate weight)**: Report whether `/llms.txt` is `present`, `absent`, or `spa_html_fallback` (a misleading `HTTP 200 text/html` SPA catch-all). Never fail a site solely for lacking `llms.txt`.
- **Multilingual `FactAtoms`**: Supports `ko`, `ja`, `zh`, and `en` via Unicode NFKC + UAX #29 + `Decimal` unit scaling (`만`/`억`/`%`/`$`/`ms`).

---

## 3. Safety & Reporting Rules

- **Chesterton Fence C5**: Never pass `--probe-ua` unless the user explicitly owns the target domain and confirms `--i-own-this-domain`. Default fetches use an honest `boteye` User-Agent.
- **Polite Batching**: For `boteye batch`, keep `--concurrency <= 4` and `--delay-ms >= 400`.
- **No Unverified Claims**: Report exact observed numbers (`BVR`, `SBR`, `FactAtoms`, `gates`) and explicitly state what was NOT checked (e.g., if `--render-chrome` was omitted, state that exact `BVR` was not measured).
- **Hand-Off to Fix**: If the user wants to fix failing gates and ship to GitHub, switch to `boteye-public-ship`.
