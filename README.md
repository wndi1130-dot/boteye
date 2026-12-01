# `boteye` — Deterministic AI Crawler Reachability Gate & Multilingual Extractability Verifier

> **Zero-`unsafe` Rust (`#![forbid(unsafe_code)]`) · Sans-I/O Core · 0 LLM Calls · Byte-Exact JSON & SARIF 2.1.0 CI Gate · Built-in MCP Server**

`boteye` replaces non-deterministic, English-only LLM rubric "0–100 GEO scores" with **deterministic RLVR (Verifiable Reward) Pass/Fail gates** and **byte-level measurements** of what non-JS AI search crawlers (`OAI-SearchBot`, `Claude-SearchBot`, `PerplexityBot`, `ChatGPT-User`) actually receive.

---

## Why `boteye` Exists (vs Hype GEO Skills)

| Dimension | Prompt/Regex GEO Skills (`geo-seo-claude` etc.) | **`boteye` (v0.1)** |
|---|---|---|
| **Scoring** | LLM rubric 0–100 (varies per run, easy to reward-hack) | **Strict AND-combined `Pass/Fail` Gates + unaggregated metric vector** |
| **Multilingual / CJK** | `[A-Z][a-z]+` regex collapses on Korean / Japanese / Chinese | **Unicode NFKC + UAX #29 + `Decimal` unit scaling (`ko/ja/zh/en` metamorphic invariance tested)** |
| **Crawler Policy** | Conflates `GPTBot` (training) with `OAI-SearchBot` (search), misses `Claude-SearchBot` | **Official 3-class registry (`registry/crawlers.toml`) with source URLs + 90-day auto-expiry TTL** |
| **Non-JS Reachability** | Heuristic `#root` check only | **Real Raw HTTP vs Chrome DOM diff (`BVR` = Bot-Eye Visibility Ratio) + `--expect` Canary Fact Gate** |
| **Memory Safety** | Loads full HTML into Python DOM | **2-Stage `lol_html` 16 KiB streaming sieve + Safe `u32` Index Arena + 2 MiB hard cap (`< 128 MiB` heap bound)** |
| **`llms.txt` Handling** | Treats any `HTTP 200` (even SPA HTML!) as valid; overweights it | **Flags `200 text/html` SPA fallbacks; isolates `llms.txt` as `Experimental` (0 gate weight until DiD-proven)** |

---

## Live Empirical X-Ray Demo (Measured 2026-12-01)

```text
$ boteye xray https://wndi1130-dot.github.io/univ-ai-models-atlas/ --render-chrome --expect "KAIST" --expect "MIT" --expect "Stanford"

=== boteye X-Ray [FAIL] ===
Target       : https://wndi1130-dot.github.io/univ-ai-models-atlas/ (HTTP 200)
Title        : 대학·연구소 AI 모델 도감 — 2026.11 개정판
--------------------------------------------------------------------------
[Payload]      Raw HTML: 275729 B | <script>: 253333 B (91.9%) | Clean Visible: 2281 B
[Tokens]       Raw Est: ~68933 tok | Visible Est: ~498 tok | SBR(tok): 0.7%
[Bot-Eye BVR]  3.5% visible without JS (JS-blind loss: 96.5%, JS-gated facts: 98.2%)
[Robots Axis]  Search/Retrieval blocked: 0 (none) | Training blocked: 0 | CF Managed: false
[Entity Graph] JSON-LD blocks: 0 (nodes: 0) | sameAs: 0 | grounding errors: 0
[Experimental] llms.txt: absent (404) | <link rel=alternate md>: 0 | Vary:Accept: true
--------------------------------------------------------------------------
RLVR Gates:
  [PASS] G_HTTP_OK                observed: HTTP 200
  [PASS] G_ROBOTS_SEARCH_ACCESS   observed: 0 search/retrieval bots blocked
  [PASS] G_INDEXABLE_META         observed: indexable
  [FAIL] G_NON_JS_VISIBILITY      observed: BVR=3.5%, script_ratio=91.9%
         -> Non-JS Bot-Eye Visibility Ratio BVR=3.5% < 85.0% (JS-blind loss 96.5%)
  [PASS] G_CANARY_FACTS           observed: 3/3 found in raw HTML
  [PASS] G_JSONLD_GROUNDING       observed: 0 blocks (0 nodes), 0 issues
  [PASS] G_NO_HIDDEN_INJECTION    observed: 0 hidden prompt-injection snippets
```

Even **`https://contentsignals.org/`** (Cloudflare's own explainer site for AI Content Signals) measured **`BVR 0.0%` (`JS-blind loss: 100.0%`, `Clean Visible: 0 B`)** under `boteye xray --render-chrome`.

---

## H1 Empirical 50-Site Benchmark (Transparent Reporting Including Null/Nuanced Findings)

Reproducible raw data & table: [`bench/h1_urls_50.txt`](bench/h1_urls_50.txt) · [`bench/h1_report.md`](bench/h1_report.md) · [`bench/h1_results.json`](bench/h1_results.json)

Running `boteye batch bench/h1_urls_50.txt` across 50 public EN/KO developer documentation, framework, AI lab, and static sites (48 fetched OK, 2 network errors) revealed three grounded facts:

1. **Nuanced finding (honest H1 report):** Top-50 elite developer doc sites rarely block search crawlers (`0/48` blocked `OAI-SearchBot`/`Claude-SearchBot`; `pytorch.kr` had Cloudflare Managed `robots.txt` blocking training bots only) and only `2/48` (plus `contentsignals.org` separately) failed hard non-JS visibility (`ai.google.dev/gemini-api/docs` -> `aistudio.google.com/docs` CSR shell, and `univ-ai-models-atlas` 91.9% `<script>`).
2. **Massive HTML Boilerplate Waste (`< 1%` Signal-to-Boilerplate Ratio):** Even on elite React/Next.js doc sites, raw HTML is dominated by hydration payloads and scripts:
   - `docs.stripe.com/api`: `1,399.0 KB` raw (`72.2%` script) -> `8.9 KB` visible (`0.6%` byte SBR)
   - `vercel.com/docs`: `892.5 KB` raw (`70.0%` script) -> `6.6 KB` visible (`0.7%` byte SBR)
   - `docs.anthropic.com`: `450.7 KB` raw (`63.0%` script) -> `3.2 KB` visible (`0.7%` byte SBR)
   - `toss.tech`: `303.2 KB` raw (`69.7%` script) -> `2.1 KB` visible (`0.7%` byte SBR)
3. **Structured Data & `llms.txt` Reality:** `75.0%` (`36/48`) ship **0 JSON-LD blocks**, while `45.8%` (`22/48`) already serve a valid `/llms.txt` — and `angular.dev` returns a misleading `200 text/html` SPA fallback on `/llms.txt` that `boteye` flags automatically.

---

## Quick Start

```bash
# Build single static binary
cargo build --release -p boteye-cli

# 1. Live X-Ray (honest UA by default; add --render-chrome for exact BVR)
boteye xray https://example.com --render-chrome --expect "Key Fact 2026"

# 2. Deterministic CI Gate on local build output (JSON or SARIF 2.1.0)
boteye check ./dist --format sarif --out boteye.sarif

# 3. Polite multi-site empirical batch scan
boteye batch bench/h1_urls_50.txt --out bench/h1_results.json --markdown-out bench/h1_report.md

# 4. Inspect verified official crawler registry (with 90-day TTL check)
boteye registry

# 5. Run built-in stdio MCP server (for Claude Code / Cursor / Antigravity)
boteye mcp
```

### GitHub Actions Integration

```yaml
- uses: ./action
  with:
    target: ./dist
    min-bvr: "0.85"
    sarif-out: boteye.sarif
```

---

## Architecture & Chesterton Safety Guarantees

- **Zero-`unsafe` Sans-I/O Core (`crates/boteye-core`)**: All HTML sieving (`lol_html` 16 KiB chunks + `u32` Span index arena), RFC 9309 `robots.txt` parsing, multilingual `FactAtom` extraction, operational anti-cloaking equivalence (`F(A) ⊆ F(S)`), JSON-LD `@graph` grounding, and SARIF rendering run with zero network/FS I/O and `#![forbid(unsafe_code)]`.
- **Bounded Network Layer (`crates/boteye-net`)**: Single HTTP/2 pool, global/per-host semaphores, post-decompression `2 MiB` hard cap (blocks zip/Brotli bombs), redirect loop cap (`5` hops), SSRF private/loopback IP block, and **Chesterton Fence C5**: bot-UA probing is refused unless `--i-own-this-domain` is passed explicitly.
- **No Hidden Prompt Injection (`G_NO_HIDDEN_INJECTION`)**: Flags hidden LLM directives inside `display:none` / `aria-hidden` / `hidden` elements.

---

## Roadmap

- **v0.1 (Shipped)**: Zero-unsafe Rust `xray` / `check` / `batch` / `registry` / `mcp` + GitHub Action + H1 50-site empirical dataset.
- **v0.2 (Next)**: `boteye-reconcile` — Cloudflare/Nginx access log verified bot IP / rDNS truth reconciliation (eliminates external UA-spoof false positives) + PR non-regression gate.
- **v0.3 (Conditional on H2 A/B proof)**: Opt-in Sans-I/O SSOT Compiler (`.html.md` + JSON-LD `@graph` + Typestate/WAL atomic commit with `F(A) ⊆ F(S)` anti-cloaking proof).

## License

MIT
