# Design

Moved from the old README: the original pitch, the comparison with prompt-based GEO skills, the safety notes and the roadmap.

## `boteye` — Deterministic AI Crawler Reachability Gate & Multilingual Extractability Verifier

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


## Architecture & Chesterton Safety Guarantees

- **Zero-`unsafe` Sans-I/O Core (`crates/boteye-core`)**: All HTML sieving (`lol_html` 16 KiB chunks + `u32` Span index arena), RFC 9309 `robots.txt` parsing, multilingual `FactAtom` extraction, operational anti-cloaking equivalence (`F(A) ⊆ F(S)`), JSON-LD `@graph` grounding, and SARIF rendering run with zero network/FS I/O and `#![forbid(unsafe_code)]`.
- **Bounded Network Layer (`crates/boteye-net`)**: Single HTTP/2 pool, global/per-host semaphores, post-decompression `2 MiB` hard cap (blocks zip/Brotli bombs), redirect loop cap (`5` hops), SSRF private/loopback IP block, and **Chesterton Fence C5**: bot-UA probing is refused unless `--i-own-this-domain` is passed explicitly.
- **No Hidden Prompt Injection (`G_NO_HIDDEN_INJECTION`)**: Flags hidden LLM directives inside `display:none` / `aria-hidden` / `hidden` elements.

---

## Roadmap

- **v0.1 (Shipped)**: Zero-unsafe Rust `xray` / `check` / `batch` / `registry` / `mcp` + GitHub Action + H1 50-site empirical dataset.
- **v0.2 (Next)**: `boteye-reconcile` — Cloudflare/Nginx access log verified bot IP / rDNS truth reconciliation (eliminates external UA-spoof false positives) + PR non-regression gate.
- **v0.3 (Conditional on H2 A/B proof)**: Opt-in Sans-I/O SSOT Compiler (`.html.md` + JSON-LD `@graph` + Typestate/WAL atomic commit with `F(A) ⊆ F(S)` anti-cloaking proof).

