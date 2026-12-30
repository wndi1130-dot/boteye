<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/brand/hero-dark.svg">
  <img src=".github/brand/hero-light.svg" alt="BotEye. See your page the way an AI crawler does. A page where readable lines are solid and script-only lines are empty outlines." width="100%">
</picture>

# BotEye

[![CI](https://github.com/wndi1130-dot/boteye/actions/workflows/ci.yml/badge.svg)](https://github.com/wndi1130-dot/boteye/actions/workflows/ci.yml)

A crawler that doesn't run JavaScript only sees your raw HTML. If your text shows up only after scripts run, AI search bots like `OAI-SearchBot`, `Claude-SearchBot` and `PerplexityBot` can get an empty page while people see a full one. I built `boteye` to catch that. It fetches the page the way such a crawler would, measures how much of it is readable, and gives a plain pass or fail with the reason, so you can put it in CI.

[English](README.md) / [한국어](README.ko.md) · [Usage](docs/usage.md) · [Measurements](docs/measurements.md) · [Design](docs/design.md) · [Agent skills](skills/) · [Crawler registry](registry/crawlers.toml)

## What it checks

A page passes only if every gate passes. A failed gate tells you what it saw and which threshold it missed.

| Gate | Fails when |
|---|---|
| `G_HTTP_OK` | the status is outside 200 to 299 |
| `G_ROBOTS_SEARCH_ACCESS` | `robots.txt` blocks a search or retrieval bot, or cannot be verified |
| `G_INDEXABLE_META` | the page carries a `noindex` directive |
| `G_NON_JS_VISIBILITY` | too little text survives without JavaScript, or scripts dominate the HTML |
| `G_CANARY_FACTS` | a fact you pass with `--expect` is missing from the raw HTML |
| `G_JSONLD_GROUNDING` | JSON-LD structured data fails to parse, points nowhere, or is truncated |
| `G_NO_HIDDEN_INJECTION` | hidden elements contain instructions aimed at an LLM |
| `G_ANTI_CLOAKING_EQUIVALENCE` | with `--render-chrome`: people see facts the crawler does not |

With `--render-chrome`, `boteye` also reports BVR (Bot-Eye Visibility Ratio): how much of the text a browser shows after scripts run is already in the raw HTML.

Exit codes: `0` pass, `2` a gate failed, `1` the run itself failed. No model is called anywhere, so the same input always gets the same verdict. CI on `main` passes 69 Rust tests (run of 2026-12-24).

## What 50 sites looked like

A batch run over 50 public developer docs, framework and AI lab sites in English and Korean, committed on 2026-12-01 ([report](bench/h1_report.md), [raw JSON](bench/h1_results.json)):

- 48 sites answered. None blocked `OAI-SearchBot` or `Claude-SearchBot` in `robots.txt`.
- 2 of 48 failed the non-JS visibility gate. One was a catalog page whose HTML was 91.9% script, leaving about 2.2 KB of readable text.
- 36 of 48 shipped no JSON-LD at all. 22 served a valid `/llms.txt`, and one returned an HTML page there instead, which `boteye` flags.
- A pass doesn't mean the page is light. `docs.stripe.com/api` sent 1,399 KB of HTML for 8.9 KB of readable text.

[docs/measurements.md](docs/measurements.md) has a before and after run on one site and notes on each finding.

## Getting started

You need a Rust toolchain recent enough for edition 2024 (Rust 1.85 or later). `--render-chrome` also needs a local Chrome, Chromium or Edge.

```bash
cargo install --git https://github.com/wndi1130-dot/boteye boteye-cli
```

Look at a live page, and assert that a fact you care about is in the raw HTML:

```bash
boteye xray https://example.com --render-chrome --expect "Key Fact 2026"
```

Gate a static build in CI and write a SARIF 2.1.0 report for code scanning:

```bash
boteye check ./dist --format sarif --out boteye.sarif
```

Or use the bundled GitHub Action:

```yaml
- uses: wndi1130-dot/boteye/action@main
  with:
    target: ./dist
    expect: |
      Key Product Fact 2026
    min-bvr: "0.85"
    sarif-out: boteye.sarif
```

`boteye mcp` runs a stdio MCP server with two tools, `boteye_xray` and `boteye_check`. `boteye batch` scans a list of URLs and `boteye registry` prints the crawler list. All commands and the agent skill install steps are in [docs/usage.md](docs/usage.md).

## How it works

```mermaid
flowchart LR
  T[URL, file or ./dist] --> F[Fetch raw HTML]
  F --> S[Streaming sieve]
  R[robots.txt and crawler registry] --> G[Gates]
  S --> G
  C[Chrome rendered DOM, optional] --> G
  G --> O[Text, JSON or SARIF]
```

`boteye` fetches with its own User-Agent and doesn't pretend to be any bot. It then checks the `robots.txt` rules for each crawler in the registry. The parsing and gate code in `crates/boteye-core` does no network or file I/O and forbids `unsafe`. The fetcher, with its size and redirect caps, lives in `crates/boteye-net`.

## Limits

- Without `--render-chrome` there is no BVR. The visibility gate then falls back to the script share and the amount of readable text.
- It checks what a crawler can read. It doesn't measure whether an AI search engine ends up citing you.
- At most 2 MiB of HTML is read per page after decompression, and redirects stop after 5 hops.
- Private and loopback addresses are refused unless you pass `--allow-local`. A custom bot User-Agent probe is refused unless you also pass `--i-own-this-domain`.
- Crawler entries were verified on 2026-12-01 and go stale after 90 days. The check uses a fixed reference date unless you pass `--ref-date`.
- `llms.txt` is reported but does not count toward the verdict.
- The GitHub Action builds `boteye` from source on every run. CI runs on Ubuntu only.

## Learn more

- [docs/usage.md](docs/usage.md): every command, the agent skills for Claude Code, Antigravity and Codex, and the Action
- [docs/measurements.md](docs/measurements.md): the before and after run, and the 50-site benchmark notes
- [docs/design.md](docs/design.md): comparison with prompt-based GEO scoring, safety design, roadmap
- [registry/crawlers.toml](registry/crawlers.toml): crawler names, classes and source links

## License

MIT. See [LICENSE](LICENSE).

<sub>Made by [Gwijebi](https://wndi1130-dot.github.io/).</sub>
