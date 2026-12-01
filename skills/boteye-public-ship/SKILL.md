---
name: boteye-public-ship
description: >-
  Default pre-publish and repository-polish gate for public GitHub repositories,
  GitHub Pages, documentation sites, and web apps. Runs the deterministic zero-unsafe
  Rust `boteye` RLVR gate (`BVR >= 85%`, `<script> <= 85%`, 0 blocked AI search bots,
  grounded JSON-LD `@graph`, SSOT-compiled `llms.txt`, 0 hidden prompt injections, zero
  cloaking) and enforces public GitHub repository discoverability hygiene (description,
  topics, Answer-First README with verified evidence, CI workflow, secret hygiene).
  Use by default on "깃허브 정리", "공개 배포", "레포 공개", "GitHub Pages 배포",
  "AI 크롤러 최적화", "GEO 적용", "public release", "ship to github", or before
  pushing a public repo or web page. Not for private throwaway drafts or unproven
  black-hat SEO/cloaking tricks.
---

# `boteye-public-ship` — Default GitHub Public Release & AI Crawler Visibility Gate

Apply this gate whenever preparing, polishing, or publishing a public GitHub repository, GitHub Pages site, documentation portal, or web app. It replaces vague LLM "GEO checklists" with **deterministic `boteye` Pass/Fail verification** and **verifiable Before/After evidence**.

## 1. Classify the Target First

Check what the repository publishes:
- **Type A — Web / GitHub Pages / Docs Site** (has `index.html`, static build output `./dist`, or GitHub Pages URL): run **§2 + §3**.
- **Type B — Code / CLI / Library Repository** (no hosted web page): run **§3** (and §2 if it builds HTML docs).

Confirm `boteye` binary availability first (`boteye --version`; if not installed, build or run `cargo install --git https://github.com/wndi1130-dot/boteye boteye-cli`).

---

## 2. Web / GitHub Pages Deterministic RLVR Pipeline (Type A)

### Step 2.1 — Measure Baseline Before Editing
Run an exact non-JS vs Chrome-rendered baseline before changing anything:
```bash
# Live URL baseline (computes exact BVR and JS-gated fact ratio)
boteye xray <LIVE_URL> --render-chrome --expect "<CANARY_FACT_1>" --expect "<CANARY_FACT_2>"

# Local HTML or static build directory baseline
boteye check ./dist --expect "<CANARY_FACT_1>" --format json
```
Record baseline numbers: `verdict`, `BVR`, `JS-gated facts`, `<script>` share, `Clean Visible` bytes, `SBR(tok)`, `FactAtoms`, `JSON-LD` blocks/errors, `llms.txt` status, and `blocked_search_bots`.

### Step 2.2 — Fix Structural Bottlenecks (Zero Cloaking, SSOT Only)
Apply fixes in strict priority order (load-bearing physics first, experimental signals last):
1. **Unblock AI Search/Retrieval Bots (2-Axis `robots.txt`)**:
   - Keep `OAI-SearchBot`, `Claude-SearchBot`, `ChatGPT-User`, `Claude-User`, `PerplexityBot`, `Perplexity-User` **allowed** on public pages.
   - Manage training scrapers (`GPTBot`, `ClaudeBot`, `Google-Extended`, `CCBot`, `Bytespider`, `Meta-ExternalAgent`) on an independent consent axis. Watch for Cloudflare Managed `robots.txt` silently blocking search crawlers.
2. **Eliminate Non-JS Invisibility (`BVR >= 85%`, `JS-gated facts -> 0%`)**:
   - Pre-render semantic HTML (`<main>`, `<h1>`/`<h2>`, semantic `<table>` with `<th>`, real visible text) directly from the Single Source of Truth (SSOT) data file (`data/*.json`, Markdown, or build generator).
   - Move large inline JSON blobs and interactive JS out of `index.html` into external `<script defer src="...">` files so inline `<script>` share drops near `0%` while preserving offline/static compatibility.
   - **Anti-Cloaking Invariant (`F(A) ⊆ F(S)`)**: Every fact pre-rendered for bots MUST be identical to what human browsers see. Never stuff hidden keywords, off-screen text, or bot-only prose.
3. **Add Canonical & Grounded Entity Graph (`JSON-LD @graph`)**:
   - Include `<link rel="canonical" href="...">` and `<meta name="robots" content="index, follow, max-snippet:-1, max-image-preview:large">`.
   - Emit a compact `JSON-LD @graph` (`Person`/`Organization` + `WebSite` + `Dataset`/`SoftwareApplication`/`Article`) linking stable `@id` fragments and `sameAs` URLs (e.g. GitHub repo/profile).
   - **Grounding Rule**: Every `headline`, `text`, and `price` literal in JSON-LD MUST appear verbatim in visible HTML (0 dangling `@id` refs, 0 ungrounded literals, 0 deprecated types like `HowTo`).
4. **Compile `llms.txt` Deterministically (`Experimental`, 0 Gate Weight)**:
   - Compile `llms.txt` from the exact same SSOT data file as the HTML (never hand-maintain a drifting summary) and advertise `<link rel="describedby" type="text/markdown" href="./llms.txt">`.
   - **Chesterton Fence C7 (No Duplicate `.html.md` Mirrors on GitHub Pages)**: Do NOT emit duplicate `.html.md` mirror pages unless the host can send HTTP `Link: <canonical>; rel="canonical"` headers (GitHub Pages cannot). Static pre-rendered HTML + JSON-LD + `llms.txt` avoids duplicate-content cannibalization.

### Step 2.3 — Verify Locally AND Live After Deploy
1. **Zero Human UI Regression**: Verify the hydrated Chrome DOM renders interactive widgets (rows, controls, charts) with no runtime errors.
2. **Local Gate**: Run `boteye check` on build output AND `boteye xray http://127.0.0.1:<PORT>/ --allow-local --render-chrome --expect ...` against a temporary local server (always terminate the temporary server after the check).
3. **Live Gate**: After pushing and waiting for Pages deployment, re-run `boteye xray <LIVE_URL> --render-chrome --expect ...` and confirm **`PASS` (exit 0, 7/7 gates)**.
4. **Lock Regression Prevention in CI**: Add `.github/workflows/boteye.yml` running `wndi1130-dot/boteye/action@main` on push/PR so future edits can never regress `BVR`, `<script>` share, or `JSON-LD` grounding.

---

## 3. Public GitHub Repository Hygiene & Extractability Checklist (Type A & B)

Before pushing or announcing any public GitHub repo, verify every item:
- [ ] **GitHub Metadata**: Non-empty one-line `description`, 5–8 accurate `topics` (`gh repo edit --add-topic ...`), and `homepageUrl` set if a live page exists.
- [ ] **Answer-First `README.md`**: First screen clearly states what the project does, why it exists, concrete verified numbers/tables (not empty adjectives), Quick Start commands, and license. Avoid orphan headings ("This tool..." without naming the entity).
- [ ] **Reproducible CI**: `.github/workflows/ci.yml` passes (`fmt`, `lint`, `test`, `build`, plus `boteye` gate for web/Pages repos).
- [ ] **Clean Hygiene & Security**: Zero API keys/tokens/cookies, zero personal absolute paths (`C:\Users\...`) leaked into public source/README, clean `git status`, no temp build artifacts committed, and `LICENSE` status checked (ask user before choosing a new license if missing).
- [ ] **Multi-Account Safety**: If `gh auth switch` was used to push to a specific account, always restore the user's previous active `gh` account immediately after verification.

---

## 4. Safety Fences & Epistemic Boundaries

- **Chesterton Fence C5**: Never spoof AI bot User-Agents against domains the user does not own; `boteye` refuses `--probe-ua` without `--i-own-this-domain`.
- **Honest Claim Boundary**: `boteye PASS` proves **deterministic non-JS reachability, extractability, and entity grounding**. Never fabricate or claim unproven AI search ranking / citation lift (which requires a separate multi-day Difference-in-Differences experiment).
- **Evidence Split**: Always report final results as a **Before / After table** plus explicit **Verified / Not Yet Verified** sections.
