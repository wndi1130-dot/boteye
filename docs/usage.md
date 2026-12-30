# Usage

Moved from the old README. See [the README](../README.md) for the short version.

## Commands

```bash
# Install single static binary directly from GitHub
cargo install --git https://github.com/wndi1130-dot/boteye boteye-cli

# Or build locally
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

### Agent Skills (Claude Code · Antigravity · Codex)

This repository ships two production Agent Skills under [`skills/`](../skills/) plus a Claude Code plugin manifest under [`.claude-plugin/`](../.claude-plugin/):

- **[`skills/boteye-public-ship/SKILL.md`](../skills/boteye-public-ship/SKILL.md)**: Default GitHub public-release & repository-polish gate (runs `boteye xray --render-chrome` / `boteye check`, SSOT SSR + external JS + grounded `JSON-LD @graph` + `llms.txt`, zero-cloaking verification, GitHub metadata/Answer-First README/CI hygiene, and wires `wndi1130-dot/boteye/action@main`).
- **[`skills/boteye-xray/SKILL.md`](../skills/boteye-xray/SKILL.md)**: On-demand AI crawler X-Ray diagnosis, 2-axis `robots.txt` audit, multi-site empirical batching, and MCP server usage.

Install locally for Claude Code, Antigravity, or Codex:

```bash
# 1. Install the Rust binary onto PATH
cargo install --git https://github.com/wndi1130-dot/boteye boteye-cli

# 2. Copy the skills into your agent's skills directory (pick your agent)
# Claude Code:
cp -r skills/boteye-public-ship skills/boteye-xray ~/.claude/skills/
# Antigravity:
cp -r skills/boteye-public-ship skills/boteye-xray ~/.gemini/config/skills/
# Codex:
cp -r skills/boteye-public-ship skills/boteye-xray ~/.codex/skills/
```

Or in Claude Code, load the repo directly as a plugin marketplace (`.claude-plugin/marketplace.json`).

### GitHub Actions Integration

```yaml
- uses: wndi1130-dot/boteye/action@main
  with:
    target: ./dist
    expect: |
      Key Product Fact 2026
    min-bvr: "0.85"
    sarif-out: boteye.sarif
```

