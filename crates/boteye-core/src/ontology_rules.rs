#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleClass {
    /// Chesterton's Fence: removing this causes cloaking, index loss, or security failure.
    LoadBearing,
    /// Hypothesis under empirical evaluation; reported as info, weight = 0 in Pass/Fail gate until DiD LCB95 > 0.
    Experimental,
    /// Refuted legacy SEO/GEO habit kept explicitly listed so it is never re-introduced.
    Zombie,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleNode {
    pub id: &'static str,
    pub class: RuleClass,
    pub metric_owner: &'static str,
    pub prevents: &'static str,
    pub rationale: &'static str,
    pub kill_condition: &'static str,
}

/// Canonical ID of the anti-cloaking equivalence gate (`G_ANTI_CLOAKING_EQUIVALENCE`).
/// Metrics MUST reference this constant instead of a free-floating string so the gate and
/// the ontology can never drift apart.
pub const G_ANTI_CLOAKING_EQUIVALENCE: &str = "G_ANTI_CLOAKING_EQUIVALENCE";

/// Canonical Domain Friction Ontology locking all boteye gates and preventing double-counting (I-Part).
pub fn canonical_rules() -> Vec<RuleNode> {
    vec![
        RuleNode {
            id: "G_HTTP_OK",
            class: RuleClass::LoadBearing,
            metric_owner: "reachability.http_status",
            prevents: "Crawler 4xx/5xx/WAF challenge drop",
            rationale: "Non-2xx responses make pages completely invisible to search and live AI fetchers.",
            kill_condition: "Never demoted; HTTP reachability is physical prerequisite.",
        },
        RuleNode {
            id: "G_ROBOTS_SEARCH_ACCESS",
            class: RuleClass::LoadBearing,
            metric_owner: "reachability.robots_search_axis",
            prevents: "Accidental search-bot blocking via wildcard or Cloudflare Managed robots.txt",
            rationale: "Search indexers (OAI-SearchBot, Claude-SearchBot, Googlebot) and live fetchers are distinct from training scrapers (GPTBot, ClaudeBot).",
            kill_condition: "Demote only if operator intentionally marks path noindex/private.",
        },
        RuleNode {
            id: "G_INDEXABLE_META",
            class: RuleClass::LoadBearing,
            metric_owner: "reachability.meta_robots",
            prevents: "Unintended meta/header noindex leak",
            rationale: "A single leaked noindex tag erases the page from Google AI Overviews and search indices.",
            kill_condition: "Never demoted for public target URLs.",
        },
        RuleNode {
            id: "G_NON_JS_VISIBILITY",
            class: RuleClass::LoadBearing,
            metric_owner: "visibility.non_js_bvr",
            prevents: "CSR empty HTML shell (<div id=root>) invisible to non-JS AI crawlers",
            rationale: "Non-JS AI crawlers drop content trapped inside client-only JS bundles.",
            kill_condition: "Demote to Zombie if H2 A/B canary recall gap between SSR and CSR drops below 20%p across major engines.",
        },
        RuleNode {
            id: "G_CANARY_FACTS",
            class: RuleClass::LoadBearing,
            metric_owner: "visibility.canary_assertions",
            prevents: "Critical user-defined facts missing from raw bot-eye payload",
            rationale: "Deterministic RLVR binary oracle: every expected public fact must exist in raw bytes.",
            kill_condition: "User-controlled assertion set.",
        },
        RuleNode {
            id: "G_JSONLD_GROUNDING",
            class: RuleClass::LoadBearing,
            metric_owner: "ontology.jsonld_grounding",
            prevents: "Cloaked/spam structured data & dangling @id graph refs",
            rationale: "Google structured data guidelines forbid markup invisible to humans.",
            kill_condition: "Never demoted while Google/AI engines enforce anti-cloaking.",
        },
        RuleNode {
            id: "G_NO_HIDDEN_INJECTION",
            class: RuleClass::LoadBearing,
            metric_owner: "security.hidden_injection",
            prevents: "Prompt injection or hidden LLM keyword stuffing inside display:none/aria-hidden",
            rationale: "Chesterton Fence C2: hidden LLM directives trigger spam penalties and reputational collapse.",
            kill_condition: "Never demoted.",
        },
        RuleNode {
            id: G_ANTI_CLOAKING_EQUIVALENCE,
            class: RuleClass::LoadBearing,
            metric_owner: "visibility.anti_cloaking_equivalence",
            prevents: "Cloaking: FactAtoms shown to the human DOM but withheld from the raw bot-eye HTML",
            rationale: "Soundness G1 requires F(rendered human DOM) ⊆ F(raw HTML); any phantom atom means the crawler sees less than the user.",
            kill_condition: "Never demoted while anti-cloaking enforcement is a ranking and trust prerequisite.",
        },
        RuleNode {
            id: "E_LLMSTXT_V21",
            class: RuleClass::Experimental,
            metric_owner: "experimental.llmstxt",
            prevents: "Agentic IDE doc discovery friction",
            rationale: "Useful for coding agents (Claude Code/Cursor/Lighthouse Agentic Browsing), but explicitly ignored by Google Search; reported without affecting Pass/Fail until DiD proves citation lift.",
            kill_condition: "Promote to LoadBearing only when pre-registered DiD LCB95 > 0.",
        },
        RuleNode {
            id: "E_MARKDOWN_ALTERNATE",
            class: RuleClass::Experimental,
            metric_owner: "experimental.markdown_alternate",
            prevents: "HTML boilerplate token waste for Accept: text/markdown agents",
            rationale: "Requires Vary: Accept + rel=canonical to avoid duplicate indexing; Experimental until proven across target engines.",
            kill_condition: "Promote only when pre-registered DiD LCB95 > 0 without duplicate-index regressions.",
        },
        RuleNode {
            id: "Z_ENGLISH_CAP_NER",
            class: RuleClass::Zombie,
            metric_owner: "zombie.english_cap_regex",
            prevents: "None (refuted)",
            rationale: "geo-seo-claude [A-Z][a-z]+ regex scores 0 on Korean/Japanese/Chinese; permanently banned by language-invariance test.",
            kill_condition: "Already refuted by ko/ja/zh/en metamorphic suite.",
        },
        RuleNode {
            id: "Z_LLM_RUBRIC_SCORE",
            class: RuleClass::Zombie,
            metric_owner: "zombie.llm_0_100_score",
            prevents: "None (refuted)",
            rationale: "Non-deterministic RLHF-style rubric invites reward hacking and flaky CI gates; permanently replaced by AND-gates + metric vector.",
            kill_condition: "Already refuted by I-Det determinism invariant.",
        },
    ]
}

/// Enforces I-Part (single metric ownership: no double-counting) and computes deterministic blake3 ruleset_hash.
pub fn verified_ruleset_hash() -> Result<String, String> {
    let rules = canonical_rules();
    let mut owners = BTreeSet::new();
    let mut hasher = blake3::Hasher::new();
    for r in &rules {
        if !owners.insert(r.metric_owner) {
            return Err(format!(
                "I-Part violation: duplicate metric owner {}",
                r.metric_owner
            ));
        }
        hasher.update(r.id.as_bytes());
        hasher.update(b"|");
        hasher.update(r.metric_owner.as_bytes());
        hasher.update(b"|");
        hasher.update(format!("{:?}", r.class).as_bytes());
        hasher.update(b"\n");
    }
    Ok(hasher.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_satisfies_ipart_and_is_deterministic() {
        let h1 = verified_ruleset_hash();
        let h2 = verified_ruleset_hash();
        assert!(h1.is_ok());
        assert_eq!(h1, h2);
    }

    #[test]
    fn anti_cloaking_gate_is_registered_in_canonical_rules() {
        let rules = canonical_rules();
        let rule = rules
            .iter()
            .find(|r| r.id == G_ANTI_CLOAKING_EQUIVALENCE)
            .unwrap_or_else(|| panic!("{G_ANTI_CLOAKING_EQUIVALENCE} must be canonical"));
        assert_eq!(rule.class, RuleClass::LoadBearing);
        assert_eq!(rule.metric_owner, "visibility.anti_cloaking_equivalence");
        // I-Part: exactly one owner, no duplicate IDs.
        let owners: BTreeSet<_> = rules.iter().map(|r| r.metric_owner).collect();
        assert_eq!(owners.len(), rules.len());
        let ids: BTreeSet<_> = rules.iter().map(|r| r.id).collect();
        assert_eq!(ids.len(), rules.len());
    }
}
