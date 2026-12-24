#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::registry::{CrawlerClass, CrawlerRegistry};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    Allow,
    Disallow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RobotsRule {
    pub kind: RuleKind,
    pub pattern: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RobotsGroup {
    pub user_agents: Vec<String>,
    pub rules: Vec<RobotsRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessDecision {
    AllowedExplicit,
    AllowedByWildcard,
    AllowedByDefault,
    BlockedExplicit,
    BlockedByWildcard,
    NoRobotsTxt,
}

impl AccessDecision {
    pub fn is_blocked(self) -> bool {
        matches!(self, Self::BlockedExplicit | Self::BlockedByWildcard)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlerAccessOutcome {
    pub crawler: String,
    pub operator: String,
    pub class: CrawlerClass,
    pub executes_js: bool,
    pub decision: AccessDecision,
    pub matched_rule: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RobotsAnalysis {
    pub exists: bool,
    pub cloudflare_managed_detected: bool,
    pub sitemaps: Vec<String>,
    pub content_signals: BTreeMap<String, String>,
    pub invalid_content_signals: Vec<String>,
    pub search_and_retrieval_axis: Vec<CrawlerAccessOutcome>,
    pub training_consent_axis: Vec<CrawlerAccessOutcome>,
    pub blocked_search_bots: Vec<String>,
    pub blocked_training_bots: Vec<String>,
    pub policy_conflicts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRobots {
    pub groups: Vec<RobotsGroup>,
    pub sitemaps: Vec<String>,
    pub content_signals: BTreeMap<String, String>,
    pub invalid_signals: Vec<String>,
    pub cloudflare_managed: bool,
}

/// Strict RFC 9309 robots.txt parser:
/// - Case-insensitive User-agent matching
/// - Consecutive User-agent lines share the following Allow/Disallow group
/// - Longest matching pattern wins; Allow wins over Disallow on equal length
/// - Supports '*' and trailing '$' wildcards
pub fn parse_robots_groups(content: &str) -> ParsedRobots {
    // Notepad and PowerShell prepend a UTF-8 BOM. Left in place, the first line reads as
    // `\u{feff}User-agent: ...` and its Disallow rules vanish, turning a blocked site into a pass.
    let content = content.strip_prefix('\u{FEFF}').unwrap_or(content);
    let mut groups: Vec<RobotsGroup> = Vec::new();
    let mut sitemaps: Vec<String> = Vec::new();
    let mut content_signals: BTreeMap<String, String> = BTreeMap::new();
    let mut invalid_signals: Vec<String> = Vec::new();
    let cloudflare_managed = content
        .to_ascii_lowercase()
        .contains("# begin cloudflare managed content");

    let mut current_agents: Vec<String> = Vec::new();
    let mut current_rules: Vec<RobotsRule> = Vec::new();
    let mut seen_rule_in_group = false;

    for raw_line in content.lines() {
        let stripped = match raw_line.split_once('#') {
            Some((before, _)) => before.trim(),
            None => raw_line.trim(),
        };
        if stripped.is_empty() {
            continue;
        }
        let Some((field_raw, value_raw)) = stripped.split_once(':') else {
            continue;
        };
        let field = field_raw.trim().to_ascii_lowercase();
        let value = value_raw.trim();

        match field.as_str() {
            "user-agent" => {
                if value.is_empty() {
                    continue;
                }
                if seen_rule_in_group {
                    groups.push(RobotsGroup {
                        user_agents: std::mem::take(&mut current_agents),
                        rules: std::mem::take(&mut current_rules),
                    });
                    seen_rule_in_group = false;
                }
                current_agents.push(value.to_ascii_lowercase());
            }
            "allow" => {
                if !current_agents.is_empty() {
                    seen_rule_in_group = true;
                    if !value.is_empty() {
                        current_rules.push(RobotsRule {
                            kind: RuleKind::Allow,
                            pattern: value.to_string(),
                        });
                    }
                }
            }
            "disallow" => {
                if !current_agents.is_empty() {
                    seen_rule_in_group = true;
                    // RFC 9309: empty Disallow means allow everything.
                    if !value.is_empty() {
                        current_rules.push(RobotsRule {
                            kind: RuleKind::Disallow,
                            pattern: value.to_string(),
                        });
                    }
                }
            }
            "sitemap" => {
                if !value.is_empty() && !sitemaps.contains(&value.to_string()) {
                    sitemaps.push(value.to_string());
                }
            }
            "content-signal" => {
                for pair in value.split(',') {
                    let pair = pair.trim();
                    if pair.is_empty() {
                        continue;
                    }
                    if let Some((k, v)) = pair.split_once('=') {
                        let k_norm = k.trim().to_ascii_lowercase();
                        let v_norm = v.trim().to_ascii_lowercase();
                        let valid_key = matches!(
                            k_norm.as_str(),
                            "ai-train"
                                | "search"
                                | "ai-input"
                                | "ai-retrieval"
                                | "ai-personalization"
                        );
                        let valid_val = matches!(v_norm.as_str(), "yes" | "no");
                        if valid_key && valid_val {
                            content_signals.insert(k_norm, v_norm);
                        } else {
                            invalid_signals.push(pair.to_string());
                        }
                    } else {
                        invalid_signals.push(pair.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    if !current_agents.is_empty() {
        groups.push(RobotsGroup {
            user_agents: current_agents,
            rules: current_rules,
        });
    }

    ParsedRobots {
        groups,
        sitemaps,
        content_signals,
        invalid_signals,
        cloudflare_managed,
    }
}

/// RFC 9309 percent-encoding normalization.
///
/// - `%XX` octets that encode an *unreserved* ASCII character (ALPHA / DIGIT / `-._~`)
///   are decoded (`%70` -> `p`).
/// - All remaining `%XX` escapes are uppercased (`%2f` -> `%2F`) and preserved, so an
///   encoded slash `%2F` stays distinct from a literal `/`.
/// - Malformed escapes are left untouched.
pub fn normalize_percent_encoding(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%'
            && i + 2 < chars.len()
            && let (Some(h), Some(l)) = (chars[i + 1].to_digit(16), chars[i + 2].to_digit(16))
        {
            let octet = (h * 16 + l) as u8;
            let is_unreserved =
                octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'.' | b'_' | b'~');
            if is_unreserved {
                out.push(octet as char);
            } else {
                out.push('%');
                out.push(chars[i + 1].to_ascii_uppercase());
                out.push(chars[i + 2].to_ascii_uppercase());
            }
            i += 3;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Evaluates whether a path matches an RFC 9309 pattern supporting '*' and trailing '$'.
pub fn pattern_matches(pattern: &str, path: &str) -> bool {
    let anchored_end = pattern.ends_with('$');
    let pat_body = if anchored_end {
        &pattern[..pattern.len() - 1]
    } else {
        pattern
    };
    let parts: Vec<&str> = pat_body.split('*').collect();
    if parts.len() == 1 {
        return if anchored_end {
            path == parts[0]
        } else {
            path.starts_with(parts[0])
        };
    }

    // First segment must match at the start of path.
    if !path.starts_with(parts[0]) {
        return false;
    }
    let mut cursor = parts[0].len();
    for seg in &parts[1..parts.len() - 1] {
        if seg.is_empty() {
            continue;
        }
        match path[cursor..].find(seg) {
            Some(rel) => cursor += rel + seg.len(),
            None => return false,
        }
    }
    let last = parts[parts.len() - 1];
    if anchored_end {
        path[cursor..].ends_with(last)
    } else if last.is_empty() {
        true
    } else {
        path[cursor..].contains(last)
    }
}

fn evaluate_rules_for_path(rules: &[RobotsRule], path: &str) -> Option<(RuleKind, String)> {
    let norm_path = normalize_percent_encoding(path);
    let mut best: Option<(usize, RuleKind, String)> = None;
    for rule in rules {
        let norm_pattern = normalize_percent_encoding(&rule.pattern);
        if pattern_matches(&norm_pattern, &norm_path) {
            // Specificity is measured on the normalized pattern (RFC 9309 §2.2.2).
            let specificity = norm_pattern.len();
            let replace = match &best {
                None => true,
                Some((best_len, best_kind, _)) => {
                    specificity > *best_len
                        || (specificity == *best_len
                            && rule.kind == RuleKind::Allow
                            && *best_kind == RuleKind::Disallow)
                }
            };
            if replace {
                best = Some((specificity, rule.kind, norm_pattern));
            }
        }
    }
    best.map(|(_, kind, pat)| (kind, pat))
}

pub fn analyze_robots(
    robots_txt: Option<&str>,
    target_path: &str,
    registry: &CrawlerRegistry,
) -> RobotsAnalysis {
    let norm_path = if target_path.starts_with('/') {
        target_path.to_string()
    } else {
        format!("/{target_path}")
    };

    let Some(content) = robots_txt else {
        let mut search_axis = Vec::new();
        let mut training_axis = Vec::new();
        for entry in &registry.crawlers {
            let outcome = CrawlerAccessOutcome {
                crawler: entry.name.clone(),
                operator: entry.operator.clone(),
                class: entry.class,
                executes_js: entry.executes_js,
                decision: AccessDecision::NoRobotsTxt,
                matched_rule: None,
            };
            if entry.class.is_search_or_retrieval() {
                search_axis.push(outcome);
            } else {
                training_axis.push(outcome);
            }
        }
        return RobotsAnalysis {
            exists: false,
            cloudflare_managed_detected: false,
            sitemaps: Vec::new(),
            content_signals: BTreeMap::new(),
            invalid_content_signals: Vec::new(),
            search_and_retrieval_axis: search_axis,
            training_consent_axis: training_axis,
            blocked_search_bots: Vec::new(),
            blocked_training_bots: Vec::new(),
            policy_conflicts: Vec::new(),
        };
    };

    let ParsedRobots {
        groups,
        sitemaps,
        content_signals,
        invalid_signals: invalid_content_signals,
        cloudflare_managed: cloudflare_managed_detected,
    } = parse_robots_groups(content);

    let mut search_axis = Vec::new();
    let mut training_axis = Vec::new();
    let mut blocked_search_bots = Vec::new();
    let mut blocked_training_bots = Vec::new();

    for entry in &registry.crawlers {
        let agent_lc = entry.name.to_ascii_lowercase();

        // RFC 9309: collect all rules from groups explicitly matching this user-agent.
        let explicit_rules: Vec<RobotsRule> = groups
            .iter()
            .filter(|g| g.user_agents.iter().any(|ua| ua == &agent_lc))
            .flat_map(|g| g.rules.iter().cloned())
            .collect();
        let has_explicit_group = groups
            .iter()
            .any(|g| g.user_agents.iter().any(|ua| ua == &agent_lc));

        let (decision, matched_rule) = if has_explicit_group {
            match evaluate_rules_for_path(&explicit_rules, &norm_path) {
                Some((RuleKind::Disallow, pat)) => (AccessDecision::BlockedExplicit, Some(pat)),
                Some((RuleKind::Allow, pat)) => (AccessDecision::AllowedExplicit, Some(pat)),
                None => (AccessDecision::AllowedExplicit, None),
            }
        } else {
            let wildcard_rules: Vec<RobotsRule> = groups
                .iter()
                .filter(|g| g.user_agents.iter().any(|ua| ua == "*"))
                .flat_map(|g| g.rules.iter().cloned())
                .collect();
            let has_wildcard = groups
                .iter()
                .any(|g| g.user_agents.iter().any(|ua| ua == "*"));
            if has_wildcard {
                match evaluate_rules_for_path(&wildcard_rules, &norm_path) {
                    Some((RuleKind::Disallow, pat)) => {
                        (AccessDecision::BlockedByWildcard, Some(pat))
                    }
                    Some((RuleKind::Allow, pat)) => (AccessDecision::AllowedByWildcard, Some(pat)),
                    None => (AccessDecision::AllowedByWildcard, None),
                }
            } else {
                (AccessDecision::AllowedByDefault, None)
            }
        };

        if decision.is_blocked() {
            if entry.class.is_search_or_retrieval() {
                blocked_search_bots.push(entry.name.clone());
            } else {
                blocked_training_bots.push(entry.name.clone());
            }
        }

        let outcome = CrawlerAccessOutcome {
            crawler: entry.name.clone(),
            operator: entry.operator.clone(),
            class: entry.class,
            executes_js: entry.executes_js,
            decision,
            matched_rule,
        };
        if entry.class.is_search_or_retrieval() {
            search_axis.push(outcome);
        } else {
            training_axis.push(outcome);
        }
    }

    let mut policy_conflicts = Vec::new();
    if content_signals.get("search").map(String::as_str) == Some("yes")
        && !blocked_search_bots.is_empty()
    {
        policy_conflicts.push(format!(
            "Content-Signal declares search=yes, but robots.txt blocks search/retrieval bots: {}",
            blocked_search_bots.join(", ")
        ));
    }
    if content_signals.get("ai-train").map(String::as_str) == Some("yes")
        && !blocked_training_bots.is_empty()
    {
        policy_conflicts.push(format!(
            "Content-Signal declares ai-train=yes, but robots.txt blocks training bots: {}",
            blocked_training_bots.join(", ")
        ));
    }
    if cloudflare_managed_detected && !blocked_search_bots.is_empty() {
        policy_conflicts.push(
            "Cloudflare Managed robots.txt block detected alongside blocked search/retrieval crawlers."
                .to_string(),
        );
    }

    RobotsAnalysis {
        exists: true,
        cloudflare_managed_detected,
        sitemaps,
        content_signals,
        invalid_content_signals,
        search_and_retrieval_axis: search_axis,
        training_consent_axis: training_axis,
        blocked_search_bots,
        blocked_training_bots,
        policy_conflicts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc9309_consecutive_agents_and_case_insensitivity() {
        let robots = "\
User-agent: gptbot
User-agent: ClaudeBot
Disallow: /

User-agent: oai-searchbot
Allow: /
";
        let Ok(reg) = CrawlerRegistry::embedded() else {
            panic!("embedded registry must load");
        };
        let res = analyze_robots(Some(robots), "/docs/start", &reg);
        assert!(res.blocked_training_bots.contains(&"GPTBot".to_string()));
        assert!(res.blocked_training_bots.contains(&"ClaudeBot".to_string()));
        assert!(
            !res.blocked_search_bots
                .contains(&"OAI-SearchBot".to_string())
        );
    }

    #[test]
    fn rfc9309_longest_match_and_allow_tiebreak() {
        let robots = "\
User-agent: OAI-SearchBot
Disallow: /docs
Allow: /docs/public
Disallow: /docs/public/secret$
";
        let Ok(reg) = CrawlerRegistry::embedded() else {
            panic!("embedded registry must load");
        };
        let r1 = analyze_robots(Some(robots), "/docs/private", &reg);
        assert!(
            r1.blocked_search_bots
                .contains(&"OAI-SearchBot".to_string())
        );
        let r2 = analyze_robots(Some(robots), "/docs/public/guide", &reg);
        assert!(
            !r2.blocked_search_bots
                .contains(&"OAI-SearchBot".to_string())
        );
        let r3 = analyze_robots(Some(robots), "/docs/public/secret", &reg);
        assert!(
            r3.blocked_search_bots
                .contains(&"OAI-SearchBot".to_string())
        );
    }

    #[test]
    fn rfc9309_percent_encoding_normalization() {
        // Unreserved octets are decoded: /%70rivate == /private.
        assert_eq!(normalize_percent_encoding("/%70rivate"), "/private");
        // Encoded slash stays distinct from a literal slash.
        assert_ne!(normalize_percent_encoding("/a%2fb"), "/a/b");
        assert_eq!(normalize_percent_encoding("/a%2fb"), "/a%2Fb");
        // `pattern_matches` is a raw matcher: both sides must be normalized first, exactly as
        // `evaluate_rules_for_path` does, for /%70rivate to match /private.
        assert!(pattern_matches(
            &normalize_percent_encoding("/%70rivate"),
            &normalize_percent_encoding("/private")
        ));

        let robots = "User-agent: OAI-SearchBot
Disallow: /private
";
        let Ok(reg) = CrawlerRegistry::embedded() else {
            panic!("embedded registry must load");
        };
        // A path requested as /%70rivate normalizes to /private and is blocked.
        let blocked = analyze_robots(Some(robots), "/%70rivate", &reg);
        assert!(
            blocked
                .blocked_search_bots
                .contains(&"OAI-SearchBot".to_string())
        );
        // %2F must remain distinct: /private%2Fsecret is NOT /private/secret.
        let distinct = analyze_robots(Some(robots), "/private%2Fsecret", &reg);
        assert!(
            distinct
                .blocked_search_bots
                .contains(&"OAI-SearchBot".to_string()),
            "prefix /private still blocks it"
        );
    }

    #[test]
    fn utf8_bom_is_stripped_before_parsing() {
        let plain = "\
User-agent: OAI-SearchBot
Disallow: /
";
        let with_bom = format!("\u{FEFF}{plain}");
        assert_eq!(parse_robots_groups(plain), parse_robots_groups(&with_bom));

        let Ok(reg) = CrawlerRegistry::embedded() else {
            panic!("embedded registry must load");
        };
        let blocked = analyze_robots(Some(with_bom.as_str()), "/", &reg);
        assert!(
            blocked
                .blocked_search_bots
                .contains(&"OAI-SearchBot".to_string()),
            "a BOM must not hide the first group's Disallow rule"
        );

        // Only one leading U+FEFF is removed: a second BOM, or one inside the body, keeps
        // the current behavior of making that line unparseable.
        let double = format!("\u{FEFF}\u{FEFF}{plain}");
        assert_ne!(parse_robots_groups(plain), parse_robots_groups(&double));
        let middle = "User-agent: GPTBot\n\u{FEFF}Disallow: /\n";
        let parsed = parse_robots_groups(middle);
        assert!(parsed.groups.iter().all(|g| g.rules.is_empty()));
    }

    #[test]
    fn detects_cloudflare_managed_and_content_signal_conflict() {
        let robots = "\
# BEGIN Cloudflare Managed content
User-agent: OAI-SearchBot
Disallow: /
# END Cloudflare Managed content
Content-Signal: ai-train=no, search=yes, ai-input=yes
Sitemap: https://example.com/sitemap.xml
";
        let Ok(reg) = CrawlerRegistry::embedded() else {
            panic!("embedded registry must load");
        };
        let res = analyze_robots(Some(robots), "/", &reg);
        assert!(res.cloudflare_managed_detected);
        assert_eq!(
            res.content_signals.get("search").map(String::as_str),
            Some("yes")
        );
        assert_eq!(res.sitemaps, vec!["https://example.com/sitemap.xml"]);
        assert!(!res.policy_conflicts.is_empty());
    }
}
