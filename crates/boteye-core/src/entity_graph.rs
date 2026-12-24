#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::fact_atom::normalize_text;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityGraphAudit {
    pub total_blocks: usize,
    pub total_nodes: usize,
    pub parse_errors: Vec<String>,
    pub declared_types: Vec<String>,
    pub same_as_urls: Vec<String>,
    pub dangling_refs: Vec<String>,
    pub type_conflicts: Vec<String>,
    pub ungrounded_literals: Vec<String>,
    pub deprecated_types: Vec<String>,
}

fn collect_types(val: &Value) -> Vec<String> {
    match val {
        Value::String(s) => vec![s.clone()],
        Value::Array(arr) => arr
            .iter()
            .filter_map(|v| v.as_str().map(ToString::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

fn collect_nested_declarations(
    val: &Value,
    declared_ids: &mut BTreeSet<String>,
    id_types: &mut BTreeMap<String, BTreeSet<String>>,
    all_types: &mut BTreeSet<String>,
    deprecated_set: &mut BTreeSet<String>,
    same_as_set: &mut BTreeSet<String>,
) {
    match val {
        Value::Object(map) => {
            // An object with >1 keys and an @id is an inline entity declaration (e.g. logo/author/image).
            let is_ref_only = map.len() == 1 && map.contains_key("@id");
            if !is_ref_only {
                let types = map.get("@type").map(collect_types).unwrap_or_default();
                for t in &types {
                    all_types.insert(t.clone());
                    if matches!(t.as_str(), "HowTo" | "SpecialAnnouncement") {
                        deprecated_set.insert(t.clone());
                    }
                }
                if let Some(Value::String(id)) = map.get("@id") {
                    declared_ids.insert(id.clone());
                    let entry = id_types.entry(id.clone()).or_default();
                    for t in &types {
                        entry.insert(t.clone());
                    }
                }
                if let Some(same_as) = map.get("sameAs") {
                    match same_as {
                        Value::String(u) => {
                            same_as_set.insert(u.clone());
                        }
                        Value::Array(arr) => {
                            for u in arr.iter().filter_map(Value::as_str) {
                                same_as_set.insert(u.to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
            for (k, v) in map {
                if k != "@context" {
                    collect_nested_declarations(
                        v,
                        declared_ids,
                        id_types,
                        all_types,
                        deprecated_set,
                        same_as_set,
                    );
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_nested_declarations(
                    item,
                    declared_ids,
                    id_types,
                    all_types,
                    deprecated_set,
                    same_as_set,
                );
            }
        }
        _ => {}
    }
}

fn collect_id_refs(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            if map.len() == 1
                && let Some(Value::String(id)) = map.get("@id")
            {
                out.push(id.clone());
                return;
            }
            for (k, v) in map {
                if k != "@id" && k != "@context" {
                    collect_id_refs(v, out);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_id_refs(item, out);
            }
        }
        _ => {}
    }
}

/// Verifies Web Entity Ontology invariants (O1 dangling refs, O2 type conflicts,
/// O5/G8 visible-text grounding, and deprecated Schema.org types).
pub fn audit_entity_graph(
    jsonld_blocks: &[String],
    visible_text: &str,
    title: Option<&str>,
    meta_description: Option<&str>,
) -> EntityGraphAudit {
    let mut nodes: Vec<serde_json::Map<String, Value>> = Vec::new();
    let mut parse_errors = Vec::new();

    for (idx, raw) in jsonld_blocks.iter().enumerate() {
        match serde_json::from_str::<Value>(raw) {
            Ok(val) => flatten_jsonld(&val, &mut nodes),
            Err(e) => parse_errors.push(format!("JSON-LD block #{idx} invalid JSON: {e}")),
        }
    }

    let mut declared_ids: BTreeSet<String> = BTreeSet::new();
    let mut id_types: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut all_types: BTreeSet<String> = BTreeSet::new();
    let mut same_as_set: BTreeSet<String> = BTreeSet::new();
    let mut deprecated_set: BTreeSet<String> = BTreeSet::new();
    let mut refs: Vec<String> = Vec::new();

    for node in &nodes {
        let node_val = Value::Object(node.clone());
        collect_nested_declarations(
            &node_val,
            &mut declared_ids,
            &mut id_types,
            &mut all_types,
            &mut deprecated_set,
            &mut same_as_set,
        );
        collect_id_refs(&node_val, &mut refs);
    }

    // O1: Internal fragment references (#...) must resolve inside the graph.
    let mut dangling_refs = Vec::new();
    for r in refs {
        if r.contains('#') && !declared_ids.contains(&r) && !dangling_refs.contains(&r) {
            dangling_refs.push(r);
        }
    }

    // O2: Detect incompatible @type combinations on the same @id.
    let mut type_conflicts = Vec::new();
    for (id, tset) in &id_types {
        if tset.contains("Person") && tset.contains("Organization") {
            type_conflicts.push(format!("{id}: conflicting @type Person + Organization"));
        }
        if tset.contains("WebSite") && tset.contains("Article") {
            type_conflicts.push(format!("{id}: conflicting @type WebSite + Article"));
        }
    }

    // O5 / G8: Ground visible literals (headline, text, price) against visible page + title/meta.
    // Fold Unicode MINUS SIGN (`\u{2212}`) to ASCII `-` so signed negative numbers like `−99 USD`
    // can never ground positive `"price": 99`.
    let mut ground_corpus = normalize_text(visible_text);
    if let Some(t) = title {
        ground_corpus.push(' ');
        ground_corpus.push_str(&normalize_text(t));
    }
    if let Some(d) = meta_description {
        ground_corpus.push(' ');
        ground_corpus.push_str(&normalize_text(d));
    }
    let ground_corpus = ground_corpus.replace('\u{2212}', "-");

    let mut ungrounded_literals = Vec::new();
    for node in &nodes {
        audit_value_grounding(
            &Value::Object(node.clone()),
            &ground_corpus,
            &mut ungrounded_literals,
        );
    }

    EntityGraphAudit {
        total_blocks: jsonld_blocks.len(),
        total_nodes: nodes.len(),
        parse_errors,
        declared_types: all_types.into_iter().collect(),
        same_as_urls: same_as_set.into_iter().collect(),
        dangling_refs,
        type_conflicts,
        ungrounded_literals,
        deprecated_types: deprecated_set.into_iter().collect(),
    }
}

/// True when `needle` occurs in `corpus` without being embedded inside a longer
/// word/number token, signed number (`-99 USD` for `99`), or decimal/thousands run (`0.99`, `1,099`),
/// while still allowing trailing sentence/clause punctuation (`Price: 99.`, `99, excluding tax`).
fn contains_bounded_token(corpus: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut search_from = 0usize;
    while let Some(rel) = corpus[search_from..].find(needle) {
        let start = search_from + rel;
        let end = start + needle.len();
        let before_prev = corpus[..start].chars().rev().nth(1);
        let before_ok = match corpus[..start].chars().next_back() {
            Some(c) if c.is_alphanumeric() || c == '_' => false,
            Some('.') => needle.starts_with('.'),
            Some(',') => !before_prev.is_some_and(|p| p.is_ascii_digit()),
            Some('-' | '+') => needle.starts_with('-') || needle.starts_with('+'),
            _ => true,
        };
        let after_ok = match corpus[end..].chars().next() {
            Some(c) if c.is_alphanumeric() || c == '_' => false,
            Some(c @ ('.' | ',')) => !corpus[end + c.len_utf8()..]
                .chars()
                .next()
                .is_some_and(|n| n.is_ascii_digit()),
            _ => true,
        };
        if before_ok && after_ok {
            return true;
        }
        // Advance by one whole char to stay on a UTF-8 boundary.
        search_from = start
            + corpus[start..]
                .chars()
                .next()
                .map(char::len_utf8)
                .unwrap_or(1);
    }
    false
}

/// True when `s` is a bare numeric literal (digits plus sign/decimal/comma separators).
fn is_numeric_literal(s: &str) -> bool {
    s.chars().any(|c| c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | ',' | '-' | '+'))
}

/// Checks non-alphanumeric boundaries around a multi-word phrase match (`"us dollar"`).
fn contains_bounded_phrase(corpus: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut from = 0usize;
    while from < corpus.len() {
        let Some(rel) = corpus[from..].find(needle) else {
            return false;
        };
        let start = from + rel;
        let end = start + needle.len();
        let left_ok =
            !matches!(corpus[..start].chars().next_back(), Some(c) if c.is_alphanumeric());
        let right_ok = !matches!(corpus[end..].chars().next(), Some(c) if c.is_alphanumeric());
        if left_ok && right_ok {
            return true;
        }
        let Some(ch) = corpus[start..].chars().next() else {
            return false;
        };
        from = start + ch.len_utf8();
    }
    false
}

/// Grounds numeric literals and `priceCurrency` codes against token/phrase boundaries so
/// `99 XUSD` never grounds `priceCurrency: "USD"`, and `-99` / `−99` never grounds `price: 99`.
fn grounds_for_key(corpus: &str, needle: &str, key: &str) -> bool {
    if is_numeric_literal(needle) {
        contains_bounded_token(corpus, needle)
    } else if key == "priceCurrency" {
        if !needle.chars().any(char::is_whitespace) {
            contains_bounded_token(corpus, needle)
        } else {
            contains_bounded_phrase(corpus, needle)
        }
    } else {
        corpus.contains(needle)
    }
}

/// Recursively grounds every nested entity literal (`offers.price`, `author.name`,
/// `mainEntity.*`, arrays thereof) against the visible-text corpus. Numeric literals
/// such as `price: 99` are NOT exempted by length: `"99"` must appear in visible text
/// as a standalone token, so `199 USD` and `1999년` never ground it.
fn audit_value_grounding(val: &Value, corpus: &str, out: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "@context" || key == "@id" || key == "@type" {
                    continue;
                }
                if matches!(
                    key.as_str(),
                    "headline" | "text" | "name" | "description" | "price" | "priceCurrency"
                ) {
                    let issue = match child {
                        Value::String(s) => {
                            let norm = normalize_text(s).replace('\u{2212}', "-");
                            // Numeric prices are never exempted by length; other keys ignore
                            // 1-char enum-like noise. Empty values are not assertions.
                            let min_len = if key == "price" { 1 } else { 2 };
                            if norm.chars().count() >= min_len
                                && !grounds_for_key(corpus, &norm, key)
                            {
                                let preview: String = s.chars().take(80).collect();
                                Some(format!("{key}: \"{preview}\""))
                            } else {
                                None
                            }
                        }
                        Value::Number(n) => {
                            let s = n.to_string();
                            if !grounds_for_key(corpus, &s, key) {
                                Some(format!("{key}: \"{s}\""))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some(i) = issue
                        && !out.contains(&i)
                    {
                        out.push(i);
                    }
                }
                audit_value_grounding(child, corpus, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                audit_value_grounding(item, corpus, out);
            }
        }
        _ => {}
    }
}

fn flatten_jsonld(val: &Value, out: &mut Vec<serde_json::Map<String, Value>>) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                flatten_jsonld(item, out);
            }
        }
        Value::Object(map) => {
            if let Some(Value::Array(graph)) = map.get("@graph") {
                for item in graph {
                    flatten_jsonld(item, out);
                }
            } else {
                out.push(map.clone());
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_dangling_id_and_ungrounded_cloaked_headline() {
        let block = r#"{
            "@context": "https://schema.org",
            "@graph": [
                {"@type": "Article", "@id": "https://ex.com/#art", "headline": "Secret Fake Discount 90%", "author": {"@id": "https://ex.com/#missing-author"}}
            ]
        }"#;
        let audit = audit_entity_graph(
            &[block.to_string()],
            "Normal visible guide about Rust.",
            Some("Guide"),
            None,
        );
        assert_eq!(audit.dangling_refs, vec!["https://ex.com/#missing-author"]);
        assert_eq!(audit.ungrounded_literals.len(), 1);
    }

    #[test]
    fn grounds_nested_offer_price_and_author_name() {
        let block = r#"{
            "@context": "https://schema.org",
            "@type": "Product",
            "name": "Widget",
            "offers": {"@type": "Offer", "price": "99", "priceCurrency": "USD"},
            "author": {"@type": "Person", "name": "Jane Kim"}
        }"#;
        // "99" is absent from visible text -> must be reported (no short-number exemption).
        let audit = audit_entity_graph(
            &[block.to_string()],
            "Widget widget on sale. Jane Kim reviews.",
            Some("Widget"),
            None,
        );
        assert!(
            audit
                .ungrounded_literals
                .iter()
                .any(|u| u.starts_with("price:")),
            "{:?}",
            audit.ungrounded_literals
        );
        assert!(
            !audit
                .ungrounded_literals
                .iter()
                .any(|u| u.starts_with("name:")),
            "grounded names must not be flagged: {:?}",
            audit.ungrounded_literals
        );
        // When the price and currency ARE visible, nested grounding passes.
        let ok = audit_entity_graph(
            &[block.to_string()],
            "Widget costs 99 USD. Jane Kim wrote this.",
            Some("Widget"),
            None,
        );
        assert!(
            ok.ungrounded_literals.is_empty(),
            "{:?}",
            ok.ungrounded_literals
        );
    }

    #[test]
    fn numeric_grounding_requires_token_boundaries() {
        let block = r#"{
            "@context": "https://schema.org",
            "@type": "Product",
            "name": "Widget",
            "offers": {"@type": "Offer", "price": "99", "priceCurrency": "USD"}
        }"#;
        // `99` must NOT be grounded by `199 USD` or by `1999년`.
        let usd = audit_entity_graph(
            &[block.to_string()],
            "Widget sold for 199 USD in our shop.",
            Some("Widget"),
            None,
        );
        assert!(
            usd.ungrounded_literals
                .iter()
                .any(|u| u.starts_with("price:")),
            "\"99\" must not match inside \"199 USD\": {:?}",
            usd.ungrounded_literals
        );
        let korean = audit_entity_graph(
            &[block.to_string()],
            "Widget 제품은 1999년부터 판매되었습니다.",
            Some("Widget"),
            None,
        );
        assert!(
            korean
                .ungrounded_literals
                .iter()
                .any(|u| u.starts_with("price:")),
            "\"99\" must not match inside \"1999년\": {:?}",
            korean.ungrounded_literals
        );
        // `-99 USD`, `99.5 USD`, `99,000 USD`, `0.99`, `1,099` must NOT ground `99`.
        for fake in [
            "Widget sold for -99 USD today.",
            "Widget costs 99.5 USD.",
            "Widget costs 99,000 USD.",
            "Widget discount is 0.99 USD.",
            "Widget price is 1,099 USD.",
        ] {
            let rej = audit_entity_graph(&[block.to_string()], fake, Some("Widget"), None);
            assert!(
                rej.ungrounded_literals
                    .iter()
                    .any(|u| u.starts_with("price:")),
                "\"99\" must not match inside {fake:?}: {:?}",
                rej.ungrounded_literals
            );
        }
        // A standalone token (even followed by sentence/clause punctuation) DOES ground the literal.
        for valid in [
            "Widget costs 99 USD today.",
            "Price (USD): 99.",
            "USD rate: 99, excluding tax",
        ] {
            let standalone = audit_entity_graph(&[block.to_string()], valid, Some("Widget"), None);
            assert!(
                standalone.ungrounded_literals.is_empty(),
                "standalone \"99\" in {valid:?} must ground the price: {:?}",
                standalone.ungrounded_literals
            );
        }

        // R4-01: priceCurrency must require token boundaries (`99 XUSD` must NOT ground `USD`),
        // and Unicode minus `−99 USD` must NOT ground positive `price: 99`.
        let xusd = audit_entity_graph(
            &[block.to_string()],
            "Widget costs 99 XUSD.",
            Some("Widget"),
            None,
        );
        assert!(
            xusd.ungrounded_literals
                .iter()
                .any(|u| u.contains("priceCurrency")),
            "\"99 XUSD\" must not ground priceCurrency \"USD\": {:?}",
            xusd.ungrounded_literals
        );

        let uminus = audit_entity_graph(
            &[block.to_string()],
            "Widget adjustment \u{2212}99 USD today.",
            Some("Widget"),
            None,
        );
        assert!(
            uminus
                .ungrounded_literals
                .iter()
                .any(|u| u.contains("price: \"99\"")),
            "Unicode minus \u{2212}99 must not ground positive price 99: {:?}",
            uminus.ungrounded_literals
        );
    }

    #[test]
    fn resolves_nested_inline_id_declarations_like_yoast_logo_and_author() {
        let block = r#"{
            "@context": "https://schema.org",
            "@graph": [
                {
                    "@type": "Organization",
                    "@id": "https://ex.com/#org",
                    "logo": {"@type": "ImageObject", "@id": "https://ex.com/#orgLogo", "url": "https://ex.com/logo.png"},
                    "image": {"@id": "https://ex.com/#orgLogo"}
                }
            ]
        }"#;
        let audit = audit_entity_graph(&[block.to_string()], "Example Org", Some("Example"), None);
        assert!(audit.dangling_refs.is_empty());
        assert!(audit.type_conflicts.is_empty());
    }
}
