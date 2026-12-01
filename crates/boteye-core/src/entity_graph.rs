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
    let mut ground_corpus = normalize_text(visible_text);
    if let Some(t) = title {
        ground_corpus.push(' ');
        ground_corpus.push_str(&normalize_text(t));
    }
    if let Some(d) = meta_description {
        ground_corpus.push(' ');
        ground_corpus.push_str(&normalize_text(d));
    }

    let mut ungrounded_literals = Vec::new();
    for node in &nodes {
        for key in ["headline", "text", "price"] {
            if let Some(val) = node.get(key) {
                let s = match val {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    _ => continue,
                };
                let norm_val = normalize_text(&s);
                if norm_val.chars().count() >= 4 && !ground_corpus.contains(&norm_val) {
                    let preview: String = s.chars().take(80).collect();
                    ungrounded_literals.push(format!("{key}: \"{preview}\""));
                }
            }
        }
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
