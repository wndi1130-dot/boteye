#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::OnceLock;

use regex::Regex;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use unicode_segmentation::UnicodeSegmentation;
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitCanon {
    Percent,
    Usd,
    Krw,
    Bytes,
    KiB,
    MiB,
    GiB,
    Seconds,
    Minutes,
    Hours,
    Days,
    Multiplier,
    Count,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DatePrecision {
    Year,
    Month,
    Day,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FactAtom {
    Quantity {
        value: Decimal,
        unit: UnitCanon,
    },
    Date {
        iso: String,
        precision: DatePrecision,
    },
    Url {
        canonical: String,
    },
    Quote {
        hash_prefix: String,
    },
    Code {
        hash_prefix: String,
    },
}

pub type FactSet = BTreeSet<FactAtom>;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EquivalenceProof {
    pub source_atoms: usize,
    pub derived_atoms: usize,
    pub matched_atoms: usize,
    pub precision_pf: f64,
    pub recall_rf: f64,
    pub phantom_atoms: Vec<FactAtom>,
    pub missing_atoms: Vec<FactAtom>,
    pub passes_anti_cloaking: bool,
}

/// Deterministic NFKC normalization preserving CJK scripts while folding Latin/Greek/Cyrillic case.
pub fn normalize_text(input: &str) -> String {
    let nfkc: String = input.nfkc().collect();
    let mut out = String::with_capacity(nfkc.len());
    let mut prev_space = true;
    for ch in nfkc.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

pub fn canonicalize_url(raw: &str) -> Option<String> {
    let mut parsed = Url::parse(raw.trim()).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    parsed.set_fragment(None);
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| {
            let kl = k.to_ascii_lowercase();
            !kl.starts_with("utm_") && kl != "fbclid" && kl != "gclid" && kl != "ref"
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if pairs.is_empty() {
        parsed.set_query(None);
    } else {
        let mut sorted = pairs;
        sorted.sort();
        let mut q = parsed.query_pairs_mut();
        q.clear();
        for (k, v) in sorted {
            q.append_pair(&k, &v);
        }
    }
    let mut s = parsed.to_string();
    if s.ends_with('/') && parsed.path() == "/" && parsed.query().is_none() {
        s.pop();
    }
    Some(s)
}

pub fn registered_host(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    Some(host.to_string())
}

fn compile_regex(slot: &'static OnceLock<Regex>, pattern: &str) -> Option<&'static Regex> {
    if let Some(re) = slot.get() {
        return Some(re);
    }
    let compiled = Regex::new(pattern).ok()?;
    let _ = slot.set(compiled);
    slot.get()
}

fn parse_decimal_clean(raw: &str) -> Option<Decimal> {
    let cleaned: String = raw.chars().filter(|c| *c != ',' && *c != '_').collect();
    Decimal::from_str(&cleaned).ok().map(|d| d.normalize())
}

fn map_unit_and_scale(unit_raw: &str) -> Option<(UnitCanon, Decimal)> {
    let u = unit_raw.trim().to_ascii_lowercase();
    let one = Decimal::ONE;
    let thousand = Decimal::from(1_000);
    let ten_k = Decimal::from(10_000);
    let million = Decimal::from(1_000_000);
    let hundred_m = Decimal::from(100_000_000);
    let billion = Decimal::from(1_000_000_000);

    match u.as_str() {
        "%" | "percent" | "퍼센트" | "%p" => Some((UnitCanon::Percent, one)),
        "usd" | "dollars" | "달러" => Some((UnitCanon::Usd, one)),
        "krw" | "원" => Some((UnitCanon::Krw, one)),
        "만원" | "만 원" => Some((UnitCanon::Krw, ten_k)),
        "억원" | "억 원" => Some((UnitCanon::Krw, hundred_m)),
        "b" | "bytes" | "바이트" => Some((UnitCanon::Bytes, one)),
        "kb" | "kib" => Some((UnitCanon::KiB, one)),
        "mb" | "mib" => Some((UnitCanon::MiB, one)),
        "gb" | "gib" => Some((UnitCanon::GiB, one)),
        "s" | "sec" | "secs" | "seconds" | "초" | "秒" => Some((UnitCanon::Seconds, one)),
        "ms" => Some((UnitCanon::Seconds, Decimal::new(1, 3))),
        "m" | "min" | "mins" | "minutes" | "분" | "分" => Some((UnitCanon::Minutes, one)),
        "h" | "hr" | "hrs" | "hours" | "시간" | "時間" | "小时" => {
            Some((UnitCanon::Hours, one))
        }
        "d" | "day" | "days" | "일" | "日" => Some((UnitCanon::Days, one)),
        "x" | "배" | "倍" | "times" => Some((UnitCanon::Multiplier, one)),
        "k" | "thousand" | "천" | "千" => Some((UnitCanon::Count, thousand)),
        "만" | "万" | "萬" => Some((UnitCanon::Count, ten_k)),
        "million" | "백만" => Some((UnitCanon::Count, million)),
        "억" | "億" | "亿" => Some((UnitCanon::Count, hundred_m)),
        "billion" | "십억" => Some((UnitCanon::Count, billion)),
        "종" | "개" | "건" | "명" | "회" | "pages" | "users" | "models" | "sites" | "件" | "個"
        | "個所" | "名" | "種" | "种" | "个" => Some((UnitCanon::Count, one)),
        _ => None,
    }
}

/// Deterministically extracts multilingual (ko/ja/zh/en) FactAtoms without English-capitalization hacks.
pub fn extract_fact_atoms(text: &str, links: &[String], code_blocks: &[String]) -> FactSet {
    let mut facts = FactSet::new();
    let nfkc: String = text.nfkc().collect();

    // 1. ISO and CJK Dates (YYYY-MM-DD, YYYY/MM/DD, YYYY년 M월 D일, YYYY年M月D日, YYYY-MM)
    static RE_DATE_YMD: OnceLock<Regex> = OnceLock::new();
    if let Some(re) = compile_regex(
        &RE_DATE_YMD,
        r"(?x)
        (?P<y>20\d{2}|19\d{2})
        (?:
            [-/.년年]\s*(?P<m>1[0-2]|0?[1-9])
            (?:[-/.월月]\s*(?P<d>3[01]|[12]\d|0?[1-9])[일日]?)?
        )",
    ) {
        for cap in re.captures_iter(&nfkc) {
            if let (Some(y), Some(m)) = (cap.name("y"), cap.name("m")) {
                let m_num: u32 = m.as_str().parse().unwrap_or(0);
                if (1..=12).contains(&m_num) {
                    if let Some(d) = cap.name("d") {
                        let d_num: u32 = d.as_str().parse().unwrap_or(0);
                        if (1..=31).contains(&d_num) {
                            facts.insert(FactAtom::Date {
                                iso: format!("{}-{:02}-{:02}", y.as_str(), m_num, d_num),
                                precision: DatePrecision::Day,
                            });
                            continue;
                        }
                    }
                    facts.insert(FactAtom::Date {
                        iso: format!("{}-{:02}", y.as_str(), m_num),
                        precision: DatePrecision::Month,
                    });
                }
            }
        }
    }

    // English month dates (e.g., "June 2026", "Dec 1, 2026")
    static RE_DATE_EN: OnceLock<Regex> = OnceLock::new();
    if let Some(re) = compile_regex(
        &RE_DATE_EN,
        r"(?i)\b(?P<mon>Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+(?:(?P<d>\d{1,2}),?\s+)?(?P<y>20\d{2}|19\d{2})\b",
    ) {
        for cap in re.captures_iter(&nfkc) {
            if let (Some(mon), Some(y)) = (cap.name("mon"), cap.name("y")) {
                let m_num = match &mon.as_str().to_ascii_lowercase()[..3] {
                    "jan" => 1,
                    "feb" => 2,
                    "mar" => 3,
                    "apr" => 4,
                    "may" => 5,
                    "jun" => 6,
                    "jul" => 7,
                    "aug" => 8,
                    "sep" => 9,
                    "oct" => 10,
                    "nov" => 11,
                    "dec" => 12,
                    _ => 0,
                };
                if m_num > 0 {
                    if let Some(d) = cap.name("d") {
                        let d_num: u32 = d.as_str().parse().unwrap_or(0);
                        if (1..=31).contains(&d_num) {
                            facts.insert(FactAtom::Date {
                                iso: format!("{}-{:02}-{:02}", y.as_str(), m_num, d_num),
                                precision: DatePrecision::Day,
                            });
                            continue;
                        }
                    }
                    facts.insert(FactAtom::Date {
                        iso: format!("{}-{:02}", y.as_str(), m_num),
                        precision: DatePrecision::Month,
                    });
                }
            }
        }
    }

    // 2. Prefix Currency Quantities ($165, $1.2B, ₩50,000)
    static RE_CURRENCY_PREFIX: OnceLock<Regex> = OnceLock::new();
    if let Some(re) = compile_regex(
        &RE_CURRENCY_PREFIX,
        r"(?P<sym>[$₩])\s*(?P<num>\d+(?:,\d{3})*(?:\.\d+)?)\s*(?P<mag>[KMBkmb]|million|billion|thousand|만|억)?",
    ) {
        for cap in re.captures_iter(&nfkc) {
            if let (Some(sym), Some(num_m)) = (cap.name("sym"), cap.name("num"))
                && let Some(base) = parse_decimal_clean(num_m.as_str())
            {
                let mult = match cap
                    .name("mag")
                    .map(|m| m.as_str().to_ascii_lowercase())
                    .as_deref()
                {
                    Some("k" | "thousand") => Decimal::from(1_000),
                    Some("m" | "million") => Decimal::from(1_000_000),
                    Some("b" | "billion") => Decimal::from(1_000_000_000),
                    Some("만") => Decimal::from(10_000),
                    Some("억") => Decimal::from(100_000_000),
                    _ => Decimal::ONE,
                };
                let unit = if sym.as_str() == "$" {
                    UnitCanon::Usd
                } else {
                    UnitCanon::Krw
                };
                if let Some(scaled) = base.checked_mul(mult) {
                    facts.insert(FactAtom::Quantity {
                        value: scaled.normalize(),
                        unit,
                    });
                }
            }
        }
    }

    // 3. Suffix Unit Quantities (57.5%, 245.8 KB, 210종, 1.2만, 40x, 12억 원, 15ms, etc.)
    static RE_UNIT_QTY: OnceLock<Regex> = OnceLock::new();
    if let Some(re) = compile_regex(
        &RE_UNIT_QTY,
        r"(?i)(?P<num>\d+(?:,\d{3})*(?:\.\d+)?)\s*(?P<unit>%p|%|percent|퍼센트|만원|만\s*원|억원|억\s*원|krw|usd|dollars|달러|원|kib|mib|gib|kb|mb|gb|bytes|바이트|ms|secs?|seconds?|초|秒|mins?|minutes?|분|分|hrs?|hours?|시간|時間|小时|days?|일|日|times|배|倍|x\b|thousand|million|billion|천|만|억|백만|십억|千|万|萬|億|亿|종|개|건|명|회|pages|users|models|sites|件|個|名|種|种|个)",
    ) {
        for cap in re.captures_iter(&nfkc) {
            if let (Some(num_m), Some(unit_m)) = (cap.name("num"), cap.name("unit"))
                && let (Some(base), Some((unit, scale))) = (
                    parse_decimal_clean(num_m.as_str()),
                    map_unit_and_scale(unit_m.as_str()),
                )
                && let Some(scaled) = base.checked_mul(scale)
            {
                facts.insert(FactAtom::Quantity {
                    value: scaled.normalize(),
                    unit,
                });
            }
        }
    }

    // 4. Canonical External URLs from explicit links + inline URLs
    for link in links {
        if let Some(c) = canonicalize_url(link) {
            facts.insert(FactAtom::Url { canonical: c });
        }
    }
    static RE_INLINE_URL: OnceLock<Regex> = OnceLock::new();
    if let Some(re) = compile_regex(&RE_INLINE_URL, r#"https?://[^\s<>"'\)\]]+"#) {
        for m in re.find_iter(&nfkc) {
            let trimmed = m.as_str().trim_end_matches(&['.', ',', ';', ':'][..]);
            if let Some(c) = canonicalize_url(trimmed) {
                facts.insert(FactAtom::Url { canonical: c });
            }
        }
    }

    // 5. Multilingual Quoted Spans ("...", “...”, 「...」, 『...』, «...»)
    static RE_QUOTE: OnceLock<Regex> = OnceLock::new();
    if let Some(re) = compile_regex(
        &RE_QUOTE,
        r#"(?:"([^"]{8,240})"|“([^”]{8,240})”|「([^」]{8,240})」|『([^』]{8,240})』|«([^»]{8,240})»)"#,
    ) {
        for cap in re.captures_iter(&nfkc) {
            for idx in 1..=5 {
                if let Some(q) = cap.get(idx) {
                    let norm = normalize_text(q.as_str());
                    if norm.chars().count() >= 8 {
                        let hash = blake3::hash(norm.as_bytes()).to_hex();
                        facts.insert(FactAtom::Quote {
                            hash_prefix: hash[..16].to_string(),
                        });
                    }
                }
            }
        }
    }

    // 6. Code Block Hashes
    for code in code_blocks {
        let norm = normalize_text(code);
        if norm.chars().count() >= 6 {
            let hash = blake3::hash(norm.as_bytes()).to_hex();
            facts.insert(FactAtom::Code {
                hash_prefix: hash[..16].to_string(),
            });
        }
    }

    facts
}

/// Operational Anti-Cloaking Equivalence Proof without LLMs:
/// Soundness Gate G1 requires F(derived) ⊆ F(source) (Precision P_F == 1.0, phantom_atoms == 0).
pub fn prove_operational_equivalence(source: &FactSet, derived: &FactSet) -> EquivalenceProof {
    let matched = derived.intersection(source).count();
    let phantom_atoms: Vec<FactAtom> = derived.difference(source).cloned().collect();
    let missing_atoms: Vec<FactAtom> = source.difference(derived).cloned().collect();

    let precision_pf = if derived.is_empty() {
        1.0
    } else {
        matched as f64 / derived.len() as f64
    };
    let recall_rf = if source.is_empty() {
        1.0
    } else {
        matched as f64 / source.len() as f64
    };

    EquivalenceProof {
        source_atoms: source.len(),
        derived_atoms: derived.len(),
        matched_atoms: matched,
        precision_pf,
        recall_rf,
        passes_anti_cloaking: phantom_atoms.is_empty(),
        phantom_atoms,
        missing_atoms,
    }
}

fn is_cjk_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x1100..=0x11FF
            | 0x3040..=0x30FF
            | 0x3130..=0x318F
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
    )
}

/// Deterministic multilingual token estimator (approximates o200k_base without 15 MiB BPE table in Wasm):
/// - CJK ideographs/Hangul/Kana: ~0.75 tokens per char
/// - Latin/ASCII word runs: ~1.3 tokens per UAX #29 word (or chars/4)
pub fn estimate_tokens_multilingual(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let mut cjk_chars: usize = 0;
    let mut non_cjk_chars: usize = 0;
    for ch in text.chars() {
        if ch.is_whitespace() {
            continue;
        }
        if is_cjk_char(ch) {
            cjk_chars += 1;
        } else {
            non_cjk_chars += 1;
        }
    }
    let cjk_tok = (cjk_chars * 3).div_ceil(4);
    let non_cjk_tok = non_cjk_chars.div_ceil(4);
    (cjk_tok + non_cjk_tok).max(1)
}

/// Script-agnostic UAX #29 + CJK bigram token multiset for computing Bot-Eye Visibility Ratio (BVR).
pub fn extract_visibility_tokens(text: &str) -> BTreeMap<String, usize> {
    let norm = normalize_text(text);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for word in norm.unicode_words() {
        let chars: Vec<char> = word.chars().collect();
        if chars.iter().any(|c| is_cjk_char(*c)) {
            if chars.len() == 1 {
                *counts.entry(word.to_string()).or_insert(0) += 1;
            } else {
                for pair in chars.windows(2) {
                    let bg: String = pair.iter().collect();
                    *counts.entry(bg).or_insert(0) += 1;
                }
            }
        } else {
            *counts.entry(word.to_string()).or_insert(0) += 1;
        }
    }
    counts
}

/// Computes Bot-Eye Visibility Ratio: BVR = |T_bot ∩ T_human| / |T_human| over multiset tokens.
pub fn compute_bvr(raw_bot_text: &str, rendered_human_text: &str) -> f64 {
    let human = extract_visibility_tokens(rendered_human_text);
    let total_human: usize = human.values().sum();
    if total_human == 0 {
        return 1.0;
    }
    let bot = extract_visibility_tokens(raw_bot_text);
    let mut intersection: usize = 0;
    for (tok, h_cnt) in &human {
        if let Some(b_cnt) = bot.get(tok) {
            intersection += (*h_cnt).min(*b_cnt);
        }
    }
    (intersection as f64 / total_human as f64).clamp(0.0, 1.0)
}

pub fn split_sentences_uax29(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for seg in text.unicode_sentences() {
        let trimmed = seg.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub fn char_bigram_overlap(a: &str, b: &str) -> f64 {
    let bg_a: BTreeSet<(char, char)> = normalize_text(a)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<Vec<_>>()
        .windows(2)
        .map(|w| (w[0], w[1]))
        .collect();
    if bg_a.is_empty() {
        return 0.0;
    }
    let bg_b: BTreeSet<(char, char)> = normalize_text(b)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<Vec<_>>()
        .windows(2)
        .map(|w| (w[0], w[1]))
        .collect();
    let hit = bg_a.intersection(&bg_b).count();
    hit as f64 / bg_a.len() as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multilingual_fact_atoms_match_across_ko_ja_zh_en() {
        let ko = "2026년 6월 자동화 트래픽은 57.5%를 기록했고 유료 플랜은 $165이다. 출처: https://cloudflare.com/report?utm_source=x";
        let en = "In June 2026 automated traffic reached 57.5% and paid plans cost $165. Source: https://cloudflare.com/report";
        let ja = "2026年6月、自動化トラフィックは57.5%に達し、有料プランは$165です。https://cloudflare.com/report";
        let zh =
            "2026年6月自动化流量达到57.5%，付费方案为$165。来源：https://cloudflare.com/report";

        let f_ko = extract_fact_atoms(ko, &[], &[]);
        let f_en = extract_fact_atoms(en, &[], &[]);
        let f_ja = extract_fact_atoms(ja, &[], &[]);
        let f_zh = extract_fact_atoms(zh, &[], &[]);

        assert_eq!(f_ko, f_en);
        assert_eq!(f_ko, f_ja);
        assert_eq!(f_ko, f_zh);
        assert_eq!(f_ko.len(), 4); // Date(2026-06), Percent(57.5), Usd(165), Url
    }

    #[test]
    fn anti_cloaking_rejects_phantom_number() {
        let src = extract_fact_atoms("Latency is 15ms on 2026-12-01.", &[], &[]);
        let clean = extract_fact_atoms("Latency: 15ms (2026-12-01)", &[], &[]);
        let cloaked =
            extract_fact_atoms("Latency: 15ms (2026-12-01) and 99.9% guaranteed!", &[], &[]);

        assert!(prove_operational_equivalence(&src, &clean).passes_anti_cloaking);
        let bad = prove_operational_equivalence(&src, &cloaked);
        assert!(!bad.passes_anti_cloaking);
        assert_eq!(bad.phantom_atoms.len(), 1);
    }
}
