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

/// NFKC + whitespace collapse that PRESERVES identifier case.
/// Used for `FactAtom::Code` so that `const fooBar` and `const FOOBAR` never collide.
pub fn normalize_code_text(input: &str) -> String {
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
            out.push(ch);
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Removes zero-width / invisible Unicode format characters used to smuggle hidden
/// prompt-injection text past naive substring scanners. NFKC is applied first so that
/// fullwidth/homoglyph variants collapse before the caller lowercases the result.
pub fn strip_invisible_format_chars(input: &str) -> String {
    input
        .nfkc()
        .filter(|ch| {
            !matches!(
                *ch as u32,
                0x00AD
                    | 0x180E
                    | 0x200B..=0x200F
                    | 0x202A..=0x202E
                    | 0x2060..=0x2064
                    | 0x2066..=0x2069
                    | 0xFEFF
                    | 0xFFF9..=0xFFFB
            )
        })
        .collect()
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
        // SI decimal prefixes (kB = 1000 bytes) are distinct from IEC binary prefixes (KiB = 1024 bytes).
        // Both normalize to `Bytes` with the correct scale so equality stays meaningful.
        "kb" => Some((UnitCanon::Bytes, thousand)),
        "mb" => Some((UnitCanon::Bytes, million)),
        "gb" => Some((UnitCanon::Bytes, billion)),
        "kib" => Some((UnitCanon::Bytes, Decimal::from(1_024))),
        "mib" => Some((UnitCanon::Bytes, Decimal::from(1_048_576))),
        "gib" => Some((UnitCanon::Bytes, Decimal::from(1_073_741_824))),
        "s" | "sec" | "secs" | "second" | "seconds" | "초" | "秒" => {
            Some((UnitCanon::Seconds, one))
        }
        "ms" => Some((UnitCanon::Seconds, Decimal::new(1, 3))),
        "m" | "min" | "mins" | "minute" | "minutes" | "분" | "分" => {
            Some((UnitCanon::Minutes, one))
        }
        "h" | "hr" | "hrs" | "hour" | "hours" | "시간" | "時間" | "小时" => {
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

fn is_leap_year(y: u32) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

fn days_in_month(y: u32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Gregorian calendar validity check (honors leap years and 30/31-day months).
pub fn is_valid_calendar_date(y: u32, m: u32, d: u32) -> bool {
    (1..=12).contains(&m) && d >= 1 && d <= days_in_month(y, m)
}

/// True when a character immediately preceding a numeric match forbids reading it as
/// a negative number (`abc-15%`, `well-known-5`) rather than a signed quantity (`-15%`).
fn preceding_char_blocks_negative(text: &str, match_start: usize) -> bool {
    match text[..match_start].chars().next_back() {
        None => false,
        Some(c) => c.is_alphanumeric() || c == '_' || c == '-' || c == '\u{2212}',
    }
}

fn preceded_by_ascii_ident(text: &str, match_start: usize) -> bool {
    matches!(
        text[..match_start].chars().next_back(),
        Some(c) if c.is_ascii_alphanumeric() || c == '_'
    )
}

fn followed_by_ascii_ident(text: &str, match_end: usize) -> bool {
    matches!(
        text[match_end..].chars().next(),
        Some(c) if c.is_ascii_alphanumeric() || c == '_'
    )
}

fn spans_overlap(a: (usize, usize), b: (usize, usize)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// True when a match sits on ASCII-digit boundaries: neither the byte immediately before
/// nor after the match may be an ASCII digit. This prevents partial date reads:
/// `2026-02-39` must not be consumed as `2026-02-3`, and `2026-13-01` must not yield
/// `2026-01` by stopping at the `1` before the trailing `3`.
fn at_ascii_digit_boundaries(text: &str, start: usize, end: usize) -> bool {
    let before_ok = !matches!(text[..start].chars().next_back(), Some(c) if c.is_ascii_digit());
    let after_ok = !matches!(text[end..].chars().next(), Some(c) if c.is_ascii_digit());
    before_ok && after_ok
}

/// Deterministically extracts multilingual (ko/ja/zh/en) FactAtoms without English-capitalization hacks.
pub fn extract_fact_atoms(text: &str, links: &[String], code_blocks: &[String]) -> FactSet {
    let mut facts = FactSet::new();
    let nfkc: String = text.nfkc().collect();
    // Byte spans of every date-shaped match (valid or invalid) so trailing unit tokens
    // such as the `1일` in `2026년 12월 1일` are not re-emitted as `1 Days`.
    let mut date_spans: Vec<(usize, usize)> = Vec::new();

    // 1. ISO and CJK Dates (YYYY-MM-DD, YYYY/MM/DD, YYYY년 M월 D일, YYYY年M月D日, YYYY-MM)
    static RE_DATE_YMD: OnceLock<Regex> = OnceLock::new();
    if let Some(re) = compile_regex(
        &RE_DATE_YMD,
        r"(?x)
        (?P<y>20\d{2}|19\d{2})
        (?:
            [-/.년年]\s*(?P<m>\d{1,2})
            (?:[-/.월月]\s*(?P<d>\d{1,2})[일日]?)?
        )",
    ) {
        for cap in re.captures_iter(&nfkc) {
            let Some(whole) = cap.get(0) else {
                continue;
            };
            // Reject matches embedded in a longer digit run (`2026-02-39` -> `2026-02-3`,
            // `2026-13-01` -> `2026-1`) instead of silently truncating the trailing digit.
            if !at_ascii_digit_boundaries(&nfkc, whole.start(), whole.end()) {
                continue;
            }
            date_spans.push((whole.start(), whole.end()));
            if let (Some(y), Some(m)) = (cap.name("y"), cap.name("m")) {
                let y_num: u32 = y.as_str().parse().unwrap_or(0);
                let m_num: u32 = m.as_str().parse().unwrap_or(0);
                if (1..=12).contains(&m_num) {
                    if let Some(d) = cap.name("d") {
                        let d_num: u32 = d.as_str().parse().unwrap_or(0);
                        if is_valid_calendar_date(y_num, m_num, d_num) {
                            facts.insert(FactAtom::Date {
                                iso: format!("{}-{:02}-{:02}", y.as_str(), m_num, d_num),
                                precision: DatePrecision::Day,
                            });
                            continue;
                        }
                        // Invalid Gregorian day (e.g. 2026-02-31, 2026-02-00): emit nothing.
                        continue;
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
            if let Some(whole) = cap.get(0) {
                date_spans.push((whole.start(), whole.end()));
            }
            if let (Some(mon), Some(y)) = (cap.name("mon"), cap.name("y")) {
                let y_num: u32 = y.as_str().parse().unwrap_or(0);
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
                        if is_valid_calendar_date(y_num, m_num, d_num) {
                            facts.insert(FactAtom::Date {
                                iso: format!("{}-{:02}-{:02}", y.as_str(), m_num, d_num),
                                precision: DatePrecision::Day,
                            });
                            continue;
                        }
                        continue;
                    }
                    facts.insert(FactAtom::Date {
                        iso: format!("{}-{:02}", y.as_str(), m_num),
                        precision: DatePrecision::Month,
                    });
                }
            }
        }
    }

    // 2. Prefix Currency Quantities ($165, $1.2B, $165 Million, ₩50,000, -$3, −$3)
    // Multipliers are parsed explicitly case-insensitively with ASCII-ident boundary checks
    // (`$165 monthly` stays `$165`, `$1.2B로` allows non-ASCII Korean postpositions), and
    // consumed spans exclude trailing `RE_UNIT_QTY` duplicate extraction (`$165 million` -> Usd only).
    let mut currency_spans: Vec<(usize, usize)> = Vec::new();
    static RE_CURRENCY_PREFIX: OnceLock<Regex> = OnceLock::new();
    if let Some(re) = compile_regex(
        &RE_CURRENCY_PREFIX,
        r"(?P<sign>[-−])?\s*(?P<sym>[$₩])\s*(?P<num>\d+(?:,\d{3})*(?:\.\d+)?)",
    ) {
        for cap in re.captures_iter(&nfkc) {
            let Some(whole) = cap.get(0) else {
                continue;
            };
            if let (Some(sym), Some(num_m)) = (cap.name("sym"), cap.name("num")) {
                let tail = &nfkc[num_m.end()..];
                let ws_len = tail
                    .char_indices()
                    .find(|&(_, c)| !c.is_whitespace())
                    .map(|(idx, _)| idx)
                    .unwrap_or(tail.len());
                let after_ws = &tail[ws_len..];
                let mut mag_byte_len = 0usize;
                let mut mult = Decimal::ONE;
                let lower_prefix = after_ws.to_ascii_lowercase();
                for (kw, factor) in [
                    ("thousand", Decimal::from(1_000)),
                    ("million", Decimal::from(1_000_000)),
                    ("billion", Decimal::from(1_000_000_000)),
                    ("k", Decimal::from(1_000)),
                    ("m", Decimal::from(1_000_000)),
                    ("b", Decimal::from(1_000_000_000)),
                ] {
                    if lower_prefix.starts_with(kw) && !followed_by_ascii_ident(after_ws, kw.len())
                    {
                        mult = factor;
                        mag_byte_len = ws_len + kw.len();
                        break;
                    }
                }
                if mag_byte_len == 0 {
                    if after_ws.starts_with("만") && !followed_by_ascii_ident(after_ws, "만".len())
                    {
                        mult = Decimal::from(10_000);
                        mag_byte_len = ws_len + "만".len();
                    } else if after_ws.starts_with("억")
                        && !followed_by_ascii_ident(after_ws, "억".len())
                    {
                        mult = Decimal::from(100_000_000);
                        mag_byte_len = ws_len + "억".len();
                    } else if ws_len == 0 && followed_by_ascii_ident(&nfkc, num_m.end()) {
                        continue;
                    }
                }
                if let Some(base) = parse_decimal_clean(num_m.as_str()) {
                    let negative = cap
                        .name("sign")
                        .map(|s| !preceding_char_blocks_negative(&nfkc, s.start()))
                        .unwrap_or(false);
                    let unit = if sym.as_str() == "$" {
                        UnitCanon::Usd
                    } else {
                        UnitCanon::Krw
                    };
                    let signed = if negative { -base } else { base };
                    if let Some(scaled) = signed.checked_mul(mult) {
                        currency_spans.push((whole.start(), num_m.end() + mag_byte_len));
                        facts.insert(FactAtom::Quantity {
                            value: scaled.normalize(),
                            unit,
                        });
                    }
                }
            }
        }
    }

    // 3. Suffix Unit Quantities (57.5%, 245.8 KB, 210종, 1.2만, 40x, 12억 원, 15ms로, -15%, etc.)
    // Longer English variants lead (`seconds?|secs?`, `minutes?|mins?`, `hours?|hrs?`) and all
    // purely-ASCII units check `!followed_by_ascii_ident` instead of `\b`, blocking `15 secret`
    // while allowing multilingual postpositions such as `15ms로 처리`.
    static RE_UNIT_QTY: OnceLock<Regex> = OnceLock::new();
    if let Some(re) = compile_regex(
        &RE_UNIT_QTY,
        r"(?i)(?P<sign>[-−])?(?P<num>\d+(?:,\d{3})*(?:\.\d+)?)\s*(?P<unit>%p|%|percent|krw|usd|dollars|kib|mib|gib|kb|mb|gb|bytes|ms|seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|times|x|thousand|million|billion|pages|users|models|sites|퍼센트|만원|만\s*원|억원|억\s*원|달러|원|바이트|초|秒|분|分|시간|時間|小时|일|日|배|倍|천|만|억|백만|십억|千|万|萬|億|亿|종|개|건|명|회|件|個|名|種|种|个)",
    ) {
        for cap in re.captures_iter(&nfkc) {
            if let (Some(num_m), Some(unit_m)) = (cap.name("num"), cap.name("unit")) {
                let unit_str = unit_m.as_str();
                if unit_str.bytes().all(|b| b.is_ascii_alphabetic())
                    && followed_by_ascii_ident(&nfkc, unit_m.end())
                {
                    continue;
                }
                let has_sign = cap.name("sign").is_some();
                if !has_sign && preceded_by_ascii_ident(&nfkc, num_m.start()) {
                    continue;
                }
                let start = cap.get(0).map(|m| m.start()).unwrap_or(0);
                // Date and prefix-currency spans own ALL digits within them so `$165 million`
                // never double-emits `Count(165_000_000)` and `2026-02-00일` never emits `Days(0)`.
                let num_span = (num_m.start(), num_m.end());
                if !date_spans.iter().any(|span| spans_overlap(num_span, *span))
                    && !currency_spans
                        .iter()
                        .any(|span| spans_overlap(num_span, *span))
                {
                    let negative = has_sign && !preceding_char_blocks_negative(&nfkc, start);
                    if let (Some(base), Some((unit, scale))) = (
                        parse_decimal_clean(num_m.as_str()),
                        map_unit_and_scale(unit_str),
                    ) {
                        let signed = if negative { -base } else { base };
                        if let Some(scaled) = signed.checked_mul(scale) {
                            facts.insert(FactAtom::Quantity {
                                value: scaled.normalize(),
                                unit,
                            });
                        }
                    }
                }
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

    // 6. Code Block Hashes (case-preserving: `fooBar` and `FOOBAR` are distinct identifiers)
    for code in code_blocks {
        let norm = normalize_code_text(code);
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

/// Total token count using the same multilingual estimator for both numerator and
/// denominator. Used for Signal-to-Boilerplate ratio so neither side mixes an
/// `estimate_tokens_multilingual` numerator with a `bytes / 4` denominator (`P2-05`).
pub fn token_denominator(text: &str) -> usize {
    estimate_tokens_multilingual(text)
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
///
/// Fail-closed: if the rendered ("human") DOM yields zero visibility tokens there is no
/// denominator, so the ratio is reported as `0.0` rather than a vacuous `1.0`. A rendered
/// document with no text tokens cannot prove that non-JS bots see the content.
pub fn compute_bvr(raw_bot_text: &str, rendered_human_text: &str) -> f64 {
    let human = extract_visibility_tokens(rendered_human_text);
    let total_human: usize = human.values().sum();
    if total_human == 0 {
        return 0.0;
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
    split_sentence_spans_uax29(text)
        .into_iter()
        .map(|(_, s)| s)
        .collect()
}

/// Sentence segmentation that also reports each sentence's byte span inside `text`.
///
/// `normalize_text` collapses whitespace, so spans are located in the *original* text and
/// are therefore suitable for comparing against `ContentChunk::link_spans`, which index
/// the untouched chunk text (`P2-04`).
pub fn split_sentence_spans_uax29(text: &str) -> Vec<((usize, usize), String)> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    for seg in text.unicode_sentences() {
        let trimmed = seg.trim();
        if !trimmed.is_empty() {
            let lead = seg.len() - seg.trim_start().len();
            let start = cursor + lead;
            let end = start + trimmed.len();
            out.push(((start, end), trimmed.to_string()));
        }
        cursor += seg.len();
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
    fn date_span_does_not_also_emit_unit_quantity() {
        let facts = extract_fact_atoms("2026년 12월 1일 실측", &[], &[]);
        assert!(facts.contains(&FactAtom::Date {
            iso: "2026-12-01".to_string(),
            precision: DatePrecision::Day,
        }));
        assert_eq!(
            facts
                .iter()
                .filter(|f| matches!(f, FactAtom::Quantity { .. }))
                .count(),
            0,
            "date digits must not be re-read as a unit: {facts:?}"
        );
        // A standalone unit still works.
        let standalone = extract_fact_atoms("3일 소요", &[], &[]);
        assert!(standalone.contains(&FactAtom::Quantity {
            value: Decimal::from(3),
            unit: UnitCanon::Days,
        }));
    }

    #[test]
    fn invalid_gregorian_dates_are_rejected() {
        let bad = extract_fact_atoms(
            "2026-02-00 and 2026-02-00일 and 2026-02-31 and 2025-02-29 and 2026-04-31",
            &[],
            &[],
        );
        assert_eq!(
            bad.len(),
            0,
            "no invalid date or leaked quantity may be emitted: {bad:?}"
        );
        let leap = extract_fact_atoms("2024-02-29", &[], &[]);
        assert!(leap.contains(&FactAtom::Date {
            iso: "2024-02-29".to_string(),
            precision: DatePrecision::Day,
        }));
        assert!(is_valid_calendar_date(2000, 2, 29));
        assert!(!is_valid_calendar_date(1900, 2, 29));
    }

    #[test]
    fn negative_sign_is_distinguished_from_hyphenated_words() {
        let neg = extract_fact_atoms("-15%", &[], &[]);
        let pos = extract_fact_atoms("15%", &[], &[]);
        assert!(neg.contains(&FactAtom::Quantity {
            value: Decimal::from(-15),
            unit: UnitCanon::Percent,
        }));
        assert!(!neg.contains(&FactAtom::Quantity {
            value: Decimal::from(15),
            unit: UnitCanon::Percent,
        }));
        assert!(pos.contains(&FactAtom::Quantity {
            value: Decimal::from(15),
            unit: UnitCanon::Percent,
        }));
        // Hyphen inside a word must NOT negate the following number.
        let hyphen_word = extract_fact_atoms("well-known-15% growth", &[], &[]);
        assert!(hyphen_word.contains(&FactAtom::Quantity {
            value: Decimal::from(15),
            unit: UnitCanon::Percent,
        }));
        assert!(!hyphen_word.contains(&FactAtom::Quantity {
            value: Decimal::from(-15),
            unit: UnitCanon::Percent,
        }));
    }

    #[test]
    fn si_decimal_and_iec_binary_byte_units_are_distinct() {
        let si = extract_fact_atoms("1 kb", &[], &[]);
        assert!(si.contains(&FactAtom::Quantity {
            value: Decimal::from(1_000),
            unit: UnitCanon::Bytes,
        }));
        let iec = extract_fact_atoms("1 kib", &[], &[]);
        assert!(iec.contains(&FactAtom::Quantity {
            value: Decimal::from(1024),
            unit: UnitCanon::Bytes,
        }));
        assert_ne!(si, iec);
        let mb = extract_fact_atoms("2 mb", &[], &[]);
        assert!(mb.contains(&FactAtom::Quantity {
            value: Decimal::from(2_000_000),
            unit: UnitCanon::Bytes,
        }));
        let gib = extract_fact_atoms("1 gib", &[], &[]);
        assert!(gib.contains(&FactAtom::Quantity {
            value: Decimal::from(1_073_741_824),
            unit: UnitCanon::Bytes,
        }));
    }

    #[test]
    fn code_hash_preserves_identifier_case() {
        let lower = extract_fact_atoms("x", &[], &["const fooBar = 1;".to_string()]);
        let upper = extract_fact_atoms("x", &[], &["const FOOBAR = 1;".to_string()]);
        assert!(!lower.is_empty() && !upper.is_empty());
        assert_ne!(lower, upper, "case must matter for code identifiers");
    }

    #[test]
    fn bvr_is_fail_closed_when_human_text_has_no_tokens() {
        assert_eq!(compute_bvr("some raw text", ""), 0.0);
        assert_eq!(compute_bvr("", "visible"), 0.0);
        assert_eq!(compute_bvr("visible text", "visible text"), 1.0);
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

    #[test]
    fn unit_and_currency_boundaries_reject_word_prefix_false_positives() {
        let monthly = extract_fact_atoms("$165 monthly plan with 15 secret checks", &[], &[]);
        assert!(monthly.contains(&FactAtom::Quantity {
            value: Decimal::from(165),
            unit: UnitCanon::Usd,
        }));
        assert!(
            !monthly.contains(&FactAtom::Quantity {
                value: Decimal::from(165_000_000),
                unit: UnitCanon::Usd,
            }),
            "$165 monthly must not scale to $165M: {monthly:?}"
        );
        assert!(
            !monthly.iter().any(|f| matches!(
                f,
                FactAtom::Quantity {
                    unit: UnitCanon::Seconds,
                    ..
                }
            )),
            "15 secret must not extract 15 Seconds: {monthly:?}"
        );

        let attached = extract_fact_atoms("item15ms and $165monthly", &[], &[]);
        assert!(
            attached.is_empty(),
            "alphanumeric-attached tokens must not extract units/currency: {attached:?}"
        );

        let valid =
            extract_fact_atoms("$165M ARR in 15 sec and \u{2212}15% / \u{2212}$3", &[], &[]);
        assert!(valid.contains(&FactAtom::Quantity {
            value: Decimal::from(165_000_000),
            unit: UnitCanon::Usd,
        }));
        assert!(valid.contains(&FactAtom::Quantity {
            value: Decimal::from(15),
            unit: UnitCanon::Seconds,
        }));
        assert!(valid.contains(&FactAtom::Quantity {
            value: Decimal::from(-15),
            unit: UnitCanon::Percent,
        }));
        assert!(valid.contains(&FactAtom::Quantity {
            value: Decimal::from(-3),
            unit: UnitCanon::Usd,
        }));

        // R5-02: prefix currency multiplier must NOT duplicate Count and must handle `$165 Million`
        // case-insensitively plus Korean postpositions after ASCII units (`15ms로 처리`).
        let dedup_lower = extract_fact_atoms("$165 million", &[], &[]);
        assert_eq!(
            dedup_lower.len(),
            1,
            "expected only Usd, got: {dedup_lower:?}"
        );
        assert!(dedup_lower.contains(&FactAtom::Quantity {
            value: Decimal::from(165_000_000),
            unit: UnitCanon::Usd,
        }));

        let dedup_title = extract_fact_atoms("$165 Million", &[], &[]);
        assert_eq!(
            dedup_title.len(),
            1,
            "expected only Usd, got: {dedup_title:?}"
        );
        assert!(dedup_title.contains(&FactAtom::Quantity {
            value: Decimal::from(165_000_000),
            unit: UnitCanon::Usd,
        }));

        let ko_postpos = extract_fact_atoms("15ms로 처리", &[], &[]);
        assert!(ko_postpos.contains(&FactAtom::Quantity {
            value: Decimal::new(15, 3),
            unit: UnitCanon::Seconds,
        }));

        // R6-01: singular English duration units map identically to plural units.
        let singular = extract_fact_atoms("1 second, 1 minute, 1 hour", &[], &[]);
        assert!(singular.contains(&FactAtom::Quantity {
            value: Decimal::from(1),
            unit: UnitCanon::Seconds,
        }));
        assert!(singular.contains(&FactAtom::Quantity {
            value: Decimal::from(1),
            unit: UnitCanon::Minutes,
        }));
        assert!(singular.contains(&FactAtom::Quantity {
            value: Decimal::from(1),
            unit: UnitCanon::Hours,
        }));

        // R6-02: Korean currency multipliers allow Korean postpositions but reject ASCII suffix identifiers.
        let ko_mult_ok = extract_fact_atoms("$165만이다 그리고 $165억이다", &[], &[]);
        assert!(ko_mult_ok.contains(&FactAtom::Quantity {
            value: Decimal::from(1_650_000),
            unit: UnitCanon::Usd,
        }));
        assert!(ko_mult_ok.contains(&FactAtom::Quantity {
            value: Decimal::from(16_500_000_000_i64),
            unit: UnitCanon::Usd,
        }));
        for input in ["$165만abc", "$165억abc"] {
            assert_eq!(
                extract_fact_atoms(input, &[], &[]),
                BTreeSet::from([FactAtom::Quantity {
                    value: Decimal::from(165),
                    unit: UnitCanon::Usd,
                }]),
            );
        }
    }
}
