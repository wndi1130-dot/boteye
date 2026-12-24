#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const DEFAULT_CRAWLERS_TOML: &str = include_str!("../../../registry/crawlers.toml");

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("failed to parse crawler registry TOML: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("invalid ISO date (expected YYYY-MM-DD): {0}")]
    InvalidDate(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrawlerClass {
    SearchIndexer,
    LiveFetcher,
    TrainingScraper,
    TrainingControlToken,
}

impl CrawlerClass {
    pub fn is_search_or_retrieval(self) -> bool {
        matches!(self, Self::SearchIndexer | Self::LiveFetcher)
    }

    pub fn is_training(self) -> bool {
        matches!(self, Self::TrainingScraper | Self::TrainingControlToken)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlerEntry {
    pub name: String,
    pub operator: String,
    pub class: CrawlerClass,
    pub executes_js: bool,
    pub purpose: String,
    pub source_url: String,
    pub verified_date: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrawlerRegistry {
    pub schema_version: String,
    pub ttl_days: i64,
    pub crawlers: Vec<CrawlerEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleCrawlerWarning {
    pub crawler: String,
    pub verified_date: String,
    pub age_days: i64,
    pub ttl_days: i64,
    pub source_url: String,
}

impl CrawlerRegistry {
    pub fn embedded() -> Result<Self, RegistryError> {
        Self::from_toml_str(DEFAULT_CRAWLERS_TOML)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self, RegistryError> {
        let reg: Self = toml::from_str(raw)?;
        for entry in &reg.crawlers {
            parse_iso_date_days(&entry.verified_date)?;
        }
        Ok(reg)
    }

    /// Deterministically checks TTL freshness against a caller-provided ISO date (YYYY-MM-DD).
    /// Keeps boteye-core 100% Sans-I/O (never reads wall-clock internally).
    pub fn check_staleness(
        &self,
        reference_date: &str,
    ) -> Result<Vec<StaleCrawlerWarning>, RegistryError> {
        let ref_days = parse_iso_date_days(reference_date)?;
        let mut warnings = Vec::new();
        for entry in &self.crawlers {
            let entry_days = parse_iso_date_days(&entry.verified_date)?;
            let age = ref_days - entry_days;
            if age > self.ttl_days {
                warnings.push(StaleCrawlerWarning {
                    crawler: entry.name.clone(),
                    verified_date: entry.verified_date.clone(),
                    age_days: age,
                    ttl_days: self.ttl_days,
                    source_url: entry.source_url.clone(),
                });
            }
        }
        Ok(warnings)
    }
}

/// Converts strict `YYYY-MM-DD` to days since Unix epoch (Howard Hinnant civil-to-days algorithm).
/// Rejects malformed component widths (e.g. `2026-2-1`) and integer truncation overflow (e.g. `4294967298`).
pub fn parse_iso_date_days(s: &str) -> Result<i64, RegistryError> {
    let trimmed = s.trim();
    let mut parts = trimmed.split('-');
    let y_str = parts
        .next()
        .ok_or_else(|| RegistryError::InvalidDate(s.to_string()))?;
    let m_str = parts
        .next()
        .ok_or_else(|| RegistryError::InvalidDate(s.to_string()))?;
    let d_str = parts
        .next()
        .ok_or_else(|| RegistryError::InvalidDate(s.to_string()))?;
    if parts.next().is_some()
        || y_str.len() != 4
        || m_str.len() != 2
        || d_str.len() != 2
        || !y_str.bytes().all(|b| b.is_ascii_digit())
        || !m_str.bytes().all(|b| b.is_ascii_digit())
        || !d_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(RegistryError::InvalidDate(s.to_string()));
    }
    let y_u32: u32 = y_str
        .parse()
        .map_err(|_| RegistryError::InvalidDate(s.to_string()))?;
    let m_u32: u32 = m_str
        .parse()
        .map_err(|_| RegistryError::InvalidDate(s.to_string()))?;
    let d_u32: u32 = d_str
        .parse()
        .map_err(|_| RegistryError::InvalidDate(s.to_string()))?;
    if !(1..=9999).contains(&y_u32)
        || !crate::fact_atom::is_valid_calendar_date(y_u32, m_u32, d_u32)
    {
        return Err(RegistryError::InvalidDate(s.to_string()));
    }
    let y = i64::from(y_u32);
    let m = i64::from(m_u32);
    let d = i64::from(d_u32);
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 {
        y_adj / 400
    } else {
        (y_adj - 399) / 400
    };
    let yoe = y_adj - era * 400;
    let m_adj = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * m_adj + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(era * 146097 + doe - 719468)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_registry_loads_and_splits_classes() {
        let reg = CrawlerRegistry::embedded().ok();
        assert!(reg.is_some());
        let reg = match reg {
            Some(r) => r,
            None => return,
        };
        assert!(
            reg.crawlers
                .iter()
                .any(|c| c.name == "OAI-SearchBot" && c.class.is_search_or_retrieval())
        );
        assert!(
            reg.crawlers
                .iter()
                .any(|c| c.name == "Claude-SearchBot" && c.class.is_search_or_retrieval())
        );
        assert!(
            reg.crawlers
                .iter()
                .any(|c| c.name == "GPTBot" && c.class.is_training())
        );
        assert!(
            reg.crawlers
                .iter()
                .any(|c| c.name == "ClaudeBot" && c.class.is_training())
        );
        let fresh = reg.check_staleness("2026-12-01").ok().unwrap_or_default();
        assert!(fresh.is_empty());
        let stale = reg.check_staleness("2027-04-01").ok().unwrap_or_default();
        assert_eq!(stale.len(), reg.crawlers.len());
        // R5-01: reject non-YYYY-MM-DD widths and u32 overflow truncation (`4294967298 as u32 == 2`).
        for bad in ["2026-4294967298-01", "2026-2-1", "2026-02-31", "0000-01-01"] {
            assert!(
                parse_iso_date_days(bad).is_err(),
                "expected invalid date error for {bad:?}"
            );
        }
    }
}
