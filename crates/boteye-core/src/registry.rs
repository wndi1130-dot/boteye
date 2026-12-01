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

/// Converts YYYY-MM-DD to days since Unix epoch (Howard Hinnant civil-to-days algorithm).
pub fn parse_iso_date_days(s: &str) -> Result<i64, RegistryError> {
    let mut parts = s.trim().split('-');
    let y: i64 = parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| RegistryError::InvalidDate(s.to_string()))?;
    let m: i64 = parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| RegistryError::InvalidDate(s.to_string()))?;
    let d: i64 = parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| RegistryError::InvalidDate(s.to_string()))?;
    if parts.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err(RegistryError::InvalidDate(s.to_string()));
    }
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
    }
}
