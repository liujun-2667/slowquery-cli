use crate::types::{NormalizedQuery, RawSlowQuery};
use chrono::{DateTime, Utc};
use md5::{Digest, Md5};
use regex::Regex;
use std::collections::{BTreeMap, HashMap};

pub struct Normalizer {
    string_literal_re: Regex,
    number_re: Regex,
    date_re: Regex,
    in_list_re: Regex,
    hash_re: Regex,
    uuid_re: Regex,
}

impl Normalizer {
    pub fn new() -> Self {
        Normalizer {
            string_literal_re: Regex::new(r#"'(?:[^']|'')*'"#).unwrap(),
            number_re: Regex::new(r"\b\d+(\.\d+)?\b").unwrap(),
            date_re: Regex::new(
                r#"\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?"#
            ).unwrap(),
            in_list_re: Regex::new(r"(?i)IN\s*\([^)]+\)").unwrap(),
            hash_re: Regex::new(r"\b0x[0-9a-fA-F]+\b").unwrap(),
            uuid_re: Regex::new(
                r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
            ).unwrap(),
        }
    }

    pub fn normalize_sql(&self, sql: &str) -> String {
        let mut normalized = sql.trim().to_string();

        if normalized.ends_with(';') {
            normalized.pop();
        }

        normalized = self.string_literal_re.replace_all(&normalized, "?").to_string();
        normalized = self.date_re.replace_all(&normalized, "?").to_string();
        normalized = self.hash_re.replace_all(&normalized, "?").to_string();
        normalized = self.uuid_re.replace_all(&normalized, "?").to_string();
        normalized = self.in_list_re.replace_all(&normalized, "IN (...)").to_string();
        normalized = self.number_re.replace_all(&normalized, "?").to_string();

        normalized = normalized.replace("  ", " ");
        
        let mut result = String::with_capacity(normalized.len());
        let mut prev_space = false;
        for c in normalized.chars() {
            if c.is_whitespace() {
                if !prev_space {
                    result.push(' ');
                }
                prev_space = true;
            } else {
                result.push(c);
                prev_space = false;
            }
        }
        
        result.trim().to_string()
    }

    pub fn fingerprint(&self, normalized_sql: &str) -> String {
        let mut hasher = Md5::new();
        hasher.update(normalized_sql.as_bytes());
        let result = hasher.finalize();
        
        let mut hex = String::with_capacity(32);
        for byte in result {
            hex.push_str(&format!("{:02x}", byte));
        }
        hex
    }
}

impl Default for Normalizer {
    fn default() -> Self {
        Self::new()
    }
}

struct QueryAggregator {
    fingerprint: String,
    normalized_sql: String,
    calls: u64,
    total_time_ms: f64,
    max_time_ms: f64,
    times: Vec<f64>,
    rows_sent_total: u64,
    rows_examined_total: u64,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    time_distribution: BTreeMap<u32, u64>,
    sample_sql: String,
    original_sqls: Vec<String>,
}

pub fn aggregate_queries(raw_queries: Vec<RawSlowQuery>) -> Vec<NormalizedQuery> {
    let normalizer = Normalizer::new();
    let mut map: HashMap<String, QueryAggregator> = HashMap::new();
    let now = Utc::now();

    for raw in raw_queries {
        let normalized = normalizer.normalize_sql(&raw.sql);
        let fp = normalizer.fingerprint(&normalized);
        
        let timestamp = raw.timestamp.unwrap_or(now);
        let hour = timestamp.hour();
        let calls = raw.calls.unwrap_or(1);
        let time_per_call = if calls > 1 {
            raw.query_time_ms / calls as f64
        } else {
            raw.query_time_ms
        };

        match map.get_mut(&fp) {
            Some(agg) => {
                agg.calls += calls;
                agg.total_time_ms += raw.query_time_ms;
                if raw.query_time_ms > agg.max_time_ms {
                    agg.max_time_ms = raw.query_time_ms;
                    agg.sample_sql = raw.sql.clone();
                }
                agg.rows_sent_total += raw.rows_sent * calls;
                agg.rows_examined_total += raw.rows_examined * calls;
                if timestamp < agg.first_seen {
                    agg.first_seen = timestamp;
                }
                if timestamp > agg.last_seen {
                    agg.last_seen = timestamp;
                }
                *agg.time_distribution.entry(hour).or_insert(0) += calls;
                for _ in 0..calls {
                    agg.times.push(time_per_call);
                }
                if agg.original_sqls.len() < 5 {
                    agg.original_sqls.push(raw.sql);
                }
            }
            None => {
                let mut times = Vec::with_capacity(calls as usize);
                for _ in 0..calls {
                    times.push(time_per_call);
                }
                let mut time_dist = BTreeMap::new();
                time_dist.insert(hour, calls);
                
                map.insert(fp.clone(), QueryAggregator {
                    fingerprint: fp,
                    normalized_sql: normalized.clone(),
                    calls,
                    total_time_ms: raw.query_time_ms,
                    max_time_ms: raw.query_time_ms,
                    times,
                    rows_sent_total: raw.rows_sent * calls,
                    rows_examined_total: raw.rows_examined * calls,
                    first_seen: timestamp,
                    last_seen: timestamp,
                    time_distribution: time_dist,
                    sample_sql: raw.sql.clone(),
                    original_sqls: vec![raw.sql],
                });
            }
        }
    }

    map.into_iter()
        .map(|(_, agg)| build_normalized_query(agg))
        .collect()
}

fn build_normalized_query(agg: QueryAggregator) -> NormalizedQuery {
    let avg_time = if agg.calls > 0 {
        agg.total_time_ms / agg.calls as f64
    } else {
        0.0
    };
    
    let p95 = calculate_percentile(&agg.times, 95.0).unwrap_or(avg_time);
    let p50 = calculate_percentile(&agg.times, 50.0).unwrap_or(avg_time);

    let is_high_freq = agg.calls > 100 && avg_time > 100.0;

    NormalizedQuery {
        fingerprint: agg.fingerprint,
        normalized_sql: agg.normalized_sql,
        calls: agg.calls,
        total_time_ms: agg.total_time_ms,
        avg_time_ms: avg_time,
        max_time_ms: agg.max_time_ms,
        p95_time_ms: p95,
        p50_time_ms: p50,
        rows_sent_total: agg.rows_sent_total,
        rows_examined_total: agg.rows_examined_total,
        first_seen: agg.first_seen,
        last_seen: agg.last_seen,
        time_distribution: agg.time_distribution,
        sample_sql: agg.sample_sql,
        is_high_freq_low_eff: is_high_freq,
        table_names: Vec::new(),
        analysis: None,
        execution_plan: None,
        index_suggestion_ids: Vec::new(),
    }
}

pub fn sort_queries(queries: &mut [NormalizedQuery], sort_by: crate::types::SortDimension) {
    match sort_by {
        crate::types::SortDimension::TotalTime => {
            queries.sort_by(|a, b| b.total_time_ms.partial_cmp(&a.total_time_ms).unwrap_or(std::cmp::Ordering::Equal));
        }
        crate::types::SortDimension::AvgTime => {
            queries.sort_by(|a, b| b.avg_time_ms.partial_cmp(&a.avg_time_ms).unwrap_or(std::cmp::Ordering::Equal));
        }
        crate::types::SortDimension::Calls => {
            queries.sort_by(|a, b| b.calls.cmp(&a.calls));
        }
    }
}

pub fn extract_table_names(sql: &str) -> Vec<String> {
    let mut tables = Vec::new();
    
    let from_re = Regex::new(r"(?is)\bFROM\s+([a-zA-Z_][a-zA-Z0-9_.]*)(?:\s+[a-zA-Z_][a-zA-Z0-9_]*)?").unwrap();
    let join_re = Regex::new(r"(?is)\bJOIN\s+([a-zA-Z_][a-zA-Z0-9_.]*)").unwrap();
    let update_re = Regex::new(r"(?is)\bUPDATE\s+([a-zA-Z_][a-zA-Z0-9_.]*)").unwrap();
    let into_re = Regex::new(r"(?is)\bINTO\s+([a-zA-Z_][a-zA-Z0-9_.]*)").unwrap();
    let delete_re = Regex::new(r"(?is)\bDELETE\s+FROM\s+([a-zA-Z_][a-zA-Z0-9_.]*)").unwrap();

    for caps in from_re.captures_iter(sql) {
        if let Some(t) = caps.get(1) {
            let name = t.as_str().trim_matches('`').trim_matches('"').to_string();
            if !tables.contains(&name) {
                tables.push(name);
            }
        }
    }
    for caps in join_re.captures_iter(sql) {
        if let Some(t) = caps.get(1) {
            let name = t.as_str().trim_matches('`').trim_matches('"').to_string();
            if !tables.contains(&name) {
                tables.push(name);
            }
        }
    }
    for caps in update_re.captures_iter(sql) {
        if let Some(t) = caps.get(1) {
            let name = t.as_str().trim_matches('`').trim_matches('"').to_string();
            if !tables.contains(&name) {
                tables.push(name);
            }
        }
    }
    for caps in into_re.captures_iter(sql) {
        if let Some(t) = caps.get(1) {
            let name = t.as_str().trim_matches('`').trim_matches('"').to_string();
            if !tables.contains(&name) {
                tables.push(name);
            }
        }
    }
    for caps in delete_re.captures_iter(sql) {
        if let Some(t) = caps.get(1) {
            let name = t.as_str().trim_matches('`').trim_matches('"').to_string();
            if !tables.contains(&name) {
                tables.push(name);
            }
        }
    }

    tables
}

fn calculate_percentile(values: &[f64], pct: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    
    let mut sorted: Vec<f64> = values.iter().copied().collect();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    
    let n = sorted.len();
    let idx = (pct / 100.0) * (n as f64 - 1.0);
    let lower = idx.floor() as usize;
    let upper = idx.ceil() as usize;
    
    if lower == upper {
        Some(sorted[lower])
    } else {
        let weight = idx - lower as f64;
        Some(sorted[lower] * (1.0 - weight) + sorted[upper] * weight)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_string_literals() {
        let n = Normalizer::new();
        let result = n.normalize_sql("SELECT * FROM users WHERE name = 'John'");
        assert!(result.contains("= ?"));
    }

    #[test]
    fn test_normalize_numbers() {
        let n = Normalizer::new();
        let result = n.normalize_sql("SELECT * FROM users WHERE id = 123 AND age > 30");
        assert!(result.contains("= ?"));
        assert!(result.contains("> ?"));
    }

    #[test]
    fn test_normalize_dates() {
        let n = Normalizer::new();
        let result = n.normalize_sql("SELECT * FROM orders WHERE created_at >= '2024-01-01'");
        assert!(result.contains(">= ?"));
    }

    #[test]
    fn test_normalize_in_list() {
        let n = Normalizer::new();
        let result = n.normalize_sql("SELECT * FROM users WHERE id IN (1, 2, 3, 4, 5)");
        assert!(result.contains("IN (...)"));
    }

    #[test]
    fn test_fingerprint_stability() {
        let n = Normalizer::new();
        let fp1 = n.fingerprint("SELECT * FROM users WHERE id = ?");
        let fp2 = n.fingerprint("SELECT * FROM users WHERE id = ?");
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn test_extract_table_names() {
        let sql = "SELECT u.name, o.amount FROM users u JOIN orders o ON u.id = o.user_id WHERE u.id > 10";
        let tables = extract_table_names(sql);
        assert_eq!(tables.len(), 2);
        assert!(tables.contains(&"users".to_string()));
        assert!(tables.contains(&"orders".to_string()));
    }
}
