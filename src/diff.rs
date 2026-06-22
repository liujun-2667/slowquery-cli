use crate::types::{
    AnalysisResult, DiffResult, DiffSummary, NormalizedQuery, QueryDiff,
};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub fn load_analysis_result(path: &Path) -> Result<AnalysisResult> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("无法读取分析结果文件: {}", path.display()))?;
    
    let result: AnalysisResult = serde_json::from_str(&content)
        .with_context(|| format!("解析分析结果文件失败: {}", path.display()))?;
    
    Ok(result)
}

pub fn compare_results(base: &AnalysisResult, compare: &AnalysisResult) -> DiffResult {
    let base_map: HashMap<&str, &NormalizedQuery> = base
        .normalized_queries
        .iter()
        .map(|q| (q.fingerprint.as_str(), q))
        .collect();
    
    let compare_map: HashMap<&str, &NormalizedQuery> = compare
        .normalized_queries
        .iter()
        .map(|q| (q.fingerprint.as_str(), q))
        .collect();

    let mut new_queries = Vec::new();
    let mut disappeared_queries = Vec::new();
    let mut improved_queries = Vec::new();
    let mut worsened_queries = Vec::new();
    let mut unchanged_queries = Vec::new();

    for (fp, compare_q) in &compare_map {
        match base_map.get(fp) {
            Some(base_q) => {
                let diff = build_query_diff(base_q, compare_q);
                
                let is_improved = diff.total_time_change_pct < -5.0 || diff.avg_time_change_pct < -5.0;
                let is_worsened = diff.total_time_change_pct > 5.0 || diff.avg_time_change_pct > 5.0;

                if is_worsened {
                    worsened_queries.push(diff);
                } else if is_improved {
                    improved_queries.push(diff);
                } else {
                    unchanged_queries.push(diff);
                }
            }
            None => {
                new_queries.push((*compare_q).clone());
            }
        }
    }

    for (fp, base_q) in &base_map {
        if !compare_map.contains_key(fp) {
            disappeared_queries.push((*base_q).clone());
        }
    }

    worsened_queries.sort_by(|a, b| {
        b.total_time_change_pct
            .partial_cmp(&a.total_time_change_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    improved_queries.sort_by(|a, b| {
        a.total_time_change_pct
            .partial_cmp(&b.total_time_change_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    new_queries.sort_by(|a, b| {
        b.total_time_ms
            .partial_cmp(&a.total_time_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    disappeared_queries.sort_by(|a, b| {
        b.total_time_ms
            .partial_cmp(&a.total_time_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let total_before = base.normalized_queries.len() as u64;
    let total_after = compare.normalized_queries.len() as u64;
    let total_time_before = base
        .normalized_queries
        .iter()
        .map(|q| q.total_time_ms)
        .sum::<f64>();
    let total_time_after = compare
        .normalized_queries
        .iter()
        .map(|q| q.total_time_ms)
        .sum::<f64>();

    DiffResult {
        base_timestamp: base.generated_at,
        compare_timestamp: compare.generated_at,
        new_queries,
        disappeared_queries,
        improved_queries,
        worsened_queries,
        unchanged_queries,
        summary: DiffSummary {
            total_before,
            total_after,
            total_time_before_ms: total_time_before,
            total_time_after_ms: total_time_after,
        },
    }
}

fn build_query_diff(before: &NormalizedQuery, after: &NormalizedQuery) -> QueryDiff {
    let safe_div = |before: f64, after: f64| -> f64 {
        if before.abs() < 0.0001 {
            if after.abs() < 0.0001 { 0.0 } else { 999.99 }
        } else {
            (after - before) / before * 100.0
        }
    };

    let total_change = safe_div(before.total_time_ms, after.total_time_ms);
    let avg_change = safe_div(before.avg_time_ms, after.avg_time_ms);
    let calls_change = safe_div(before.calls as f64, after.calls as f64);

    QueryDiff {
        fingerprint: before.fingerprint.clone(),
        before: before.clone(),
        after: after.clone(),
        total_time_change_pct: total_change,
        avg_time_change_pct: avg_change,
        calls_change_pct: calls_change,
    }
}
