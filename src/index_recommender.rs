use crate::types::{
    AffectedQuery, IndexColumn, IndexSuggestion, IndexType, NormalizedQuery, RiskAlert,
    RiskLevel, SqlAnalysis, TableSchema,
};
use md5::{Digest, Md5};
use std::collections::{HashMap, HashSet};
use std::iter::FromIterator;

pub struct IndexRecommender {
    table_schemas: HashMap<String, TableSchema>,
}

impl IndexRecommender {
    pub fn new(table_schemas: HashMap<String, TableSchema>) -> Self {
        IndexRecommender { table_schemas }
    }

    pub fn recommend(&mut self, queries: &[NormalizedQuery]) -> (Vec<IndexSuggestion>, Vec<RiskAlert>) {
        let mut raw_suggestions: HashMap<String, IndexSuggestion> = HashMap::new();
        let mut alerts = Vec::new();

        for query in queries {
            if let Some(analysis) = &query.analysis {
                let per_table = self.analyze_query(query, analysis);
                
                for (table_name, sug_candidates) in per_table {
                    for (sug_key, cols, idx_type) in sug_candidates {
                        let full_key = format!("{}:{}", table_name, sug_key);
                        let fingerprint = md5_hash(&full_key);
                        
                        match raw_suggestions.get_mut(&fingerprint) {
                            Some(existing) => {
                                existing.affected_queries.push(AffectedQuery {
                                    fingerprint: query.fingerprint.clone(),
                                    total_time_contribution_ms: query.total_time_ms,
                                    calls: query.calls,
                                });
                                existing.expected_benefit_score += query.total_time_ms;
                            }
                            None => {
                                let create_stmt = generate_create_index(
                                    &table_name,
                                    &cols,
                                    idx_type,
                                );
                                let benefit = generate_benefit_desc(
                                    &table_name,
                                    &cols,
                                    query,
                                );
                                let risks = self.generate_risks(&table_name, &cols);
                                let similar = self.find_existing_similar(&table_name, &cols);
                                
                                alerts.extend(self.generate_alerts(&table_name, &cols));
                                
                                raw_suggestions.insert(
                                    fingerprint.clone(),
                                    IndexSuggestion {
                                        id: fingerprint,
                                        table: table_name.clone(),
                                        columns: cols.clone(),
                                        index_type: idx_type,
                                        create_statement: create_stmt,
                                        benefit_description: benefit,
                                        risk_notes: risks,
                                        affected_queries: vec![AffectedQuery {
                                            fingerprint: query.fingerprint.clone(),
                                            total_time_contribution_ms: query.total_time_ms,
                                            calls: query.calls,
                                        }],
                                        expected_benefit_score: query.total_time_ms,
                                        is_covering: matches!(idx_type, IndexType::Covering),
                                        existing_similar: similar,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        let mut suggestions: Vec<IndexSuggestion> = raw_suggestions.into_values().collect();
        suggestions.sort_by(|a, b| {
            b.expected_benefit_score
                .partial_cmp(&a.expected_benefit_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        (suggestions, alerts)
    }

    fn analyze_query(
        &self,
        query: &NormalizedQuery,
        analysis: &SqlAnalysis,
    ) -> HashMap<String, Vec<(String, Vec<IndexColumn>, IndexType)>> {
        let mut result: HashMap<String, Vec<(String, Vec<IndexColumn>, IndexType)>> = HashMap::new();

        let table_alias_map = build_table_alias_map(analysis);

        for table_ref in &analysis.tables {
            let table_name = match &table_ref.alias {
                Some(_alias) => table_ref.name.clone(),
                None => table_ref.name.clone(),
            };

            let mut suggestions_for_table = Vec::new();

            let equality_cols: Vec<&crate::types::WhereCondition> = analysis
                .where_conditions
                .iter()
                .filter(|w| filter_table_col(w, &table_alias_map, &table_ref, true))
                .collect();

            let range_cols: Vec<&crate::types::WhereCondition> = analysis
                .where_conditions
                .iter()
                .filter(|w| filter_table_col(w, &table_alias_map, &table_ref, false))
                .collect();

            let join_cols: Vec<&crate::types::JoinCondition> = analysis
                .join_conditions
                .iter()
                .filter(|j| {
                    filter_join_table(j, &table_alias_map, table_ref)
                })
                .collect();

            let order_cols: Vec<&crate::types::OrderByItem> = analysis
                .order_by
                .iter()
                .filter(|o| {
                    let col_table = table_alias_map.get(&o.column);
                    matches!(col_table, Some(t) if t == &table_ref.name || Some(t.as_str()) == table_ref.alias.as_deref())
                        || col_table.is_none() && analysis.tables.len() == 1
                })
                .collect();

            let mut base_cols = Vec::new();
            let mut seen_cols = HashSet::new();

            for cond in &join_cols {
                let col_name = get_join_col_for_table(cond, &table_alias_map, table_ref);
                if let Some(col) = col_name {
                    if seen_cols.insert(col.clone()) {
                        base_cols.push(IndexColumn {
                            name: col,
                            is_equality: true,
                            cardinality: self.get_cardinality(&table_name, &col),
                        });
                    }
                }
            }

            for cond in &equality_cols {
                if seen_cols.insert(cond.column.clone()) {
                    base_cols.push(IndexColumn {
                        name: cond.column.clone(),
                        is_equality: true,
                        cardinality: self.get_cardinality(&table_name, &cond.column),
                    });
                }
            }

            for cond in &range_cols {
                if seen_cols.insert(cond.column.clone()) {
                    base_cols.push(IndexColumn {
                        name: cond.column.clone(),
                        is_equality: false,
                        cardinality: self.get_cardinality(&table_name, &cond.column),
                    });
                }
            }

            if !base_cols.is_empty() {
                self.sort_cols_by_cardinality(&mut base_cols);
                let key = build_index_key(&base_cols);
                suggestions_for_table.push((key, base_cols.clone(), IndexType::BTree));

                if analysis.select_columns.len() > 0 
                    && !analysis.select_columns.contains(&"*".to_string())
                    && base_cols.len() + analysis.select_columns.len() <= 5
                {
                    let mut covering_cols = base_cols.clone();
                    for col in &analysis.select_columns {
                        if !seen_cols.contains(col) {
                            covering_cols.push(IndexColumn {
                                name: col.clone(),
                                is_equality: false,
                                cardinality: None,
                            });
                            seen_cols.insert(col.clone());
                        }
                    }
                    if covering_cols.len() != base_cols.len() && covering_cols.len() <= 5 {
                        let cov_key = format!("covering_{}", build_index_key(&covering_cols));
                        suggestions_for_table.push((cov_key, covering_cols, IndexType::Covering));
                    }
                }
            }

            if !order_cols.is_empty() {
                let mut order_idx_cols = base_cols.clone();
                let mut order_seen: HashSet<String> = order_idx_cols
                    .iter()
                    .map(|c| c.name.clone())
                    .collect();

                for order_item in &order_cols {
                    if !order_seen.contains(&order_item.column) {
                        order_idx_cols.push(IndexColumn {
                            name: order_item.column.clone(),
                            is_equality: false,
                            cardinality: self.get_cardinality(&table_name, &order_item.column),
                        });
                        order_seen.insert(order_item.column.clone());
                    }
                }

                if order_idx_cols.len() > base_cols.len() {
                    let ord_key = format!("order_{}", build_index_key(&order_idx_cols));
                    suggestions_for_table.push((ord_key, order_idx_cols, IndexType::BTree));
                }
            }

            if !suggestions_for_table.is_empty() {
                result
                    .entry(table_name)
                    .or_default()
                    .extend(suggestions_for_table);
            }
        }

        result
    }

    fn get_cardinality(&self, table: &str, column: &str) -> Option<f64> {
        self.table_schemas.get(table).and_then(|schema| {
            schema
                .columns
                .iter()
                .find(|c| c.name.to_lowercase() == column.to_lowercase())
                .and_then(|col| {
                    col.cardinality.map(|card| {
                        if schema.estimated_row_count > 0 {
                            card as f64 / schema.estimated_row_count as f64
                        } else {
                            0.5
                        }
                    })
                })
        })
    }

    fn sort_cols_by_cardinality(&self, cols: &mut [IndexColumn]) {
        cols.sort_by(|a, b| {
            if a.is_equality != b.is_equality {
                b.is_equality.cmp(&a.is_equality)
            } else {
                match (a.cardinality, b.cardinality) {
                    (Some(ca), Some(cb)) => cb.partial_cmp(&ca).unwrap_or(std::cmp::Ordering::Equal),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                }
            }
        });
    }

    fn generate_risks(&self, table: &str, _cols: &[IndexColumn]) -> Vec<String> {
        let mut risks = Vec::new();

        if let Some(schema) = self.table_schemas.get(table) {
            match schema.write_frequency {
                Some(crate::types::WriteFrequency::High) | Some(crate::types::WriteFrequency::VeryHigh) => {
                    risks.push(format!(
                        "表 {} 写入频繁，新增索引可能影响写入性能",
                        table
                    ));
                }
                _ => {}
            }

            if schema.estimated_row_count < 1000 {
                risks.push(format!(
                    "表 {} 数据量较小（约 {} 行），全表扫描可能已足够高效",
                    table, schema.estimated_row_count
                ));
            }

            let existing_count = schema.indexes.len();
            if existing_count >= 5 {
                risks.push(format!(
                    "表 {} 已有 {} 个索引，过多索引可能降低写入性能",
                    table, existing_count
                ));
            }
        }

        risks
    }

    fn generate_alerts(&self, table: &str, cols: &[IndexColumn]) -> Vec<RiskAlert> {
        let mut alerts = Vec::new();

        if let Some(schema) = self.table_schemas.get(table) {
            if matches!(
                schema.write_frequency,
                Some(crate::types::WriteFrequency::VeryHigh)
            ) && cols.len() >= 3
            {
                alerts.push(RiskAlert {
                    level: RiskLevel::High,
                    table: Some(table.to_string()),
                    message: format!("高写入表 {} 建议新增 {} 列联合索引，可能显著降低写入性能", table, cols.len()),
                    suggestion: Some("建议评估是否可拆分查询或优化应用层".to_string()),
                });
            }

            let col_names: HashSet<String> = HashSet::from_iter(
                cols.iter().map(|c| c.name.to_lowercase()),
            );
            for existing in &schema.indexes {
                let existing_cols: HashSet<String> = HashSet::from_iter(
                    existing.columns.iter().map(|c| c.to_lowercase()),
                );
                if existing_cols.intersection(&col_names).count() >= 2 {
                    alerts.push(RiskAlert {
                        level: RiskLevel::Medium,
                        table: Some(table.to_string()),
                        message: format!(
                            "表 {} 已有索引 {} 与推荐索引存在 {} 列重叠",
                            table,
                            existing.name,
                            existing_cols.intersection(&col_names).count()
                        ),
                        suggestion: Some("考虑扩展已有索引而非创建新索引".to_string()),
                    });
                }
            }
        }

        alerts
    }

    fn find_existing_similar(&self, table: &str, cols: &[IndexColumn]) -> Vec<String> {
        let mut similar = Vec::new();
        if let Some(schema) = self.table_schemas.get(table) {
            let col_names: Vec<String> = cols.iter().map(|c| c.name.to_lowercase()).collect();
            
            for existing in &schema.indexes {
                let existing_lower: Vec<String> = existing
                    .columns
                    .iter()
                    .map(|c| c.to_lowercase())
                    .collect();
                
                if is_prefix(&existing_lower, &col_names) {
                    similar.push(format!("{}（已覆盖推荐索引）", existing.name));
                } else if is_prefix(&col_names, &existing_lower) {
                    similar.push(format!("{}（可扩展为推荐索引）", existing.name));
                } else if existing_lower
                    .iter()
                    .zip(col_names.iter())
                    .filter(|(a, b)| a == b)
                    .count()
                    >= 1
                {
                    similar.push(format!("{}（前缀部分重叠）", existing.name));
                }
            }
        }
        similar
    }
}

fn filter_table_col(
    w: &crate::types::WhereCondition,
    alias_map: &HashMap<String, String>,
    table_ref: &crate::types::TableRef,
    is_eq: bool,
) -> bool {
    if is_eq && !w.is_equality && !w.is_null_check {
        return false;
    }
    if !is_eq && !w.is_range {
        return false;
    }

    match &w.table {
        Some(t) => {
            let resolved = alias_map.get(t).cloned().unwrap_or_else(|| t.clone());
            resolved == table_ref.name || Some(t.as_str()) == table_ref.alias.as_deref()
        }
        None => true,
    }
}

fn filter_join_table(
    j: &crate::types::JoinCondition,
    alias_map: &HashMap<String, String>,
    table_ref: &crate::types::TableRef,
) -> bool {
    let left_match = match &j.left_table {
        Some(t) => {
            let resolved = alias_map.get(t).cloned().unwrap_or_else(|| t.clone());
            resolved == table_ref.name || Some(t.as_str()) == table_ref.alias.as_deref()
        }
        None => false,
    };
    let right_match = match &j.right_table {
        Some(t) => {
            let resolved = alias_map.get(t).cloned().unwrap_or_else(|| t.clone());
            resolved == table_ref.name || Some(t.as_str()) == table_ref.alias.as_deref()
        }
        None => false,
    };
    left_match || right_match
}

fn get_join_col_for_table(
    j: &crate::types::JoinCondition,
    alias_map: &HashMap<String, String>,
    table_ref: &crate::types::TableRef,
) -> Option<String> {
    let left_is = match &j.left_table {
        Some(t) => {
            let resolved = alias_map.get(t).cloned().unwrap_or_else(|| t.clone());
            resolved == table_ref.name || Some(t.as_str()) == table_ref.alias.as_deref()
        }
        None => false,
    };
    if left_is {
        return Some(j.left_column.clone());
    }
    let right_is = match &j.right_table {
        Some(t) => {
            let resolved = alias_map.get(t).cloned().unwrap_or_else(|| t.clone());
            resolved == table_ref.name || Some(t.as_str()) == table_ref.alias.as_deref()
        }
        None => false,
    };
    if right_is {
        return Some(j.right_column.clone());
    }
    None
}

fn build_table_alias_map(analysis: &SqlAnalysis) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for t in &analysis.tables {
        if let Some(alias) = &t.alias {
            map.insert(alias.clone(), t.name.clone());
        }
    }
    map
}

fn build_index_key(cols: &[IndexColumn]) -> String {
    cols.iter()
        .map(|c| format!("{}:{}", c.name, if c.is_equality { "eq" } else { "rg" }))
        .collect::<Vec<_>>()
        .join("|")
}

fn generate_create_index(
    table: &str,
    cols: &[IndexColumn],
    idx_type: IndexType,
) -> String {
    let col_names: Vec<String> = cols.iter().map(|c| format!("`{}`", c.name)).collect();
    let type_suffix = match idx_type {
        IndexType::Covering => "_covering",
        IndexType::BTree => "_idx",
    };
    let short_name: String = cols
        .iter()
        .take(3)
        .map(|c| c.name.chars().take(4).collect::<String>())
        .collect();

    format!(
        "CREATE INDEX idx_{}{}{} ON `{}` ({});",
        table.chars().take(10).collect::<String>(),
        short_name,
        type_suffix,
        table,
        col_names.join(", ")
    )
}

fn generate_benefit_desc(
    table: &str,
    cols: &[IndexColumn],
    query: &NormalizedQuery,
) -> String {
    let eq_count = cols.iter().filter(|c| c.is_equality).count();
    let rg_count = cols.iter().filter(|c| !c.is_equality).count();

    let mut parts = Vec::new();
    
    if eq_count > 0 {
        parts.push(format!("{} 个等值条件列支持快速定位", eq_count));
    }
    if rg_count > 0 {
        parts.push(format!("{} 个范围条件列支持有序扫描", rg_count));
    }
    
    let scan_reduction = if query.rows_examined_total > 0 {
        let ratio = query.rows_sent_total as f64 / query.rows_examined_total as f64;
        if ratio < 0.1 {
            format!(
                "预计将扫描行数从约 {:.0} 降低到 {:.0}（减少 {:.1}%）",
                query.rows_examined_total as f64 / query.calls as f64,
                query.rows_sent_total as f64 / query.calls as f64,
                (1.0 - ratio) * 100.0
            )
        } else {
            "可避免全表扫描".to_string()
        }
    } else {
        "可避免全表扫描".to_string()
    };
    
    format!(
        "表 {}：{}。{}",
        table,
        parts.join("，"),
        scan_reduction
    )
}

fn is_prefix(prefix: &[String], whole: &[String]) -> bool {
    if prefix.len() > whole.len() {
        return false;
    }
    prefix.iter().zip(whole.iter()).all(|(a, b)| a == b)
}

fn md5_hash(s: &str) -> String {
    let mut hasher = Md5::new();
    hasher.update(s.as_bytes());
    let result = hasher.finalize();
    
    let mut hex = String::with_capacity(32);
    for byte in result {
        hex.push_str(&format!("{:02x}", byte));
    }
    hex
}

pub struct IndexMerger;

impl IndexMerger {
    pub fn merge(suggestions: Vec<IndexSuggestion>) -> Vec<IndexSuggestion> {
        let mut by_table: HashMap<String, Vec<IndexSuggestion>> = HashMap::new();
        
        for sug in suggestions {
            by_table
                .entry(sug.table.clone())
                .or_default()
                .push(sug);
        }

        let mut result = Vec::new();
        
        for (_table, mut sugs) in by_table {
            sugs.sort_by(|a, b| {
                b.columns
                    .len()
                    .cmp(&a.columns.len())
                    .then_with(|| {
                        b.expected_benefit_score
                            .partial_cmp(&a.expected_benefit_score)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
            });

            let mut merged = Vec::new();
            let mut removed = HashSet::new();

            for i in 0..sugs.len() {
                if removed.contains(&i) {
                    continue;
                }

                let cols_a: Vec<String> = sugs[i]
                    .columns
                    .iter()
                    .map(|c| c.name.to_lowercase())
                    .collect();

                for j in (i + 1)..sugs.len() {
                    if removed.contains(&j) {
                        continue;
                    }

                    let cols_b: Vec<String> = sugs[j]
                        .columns
                        .iter()
                        .map(|c| c.name.to_lowercase())
                        .collect();

                    if is_prefix(&cols_b, &cols_a) {
                        removed.insert(j);
                        merge_affected(&mut sugs[i], &sugs[j]);
                    } else if is_prefix(&cols_a, &cols_b) {
                        removed.insert(i);
                        merge_affected(&mut sugs[j], &sugs[i]);
                        break;
                    } else if cols_a.len() >= 2 && cols_b.len() >= 2 {
                        let prefix_len = cols_a
                            .iter()
                            .zip(cols_b.iter())
                            .take_while(|(a, b)| a == b)
                            .count();
                        if prefix_len >= cols_a.len().min(cols_b.len()) - 1
                            && prefix_len >= 1
                        {
                            if cols_a.len() > cols_b.len() {
                                removed.insert(j);
                                merge_affected(&mut sugs[i], &sugs[j]);
                            } else {
                                removed.insert(i);
                                merge_affected(&mut sugs[j], &sugs[i]);
                                break;
                            }
                        }
                    }
                }
            }

            for (idx, sug) in sugs.into_iter().enumerate() {
                if !removed.contains(&idx) {
                    merged.push(sug);
                }
            }

            result.extend(merged);
        }

        result.sort_by(|a, b| {
            b.expected_benefit_score
                .partial_cmp(&a.expected_benefit_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        result
    }
}

fn merge_affected(target: &mut IndexSuggestion, source: &IndexSuggestion) {
    target.expected_benefit_score += source.expected_benefit_score;
    
    for af in &source.affected_queries {
        if let Some(existing) = target
            .affected_queries
            .iter_mut()
            .find(|a| a.fingerprint == af.fingerprint)
        {
            existing.total_time_contribution_ms += af.total_time_contribution_ms;
            existing.calls += af.calls;
        } else {
            target.affected_queries.push(af.clone());
        }
    }

    for note in &source.risk_notes {
        if !target.risk_notes.contains(note) {
            target.risk_notes.push(note.clone());
        }
    }
    
    for sim in &source.existing_similar {
        if !target.existing_similar.contains(sim) {
            target.existing_similar.push(sim.clone());
        }
    }
    
    if source.is_covering {
        target.is_covering = true;
    }
}

pub fn parse_ddl_file(content: &str) -> HashMap<String, TableSchema> {
    let mut result = HashMap::new();
    
    let create_re = regex::Regex::new(r"(?is)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:`?(\w+)`?\.)?`?(\w+)`?\s*\((.+?)\)(?:\s*ENGINE|;|$)").unwrap();
    
    for caps in create_re.captures_iter(content) {
        let _schema = caps.get(1).map(|m| m.as_str().to_string());
        let table_name = caps[2].to_string();
        let body = &caps[3];
        
        let mut columns = Vec::new();
        let mut indexes = Vec::new();
        
        let col_re = regex::Regex::new(r#"`?(\w+)`?\s+([\w()]+(\s+UNSIGNED)?)(\s+NOT\s+NULL)?(\s+NULL)?"#).unwrap();
        let pk_re = regex::Regex::new(r"(?is)PRIMARY\s+KEY\s*\(([^)]+)\)").unwrap();
        let idx_re = regex::Regex::new(r"(?is)(?:UNIQUE\s+)?(?:INDEX|KEY)\s+(?:`?(\w+)`?\s+)?\(([^)]+)\)").unwrap();
        
        let lines: Vec<&str> = body.split(',').collect();
        let mut pk_cols: Vec<String> = Vec::new();
        let mut column_names = Vec::new();
        
        for line in &lines {
            let line = line.trim();
            
            if let Some(pk_caps) = pk_re.captures(line) {
                for c in pk_caps[1].split(',') {
                    let col = c.trim().trim_matches('`').trim_matches('"');
                    if !col.is_empty() {
                        pk_cols.push(col.to_string());
                    }
                }
                if !pk_cols.is_empty() {
                    indexes.push(crate::types::IndexInfo {
                        name: "PRIMARY".to_string(),
                        columns: pk_cols.clone(),
                        is_unique: true,
                        is_primary: true,
                    });
                }
                continue;
            }
            
            if let Some(idx_caps) = idx_re.captures(line) {
                let idx_name = idx_caps
                    .get(1)
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_else(|| {
                        let cols: Vec<&str> = idx_caps[2].split(',').collect();
                        format!(
                            "idx_{}",
                            cols.iter()
                                .map(|c| c.trim().trim_matches('`').chars().take(3).collect::<String>())
                                .collect::<String>()
                        );
                    });
                let mut idx_cols = Vec::new();
                for c in idx_caps[2].split(',') {
                    let col = c.trim().trim_matches('`').trim_matches('"');
                    if !col.is_empty() {
                        idx_cols.push(col.to_string());
                    }
                }
                let is_unique = line.to_uppercase().contains("UNIQUE");
                indexes.push(crate::types::IndexInfo {
                    name: idx_name,
                    columns: idx_cols,
                    is_unique,
                    is_primary: false,
                });
                continue;
            }
            
            if let Some(col_caps) = col_re.captures(line) {
                let col_name = col_caps[1].to_string();
                let col_type = col_caps[2].to_string();
                let not_null = col_caps.get(4).is_some();
                column_names.push(col_name.clone());
                columns.push(crate::types::ColumnInfo {
                    name: col_name,
                    data_type: col_type,
                    is_nullable: !not_null,
                    cardinality: None,
                });
            }
        }
        
        let schema = TableSchema {
            name: table_name,
            columns,
            indexes,
            estimated_row_count: 0,
            write_frequency: None,
        };
        
        result.insert(schema.name.clone(), schema);
    }
    
    result
}
