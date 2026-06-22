use crate::types::{ExecutionPlanAnalysis, IndexScanInfo};

pub fn analyze_explain_result(explain_output: &str, db_type: crate::types::LogFormat) -> ExecutionPlanAnalysis {
    match db_type {
        crate::types::LogFormat::MysqlSlowQuery => parse_mysql_explain(explain_output),
        crate::types::LogFormat::PgStatStatements => parse_postgres_explain(explain_output),
    }
}

fn parse_mysql_explain(output: &str) -> ExecutionPlanAnalysis {
    let mut full_scans = Vec::new();
    let mut index_scans = Vec::new();
    let mut used_indexes = Vec::new();
    let mut has_tmp = false;
    let mut has_filesort = false;
    let mut total_rows = 0u64;
    let mut notes = Vec::new();

    for line in output.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('+') || line.starts_with("| id") {
            continue;
        }

        let parts: Vec<&str> = line.split('|').map(|s| s.trim()).collect();
        if parts.len() < 10 {
            continue;
        }

        let table = parts.get(2).copied().unwrap_or("");
        let type_ = parts.get(4).copied().unwrap_or("");
        let possible_keys = parts.get(5).copied().unwrap_or("");
        let key = parts.get(6).copied().unwrap_or("");
        let rows: u64 = parts
            .get(9)
            .copied()
            .unwrap_or("0")
            .parse()
            .unwrap_or(0);
        let extra = parts.get(11).copied().unwrap_or("");

        if type_ == "ALL" {
            full_scans.push(table.to_string());
        }

        if !key.is_empty() && key != "NULL" {
            let scan_type = if type_ == "ref" || type_ == "eq_ref" || type_ == "const" {
                "高效索引查找"
            } else if type_ == "range" {
                "索引范围扫描"
            } else if type_ == "index" {
                "索引全扫描"
            } else {
                "索引扫描"
            };

            index_scans.push(IndexScanInfo {
                table: table.to_string(),
                index_name: Some(key.to_string()),
                scan_type: scan_type.to_string(),
                rows,
            });

            used_indexes.push(key.to_string());
        } else if possible_keys != "NULL" && !possible_keys.is_empty() {
            notes.push(format!(
                "表 {} 存在可用索引 {} 但优化器未选用，建议检查统计信息",
                table, possible_keys
            ));
        }

        total_rows += rows;

        if extra.contains("Using temporary") {
            has_tmp = true;
            notes.push(format!("表 {} 查询使用了临时表，建议优化 ORDER BY/GROUP BY", table));
        }
        if extra.contains("Using filesort") {
            has_filesort = true;
            notes.push(format!(
                "表 {} 执行了文件排序，建议通过索引优化 ORDER BY",
                table
            ));
        }
    }

    ExecutionPlanAnalysis {
        full_table_scans: full_scans,
        index_scans,
        used_indexes,
        has_temporary_table: has_tmp,
        has_filesort,
        estimated_rows: total_rows,
        notes,
    }
}

fn parse_postgres_explain(output: &str) -> ExecutionPlanAnalysis {
    let mut full_scans = Vec::new();
    let mut index_scans = Vec::new();
    let mut used_indexes = Vec::new();
    let mut has_tmp = false;
    let mut has_filesort = false;
    let mut total_rows = 0u64;
    let mut notes = Vec::new();

    let seq_scan_re = regex::Regex::new(r"(?i)Seq\s+Scan\s+on\s+(\w+)").unwrap();
    let idx_scan_re =
        regex::Regex::new(r"(?i)(Index\s+\w+\s+Scan)\s+(?:using\s+(\w+)\s+)?on\s+(\w+)").unwrap();
    let bitmap_scan_re =
        regex::Regex::new(r"(?i)Bitmap\s+\w+\s+Scan\s+on\s+(\w+)").unwrap();
    let rows_re = regex::Regex::new(r"rows=(\d+)").unwrap();
    let sort_re = regex::Regex::new(r"(?i)Sort\s+(Method|Key)").unwrap();
    let tmp_re = regex::Regex::new(r"(?i)Sort\s+Method:.*External|Hash\s+Aggregate|Group\s+Aggregate").unwrap();

    for line in output.lines() {
        if let Some(caps) = seq_scan_re.captures(line) {
            full_scans.push(caps[1].to_string());
        }

        if let Some(caps) = idx_scan_re.captures(line) {
            let scan_type = &caps[1];
            let idx_name = caps.get(2).map(|m| m.as_str().to_string());
            let table = &caps[3];

            if let Some(idx) = &idx_name {
                used_indexes.push(idx.clone());
            }

            index_scans.push(IndexScanInfo {
                table: table.to_string(),
                index_name: idx_name,
                scan_type: scan_type.to_string(),
                rows: 0,
            });
        }

        if let Some(caps) = bitmap_scan_re.captures(line) {
            full_scans.push(format!("{}(bitmap scan)", &caps[1]));
        }

        if let Some(caps) = rows_re.captures(line) {
            if let Ok(r) = caps[1].parse::<u64>() {
                if r > total_rows {
                    total_rows = r;
                }
            }
        }

        if sort_re.is_match(line) {
            has_filesort = true;
        }

        if tmp_re.is_match(line) {
            has_tmp = true;
        }
    }

    if full_scans.len() > 0 {
        notes.push(format!(
            "检测到 {} 个表进行了顺序扫描，建议添加索引优化",
            full_scans.len()
        ));
    }

    ExecutionPlanAnalysis {
        full_table_scans: full_scans,
        index_scans,
        used_indexes,
        has_temporary_table: has_tmp,
        has_filesort,
        estimated_rows: total_rows,
        notes,
    }
}

pub fn static_analysis_inference(analysis: &crate::types::SqlAnalysis) -> ExecutionPlanAnalysis {
    let mut full_scans = Vec::new();
    let mut index_scans = Vec::new();
    let mut used_indexes = Vec::new();
    let mut notes = Vec::new();

    for table in &analysis.tables {
        let where_for_table: Vec<&crate::types::WhereCondition> = analysis
            .where_conditions
            .iter()
            .filter(|w| match &w.table {
                Some(t) => t == &table.name || table.alias.as_deref() == Some(t),
                None => analysis.tables.len() == 1,
            })
            .collect();

        let has_where = !where_for_table.is_empty();
        let has_eq = where_for_table.iter().any(|w| w.is_equality || w.is_null_check);
        let has_range = where_for_table.iter().any(|w| w.is_range);
        let has_join = analysis
            .join_conditions
            .iter()
            .any(|j| match (&j.left_table, &j.right_table) {
                (Some(l), _) => l == &table.name || table.alias.as_deref() == Some(l),
                (_, Some(r)) => r == &table.name || table.alias.as_deref() == Some(r),
                _ => false,
            });

        if !has_where && !has_join {
            full_scans.push(table.name.clone());
            notes.push(format!(
                "静态分析：表 {} 无 WHERE/JOIN 条件，预计全表扫描，建议结合实际 EXPLAIN 验证",
                table.name
            ));
        } else if has_eq || has_join {
            let scan_type = if has_eq {
                "索引等值查找（静态推断）"
            } else {
                "索引范围扫描（静态推断）"
            };
            index_scans.push(IndexScanInfo {
                table: table.name.clone(),
                index_name: None,
                scan_type: scan_type.to_string(),
                rows: 0,
            });
            used_indexes.push("(待确认)".to_string());
            notes.push(format!(
                "静态分析：表 {} WHERE/JOIN 条件可能触发索引查找，建议结合实际 EXPLAIN 验证",
                table.name
            ));
        } else if has_range {
            index_scans.push(IndexScanInfo {
                table: table.name.clone(),
                index_name: None,
                scan_type: "索引范围扫描（静态推断）".to_string(),
                rows: 0,
            });
            used_indexes.push("(待确认)".to_string());
        } else {
            full_scans.push(table.name.clone());
        }

        if !analysis.order_by.is_empty() && !has_eq && !analysis.group_by.is_empty() {
            notes.push(format!(
                "静态分析：表 {} 存在 ORDER BY/GROUP BY 可能触发文件排序或临时表，建议结合实际 EXPLAIN 验证",
                table.name
            ));
        }
    }

    if analysis.has_subquery {
        notes.push(
            "静态分析：SQL 包含子查询，实际执行计划可能更复杂，建议结合实际 EXPLAIN 验证"
                .to_string(),
        );
    }
    if analysis.has_union {
        notes.push(
            "静态分析：SQL 包含 UNION，可能产生临时表或额外排序，建议结合实际 EXPLAIN 验证"
                .to_string(),
        );
    }

    ExecutionPlanAnalysis {
        full_table_scans: full_scans,
        index_scans,
        used_indexes,
        has_temporary_table: analysis.group_by.len() > 1 || analysis.has_union,
        has_filesort: !analysis.order_by.is_empty() && analysis.order_by.len() > 1,
        estimated_rows: 0,
        notes,
    }
}
