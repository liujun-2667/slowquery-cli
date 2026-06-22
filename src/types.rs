use serde::{Deserialize, Serialize};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap, HashMap as Map};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LogFormat {
    MysqlSlowQuery,
    PgStatStatements,
}

impl std::fmt::Display for LogFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogFormat::MysqlSlowQuery => write!(f, "MySQL Slow Query Log"),
            LogFormat::PgStatStatements => write!(f, "PostgreSQL pg_stat_statements CSV"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawSlowQuery {
    pub timestamp: Option<DateTime<Utc>>,
    pub user: Option<String>,
    pub host: Option<String>,
    pub query_time_ms: f64,
    pub lock_time_ms: f64,
    pub rows_sent: u64,
    pub rows_examined: u64,
    pub sql: String,
    pub query_id: Option<String>,
    pub calls: Option<u64>,
    pub format: LogFormat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedQuery {
    pub fingerprint: String,
    pub normalized_sql: String,
    pub calls: u64,
    pub total_time_ms: f64,
    pub avg_time_ms: f64,
    pub max_time_ms: f64,
    pub p95_time_ms: f64,
    pub p50_time_ms: f64,
    pub rows_sent_total: u64,
    pub rows_examined_total: u64,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub time_distribution: BTreeMap<u32, u64>,
    pub sample_sql: String,
    pub is_high_freq_low_eff: bool,
    pub table_names: Vec<String>,
    pub analysis: Option<SqlAnalysis>,
    pub execution_plan: Option<ExecutionPlanAnalysis>,
    pub index_suggestion_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlAnalysis {
    pub tables: Vec<TableRef>,
    pub where_conditions: Vec<WhereCondition>,
    pub join_conditions: Vec<JoinCondition>,
    pub order_by: Vec<OrderByItem>,
    pub group_by: Vec<String>,
    pub select_columns: Vec<String>,
    pub has_subquery: bool,
    pub has_union: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableRef {
    pub schema: Option<String>,
    pub name: String,
    pub alias: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhereCondition {
    pub table: Option<String>,
    pub column: String,
    pub operator: String,
    pub is_equality: bool,
    pub is_range: bool,
    pub is_null_check: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JoinCondition {
    pub left_table: Option<String>,
    pub left_column: String,
    pub right_table: Option<String>,
    pub right_column: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrderByItem {
    pub column: String,
    pub ascending: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionPlanAnalysis {
    pub full_table_scans: Vec<String>,
    pub index_scans: Vec<IndexScanInfo>,
    pub used_indexes: Vec<String>,
    pub has_temporary_table: bool,
    pub has_filesort: bool,
    pub estimated_rows: u64,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexScanInfo {
    pub table: String,
    pub index_name: Option<String>,
    pub scan_type: String,
    pub rows: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexSuggestion {
    pub id: String,
    pub table: String,
    pub columns: Vec<IndexColumn>,
    pub index_type: IndexType,
    pub create_statement: String,
    pub benefit_description: String,
    pub risk_notes: Vec<String>,
    pub affected_queries: Vec<AffectedQuery>,
    pub expected_benefit_score: f64,
    pub is_covering: bool,
    pub existing_similar: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexColumn {
    pub name: String,
    pub is_equality: bool,
    pub cardinality: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IndexType {
    BTree,
    Covering,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AffectedQuery {
    pub fingerprint: String,
    pub total_time_contribution_ms: f64,
    pub calls: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableSchema {
    pub name: String,
    pub columns: Vec<ColumnInfo>,
    pub indexes: Vec<IndexInfo>,
    pub estimated_row_count: u64,
    pub write_frequency: Option<WriteFrequency>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnInfo {
    pub name: String,
    pub data_type: String,
    pub is_nullable: bool,
    pub cardinality: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexInfo {
    pub name: String,
    pub columns: Vec<String>,
    pub is_unique: bool,
    pub is_primary: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WriteFrequency {
    Low,
    Medium,
    High,
    VeryHigh,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub format: LogFormat,
    pub total_queries_parsed: u64,
    pub normalized_queries: Vec<NormalizedQuery>,
    pub index_suggestions: Vec<IndexSuggestion>,
    pub table_schemas: Map<String, TableSchema>,
    pub risk_alerts: Vec<RiskAlert>,
    pub generated_at: DateTime<Utc>,
    pub analysis_params: AnalysisParams,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskAlert {
    pub level: RiskLevel,
    pub table: Option<String>,
    pub message: String,
    pub suggestion: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisParams {
    pub top_n: usize,
    pub sort_by: SortDimension,
    pub min_time_ms: f64,
    pub time_range: Option<(DateTime<Utc>, DateTime<Utc>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SortDimension {
    TotalTime,
    AvgTime,
    Calls,
}

impl std::fmt::Display for SortDimension {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SortDimension::TotalTime => write!(f, "总耗时"),
            SortDimension::AvgTime => write!(f, "平均耗时"),
            SortDimension::Calls => write!(f, "执行次数"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffResult {
    pub base_timestamp: DateTime<Utc>,
    pub compare_timestamp: DateTime<Utc>,
    pub new_queries: Vec<NormalizedQuery>,
    pub disappeared_queries: Vec<NormalizedQuery>,
    pub improved_queries: Vec<QueryDiff>,
    pub worsened_queries: Vec<QueryDiff>,
    pub unchanged_queries: Vec<QueryDiff>,
    pub summary: DiffSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryDiff {
    pub fingerprint: String,
    pub before: NormalizedQuery,
    pub after: NormalizedQuery,
    pub total_time_change_pct: f64,
    pub avg_time_change_pct: f64,
    pub calls_change_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffSummary {
    pub total_before: u64,
    pub total_after: u64,
    pub total_time_before_ms: f64,
    pub total_time_after_ms: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OutputFormat {
    Terminal,
    Json,
    Markdown,
    Html,
}

impl OutputFormat {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "terminal" | "text" => Some(OutputFormat::Terminal),
            "json" => Some(OutputFormat::Json),
            "markdown" | "md" => Some(OutputFormat::Markdown),
            "html" => Some(OutputFormat::Html),
            _ => None,
        }
    }
}
