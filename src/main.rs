use anyhow::{Context, Result, bail};
use chrono::{DateTime, TimeZone, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use slowquery_cli::{
    AnalysisParams, AnalysisResult, LogFormat, OutputFormat, RawSlowQuery, SortDimension,
};
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(
    name = "slowquery-cli",
    version,
    about = "数据库慢查询分析与索引推荐工具",
    long_about = "解析MySQL/PostgreSQL慢查询日志，自动识别性能瓶颈SQL并给出索引优化建议"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[arg(long, global = true, help = "禁用彩色输出")]
    no_color: bool,
}

#[derive(Subcommand, Debug)]
enum Commands {
    #[command(about = "分析慢查询日志并生成结果")]
    Analyze(AnalyzeArgs),

    #[command(about = "从已有的分析结果JSON生成报告")]
    Report(ReportArgs),

    #[command(about = "对比两次分析结果的差异")]
    Diff(DiffArgs),
}

#[derive(Args, Debug)]
struct AnalyzeArgs {
    #[arg(help = "慢查询日志文件路径")]
    log_file: PathBuf,

    #[arg(long, value_enum, help = "强制指定日志类型（默认自动检测）")]
    log_type: Option<LogTypeArg>,

    #[arg(long, default_value_t = 20, help = "TOP-N结果数量")]
    top_n: usize,

    #[arg(long, default_value = "total-time", help = "排序维度: total-time/avg-time/calls")]
    sort_by: String,

    #[arg(long, default_value_t = 0.0, help = "最小耗时过滤（毫秒）")]
    min_time: f64,

    #[arg(long, help = "表结构DDL文件路径")]
    ddl: Option<PathBuf>,

    #[arg(long, help = "数据库连接串（用于获取执行计划和表结构）")]
    dsn: Option<String>,

    #[arg(long, help = "起始时间过滤（格式: YYYY-MM-DD[ HH:MM:SS]）")]
    since: Option<String>,

    #[arg(long, help = "结束时间过滤（格式: YYYY-MM-DD[ HH:MM:SS]）")]
    until: Option<String>,

    #[arg(long, short, value_enum, default_value_t = FormatArg::Terminal, help = "输出格式")]
    format: FormatArg,

    #[arg(long, short, help = "输出文件路径（默认输出到终端）")]
    output: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct ReportArgs {
    #[arg(help = "分析结果JSON文件路径")]
    analysis_file: PathBuf,

    #[arg(long, short, value_enum, default_value_t = FormatArg::Terminal, help = "输出格式")]
    format: FormatArg,

    #[arg(long, short, help = "输出文件路径")]
    output: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct DiffArgs {
    #[arg(help = "基准分析结果JSON文件")]
    base_file: PathBuf,

    #[arg(help = "对比分析结果JSON文件")]
    compare_file: PathBuf,

    #[arg(long, short, value_enum, default_value_t = FormatArg::Terminal, help = "输出格式")]
    format: FormatArg,

    #[arg(long, short, help = "输出文件路径")]
    output: Option<PathBuf>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum LogTypeArg {
    Mysql,
    Pg,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum FormatArg {
    Terminal,
    Json,
    Markdown,
    #[value(name = "html", alias = "HTML")]
    Html,
}

impl From<LogTypeArg> for LogFormat {
    fn from(lt: LogTypeArg) -> Self {
        match lt {
            LogTypeArg::Mysql => LogFormat::MysqlSlowQuery,
            LogTypeArg::Pg => LogFormat::PgStatStatements,
        }
    }
}

impl From<FormatArg> for OutputFormat {
    fn from(f: FormatArg) -> Self {
        match f {
            FormatArg::Terminal => OutputFormat::Terminal,
            FormatArg::Json => OutputFormat::Json,
            FormatArg::Markdown => OutputFormat::Markdown,
            FormatArg::Html => OutputFormat::Html,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Analyze(args) => run_analyze(args, cli.no_color).await,
        Commands::Report(args) => run_report(args, cli.no_color),
        Commands::Diff(args) => run_diff(args, cli.no_color),
    }
}

async fn run_analyze(args: AnalyzeArgs, no_color: bool) -> Result<()> {
    let start = Instant::now();
    eprintln!("🔍 开始分析: {}", args.log_file.display());

    if !args.log_file.exists() {
        bail!("日志文件不存在: {}", args.log_file.display());
    }

    let forced_format = args.log_type.map(Into::into);
    let sort_by = slowquery_cli::formatter::sort_dimension_from_str(&args.sort_by)
        .unwrap_or(SortDimension::TotalTime);

    let time_range = match (args.since.as_deref(), args.until.as_deref()) {
        (Some(s), Some(u)) => Some((parse_datetime(s)?, parse_datetime(u)?)),
        (Some(s), None) => Some((parse_datetime(s)?, Utc::now())),
        (None, Some(u)) => Some((
            Utc.timestamp_opt(0, 0).earliest().unwrap(),
            parse_datetime(u)?,
        )),
        (None, None) => None,
    };

    let mut raw_queries: Vec<RawSlowQuery> = Vec::new();

    let parsed_count = slowquery_cli::parser::parse_log_file(
        &args.log_file,
        forced_format,
        args.min_time,
        |q| {
            if let Some((since, until)) = time_range {
                if let Some(ts) = q.timestamp {
                    if ts < since || ts > until {
                        return Ok(());
                    }
                }
            }
            raw_queries.push(q);
            Ok(())
        },
    )
    .with_context(|| "解析日志文件失败")?;

    eprintln!("  ✓ 解析完成，共 {} 条慢查询记录", parsed_count);

    let format = match forced_format {
        Some(f) => f,
        None => slowquery_cli::parser::detect_format(&args.log_file)?,
    };
    eprintln!("  ✓ 日志格式: {}", format);

    eprintln!("  📝 进行SQL归一化与聚合统计...");
    let mut queries = slowquery_cli::normalizer::aggregate_queries(raw_queries);

    slowquery_cli::normalizer::sort_queries(&mut queries, sort_by);
    eprintln!("  ✓ 归一化完成，去重后 {} 条SQL模板", queries.len());

    eprintln!("  📊 进行SQL语法解析...");
    let is_pg = matches!(format, LogFormat::PgStatStatements);
    let analyzer = slowquery_cli::sql_analyzer::SqlAnalyzer::new(is_pg);
    
    for query in &mut queries {
        query.table_names = slowquery_cli::normalizer::extract_table_names(&query.sample_sql);
        if let Some(analysis) = analyzer.analyze(&query.sample_sql) {
            let mut plan = slowquery_cli::explain_analyzer::static_analysis_inference(&analysis);
            
            #[cfg(feature = "db-connect")]
            {
                if let Some(dsn) = &args.dsn {
                    if let Ok(real_plan) = fetch_explain(dsn, &query.sample_sql, format).await {
                        plan = real_plan;
                    }
                }
            }

            query.execution_plan = Some(plan);
            query.analysis = Some(analysis);
        }
    }
    eprintln!("  ✓ 语法解析完成");

    let mut table_schemas = std::collections::HashMap::new();
    
    if let Some(ddl_path) = &args.ddl {
        eprintln!("  📐 解析DDL文件获取表结构...");
        if ddl_path.exists() {
            let content = std::fs::read_to_string(ddl_path)?;
            table_schemas = slowquery_cli::index_recommender::parse_ddl_file(&content);
            eprintln!("  ✓ 从DDL获取 {} 张表的结构信息", table_schemas.len());
        } else {
            eprintln!("  ⚠ DDL文件不存在: {}", ddl_path.display());
        }
    }

    #[cfg(feature = "db-connect")]
    {
        if let Some(dsn) = &args.dsn {
            eprintln!("  🔗 连接数据库获取表结构信息...");
            match fetch_table_schemas(dsn, &queries).await {
                Ok(schemas) => {
                    for (name, schema) in schemas {
                        table_schemas.entry(name).or_insert(schema);
                    }
                    eprintln!("  ✓ 从数据库获取 {} 张表的结构信息", table_schemas.len());
                }
                Err(e) => {
                    eprintln!("  ⚠ 获取数据库表结构失败: {}", e);
                }
            }
        }
    }

    eprintln!("  💡 生成索引推荐...");
    let mut recommender = slowquery_cli::index_recommender::IndexRecommender::new(table_schemas.clone());
    let (suggestions, mut alerts) = recommender.recommend(&queries);
    let merged_suggestions = slowquery_cli::index_recommender::IndexMerger::merge(suggestions);

    for sug in &merged_suggestions {
        for af in &sug.affected_queries {
            if let Some(q) = queries.iter_mut().find(|q| q.fingerprint == af.fingerprint) {
                if !q.index_suggestion_ids.contains(&sug.id) {
                    q.index_suggestion_ids.push(sug.id.clone());
                }
            }
        }
    }
    alerts.sort_by(|a, b| {
        let level_order = |l: &slowquery_cli::RiskLevel| match l {
            slowquery_cli::RiskLevel::High => 0,
            slowquery_cli::RiskLevel::Medium => 1,
            slowquery_cli::RiskLevel::Low => 2,
        };
        level_order(&a.level).cmp(&level_order(&b.level))
    });
    eprintln!("  ✓ 生成 {} 条索引推荐，{} 条风险提示", merged_suggestions.len(), alerts.len());

    let result = AnalysisResult {
        format,
        total_queries_parsed: parsed_count,
        normalized_queries: queries,
        index_suggestions: merged_suggestions,
        table_schemas,
        risk_alerts: alerts,
        generated_at: Utc::now(),
        analysis_params: AnalysisParams {
            top_n: args.top_n,
            sort_by,
            min_time_ms: args.min_time,
            time_range,
        },
    };

    let output_str = slowquery_cli::formatter::format_output(&result, args.format.into(), no_color);

    match args.output {
        Some(out_path) => {
            std::fs::write(&out_path, &output_str)?;
            eprintln!("\n✅ 分析完成，报告已写入: {}", out_path.display());
        }
        None => {
            print!("{}", output_str);
            eprintln!("\n✅ 分析完成，耗时 {:.2}s", start.elapsed().as_secs_f64());
        }
    }

    if matches!(args.format, FormatArg::Terminal) {
        let json_path = args
            .output
            .as_ref()
            .map(|p| p.with_extension("json"))
            .unwrap_or_else(|| PathBuf::from("slowquery-analysis.json"));
        
        if let Ok(json) = serde_json::to_string_pretty(&result) {
            if std::fs::write(&json_path, json).is_ok() {
                eprintln!("💾 完整分析结果已保存为: {}", json_path.display());
            }
        }
    }

    Ok(())
}

fn run_report(args: ReportArgs, no_color: bool) -> Result<()> {
    eprintln!("📄 加载分析结果: {}", args.analysis_file.display());
    
    if !args.analysis_file.exists() {
        bail!("分析结果文件不存在: {}", args.analysis_file.display());
    }

    let result: AnalysisResult = slowquery_cli::diff::load_analysis_result(&args.analysis_file)?;

    eprintln!(
        "  ✓ 加载成功 - 生成于 {}，共 {} 条慢查询，{} 条索引推荐",
        result.generated_at.format("%Y-%m-%d %H:%M:%S UTC"),
        result.total_queries_parsed,
        result.index_suggestions.len()
    );

    let output_str = slowquery_cli::formatter::format_output(&result, args.format.into(), no_color);

    match args.output {
        Some(out_path) => {
            std::fs::write(&out_path, &output_str)?;
            eprintln!("\n✅ 报告已写入: {}", out_path.display());
        }
        None => {
            print!("{}", output_str);
        }
    }

    Ok(())
}

fn run_diff(args: DiffArgs, no_color: bool) -> Result<()> {
    eprintln!(
        "🔀 对比分析结果:\n  基准: {}\n  对比: {}",
        args.base_file.display(),
        args.compare_file.display()
    );

    if !args.base_file.exists() {
        bail!("基准文件不存在: {}", args.base_file.display());
    }
    if !args.compare_file.exists() {
        bail!("对比文件不存在: {}", args.compare_file.display());
    }

    let base = slowquery_cli::diff::load_analysis_result(&args.base_file)?;
    let compare = slowquery_cli::diff::load_analysis_result(&args.compare_file)?;

    let diff_result = slowquery_cli::diff::compare_results(&base, &compare);

    eprintln!(
        "  ✓ 对比完成: 新增{} / 消失{} / 改善{} / 恶化{}",
        diff_result.new_queries.len(),
        diff_result.disappeared_queries.len(),
        diff_result.improved_queries.len(),
        diff_result.worsened_queries.len()
    );

    let output_str = slowquery_cli::formatter::format_diff_output(
        &diff_result,
        args.format.into(),
        no_color,
    );

    match args.output {
        Some(out_path) => {
            std::fs::write(&out_path, &output_str)?;
            eprintln!("\n✅ 对比报告已写入: {}", out_path.display());
        }
        None => {
            print!("{}", output_str);
        }
    }

    Ok(())
}

fn parse_datetime(s: &str) -> Result<DateTime<Utc>> {
    let s = s.trim();
    
    let formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d",
    ];
    
    for fmt in formats {
        if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(s, fmt) {
            return Ok(Utc.from_utc_datetime(&naive));
        }
        if let Ok(date) = chrono::NaiveDate::parse_from_str(s, fmt) {
            let dt = date.and_hms_opt(0, 0, 0)
                .ok_or_else(|| anyhow::anyhow!("无效日期"))?;
            return Ok(Utc.from_utc_datetime(&dt));
        }
    }

    bail!("无法解析日期时间: {}，请使用 YYYY-MM-DD 或 YYYY-MM-DD HH:MM:SS 格式", s)
}

#[cfg(feature = "db-connect")]
async fn fetch_explain(dsn: &str, sql: &str, format: LogFormat) -> Result<slowquery_cli::ExecutionPlanAnalysis> {
    use std::str::FromStr;
    
    let explain_sql = match format {
        LogFormat::MysqlSlowQuery => format!("EXPLAIN {}", sql),
        LogFormat::PgStatStatements => format!("EXPLAIN (FORMAT TEXT) {}", sql),
    };

    if dsn.starts_with("mysql://") || dsn.starts_with("user=") && dsn.contains("mysql") {
        let opts = mysql_async::Opts::from_str(dsn)?;
        let pool = mysql_async::Pool::new(opts);
        let mut conn = pool.get_conn().await?;
        
        let result: Vec<mysql_async::Row> = conn.query(explain_sql).await?;
        let mut output = String::new();
        for row in result {
            let cells: Vec<String> = (0..row.len())
                .map(|i| row.get::<String, _>(i).unwrap_or_default())
                .collect();
            output.push_str(&format!("| {} |\n", cells.join(" | ")));
        }
        
        drop(conn);
        pool.disconnect().await.ok();
        
        Ok(slowquery_cli::explain_analyzer::analyze_explain_result(
            &output,
            format,
        ))
    } else {
        let client = postgres::Client::connect(dsn, postgres::NoTls)?;
        let rows = client.query(&explain_sql, &[])?;
        let mut output = String::new();
        for row in rows {
            let col: String = row.get(0);
            output.push_str(&col);
            output.push('\n');
        }
        
        Ok(slowquery_cli::explain_analyzer::analyze_explain_result(
            &output,
            format,
        ))
    }
}

#[cfg(feature = "db-connect")]
async fn fetch_table_schemas(
    dsn: &str,
    queries: &[slowquery_cli::NormalizedQuery],
) -> Result<std::collections::HashMap<String, slowquery_cli::TableSchema>> {
    use std::collections::HashMap;
    use std::str::FromStr;
    
    let mut schemas = HashMap::new();
    let table_names: std::collections::HashSet<String> = queries
        .iter()
        .flat_map(|q| q.table_names.iter().cloned())
        .collect();

    if table_names.is_empty() {
        return Ok(schemas);
    }

    let in_placeholders: Vec<String> = (1..=table_names.len())
        .map(|i| format!("${}", i))
        .collect();
    let in_clause = in_placeholders.join(", ");
    let table_list: Vec<String> = table_names.into_iter().collect();

    if dsn.starts_with("postgres://") || dsn.starts_with("postgresql://") {
        let client = postgres::Client::connect(dsn, postgres::NoTls)?;

        let col_sql = format!(
            "SELECT table_name, column_name, data_type, is_nullable FROM information_schema.columns \
             WHERE table_name IN ({}) ORDER BY table_name, ordinal_position",
            in_clause
        );
        let col_params: Vec<&(dyn postgres::types::ToSql + Sync)> = table_list
            .iter()
            .map(|s| s as &(dyn postgres::types::ToSql + Sync))
            .collect();
        
        let col_rows = client.query(&col_sql, &col_params)?;
        for row in col_rows {
            let table: String = row.get(0);
            let col: String = row.get(1);
            let dtype: String = row.get(2);
            let nullable: String = row.get(3);
            let entry = schemas.entry(table.clone()).or_insert_with(|| slowquery_cli::TableSchema {
                name: table,
                columns: Vec::new(),
                indexes: Vec::new(),
                estimated_row_count: 0,
                write_frequency: None,
            });
            entry.columns.push(slowquery_cli::ColumnInfo {
                name: col,
                data_type: dtype,
                is_nullable: nullable == "YES",
                cardinality: None,
            });
        }
    } else {
        let opts = mysql_async::Opts::from_str(dsn)?;
        let pool = mysql_async::Pool::new(opts);
        let mut conn = pool.get_conn().await?;

        for table in &table_list {
            let desc_sql = format!("DESCRIBE `{}`", table);
            let result: std::result::Result<Vec<mysql_async::Row>, _> =
                conn.query(desc_sql).await;
            if let Ok(rows) = result {
                let entry = schemas.entry(table.clone()).or_insert_with(|| slowquery_cli::TableSchema {
                    name: table.clone(),
                    columns: Vec::new(),
                    indexes: Vec::new(),
                    estimated_row_count: 0,
                    write_frequency: None,
                });
                for row in rows {
                    let col: String = row.get(0).unwrap_or_default();
                    let dtype: String = row.get(1).unwrap_or_default();
                    let nullable: String = row.get(2).unwrap_or_default();
                    entry.columns.push(slowquery_cli::ColumnInfo {
                        name: col,
                        data_type: dtype,
                        is_nullable: nullable == "YES",
                        cardinality: None,
                    });
                }
            }
        }
        
        drop(conn);
        pool.disconnect().await.ok();
    }

    Ok(schemas)
}
