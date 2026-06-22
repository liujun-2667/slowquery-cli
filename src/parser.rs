use anyhow::{Context, Result, bail};
use crate::types::{LogFormat, RawSlowQuery};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use chrono::{DateTime, TimeZone, Utc};
use regex::Regex;
use csv::ReaderBuilder;

const MYSQL_HEADER_MARKERS: &[&str] = &["# Time: ", "# User@Host: ", "SET timestamp="];
const PG_CSV_HEADERS: &[&str] = &["queryid", "query", "calls", "total_time"];

pub fn detect_format(path: &Path) -> Result<LogFormat> {
    let file = File::open(path)
        .with_context(|| format!("无法打开文件: {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut buffer = String::new();
    
    for _ in 0..20 {
        buffer.clear();
        match reader.read_line(&mut buffer) {
            Ok(0) => break,
            Ok(_) => {
                let line = buffer.trim();
                if line.is_empty() {
                    continue;
                }
                for marker in MYSQL_HEADER_MARKERS {
                    if line.starts_with(marker) {
                        return Ok(LogFormat::MysqlSlowQuery);
                    }
                }
                for header in PG_CSV_HEADERS {
                    if line.to_lowercase().contains(header) {
                        return Ok(LogFormat::PgStatStatements);
                    }
                }
            }
            Err(e) => return Err(anyhow::anyhow!("读取文件失败: {}", e)),
        }
    }

    bail!("无法识别日志格式。请确保文件是MySQL慢查询日志或PostgreSQL pg_stat_statements CSV导出文件。")
}

pub fn parse_log_file<F>(path: &Path, forced_format: Option<LogFormat>, min_time_ms: f64, mut callback: F) -> Result<u64>
where
    F: FnMut(RawSlowQuery) -> Result<()>,
{
    let format = match forced_format {
        Some(f) => f,
        None => detect_format(path)?,
    };

    match format {
        LogFormat::MysqlSlowQuery => parse_mysql_slow_query(path, min_time_ms, callback),
        LogFormat::PgStatStatements => parse_pg_stat_statements(path, min_time_ms, callback),
    }
}

fn parse_mysql_slow_query<F>(path: &Path, min_time_ms: f64, mut callback: F) -> Result<u64>
where
    F: FnMut(RawSlowQuery) -> Result<()>,
{
    let file = File::open(path)?;
    let reader = BufReader::with_capacity(8 * 1024 * 1024, file);
    
    let time_re = Regex::new(r"^# Time:\s+(.+)$").unwrap();
    let user_host_re = Regex::new(r"^# User@Host:\s+(\w+)\[(\w+)\]\s*@\s*([\w.%]*)\s*\[(.*)\]\s*$").unwrap();
    let query_time_re = Regex::new(
        r"^# Query_time:\s*([\d.]+)\s+Lock_time:\s*([\d.]+)\s+Rows_sent:\s*(\d+)\s+Rows_examined:\s*(\d+)").unwrap();
    let timestamp_re = Regex::new(r"SET\s+timestamp\s*=\s*(\d+)").unwrap();
    let mut count = 0u64;

    let mut current_query: Option<RawSlowQuery> = None;
    let mut sql_buffer = String::new();
    let mut in_sql = false;

    for line_result in reader.lines() {
        let line = line_result?;
        let trimmed = line.trim();

        if trimmed.is_empty() {
            if in_sql && current_query.is_some() {
                if let Some(mut q) = current_query.take() {
                    q.sql = sql_buffer.trim().to_string();
                    sql_buffer.clear();
                    in_sql = false;
                    if q.query_time_ms >= min_time_ms && !q.sql.is_empty() {
                        callback(q)?;
                        count += 1;
                    }
                }
            }
            continue;
        }

        if let Some(caps) = time_re.captures(trimmed) {
            current_query = Some(RawSlowQuery {
                timestamp: parse_mysql_time(&caps[1]),
                user: None,
                host: None,
                query_time_ms: 0.0,
                lock_time_ms: 0.0,
                rows_sent: 0,
                rows_examined: 0,
                sql: String::new(),
                query_id: None,
                calls: None,
                format: LogFormat::MysqlSlowQuery,
            });
            in_sql = false;
            continue;
        }

        if let Some(caps) = user_host_re.captures(trimmed) {
            if let Some(q) = current_query.as_mut() {
                q.user = Some(caps[1].to_string());
                let host_part = caps.get(3).map(|m| m.as_str().to_string());
                q.host = host_part.filter(|h| !h.is_empty());
            }
            continue;
        }

        if let Some(caps) = query_time_re.captures(trimmed) {
            if let Some(q) = current_query.as_mut() {
                q.query_time_ms = caps[1].parse::<f64>().unwrap_or(0.0) * 1000.0;
                q.lock_time_ms = caps[2].parse::<f64>().unwrap_or(0.0) * 1000.0;
                q.rows_sent = caps[3].parse::<u64>().unwrap_or(0);
                q.rows_examined = caps[4].parse::<u64>().unwrap_or(0);
            }
            continue;
        }

        if trimmed.starts_with("SET timestamp") {
            if let Some(caps) = timestamp_re.captures(trimmed) {
                if let Some(q) = current_query.as_mut() {
                    if q.timestamp.is_none() {
                        let ts: i64 = caps[1].parse().unwrap_or(0);
                        q.timestamp = Utc.timestamp_opt(ts, 0).earliest();
                    }
                }
            }
            continue;
        }

        if trimmed.starts_with("# ") {
            continue;
        }

        in_sql = true;
        sql_buffer.push_str(trimmed);
        sql_buffer.push('\n');
    }

    if let Some(mut q) = current_query.take() {
        q.sql = sql_buffer.trim().to_string();
        if q.query_time_ms >= min_time_ms && !q.sql.is_empty() {
            callback(q)?;
            count += 1;
        }
    }

    Ok(count)
}

fn parse_pg_stat_statements<F>(path: &Path, min_time_ms: f64, mut callback: F) -> Result<u64>
where
    F: FnMut(RawSlowQuery) -> Result<()>,
{
    let file = File::open(path)?;
    let mut rdr = ReaderBuilder::new()
        .flexible(true)
        .has_headers(true)
        .delimiter(b',')
        .quote(b'"')
        .double_quote(true)
        .from_reader(file);

    let headers = rdr.headers()?.clone();
    
    let queryid_idx = headers.iter().position(|h| h.to_lowercase() == "queryid" || h.to_lowercase() == "query_id");
    let query_idx = headers.iter().position(|h| h.to_lowercase() == "query");
    let calls_idx = headers.iter().position(|h| h.to_lowercase() == "calls");
    let total_time_idx = headers.iter().position(|h| h.to_lowercase() == "total_time" || h.to_lowercase() == "total_exec_time");
    let mean_time_idx = headers.iter().position(|h| h.to_lowercase() == "mean_time" || h.to_lowercase() == "mean_exec_time");
    let rows_idx = headers.iter().position(|h| h.to_lowercase() == "rows");

    let mut count = 0u64;

    for result in rdr.records() {
        let record = result?;

        let calls: u64 = calls_idx
            .and_then(|i| record.get(i))
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);

        let total_time_ms: f64 = total_time_idx
            .and_then(|i| record.get(i))
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(0.0);

        let avg_time_ms: f64 = mean_time_idx
            .and_then(|i| record.get(i))
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(if calls > 0 { total_time_ms / calls as f64 } else { 0.0 });

        if avg_time_ms < min_time_ms {
            continue;
        }

        let rows: u64 = rows_idx
            .and_then(|i| record.get(i))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let query = query_idx
            .and_then(|i| record.get(i))
            .map(|s| s.to_string())
            .unwrap_or_default();

        if query.trim().is_empty() {
            continue;
        }

        let query_id = queryid_idx.and_then(|i| record.get(i)).map(|s| s.to_string());

        let raw = RawSlowQuery {
            timestamp: None,
            user: None,
            host: None,
            query_time_ms: total_time_ms,
            lock_time_ms: 0.0,
            rows_sent: rows,
            rows_examined: 0,
            sql: query,
            query_id,
            calls: Some(calls),
            format: LogFormat::PgStatStatements,
        };

        callback(raw)?;
        count += 1;
    }

    Ok(count)
}

fn parse_mysql_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    
    if let Ok(dt) = DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.3fZ") {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = DateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S") {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(dt) = chrono::NaiveDateTime::parse_from_str(s, "%y%m%d %H:%M:%S") {
        return Some(Utc.from_utc_datetime(&dt));
    }
    
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn create_temp_file(content: &str) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        write!(f, "{}", content).unwrap();
        f.flush().unwrap();
        f
    }

    #[test]
    fn test_detect_mysql_format() {
        let content = "# Time: 2024-01-15T10:30:00.000Z
# User@Host: root[root] @ localhost [127.0.0.1]
# Query_time: 2.500000  Lock_time: 0.000100 Rows_sent: 100 Rows_examined: 50000
SELECT * FROM users WHERE id > 1000;
";
        let f = create_temp_file(content);
        let format = detect_format(f.path()).unwrap();
        assert_eq!(format, LogFormat::MysqlSlowQuery);
    }

    #[test]
    fn test_detect_pg_format() {
        let content = "queryid,query,calls,total_time,mean_time,rows
12345,\"SELECT * FROM users WHERE id = 1,100,5000,50,100";
        let f = create_temp_file(content);
        let format = detect_format(f.path()).unwrap();
        assert_eq!(format, LogFormat::PgStatStatements);
    }
}
