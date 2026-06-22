use crate::types::{
    AnalysisResult, DiffResult, OutputFormat, RiskAlert, SortDimension,
};
use colored::*;
use comfy_table::{
    Attribute, Cell, CellAlignment, Color, ContentArrangement, Table,
};

pub fn format_output(
    result: &AnalysisResult,
    format: OutputFormat,
    no_color: bool,
) -> String {
    match format {
        OutputFormat::Terminal => format_terminal(result, no_color),
        OutputFormat::Json => serde_json::to_string_pretty(result).unwrap_or_default(),
        OutputFormat::Markdown => format_markdown(result),
        OutputFormat::Html => format_html(result),
    }
}

fn format_terminal(result: &AnalysisResult, no_color: bool) -> String {
    if no_color {
        colored::control::set_override(false);
    }

    let mut output = String::new();

    output.push_str(&format!(
        "\n{} {} {}  {}\n\n",
        "╔══════════════════════════════════════════════════════════════════╗".bright_cyan(),
        "║".bright_cyan(),
        "  数据库慢查询分析报告".bold().bright_white(),
        "║".bright_cyan()
    ));
    output.push_str(&format!(
        "{} {} {} {} {}\n",
        "║  日志格式: ".cyan(),
        format!("{}", result.format).yellow(),
        "  | 总慢查询数: ".cyan(),
        result.total_queries_parsed.to_string().yellow(),
        "  ║".cyan()
    ));
    output.push_str(&format!(
        "{} {} {} {} {} {}\n\n",
        "║  排序维度: ".cyan(),
        format!("{}", result.analysis_params.sort_by).yellow(),
        "  | 最小耗时: ".cyan(),
        format!("{:.1}ms", result.analysis_params.min_time_ms).yellow(),
        "  | 结果数: ".cyan(),
        "║".cyan()
    ));

    output.push_str(&format_topn_table(result, no_color));
    output.push('\n');

    output.push_str(&format_index_table(result, no_color));
    output.push('\n');

    output.push_str(&format_risk_alerts(&result.risk_alerts, no_color));

    if no_color {
        colored::control::unset_override();
    }

    output
}

fn format_topn_table(result: &AnalysisResult, _no_color: bool) -> String {
    let mut output = String::new();
    let top_n = result.analysis_params.top_n;
    let queries = &result.normalized_queries;

    output.push_str(&format!("{}  慢查询 TOP-{} 排行榜  {}\n",
        "━".repeat(30).bright_magenta(),
        top_n.to_string().bold().yellow(),
        "━".repeat(30).bright_magenta()
    ));

    let mut table = Table::new();
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec![
        Cell::new("排名")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan),
        Cell::new("指纹")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan),
        Cell::new("次数")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan)
            .set_alignment(CellAlignment::Right),
        Cell::new("总耗时(ms)")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan)
            .set_alignment(CellAlignment::Right),
        Cell::new("平均(ms)")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan)
            .set_alignment(CellAlignment::Right),
        Cell::new("P95(ms)")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan)
            .set_alignment(CellAlignment::Right),
        Cell::new("扫描行")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan)
            .set_alignment(CellAlignment::Right),
        Cell::new("状态")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan),
    ]);

    for (idx, q) in queries.iter().take(top_n).enumerate() {
        let rank = (idx + 1).to_string();
        let fp_short = format!("{}...{}", &q.fingerprint[..6], &q.fingerprint[26..]);
        let status = if q.is_high_freq_low_eff {
            "⚠ 高频低效".red().bold().to_string()
        } else if q.avg_time_ms > 500.0 {
            "● 高耗时".yellow().to_string()
        } else {
            "○ 正常".green().to_string()
        };

        let mut row = vec![
            Cell::new(rank),
            Cell::new(fp_short),
            Cell::new(q.calls.to_string()).set_alignment(CellAlignment::Right),
            Cell::new(format!("{:.1}", q.total_time_ms)).set_alignment(CellAlignment::Right),
            Cell::new(format!("{:.1}", q.avg_time_ms)).set_alignment(CellAlignment::Right),
            Cell::new(format!("{:.1}", q.p95_time_ms)).set_alignment(CellAlignment::Right),
            Cell::new(format_number(q.rows_examined_total)).set_alignment(CellAlignment::Right),
            Cell::new(status),
        ];

        let bg_color = match idx {
            0 => Some(Color::Rgb { r: 80, g: 20, b: 20 }),
            1 => Some(Color::Rgb { r: 60, g: 40, b: 10 }),
            2 => Some(Color::Rgb { r: 40, g: 40, b: 10 }),
            _ => None,
        };

        if let Some(c) = bg_color {
            for cell in row.iter_mut() {
                *cell = cell.clone().bg(c);
            }
        }

        table.add_row(row);
    }

    output.push_str(&format!("{}\n", table));

    for (idx, q) in queries.iter().take(3.min(queries.len())).enumerate() {
        output.push_str(&format!("\n  {} #{:02} SQL 示例:\n", "▶".bright_yellow(), idx + 1));
        let sql_preview: String = q.sample_sql.chars().take(200).collect();
        output.push_str(&format!(
            "    {}{}\n",
            sql_preview.dimmed(),
            if q.sample_sql.len() > 200 { "..." } else { "" }
        ));

        if !q.time_distribution.is_empty() {
            output.push_str(&format!("    {} 时间分布:\n", "📊".to_string()));
            let time_chart = draw_time_chart(&q.time_distribution);
            output.push_str(&format!("    {}\n", time_chart));
        }
    }

    output
}

fn format_index_table(result: &AnalysisResult, _no_color: bool) -> String {
    let mut output = String::new();

    output.push_str(&format!("{}  索引推荐汇总  {}\n",
        "━".repeat(34).bright_blue(),
        "━".repeat(34).bright_blue()
    ));

    if result.index_suggestions.is_empty() {
        output.push_str(&format!("  {} 暂无索引推荐建议\n", "✓".green()));
        return output;
    }

    let mut table = Table::new();
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec![
        Cell::new("#")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan),
        Cell::new("表名")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan),
        Cell::new("推荐索引列")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan),
        Cell::new("类型")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan),
        Cell::new("受益SQL数")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan)
            .set_alignment(CellAlignment::Right),
        Cell::new("收益评分")
            .add_attribute(Attribute::Bold)
            .fg(Color::Cyan)
            .set_alignment(CellAlignment::Right),
    ]);

    for (idx, sug) in result.index_suggestions.iter().enumerate() {
        let idx_type = if sug.is_covering {
            "覆盖索引".green().to_string()
        } else {
            "普通索引".cyan().to_string()
        };
        let cols_display: String = sug
            .columns
            .iter()
            .map(|c| {
                if c.is_equality {
                    c.name.bold().to_string()
                } else {
                    format!("{}~", c.name)
                }
            })
            .collect::<Vec<_>>()
            .join(", ");

        table.add_row(vec![
            Cell::new((idx + 1).to_string()),
            Cell::new(&sug.table),
            Cell::new(cols_display),
            Cell::new(idx_type),
            Cell::new(sug.affected_queries.len().to_string()).set_alignment(CellAlignment::Right),
            Cell::new(format!("{:.0}", sug.expected_benefit_score)).set_alignment(CellAlignment::Right),
        ]);
    }

    output.push_str(&format!("{}\n", table));

    for (idx, sug) in result.index_suggestions.iter().take(5).enumerate() {
        output.push_str(&format!("\n  {} 推荐 #{:02}: {}\n", "🔧".bright_blue(), idx + 1, sug.table.bold()));
        output.push_str(&format!("    {} {}\n", "SQL:".cyan(), sug.create_statement.clone().yellow()));
        output.push_str(&format!("    {} {}\n", "预期收益:".cyan(), sug.benefit_description));
        
        if !sug.existing_similar.is_empty() {
            output.push_str(&format!(
                "    {} {}\n",
                "已有索引:".cyan(),
                sug.existing_similar.join(", ")
            ));
        }
        if !sug.risk_notes.is_empty() {
            for risk in &sug.risk_notes {
                output.push_str(&format!("    {} {}\n", "⚠ 风险:".yellow(), risk));
            }
        }
    }

    output
}

fn format_risk_alerts(alerts: &[RiskAlert], _no_color: bool) -> String {
    let mut output = String::new();

    output.push_str(&format!("{}  风险提示汇总  {}\n",
        "━".repeat(34).bright_red(),
        "━".repeat(34).bright_red()
    ));

    if alerts.is_empty() {
        output.push_str(&format!("  {} 未检测到风险项\n\n", "✓".green()));
        return output;
    }

    for alert in alerts {
        let level_str = match alert.level {
            crate::types::RiskLevel::High => "高".red().bold().to_string(),
            crate::types::RiskLevel::Medium => "中".yellow().to_string(),
            crate::types::RiskLevel::Low => "低".blue().to_string(),
        };
        output.push_str(&format!("  [{}] {}\n", level_str, alert.message.bold()));
        if let Some(sug) = &alert.suggestion {
            output.push_str(&format!("      建议: {}\n", sug.dimmed()));
        }
        if let Some(table) = &alert.table {
            output.push_str(&format!("      表: {}\n", table));
        }
        output.push('\n');
    }

    output
}

fn format_markdown(result: &AnalysisResult) -> String {
    let mut md = String::new();

    md.push_str("# 数据库慢查询分析报告\n\n");
    md.push_str(&format!(
        "- **生成时间**: {}\n",
        result.generated_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));
    md.push_str(&format!("- **日志格式**: {}\n", result.format));
    md.push_str(&format!("- **慢查询总数**: {}\n", result.total_queries_parsed));
    md.push_str(&format!(
        "- **排序维度**: {} | 最小耗时: {:.1}ms\n\n",
        result.analysis_params.sort_by, result.analysis_params.min_time_ms
    ));

    md.push_str("## 慢查询 TOP-N 排行榜\n\n");
    md.push_str("| 排名 | 指纹 | 次数 | 总耗时(ms) | 平均(ms) | P95(ms) | 扫描行 | 状态 |\n");
    md.push_str("|------|------|------|-----------|---------|---------|--------|------|\n");

    let top_n = result.analysis_params.top_n;
    for (idx, q) in result.normalized_queries.iter().take(top_n).enumerate() {
        let fp_short = format!("{}...{}", &q.fingerprint[..8], &q.fingerprint[24..]);
        let status = if q.is_high_freq_low_eff {
            "**高频低效**"
        } else {
            "正常"
        };
        md.push_str(&format!(
            "| {} | `{}` | {} | {:.1} | {:.1} | {:.1} | {} | {} |\n",
            idx + 1,
            fp_short,
            q.calls,
            q.total_time_ms,
            q.avg_time_ms,
            q.p95_time_ms,
            format_number(q.rows_examined_total),
            status
        ));
    }
    md.push('\n');

    md.push_str("### TOP 3 SQL 示例\n\n");
    for (idx, q) in result.normalized_queries.iter().take(3).enumerate() {
        md.push_str(&format!("**#{:02}** (指纹: `{}`)\n\n", idx + 1, q.fingerprint));
        md.push_str("```sql\n");
        md.push_str(&q.sample_sql);
        if !q.sample_sql.ends_with('\n') {
            md.push('\n');
        }
        md.push_str("```\n\n");
    }

    md.push_str("## 索引推荐汇总\n\n");
    md.push_str("| # | 表名 | 推荐索引列 | 类型 | 受益SQL数 | 收益评分 |\n");
    md.push_str("|---|------|-----------|------|----------|---------|\n");

    for (idx, sug) in result.index_suggestions.iter().enumerate() {
        let idx_type = if sug.is_covering { "覆盖索引" } else { "普通索引" };
        let cols: Vec<String> = sug
            .columns
            .iter()
            .map(|c| c.name.clone())
            .collect();
        md.push_str(&format!(
            "| {} | `{}` | `{}` | {} | {} | {:.0} |\n",
            idx + 1,
            sug.table,
            cols.join("`, `"),
            idx_type,
            sug.affected_queries.len(),
            sug.expected_benefit_score
        ));
    }
    md.push('\n');

    md.push_str("### 索引推荐详情\n\n");
    for (idx, sug) in result.index_suggestions.iter().enumerate() {
        md.push_str(&format!("#### 推荐 #{:02}: {}\n\n", idx + 1, sug.table));
        md.push_str(&format!("**CREATE INDEX 语句:**\n\n```sql\n{}\n```\n\n", sug.create_statement));
        md.push_str(&format!("**预期收益:** {}\n\n", sug.benefit_description));

        if !sug.existing_similar.is_empty() {
            md.push_str(&format!(
                "**已有相似索引:** {}\n\n",
                sug.existing_similar.join(", ")
            ));
        }
        if !sug.risk_notes.is_empty() {
            md.push_str("**风险提示:**\n\n");
            for risk in &sug.risk_notes {
                md.push_str(&format!("- {}\n", risk));
            }
            md.push('\n');
        }
    }

    md.push_str("## 风险提示汇总\n\n");
    if result.risk_alerts.is_empty() {
        md.push_str("_未检测到风险项_\n\n");
    } else {
        md.push_str("| 级别 | 表名 | 描述 | 建议 |\n");
        md.push_str("|------|------|------|------|\n");
        for alert in &result.risk_alerts {
            let level = match alert.level {
                crate::types::RiskLevel::High => "🔴 高",
                crate::types::RiskLevel::Medium => "🟡 中",
                crate::types::RiskLevel::Low => "🔵 低",
            };
            md.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                level,
                alert.table.as_deref().unwrap_or("-"),
                alert.message,
                alert.suggestion.as_deref().unwrap_or("-")
            ));
        }
    }

    md
}

fn format_html(result: &AnalysisResult) -> String {
    let queries_json = serde_json::to_string(result).unwrap_or_default();

    let top_n = result.analysis_params.top_n;
    let mut top_rows = String::new();
    for (idx, q) in result.normalized_queries.iter().take(top_n).enumerate() {
        let fp_short = format!("{}...{}", &q.fingerprint[..8], &q.fingerprint[24..]);
        let status_class = if q.is_high_freq_low_eff {
            "danger"
        } else if q.avg_time_ms > 500.0 {
            "warning"
        } else {
            "success"
        };
        let status_text = if q.is_high_freq_low_eff {
            "⚠ 高频低效"
        } else if q.avg_time_ms > 500.0 {
            "● 高耗时"
        } else {
            "○ 正常"
        };
        top_rows.push_str(&format!(
            r#"
            <tr class="row-{idx}">
              <td>{rank}</td>
              <td><code>{fp}</code></td>
              <td class="num">{calls}</td>
              <td class="num">{total:.1}</td>
              <td class="num">{avg:.1}</td>
              <td class="num">{p95:.1}</td>
              <td class="num">{rows}</td>
              <td><span class="badge badge-{cls}">{text}</span></td>
            </tr>
            <tr class="sql-detail" id="sql-{idx}">
              <td colspan="8">
                <div class="sql-card">
                  <h5>SQL 示例</h5>
                  <pre class="sql">{sql}</pre>
                  <h5>归一化模板</h5>
                  <pre class="sql">{norm}</pre>
                  <div class="meta">
                    <span>指纹: <code>{fingerprint}</code></span>
                    <span>首次出现: {first}</span>
                    <span>最后出现: {last}</span>
                  </div>
                </div>
              </td>
            </tr>"#,
            idx = idx,
            rank = idx + 1,
            fp = fp_short,
            calls = q.calls,
            total = q.total_time_ms,
            avg = q.avg_time_ms,
            p95 = q.p95_time_ms,
            rows = format_number(q.rows_examined_total),
            cls = status_class,
            text = status_text,
            sql = escape_html(&q.sample_sql),
            norm = escape_html(&q.normalized_sql),
            fingerprint = q.fingerprint,
            first = q.first_seen.format("%Y-%m-%d %H:%M"),
            last = q.last_seen.format("%Y-%m-%d %H:%M"),
        ));
    }

    let mut idx_rows = String::new();
    for (idx, sug) in result.index_suggestions.iter().enumerate() {
        let idx_type = if sug.is_covering {
            "覆盖索引"
        } else {
            "普通索引"
        };
        let idx_cls = if sug.is_covering { "info" } else { "primary" };
        let cols_html: String = sug
            .columns
            .iter()
            .map(|c| {
                let cls = if c.is_equality { "eq" } else { "rg" };
                format!("<span class=\"col col-{}\">{}</span>", cls, c.name)
            })
            .collect::<Vec<_>>()
            .join(", ");
        
        let mut details = format!(
            r#"<pre class="sql">{}</pre><p><strong>预期收益:</strong> {}</p>"#,
            escape_html(&sug.create_statement),
            escape_html(&sug.benefit_description),
        );
        if !sug.existing_similar.is_empty() {
            details.push_str(&format!(
                "<p><strong>已有相似索引:</strong> {}</p>",
                escape_html(&sug.existing_similar.join(", "))
            ));
        }
        if !sug.risk_notes.is_empty() {
            details.push_str("<p><strong>风险提示:</strong></p><ul>");
            for risk in &sug.risk_notes {
                details.push_str(&format!("<li>{}</li>", escape_html(risk)));
            }
            details.push_str("</ul>");
        }
        details.push_str(&format!(
            "<p><strong>受益SQL ({})</strong>:</p><ul>",
            sug.affected_queries.len()
        ));
        for (af_idx, af) in sug.affected_queries.iter().take(10).enumerate() {
            let fp_short = format!("{}...{}", &af.fingerprint[..6], &af.fingerprint[26..]);
            details.push_str(&format!(
                "<li>#{} <code>{}</code> - {:.1}ms / {}次</li>",
                af_idx + 1,
                fp_short,
                af.total_time_contribution_ms,
                af.calls
            ));
        }
        if sug.affected_queries.len() > 10 {
            details.push_str(&format!(
                "<li>... 还有 {} 条</li>",
                sug.affected_queries.len() - 10
            ));
        }
        details.push_str("</ul>");

        idx_rows.push_str(&format!(
            r#"
            <tr class="clickable" data-toggle="idx-detail-{idx}">
              <td>{rank}</td>
              <td><code>{table}</code></td>
              <td>{cols}</td>
              <td><span class="badge badge-{cls}">{type_}</span></td>
              <td class="num">{n}</td>
              <td class="num">{score:.0}</td>
            </tr>
            <tr class="idx-detail" id="idx-detail-{idx}">
              <td colspan="6"><div class="idx-card">{details}</div></td>
            </tr>"#,
            idx = idx,
            rank = idx + 1,
            table = sug.table,
            cols = cols_html,
            cls = idx_cls,
            type_ = idx_type,
            n = sug.affected_queries.len(),
            score = sug.expected_benefit_score,
            details = details,
        ));
    }

    let mut risk_rows = String::new();
    for alert in &result.risk_alerts {
        let level = match alert.level {
            crate::types::RiskLevel::High => ("🔴 高", "danger"),
            crate::types::RiskLevel::Medium => ("🟡 中", "warning"),
            crate::types::RiskLevel::Low => ("🔵 低", "info"),
        };
        risk_rows.push_str(&format!(
            r#"
            <tr>
              <td><span class="badge badge-{cls}">{text}</span></td>
              <td>{table}</td>
              <td>{msg}</td>
              <td>{sug}</td>
            </tr>"#,
            cls = level.1,
            text = level.0,
            table = alert.table.as_deref().unwrap_or("-"),
            msg = escape_html(&alert.message),
            sug = alert
                .suggestion
                .as_ref()
                .map(|s| escape_html(s))
                .unwrap_or_else(|| "-".to_string()),
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>数据库慢查询分析报告</title>
<style>
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ font-family: -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; background: #f5f7fa; color: #2c3e50; line-height: 1.6; }}
.container {{ max-width: 1400px; margin: 0 auto; padding: 24px; }}
h1 {{ font-size: 28px; margin-bottom: 8px; color: #1e293b; }}
h2 {{ font-size: 20px; margin: 32px 0 16px; padding-bottom: 8px; border-bottom: 2px solid #e2e8f0; color: #334155; }}
h3 {{ font-size: 18px; margin: 24px 0 12px; color: #475569; }}
.meta-bar {{ background: white; border-radius: 8px; padding: 16px 24px; margin-bottom: 24px; display: flex; gap: 32px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
.meta-item {{ display: flex; flex-direction: column; }}
.meta-label {{ font-size: 12px; color: #64748b; text-transform: uppercase; }}
.meta-value {{ font-size: 18px; font-weight: 600; color: #1e293b; }}
table {{ width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
thead th {{ background: linear-gradient(180deg, #f8fafc, #f1f5f9); padding: 12px 16px; text-align: left; font-weight: 600; font-size: 13px; color: #475569; border-bottom: 2px solid #e2e8f0; }}
tbody td {{ padding: 12px 16px; border-bottom: 1px solid #f1f5f9; font-size: 14px; vertical-align: middle; }}
tbody tr:hover {{ background: #f8fafc; }}
tr.row-0 {{ background: #fff7ed; }}
tr.row-1 {{ background: #fffbeb; }}
tr.row-2 {{ background: #fefce8; }}
.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
.badge {{ display: inline-block; padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 500; }}
.badge-danger {{ background: #fee2e2; color: #b91c1c; }}
.badge-warning {{ background: #fef3c7; color: #92400e; }}
.badge-success {{ background: #dcfce7; color: #15803d; }}
.badge-info {{ background: #e0f2fe; color: #0369a1; }}
.badge-primary {{ background: #dbeafe; color: #1d4ed8; }}
.clickable {{ cursor: pointer; }}
.sql-detail td, .idx-detail td {{ padding: 0; border-bottom: 1px solid #e2e8f0; }}
.sql-card {{ background: #fafbfc; padding: 20px; margin: 0; }}
.sql-card h5 {{ margin: 12px 0 6px; color: #475569; font-size: 13px; }}
.sql-card .meta {{ display: flex; gap: 16px; margin-top: 12px; font-size: 12px; color: #64748b; }}
.idx-card {{ background: #f8fafc; padding: 20px; }}
.idx-card h5 {{ margin: 12px 0 6px; }}
pre.sql {{ background: #1e293b; color: #e2e8f0; padding: 16px; border-radius: 6px; font-family: "SF Mono", Consolas, monospace; font-size: 13px; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }}
.col-eq {{ font-weight: 600; color: #1d4ed8; }}
.col-rg {{ color: #7c3aed; }}
code {{ background: #f1f5f9; padding: 1px 6px; border-radius: 4px; font-family: "SF Mono", Consolas, monospace; font-size: 13px; }}
pre.sql code {{ background: transparent; color: inherit; }}
.empty {{ text-align: center; padding: 40px; color: #94a3b8; }}
.collapsed .sql-detail, .collapsed .idx-detail {{ display: none; }}
</style>
</head>
<body>
<div class="container">
  <h1>📊 数据库慢查询分析报告</h1>

  <div class="meta-bar">
    <div class="meta-item">
      <span class="meta-label">日志格式</span>
      <span class="meta-value">{format}</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">慢查询总数</span>
      <span class="meta-value">{total}</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">排序维度</span>
      <span class="meta-value">{sort_by}</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">最小耗时</span>
      <span class="meta-value">{min_time:.1}ms</span>
    </div>
    <div class="meta-item">
      <span class="meta-label">生成时间</span>
      <span class="meta-value">{generated_at}</span>
    </div>
  </div>

  <h2>🔴 慢查询 TOP-{top_n} 排行榜</h2>
  <table class="collapsed">
    <thead>
      <tr>
        <th>排名</th>
        <th>指纹</th>
        <th>次数</th>
        <th>总耗时(ms)</th>
        <th>平均(ms)</th>
        <th>P95(ms)</th>
        <th>扫描行</th>
        <th>状态</th>
      </tr>
    </thead>
    <tbody>
      {top_rows}
    </tbody>
  </table>

  <h2>🔧 索引推荐汇总</h2>
  <table class="collapsed">
    <thead>
      <tr>
        <th>#</th>
        <th>表名</th>
        <th>推荐索引列</th>
        <th>类型</th>
        <th>受益SQL数</th>
        <th>收益评分</th>
      </tr>
    </thead>
    <tbody>
      {idx_rows}
    </tbody>
  </table>

  <h2>⚠️ 风险提示汇总</h2>
  <table>
    <thead>
      <tr>
        <th>级别</th>
        <th>表名</th>
        <th>描述</th>
        <th>建议</th>
      </tr>
    </thead>
    <tbody>
      {risk_rows}
    </tbody>
  </table>

<script>
document.querySelectorAll('tr.clickable, tbody tr').forEach(row => {{
  row.addEventListener('click', function() {{
    const toggle = this.dataset.toggle;
    if (toggle) {{
      document.getElementById(toggle)?.classList.toggle('hidden');
    }} else if (this.classList.contains('row-0') || this.classList.contains('row-1') || this.classList.contains('row-2')) {{
      const idx = this.classList.value.match(/row-(\d+)/)?.[1];
      if (idx) {{
        document.getElementById('sql-' + idx)?.classList.toggle('hidden');
      }}
    }}
  }});
}});

document.querySelectorAll('.sql-detail, .idx-detail').forEach(el => {{
  if (!el.id.endsWith('-0') && !el.id.includes('sql-0')) {{
    el.classList.add('hidden');
  }}
}});
</script>
</div>
</body>
</html>"#,
        format = result.format,
        total = result.total_queries_parsed,
        sort_by = result.analysis_params.sort_by,
        min_time = result.analysis_params.min_time_ms,
        generated_at = result.generated_at.format("%Y-%m-%d %H:%M:%S"),
        top_n = top_n,
        top_rows = top_rows,
        idx_rows = idx_rows,
        risk_rows = risk_rows,
    )
}

fn format_number(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn draw_time_chart(dist: &std::collections::BTreeMap<u32, u64>) -> String {
    let max_val = dist.values().copied().max().unwrap_or(1) as f64;
    let blocks = [" ", "▁", "▂", "▃", "▄", "▅", "▆", "▇", "█"];
    
    let mut result = String::new();
    for hour in 0..24 {
        let val = *dist.get(&hour).unwrap_or(&0) as f64;
        let ratio = val / max_val;
        let idx = (ratio * 8.0).round() as usize;
        result.push_str(blocks[idx.min(8)]);
    }
    result.push_str("  (0-23h)");
    result
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

pub fn format_diff_output(diff: &DiffResult, format: OutputFormat, no_color: bool) -> String {
    match format {
        OutputFormat::Json => serde_json::to_string_pretty(diff).unwrap_or_default(),
        OutputFormat::Terminal => format_diff_terminal(diff, no_color),
        OutputFormat::Markdown => format_diff_markdown(diff),
        OutputFormat::Html => format_diff_html(diff),
    }
}

fn format_diff_terminal(diff: &DiffResult, no_color: bool) -> String {
    if no_color {
        colored::control::set_override(false);
    }
    let mut out = String::new();

    out.push_str(&format!("\n{}  两次分析对比报告  {}\n\n",
        "═".repeat(30).bright_blue(),
        "═".repeat(30).bright_blue()
    ));

    let total_change_pct = if diff.summary.total_time_before_ms > 0.0 {
        (diff.summary.total_time_after_ms - diff.summary.total_time_before_ms)
            / diff.summary.total_time_before_ms
            * 100.0
    } else {
        0.0
    };
    let sign = if total_change_pct < 0.0 { "" } else { "+" };
    let change_str = format!("{}{:.1}%", sign, total_change_pct);
    let change_colored = if total_change_pct < -10.0 {
        change_str.green().bold().to_string()
    } else if total_change_pct > 10.0 {
        change_str.red().bold().to_string()
    } else {
        change_str.yellow().to_string()
    };

    out.push_str(&format!("  {} -> {}\n",
        diff.base_timestamp.format("%Y-%m-%d %H:%M").cyan(),
        diff.compare_timestamp.format("%Y-%m-%d %H:%M").cyan()
    ));
    out.push_str(&format!(
        "  总耗时: {:.1}ms -> {:.1}ms ({})\n\n",
        diff.summary.total_time_before_ms,
        diff.summary.total_time_after_ms,
        change_colored
    ));

    out.push_str(&format!(
        "  🆕 {} 新增  |  🗑️  {} 消失  |  ✅ {} 改善  |  ❌ {} 恶化\n\n",
        diff.new_queries.len().to_string().green().bold(),
        diff.disappeared_queries.len().to_string().blue().bold(),
        diff.improved_queries.len().to_string().cyan().bold(),
        diff.worsened_queries.len().to_string().red().bold()
    ));

    if !diff.worsened_queries.is_empty() {
        out.push_str(&format!("{}  恶化的慢查询  {}\n",
            "━".repeat(35).red(),
            "━".repeat(35).red()
        ));
        out.push_str(&format_query_diff_table(&diff.worsened_queries, "恶化"));
        out.push('\n');
    }

    if !diff.improved_queries.is_empty() {
        out.push_str(&format!("{}  改善的慢查询  {}\n",
            "━".repeat(35).green(),
            "━".repeat(35).green()
        ));
        out.push_str(&format_query_diff_table(&diff.improved_queries, "改善"));
        out.push('\n');
    }

    if !diff.new_queries.is_empty() {
        out.push_str(&format!("{}  新增的慢查询 ({} 条)  {}\n",
            "━".repeat(32).yellow(),
            diff.new_queries.len(),
            "━".repeat(32).yellow()
        ));
        for (i, q) in diff.new_queries.iter().take(5).enumerate() {
            out.push_str(&format!(
                "  #{:02}  {:.1}ms x {}  |  {}\n",
                i + 1,
                q.avg_time_ms,
                q.calls,
                &q.fingerprint[..12]
            ));
        }
        out.push('\n');
    }

    if no_color {
        colored::control::unset_override();
    }
    out
}

fn format_query_diff_table(diffs: &[crate::types::QueryDiff], label: &str) -> String {
    let mut table = Table::new();
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec![
        Cell::new("指纹").add_attribute(Attribute::Bold).fg(Color::Cyan),
        Cell::new("耗时变化").add_attribute(Attribute::Bold).fg(Color::Cyan),
        Cell::new("平均变化").add_attribute(Attribute::Bold).fg(Color::Cyan),
        Cell::new("次数变化").add_attribute(Attribute::Bold).fg(Color::Cyan),
    ]);

    let good = label == "改善";
    for d in diffs {
        let fp_short = format!("{}...{}", &d.fingerprint[..6], &d.fingerprint[26..]);
        
        let fmt_pct = |pct: f64| -> String {
            let sign = if pct > 0.0 { "+" } else { "" };
            let s = format!("{}{:.1}%", sign, pct);
            if good {
                if pct < -10.0 { s.green().to_string() } else { s.dimmed().to_string() }
            } else {
                if pct > 10.0 { s.red().to_string() } else { s.yellow().to_string() }
            }
        };

        table.add_row(vec![
            Cell::new(fp_short),
            Cell::new(fmt_pct(d.total_time_change_pct)).set_alignment(CellAlignment::Right),
            Cell::new(fmt_pct(d.avg_time_change_pct)).set_alignment(CellAlignment::Right),
            Cell::new(fmt_pct(d.calls_change_pct)).set_alignment(CellAlignment::Right),
        ]);
    }

    format!("{}\n", table)
}

fn format_diff_markdown(diff: &DiffResult) -> String {
    let mut md = String::new();
    md.push_str("# 两次慢查询分析对比报告\n\n");
    
    let total_change_pct = if diff.summary.total_time_before_ms > 0.0 {
        (diff.summary.total_time_after_ms - diff.summary.total_time_before_ms)
            / diff.summary.total_time_before_ms
            * 100.0
    } else {
        0.0
    };
    
    md.push_str(&format!(
        "| 指标 | 基准 | 对比 | 变化 |\n|------|------|------|------|\n| 总耗时(ms) | {:.1} | {:.1} | {:+.1}% |\n| 慢查询数 | {} | {} | {:+} |\n\n",
        diff.summary.total_time_before_ms,
        diff.summary.total_time_after_ms,
        total_change_pct,
        diff.summary.total_before,
        diff.summary.total_after,
        diff.summary.total_after as i64 - diff.summary.total_before as i64
    ));

    md.push_str("## 恶化的慢查询\n\n");
    if diff.worsened_queries.is_empty() {
        md.push_str("_无_\n\n");
    } else {
        md.push_str("| 指纹 | 耗时变化 | 平均变化 | 次数变化 |\n|---|---|---|---|\n");
        for d in &diff.worsened_queries {
            let fp_short = format!("{}...{}", &d.fingerprint[..8], &d.fingerprint[24..]);
            md.push_str(&format!(
                "| `{}` | {:+.1}% | {:+.1}% | {:+.1}% |\n",
                fp_short, d.total_time_change_pct, d.avg_time_change_pct, d.calls_change_pct
            ));
        }
        md.push('\n');
    }

    md.push_str("## 改善的慢查询\n\n");
    if diff.improved_queries.is_empty() {
        md.push_str("_无_\n\n");
    } else {
        md.push_str("| 指纹 | 耗时变化 | 平均变化 | 次数变化 |\n|---|---|---|---|\n");
        for d in &diff.improved_queries {
            let fp_short = format!("{}...{}", &d.fingerprint[..8], &d.fingerprint[24..]);
            md.push_str(&format!(
                "| `{}` | {:+.1}% | {:+.1}% | {:+.1}% |\n",
                fp_short, d.total_time_change_pct, d.avg_time_change_pct, d.calls_change_pct
            ));
        }
        md.push('\n');
    }

    md
}

fn format_diff_html(diff: &DiffResult) -> String {
    format!(
        r#"<!DOCTYPE html><html><head><title>对比报告</title></head>
<body><pre>{}</pre></body></html>"#,
        serde_json::to_string_pretty(diff).unwrap_or_default()
    )
}

pub fn sort_dimension_from_str(s: &str) -> Option<SortDimension> {
    match s.to_lowercase().as_str() {
        "total-time" | "total_time" | "total" | "总耗时" => Some(SortDimension::TotalTime),
        "avg-time" | "avg_time" | "avg" | "平均耗时" => Some(SortDimension::AvgTime),
        "calls" | "count" | "次数" | "执行次数" => Some(SortDimension::Calls),
        _ => None,
    }
}
