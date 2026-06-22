use crate::types::{JoinCondition, OrderByItem, SqlAnalysis, TableRef, WhereCondition};
use sqlparser::ast::{
    BinaryOperator, Expr, Query, SelectItem, SetExpr, Statement,
};
use sqlparser::dialect::{Dialect, MySqlDialect, PostgreSqlDialect, GenericDialect};
use sqlparser::parser::Parser;

pub struct SqlAnalyzer {
    dialect: Box<dyn Dialect + Send + Sync>,
}

impl SqlAnalyzer {
    pub fn new(is_pg: bool) -> Self {
        if is_pg {
            SqlAnalyzer {
                dialect: Box::new(PostgreSqlDialect {}),
            }
        } else {
            SqlAnalyzer {
                dialect: Box::new(MySqlDialect {}),
            }
        }
    }

    pub fn generic() -> Self {
        SqlAnalyzer {
            dialect: Box::new(GenericDialect {}),
        }
    }

    pub fn analyze(&self, sql: &str) -> Option<SqlAnalysis> {
        let sql_cleaned = preprocess_sql(sql);
        if sql_cleaned.is_empty() {
            return None;
        }

        match Parser::parse_sql(&*self.dialect, &sql_cleaned) {
            Ok(statements) => {
                let mut combined = self.fallback_analysis(&sql_cleaned).unwrap_or_default();
                
                for stmt in statements {
                    self.process_statement_simple(&stmt, &mut combined);
                }
                
                combined.tables.dedup_by(|a, b| a.name == b.name && a.alias == b.alias);
                combined.where_conditions.dedup();
                combined.join_conditions.dedup();
                combined.order_by.dedup_by(|a, b| a.column == b.column);
                combined.group_by.dedup();
                combined.select_columns.dedup();
                
                Some(combined)
            }
            Err(_) => self.fallback_analysis(&sql_cleaned),
        }
    }

    fn process_statement_simple(&self, stmt: &Statement, result: &mut SqlAnalysis) {
        match stmt {
            Statement::Query(query) => {
                self.process_query_simple(query, result);
            }
            _ => {
                let stmt_str = format!("{:?}", stmt);
                let tables_in_stmt = crate::normalizer::extract_table_names(&stmt_str);
                for name in tables_in_stmt {
                    let parts: Vec<&str> = name.split('.').collect();
                    let tref = if parts.len() == 2 {
                        TableRef { schema: Some(parts[0].to_string()), name: parts[1].to_string(), alias: None }
                    } else {
                        TableRef { schema: None, name, alias: None }
                    };
                    if !result.tables.iter().any(|t| t.name == tref.name) {
                        result.tables.push(tref);
                    }
                }
            }
        }
    }

    fn process_query_simple(&self, query: &Query, result: &mut SqlAnalysis) {
        if let Some(with) = &query.with {
            result.has_subquery = true;
            for cte in &with.cte_tables {
                self.process_query_simple(&cte.query, result);
            }
        }
        
        self.process_set_expr_simple(&query.body, result);

        for order in &query.order_by {
            if let Some(col_name) = extract_simple_col_from_expr(&order.expr) {
                if !result.order_by.iter().any(|o| o.column == col_name) {
                    result.order_by.push(OrderByItem {
                        column: col_name,
                        ascending: order.asc.unwrap_or(true),
                    });
                }
            }
        }
    }

    fn process_set_expr_simple(&self, set_expr: &SetExpr, result: &mut SqlAnalysis) {
        match set_expr {
            SetExpr::Select(select) => {
                self.process_select_simple(select, result);
            }
            SetExpr::Query(q) => {
                result.has_subquery = true;
                self.process_query_simple(q, result);
            }
            SetExpr::SetOperation { left, right, .. } => {
                result.has_union = true;
                self.process_set_expr_simple(left, result);
                self.process_set_expr_simple(right, result);
            }
            _ => {}
        }
    }

    fn process_select_simple(&self, select: &sqlparser::ast::Select, result: &mut SqlAnalysis) {
        for item in &select.projection {
            match item {
                SelectItem::UnnamedExpr(expr) => {
                    if let Some(col) = extract_simple_col_from_expr(expr) {
                        if !result.select_columns.contains(&col) {
                            result.select_columns.push(col);
                        }
                    }
                }
                SelectItem::ExprWithAlias { expr, .. } => {
                    if let Some(col) = extract_simple_col_from_expr(expr) {
                        if !result.select_columns.contains(&col) {
                            result.select_columns.push(col);
                        }
                    }
                }
                SelectItem::Wildcard(_) => {
                    result.select_columns.push("*".to_string());
                }
                _ => {}
            }
        }

        for table in &select.from {
            if let Some(name) = get_table_name_from_factor(&table.relation) {
                let alias = table.alias.as_ref().map(|a| a.value.clone());
                let parts: Vec<&str> = name.split('.').collect();
                let tref = if parts.len() == 2 {
                    TableRef { schema: Some(parts[0].to_string()), name: parts[1].to_string(), alias }
                } else {
                    TableRef { schema: None, name, alias }
                };
                if !result.tables.iter().any(|t| t.name == tref.name) {
                    result.tables.push(tref);
                }
            }
            
            for join in &table.joins {
                if let Some(name) = get_table_name_from_factor(&join.relation) {
                    let alias = match &join.relation {
                        sqlparser::ast::TableFactor::Table { alias: join_alias, .. } => {
                            join_alias.as_ref().map(|a| a.value.clone())
                        }
                        _ => None,
                    };
                    let parts: Vec<&str> = name.split('.').collect();
                    let tref = if parts.len() == 2 {
                        TableRef { schema: Some(parts[0].to_string()), name: parts[1].to_string(), alias }
                    } else {
                        TableRef { schema: None, name, alias }
                    };
                    if !result.tables.iter().any(|t| t.name == tref.name) {
                        result.tables.push(tref);
                    }
                }
                
                if let sqlparser::ast::JoinConstraint::On(expr) = &join.constraint {
                    self.process_expr_simple(expr, result);
                    self.extract_join_conditions(expr, result);
                }
            }
        }

        if let Some(sel) = &select.selection {
            self.process_expr_simple(sel, result);
        }

        for group in &select.group_by {
            if let Some(col) = extract_simple_col_from_expr(group) {
                if !result.group_by.contains(&col) {
                    result.group_by.push(col);
                }
            }
        }
    }

    fn process_expr_simple(&self, expr: &Expr, result: &mut SqlAnalysis) {
        match expr {
            Expr::BinaryOp { left, op, right } => {
                match op {
                    BinaryOperator::And | BinaryOperator::Or => {
                        self.process_expr_simple(left, result);
                        self.process_expr_simple(right, result);
                    }
                    BinaryOperator::Eq => {
                        self.add_where_condition(left, right, "=", true, false, result);
                    }
                    BinaryOperator::NotEq => {
                        self.add_where_condition(left, right, "!=", false, true, result);
                    }
                    BinaryOperator::Gt | BinaryOperator::GtEq | BinaryOperator::Lt | BinaryOperator::LtEq => {
                        let op_str = match op {
                            BinaryOperator::Gt => ">",
                            BinaryOperator::GtEq => ">=",
                            BinaryOperator::Lt => "<",
                            BinaryOperator::LtEq => "<=",
                            _ => "?",
                        };
                        self.add_where_condition(left, right, op_str, false, true, result);
                    }
                    _ => {}
                }
            }
            Expr::InList { expr: inner, list, .. } => {
                if !list.is_empty() {
                    if let Some(qc) = extract_qualified_column(inner) {
                        result.where_conditions.push(WhereCondition {
                            table: qc.0,
                            column: qc.1,
                            operator: "IN".to_string(),
                            is_equality: true,
                            is_range: false,
                            is_null_check: false,
                        });
                    }
                }
            }
            Expr::InSubquery { expr: inner, .. } => {
                result.has_subquery = true;
                if let Some(qc) = extract_qualified_column(inner) {
                    result.where_conditions.push(WhereCondition {
                        table: qc.0,
                        column: qc.1,
                        operator: "IN".to_string(),
                        is_equality: true,
                        is_range: false,
                        is_null_check: false,
                    });
                }
            }
            Expr::IsNull(inner) => {
                if let Some(qc) = extract_qualified_column(inner) {
                    result.where_conditions.push(WhereCondition {
                        table: qc.0,
                        column: qc.1,
                        operator: "IS NULL".to_string(),
                        is_equality: false,
                        is_range: false,
                        is_null_check: true,
                    });
                }
            }
            Expr::IsNotNull(inner) => {
                if let Some(qc) = extract_qualified_column(inner) {
                    result.where_conditions.push(WhereCondition {
                        table: qc.0,
                        column: qc.1,
                        operator: "IS NOT NULL".to_string(),
                        is_equality: false,
                        is_range: false,
                        is_null_check: true,
                    });
                }
            }
            Expr::Between { expr: inner, .. } => {
                if let Some(qc) = extract_qualified_column(inner) {
                    result.where_conditions.push(WhereCondition {
                        table: qc.0,
                        column: qc.1,
                        operator: "BETWEEN".to_string(),
                        is_equality: false,
                        is_range: true,
                        is_null_check: false,
                    });
                }
            }
            Expr::Like { expr: inner, negated, .. } => {
                if let Some(qc) = extract_qualified_column(inner) {
                    result.where_conditions.push(WhereCondition {
                        table: qc.0,
                        column: qc.1,
                        operator: if *negated { "NOT LIKE".to_string() } else { "LIKE".to_string() },
                        is_equality: false,
                        is_range: true,
                        is_null_check: false,
                    });
                }
            }
            Expr::Subquery(_) | Expr::Exists { .. } => {
                result.has_subquery = true;
            }
            Expr::UnaryOp { expr: inner, .. } => {
                self.process_expr_simple(inner, result);
            }
            Expr::Nested(inner) => {
                self.process_expr_simple(inner, result);
            }
            _ => {}
        }
    }

    fn add_where_condition(
        &self,
        left: &Expr,
        right: &Expr,
        op: &str,
        is_eq: bool,
        is_range: bool,
        result: &mut SqlAnalysis,
    ) {
        if let Some(qc) = extract_qualified_column(left) {
            if is_value_or_param(right) {
                let wc = WhereCondition {
                    table: qc.0,
                    column: qc.1,
                    operator: op.to_string(),
                    is_equality: is_eq,
                    is_range,
                    is_null_check: false,
                };
                if !result.where_conditions.iter().any(|w| w.column == wc.column && w.operator == wc.operator) {
                    result.where_conditions.push(wc);
                }
                return;
            }
        }
        if let Some(qc) = extract_qualified_column(right) {
            if is_value_or_param(left) {
                let wc = WhereCondition {
                    table: qc.0,
                    column: qc.1,
                    operator: op.to_string(),
                    is_equality: is_eq,
                    is_range,
                    is_null_check: false,
                };
                if !result.where_conditions.iter().any(|w| w.column == wc.column && w.operator == wc.operator) {
                    result.where_conditions.push(wc);
                }
            }
        }
    }

    fn extract_join_conditions(&self, expr: &Expr, result: &mut SqlAnalysis) {
        match expr {
            Expr::BinaryOp { left, op, right } => {
                if matches!(op, BinaryOperator::Eq) {
                    if let (Some(lc), Some(rc)) = (extract_qualified_column(left), extract_qualified_column(right)) {
                        if lc.0.is_some() || rc.0.is_some() {
                            let jc = JoinCondition {
                                left_table: lc.0,
                                left_column: lc.1,
                                right_table: rc.0,
                                right_column: rc.1,
                            };
                            if !result.join_conditions.iter().any(|j| {
                                (j.left_column == jc.left_column && j.right_column == jc.right_column)
                                    || (j.left_column == jc.right_column && j.right_column == jc.left_column)
                            }) {
                                result.join_conditions.push(jc);
                            }
                        }
                    }
                } else if matches!(op, BinaryOperator::And) {
                    self.extract_join_conditions(left, result);
                    self.extract_join_conditions(right, result);
                }
            }
            Expr::Nested(inner) => self.extract_join_conditions(inner, result),
            _ => {}
        }
    }

    fn fallback_analysis(&self, sql: &str) -> Option<SqlAnalysis> {
        let tables = crate::normalizer::extract_table_names(sql);
        
        let where_conditions = extract_where_conditions_regex(sql);
        let order_by = extract_order_by_regex(sql);
        let group_by = extract_group_by_regex(sql);
        let select_columns = extract_select_columns_regex(sql);
        let join_conditions = extract_join_conditions_regex(sql);
        
        let has_subquery = sql.to_uppercase().contains("(SELECT")
            || sql.to_uppercase().contains("WITH");
        let has_union = sql.to_uppercase().contains("UNION");

        let table_refs: Vec<TableRef> = tables
            .into_iter()
            .map(|name| {
                let parts: Vec<&str> = name.split('.').collect();
                if parts.len() == 2 {
                    TableRef {
                        schema: Some(parts[0].to_string()),
                        name: parts[1].to_string(),
                        alias: None,
                    }
                } else {
                    TableRef {
                        schema: None,
                        name,
                        alias: None,
                    }
                }
            })
            .collect();

        Some(SqlAnalysis {
            tables: table_refs,
            where_conditions,
            join_conditions,
            order_by,
            group_by,
            select_columns,
            has_subquery,
            has_union,
        })
    }
}

impl Default for SqlAnalysis {
    fn default() -> Self {
        SqlAnalysis {
            tables: Vec::new(),
            where_conditions: Vec::new(),
            join_conditions: Vec::new(),
            order_by: Vec::new(),
            group_by: Vec::new(),
            select_columns: Vec::new(),
            has_subquery: false,
            has_union: false,
        }
    }
}

fn preprocess_sql(sql: &str) -> String {
    let mut cleaned = sql.trim().to_string();
    if cleaned.ends_with(';') {
        cleaned.pop();
    }
    
    let upper = cleaned.to_uppercase();
    if !upper.starts_with("SELECT") && !upper.starts_with("INSERT") 
        && !upper.starts_with("UPDATE") && !upper.starts_with("DELETE")
        && !upper.starts_with("WITH")
    {
        cleaned = format!("SELECT 1 WHERE EXISTS ({})", cleaned);
    }
    
    cleaned
}

fn get_table_name_from_factor(tf: &sqlparser::ast::TableFactor) -> Option<String> {
    match tf {
        sqlparser::ast::TableFactor::Table { name, alias, .. } => {
            let parts: Vec<String> = name.0.iter().map(|i| i.value.clone()).collect();
            let table_name = parts.last()?.clone();
            let schema = if parts.len() >= 2 {
                parts.get(parts.len() - 2).cloned()
            } else {
                None
            };
            match schema {
                Some(s) => Some(format!("{}.{}", s, table_name)),
                None => Some(table_name),
            }
        }
        _ => None,
    }
}

fn extract_simple_col_from_expr(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Identifier(ident) => Some(ident.value.clone()),
        Expr::CompoundIdentifier(parts) => {
            parts.last().map(|p| p.value.clone())
        }
        _ => None,
    }
}

fn extract_qualified_column(expr: &Expr) -> Option<(Option<String>, String)> {
    match expr {
        Expr::Identifier(ident) => Some((None, ident.value.clone())),
        Expr::CompoundIdentifier(parts) if parts.len() >= 2 => {
            let col = parts.last()?.value.clone();
            let table = parts.get(parts.len() - 2)?.value.clone();
            Some((Some(table), col))
        }
        Expr::CompoundIdentifier(parts) if parts.len() == 1 => {
            Some((None, parts[0].value.clone()))
        }
        _ => None,
    }
}

fn is_value_or_param(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Value(_) | Expr::Placeholder(_) | Expr::UnaryOp { .. } | Expr::Nested(_)
    )
}

fn extract_where_conditions_regex(sql: &str) -> Vec<WhereCondition> {
    let mut conditions = Vec::new();
    
    let where_regex = regex::Regex::new(r"(?is)\bWHERE\s+(.+?)(?:\bGROUP\s+BY\b|\bORDER\s+BY\b|\bLIMIT\b|\bHAVING\b|$)").unwrap();
    
    if let Some(caps) = where_regex.captures(sql) {
        let where_clause = &caps[1];
        
        let eq_regex = regex::Regex::new(r"([a-zA-Z_][a-zA-Z0-9_.]*)\s*=\s*(?:[\?\d]+|'[^']*'|\"[^\"]*\")").unwrap();
        for cap in eq_regex.captures_iter(where_clause) {
            let col = extract_simple_column(&cap[1]);
            let wc = WhereCondition {
                table: col.0,
                column: col.1,
                operator: "=".to_string(),
                is_equality: true,
                is_range: false,
                is_null_check: false,
            };
            if !conditions.iter().any(|w: &WhereCondition| w.column == wc.column && w.operator == wc.operator) {
                conditions.push(wc);
            }
        }
        
        let range_regex = regex::Regex::new(r"([a-zA-Z_][a-zA-Z0-9_.]*)\s*(>=|<=|>|<)\s*").unwrap();
        for cap in range_regex.captures_iter(where_clause) {
            let col = extract_simple_column(&cap[1]);
            let wc = WhereCondition {
                table: col.0,
                column: col.1,
                operator: cap[2].to_string(),
                is_equality: false,
                is_range: true,
                is_null_check: false,
            };
            if !conditions.iter().any(|w: &WhereCondition| w.column == wc.column && w.operator == wc.operator) {
                conditions.push(wc);
            }
        }
        
        let in_regex = regex::Regex::new(r"([a-zA-Z_][a-zA-Z0-9_.]*)\s+IN\s*\(").unwrap();
        for cap in in_regex.captures_iter(where_clause) {
            let col = extract_simple_column(&cap[1]);
            let wc = WhereCondition {
                table: col.0,
                column: col.1,
                operator: "IN".to_string(),
                is_equality: true,
                is_range: false,
                is_null_check: false,
            };
            if !conditions.iter().any(|w: &WhereCondition| w.column == wc.column && w.operator == wc.operator) {
                conditions.push(wc);
            }
        }
    }
    
    conditions
}

fn extract_simple_column(s: &str) -> (Option<String>, String) {
    let parts: Vec<&str> = s.split('.').collect();
    match parts.len() {
        1 => (None, parts[0].to_string()),
        2 => (Some(parts[0].to_string()), parts[1].to_string()),
        3 => (Some(parts[1].to_string()), parts[2].to_string()),
        _ => (None, s.to_string()),
    }
}

fn extract_order_by_regex(sql: &str) -> Vec<OrderByItem> {
    let mut items = Vec::new();
    let order_regex = regex::Regex::new(r"(?is)\bORDER\s+BY\s+(.+?)(?:\bLIMIT\b|$)").unwrap();
    
    if let Some(caps) = order_regex.captures(sql) {
        let order_clause = &caps[1];
        for part in order_clause.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let upper = part.to_uppercase();
            let asc = !upper.ends_with("DESC");
            let col_part = if upper.ends_with("DESC") {
                &part[..part.len() - 4]
            } else if upper.ends_with("ASC") {
                &part[..part.len() - 3]
            } else {
                part
            };
            let col_name = col_part.trim().trim_matches('`').trim_matches('"').to_string();
            if !col_name.is_empty() {
                items.push(OrderByItem {
                    column: col_name,
                    ascending: asc,
                });
            }
        }
    }
    
    items
}

fn extract_group_by_regex(sql: &str) -> Vec<String> {
    let mut items = Vec::new();
    let group_regex = regex::Regex::new(r"(?is)\bGROUP\s+BY\s+(.+?)(?:\bHAVING\b|\bORDER\s+BY\b|\bLIMIT\b|$)").unwrap();
    
    if let Some(caps) = group_regex.captures(sql) {
        let group_clause = &caps[1];
        for part in group_clause.split(',') {
            let part = part.trim().trim_matches('`').trim_matches('"').to_string();
            if !part.is_empty() && !items.contains(&part) {
                items.push(part);
            }
        }
    }
    
    items
}

fn extract_select_columns_regex(sql: &str) -> Vec<String> {
    let mut items = Vec::new();
    let select_regex = regex::Regex::new(r"(?is)\bSELECT\s+(.+?)\bFROM\b").unwrap();
    
    if let Some(caps) = select_regex.captures(sql) {
        let select_clause = &caps[1];
        if select_clause.contains('*') {
            items.push("*".to_string());
        } else {
            for part in select_clause.split(',') {
                let part = part.trim();
                if let Some(idx) = part.to_uppercase().find(" AS ") {
                    let col = part[..idx].trim().trim_matches('`').trim_matches('"').to_string();
                    if !col.is_empty() && !items.contains(&col) {
                        items.push(col);
                    }
                } else {
                    let col = part.trim_matches('`').trim_matches('"').to_string();
                    if !col.is_empty() && !items.contains(&col) {
                        items.push(col);
                    }
                }
            }
        }
    }
    
    items
}

fn extract_join_conditions_regex(sql: &str) -> Vec<JoinCondition> {
    let mut conditions = Vec::new();
    let join_on_regex = regex::Regex::new(r"(?is)\bJOIN\s+\S+(?:\s+\S+)?\s+ON\s+([A-Za-z0-9_. =,()']+?)(?:\bAND\b|\bGROUP\b|\bORDER\b|\bWHERE\b|\bLIMIT\b|$)").unwrap();
    
    for caps in join_on_regex.captures_iter(sql) {
        let on_clause = &caps[1];
        let eq_regex = regex::Regex::new(r"([a-zA-Z_][a-zA-Z0-9_.]*)\s*=\s*([a-zA-Z_][a-zA-Z0-9_.]*)").unwrap();
        
        if let Some(eq_cap) = eq_regex.captures(on_clause) {
            let left = extract_simple_column(&eq_cap[1]);
            let right = extract_simple_column(&eq_cap[2]);
            if left.0.is_some() || right.0.is_some() {
                conditions.push(JoinCondition {
                    left_table: left.0,
                    left_column: left.1,
                    right_table: right.0,
                    right_column: right.1,
                });
            }
        }
    }
    
    conditions
}

fn extract_column_name(idents: &[sqlparser::ast::Ident]) -> Option<String> {
    idents.last().map(|i| i.value.clone())
}
