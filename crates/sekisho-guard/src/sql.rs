//! Read-only SQL check. Every construct is refused unless it is matched here explicitly.

use crate::sinks::{SinkViolation, refuse};
use sqlparser::ast::*;
use sqlparser::dialect::{Dialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer, Whitespace};
use std::ops::ControlFlow;

type Result<T = ()> = std::result::Result<T, SinkViolation>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqlDialect {
    Sqlite,
    Postgres,
    Mysql,
}

impl SqlDialect {
    fn parser(self) -> &'static dyn Dialect {
        match self {
            Self::Sqlite => &SQLiteDialect {},
            Self::Postgres => &PostgreSqlDialect {},
            Self::Mysql => &MySqlDialect {},
        }
    }
}

const MAX_BYTES: usize = 50_000;
const MAX_TOKENS: usize = 5_000;
/// A chain such as `1+1+1+...` parses into a tree as deep as it is long, so the tree gets a stack to match.
const STACK: usize = 256 << 20;

/// Scalar and aggregate functions without side effects, file access or large allocations.
const FUNCTIONS: &[&str] = &[
    "abs",
    "avg",
    "bool_and",
    "bool_or",
    "ceil",
    "ceiling",
    "char_length",
    "coalesce",
    "concat",
    "concat_ws",
    "count",
    "cume_dist",
    "current_date",
    "current_time",
    "current_timestamp",
    "date",
    "date_add",
    "date_format",
    "date_part",
    "date_sub",
    "date_trunc",
    "datediff",
    "datetime",
    "day",
    "dayofmonth",
    "dayofweek",
    "dense_rank",
    "exp",
    "extract",
    "first_value",
    "floor",
    "greatest",
    "group_concat",
    "hour",
    "if",
    "ifnull",
    "iif",
    "instr",
    "julianday",
    "lag",
    "last_value",
    "lead",
    "least",
    "left",
    "length",
    "ln",
    "log",
    "lower",
    "ltrim",
    "max",
    "min",
    "minute",
    "mod",
    "month",
    "now",
    "ntile",
    "nullif",
    "percent_rank",
    "position",
    "pow",
    "power",
    "quarter",
    "rank",
    "replace",
    "right",
    "round",
    "row_number",
    "rtrim",
    "second",
    "sign",
    "sqrt",
    "stddev",
    "strftime",
    "string_agg",
    "strpos",
    "substr",
    "substring",
    "sum",
    "time",
    "to_char",
    "total",
    "trim",
    "upper",
    "variance",
    "week",
    "year",
];

/// Return a regenerated single read-only SELECT over allowed tables, or refuse.
///
/// Execute the returned text, not the input: regeneration drops comments a server might execute.
/// Pair it with a read-only database role. Table names match as the dialect compares them, so list them as stored.
pub fn check_sql(sql: &str, tables: &[String], dialect: SqlDialect) -> Result<String> {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(scope, || {
                let out = regenerate(sql, tables, dialect)?;
                check_tokens(&out, dialect)?;
                // The text must mean to a parser what the checked tree meant; `- -1` for one prints as a comment.
                if regenerate(&out, tables, dialect)? != out {
                    return refuse("SQL does not survive regeneration");
                }
                Ok(out)
            })
            .map_err(|e| SinkViolation(format!("cannot start the SQL check: {e}")))?
            .join()
            .unwrap_or_else(|_| refuse("SQL check failed"))
    })
}

fn regenerate(sql: &str, tables: &[String], dialect: SqlDialect) -> Result<String> {
    // Servers disagree with parsers, and with their own settings, about backslash escapes.
    if sql.len() > MAX_BYTES || sql.contains(['\\', '\0']) {
        return refuse("SQL is too long or contains a backslash or NUL");
    }
    let syntax = |_| SinkViolation(format!("SQL does not parse as {dialect:?}"));
    let tokens = Tokenizer::new(dialect.parser(), sql).tokenize_with_location().map_err(|e| syntax(e.into()))?;
    if tokens.len() > MAX_TOKENS {
        return refuse("SQL is too long");
    }
    let mut statements = Parser::new(dialect.parser()).with_tokens_with_locations(tokens).parse_statements().map_err(syntax)?;
    let (Some(statement), true) = (statements.pop(), statements.is_empty()) else {
        return refuse("exactly one SQL statement is allowed");
    };
    let Statement::Query(query) = &statement else {
        return refuse("only SELECT is allowed");
    };
    let mut check =
        Check { dialect, tables: tables.iter().map(|t| t.split('.').map(|p| check_case(p, dialect)).collect()).collect(), ctes: Vec::new(), relations: 0 };
    check.query(query)?;
    let mut seen = 0;
    let _: ControlFlow<()> = visit_relations(&statement, |_| {
        seen += 1;
        ControlFlow::Continue(())
    });
    if seen != check.relations {
        return refuse("SQL names a table in a place that is not understood");
    }
    Ok(statement.to_string())
}

/// SQLite compares names without case; the other two compare what is stored.
fn check_case(name: &str, dialect: SqlDialect) -> String {
    if dialect == SqlDialect::Sqlite { name.to_ascii_lowercase() } else { name.to_string() }
}

/// The regenerated text may hold only plain words, plain strings and operators.
fn check_tokens(sql: &str, dialect: SqlDialect) -> Result {
    let tokens = Tokenizer::new(dialect.parser(), sql).tokenize().map_err(|_| SinkViolation("SQL does not survive regeneration".into()))?;
    for token in tokens {
        let ok = match &token {
            Token::Word(w) => match w.quote_style {
                None => w.value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                Some(q @ ('"' | '`')) => !w.value.contains(q) && !w.value.contains(char::is_control),
                Some(_) => false,
            },
            Token::Whitespace(Whitespace::SingleLineComment { .. } | Whitespace::MultiLineComment(_)) | Token::Char(_) => false,
            _ => true,
        };
        if !ok {
            return refuse(format!("SQL token not allowed: {token}"));
        }
    }
    Ok(())
}

struct Check {
    dialect: SqlDialect,
    tables: Vec<Vec<String>>,
    /// Names visible at this point, innermost last.
    ctes: Vec<String>,
    relations: usize,
}

impl Check {
    fn fold(&self, ident: &Ident) -> Result<String> {
        match (ident.quote_style, self.dialect) {
            (None, SqlDialect::Postgres) | (None | Some('"' | '`'), SqlDialect::Sqlite) => Ok(ident.value.to_ascii_lowercase()),
            (None | Some('`'), SqlDialect::Mysql) | (Some('"'), SqlDialect::Postgres) => Ok(ident.value.clone()),
            _ => refuse(format!("identifier quoting not allowed: {ident}")),
        }
    }

    fn table(&mut self, name: &ObjectName) -> Result {
        let mut parts = Vec::new();
        for part in &name.0 {
            let ObjectNamePart::Identifier(ident) = part else {
                return refuse("computed table names are not allowed");
            };
            parts.push(self.fold(ident)?);
        }
        if !matches!(parts.as_slice(), [one] if self.ctes.contains(one)) && !self.tables.contains(&parts) {
            return refuse(format!("table not allowed: {name}"));
        }
        self.relations += 1;
        Ok(())
    }

    fn query(&mut self, query: &Query) -> Result {
        let Query { with, body, order_by, limit_clause, fetch, locks, for_clause, settings, format_clause, pipe_operators } = query;
        if fetch.is_some() || !locks.is_empty() || for_clause.is_some() || settings.is_some() || format_clause.is_some() || !pipe_operators.is_empty() {
            return refuse("SQL clause not allowed after the SELECT");
        }
        let outer = self.ctes.len();
        if let Some(With { with_token: _, recursive, cte_tables }) = with {
            for Cte { alias, query, from, materialized: _, closing_paren_token: _ } in cte_tables {
                if from.is_some() {
                    return refuse("CTE form not allowed");
                }
                self.alias(Some(alias))?;
                let name = self.fold(&alias.name)?;
                // `WITH t AS (SELECT * FROM t)` reads the real t unless the WITH is recursive.
                if *recursive {
                    self.ctes.push(name);
                    self.query(query)?;
                } else {
                    self.query(query)?;
                    self.ctes.push(name);
                }
            }
        }
        self.set_expr(body)?;
        if let Some(OrderBy { kind, interpolate }) = order_by {
            let (OrderByKind::Expressions(keys), None) = (kind, interpolate) else {
                return refuse("ORDER BY form not allowed");
            };
            self.order_by(keys)?;
        }
        match limit_clause {
            None => {}
            Some(LimitClause::LimitOffset { limit, offset, limit_by }) if limit_by.is_empty() => {
                self.exprs(limit)?;
                self.exprs(offset.as_ref().map(|o| &o.value))?;
            }
            Some(LimitClause::OffsetCommaLimit { offset, limit }) => self.exprs([offset, limit])?,
            Some(_) => return refuse("LIMIT form not allowed"),
        }
        self.ctes.truncate(outer);
        Ok(())
    }

    fn set_expr(&mut self, body: &SetExpr) -> Result {
        match body {
            SetExpr::Select(select) => self.select(select),
            SetExpr::Query(query) => self.query(query),
            SetExpr::SetOperation { left, op: _, set_quantifier: _, right } => {
                self.set_expr(left)?;
                self.set_expr(right)
            }
            SetExpr::Values(Values { explicit_row: _, value_keyword: _, rows }) => rows.iter().try_for_each(|row| self.exprs(&row.content)),
            SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_) | SetExpr::Table(_) => refuse("only SELECT is allowed"),
        }
    }

    fn select(&mut self, select: &Select) -> Result {
        // No `..`: a field added by a parser upgrade must be classified before this compiles.
        let Select {
            select_token: _,
            optimizer_hints,
            distinct,
            select_modifiers,
            top,
            top_before_distinct: _,
            projection,
            exclude,
            into,
            from,
            lateral_views,
            prewhere,
            selection,
            connect_by,
            group_by,
            cluster_by,
            distribute_by,
            sort_by,
            having,
            named_window,
            qualify,
            window_before_qualify: _,
            value_table_mode,
            flavor,
        } = select;
        if into.is_some() {
            return refuse("SELECT INTO is not allowed");
        }
        if !optimizer_hints.is_empty()
            || select_modifiers.is_some()
            || top.is_some()
            || exclude.is_some()
            || !lateral_views.is_empty()
            || prewhere.is_some()
            || !connect_by.is_empty()
            || !cluster_by.is_empty()
            || !distribute_by.is_empty()
            || !sort_by.is_empty()
            || qualify.is_some()
            || value_table_mode.is_some()
            || *flavor != SelectFlavor::Standard
        {
            return refuse("SQL clause not allowed in SELECT");
        }
        if let Some(Distinct::On(keys)) = distinct {
            self.exprs(keys)?;
        }
        for item in projection {
            match item {
                SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, alias: _ } => self.expr(expr)?,
                SelectItem::Wildcard(options) | SelectItem::QualifiedWildcard(SelectItemQualifiedWildcardKind::ObjectName(_), options) => wildcard(options)?,
                _ => return refuse("SELECT item not allowed"),
            }
        }
        from.iter().try_for_each(|t| self.joins(t))?;
        self.exprs(selection)?;
        match group_by {
            GroupByExpr::Expressions(keys, modifiers) if modifiers.is_empty() => self.exprs(keys)?,
            _ => return refuse("GROUP BY form not allowed"),
        }
        self.exprs(having)?;
        for NamedWindowDefinition(_, window) in named_window {
            if let NamedWindowExpr::WindowSpec(spec) = window {
                self.window(spec)?;
            }
        }
        Ok(())
    }

    fn joins(&mut self, table: &TableWithJoins) -> Result {
        self.factor(&table.relation)?;
        for Join { relation, global, join_operator } in &table.joins {
            use JoinOperator::*;
            if *global {
                return refuse("join form not allowed");
            }
            self.factor(relation)?;
            match join_operator {
                Join(c) | Inner(c) | Left(c) | LeftOuter(c) | Right(c) | RightOuter(c) | FullOuter(c) | CrossJoin(c) | StraightJoin(c) => match c {
                    JoinConstraint::On(expr) => self.expr(expr)?,
                    JoinConstraint::Using(_) | JoinConstraint::Natural | JoinConstraint::None => {}
                    JoinConstraint::UsingAlias(..) => return refuse("join form not allowed"),
                },
                _ => return refuse("join form not allowed"),
            }
        }
        Ok(())
    }

    fn factor(&mut self, factor: &TableFactor) -> Result {
        match factor {
            TableFactor::Table {
                name,
                alias,
                args: None,
                with_hints,
                version: None,
                with_ordinality: false,
                partitions,
                json_path: None,
                sample: None,
                index_directives,
                inheritance: None,
            } if with_hints.is_empty() && partitions.is_empty() && index_directives.is_empty() => {
                self.alias(alias.as_ref())?;
                self.table(name)
            }
            TableFactor::Derived { lateral: _, subquery, alias, sample: None } => {
                self.alias(alias.as_ref())?;
                self.query(subquery)
            }
            TableFactor::NestedJoin { table_with_joins, alias } => {
                self.alias(alias.as_ref())?;
                self.joins(table_with_joins)
            }
            _ => refuse("table functions and table modifiers are not allowed"),
        }
    }

    fn alias(&self, alias: Option<&TableAlias>) -> Result {
        match alias {
            Some(a) if a.at.is_some() || a.columns.iter().any(|c| c.data_type.is_some()) => refuse("table alias form not allowed"),
            _ => Ok(()),
        }
    }

    fn order_by(&mut self, keys: &[OrderByExpr]) -> Result {
        for OrderByExpr { expr, options, with_fill } in keys {
            if with_fill.is_some() || matches!(options.sort, Some(OrderBySort::Using(_))) {
                return refuse("ORDER BY form not allowed");
            }
            self.expr(expr)?;
        }
        Ok(())
    }

    fn window(&mut self, spec: &WindowSpec) -> Result {
        let WindowSpec { window_name: _, partition_by, order_by, window_frame } = spec;
        self.exprs(partition_by)?;
        self.order_by(order_by)?;
        if let Some(WindowFrame { units: _, start_bound, end_bound }) = window_frame {
            for bound in std::iter::once(start_bound).chain(end_bound) {
                if let WindowFrameBound::Preceding(Some(expr)) | WindowFrameBound::Following(Some(expr)) = bound {
                    self.expr(expr)?;
                }
            }
        }
        Ok(())
    }

    fn exprs<'a>(&mut self, exprs: impl IntoIterator<Item = &'a Expr>) -> Result {
        exprs.into_iter().try_for_each(|e| self.expr(e))
    }

    fn expr(&mut self, expr: &Expr) -> Result {
        match expr {
            Expr::Identifier(_) | Expr::CompoundIdentifier(_) => Ok(()),
            Expr::Value(value) => literal(&value.value),
            Expr::TypedString(TypedString { data_type, value, uses_odbc_syntax: false }) => {
                data_type_ok(data_type)?;
                literal(&value.value)
            }
            Expr::Nested(e)
            | Expr::IsFalse(e)
            | Expr::IsNotFalse(e)
            | Expr::IsTrue(e)
            | Expr::IsNotTrue(e)
            | Expr::IsNull(e)
            | Expr::IsNotNull(e)
            | Expr::IsUnknown(e)
            | Expr::IsNotUnknown(e)
            | Expr::Extract { field: _, syntax: _, expr: e } => self.expr(e),
            Expr::IsDistinctFrom(a, b) | Expr::IsNotDistinctFrom(a, b) | Expr::Position { expr: a, r#in: b } => self.exprs([&**a, b]),
            Expr::Between { expr, negated: _, low, high } => self.exprs([&**expr, low, high]),
            Expr::In { expr, target, negated: _, global: false } => {
                self.expr(expr)?;
                match target {
                    InTarget::List(items) => self.exprs(items),
                    InTarget::Subquery(query) => self.query(query),
                    _ => refuse("IN takes a list or a subquery"),
                }
            }
            Expr::BinaryOp { left, op, right } => {
                use BinaryOperator::*;
                if !matches!(
                    op,
                    Plus | Minus
                        | Multiply
                        | Divide
                        | Modulo
                        | StringConcat
                        | Gt
                        | Lt
                        | GtEq
                        | LtEq
                        | Spaceship
                        | Eq
                        | NotEq
                        | And
                        | Or
                        | Xor
                        | BitwiseOr
                        | BitwiseAnd
                        | MyIntegerDivide
                        | Arrow
                        | LongArrow
                        | Is
                        | IsNot
                ) {
                    return refuse(format!("SQL operator not allowed: {op}"));
                }
                self.exprs([&**left, right])
            }
            Expr::UnaryOp { op: UnaryOperator::Plus | UnaryOperator::Minus | UnaryOperator::Not, expr } => self.expr(expr),
            Expr::Like { negated: _, any: false, expr, pattern, escape_char } | Expr::ILike { negated: _, any: false, expr, pattern, escape_char } => {
                self.exprs([&**expr, pattern])?;
                self.exprs(escape_char.as_deref())
            }
            Expr::Cast { kind: CastKind::Cast | CastKind::DoubleColon, expr, data_type, format: None } => {
                data_type_ok(data_type)?;
                self.expr(expr)
            }
            Expr::Ceil { expr, field: _ } | Expr::Floor { expr, field: _ } => self.expr(expr),
            Expr::Substring { expr, substring_from, substring_for, special: _, shorthand: _ } => {
                self.expr(expr)?;
                self.exprs(substring_from.as_deref())?;
                self.exprs(substring_for.as_deref())
            }
            Expr::Trim { trim_where: _, trim_what, expr, trim_characters } => {
                self.exprs(trim_what.as_deref())?;
                self.expr(expr)?;
                self.exprs(trim_characters.iter().flatten())
            }
            Expr::Function(function) => self.function(function),
            Expr::Case { case_token: _, end_token: _, operand, conditions, else_result } => {
                self.exprs(operand.as_deref())?;
                for CaseWhen { condition, result } in conditions {
                    self.exprs([condition, result])?;
                }
                self.exprs(else_result.as_deref())
            }
            Expr::Exists { subquery, negated: _ } | Expr::Subquery(subquery) => self.query(subquery),
            Expr::Tuple(items) => self.exprs(items),
            Expr::Interval(Interval { value, leading_field: _, leading_precision: _, last_field: _, fractional_seconds_precision: _ }) => self.expr(value),
            other => refuse(format!("SQL expression not allowed: {}", clip(&other.to_string()))),
        }
    }

    fn function(&mut self, function: &Function) -> Result {
        let Function { name, uses_odbc_syntax, parameters, args, within_group, filter, null_treatment: _, over } = function;
        // A quoted or qualified name can select a different, user-defined function.
        let known = matches!(name.0.as_slice(), [ObjectNamePart::Identifier(Ident { value, quote_style: None, .. })]
            if FUNCTIONS.contains(&value.to_ascii_lowercase().as_str()));
        if !known || *uses_odbc_syntax || !matches!(parameters, FunctionArguments::None) {
            return refuse(format!("SQL function not allowed: {}", clip(&name.to_string())));
        }
        match args {
            FunctionArguments::None => {}
            FunctionArguments::Subquery(query) => self.query(query)?,
            FunctionArguments::List(FunctionArgumentList { duplicate_treatment: _, args, clauses }) => {
                for arg in args {
                    match arg {
                        FunctionArg::Unnamed(FunctionArgExpr::Expr(e)) => self.expr(e)?,
                        FunctionArg::Unnamed(FunctionArgExpr::Wildcard) => {}
                        _ => return refuse("function argument form not allowed"),
                    }
                }
                for clause in clauses {
                    match clause {
                        FunctionArgumentClause::OrderBy(keys) => self.order_by(keys)?,
                        FunctionArgumentClause::Separator(value) => literal(&value.value)?,
                        _ => return refuse("function clause not allowed"),
                    }
                }
            }
        }
        self.order_by(within_group)?;
        self.exprs(filter.as_deref())?;
        match over {
            Some(WindowType::WindowSpec(spec)) => self.window(spec),
            Some(WindowType::NamedWindow(_)) | None => Ok(()),
        }
    }
}

fn wildcard(options: &WildcardAdditionalOptions) -> Result {
    let WildcardAdditionalOptions { wildcard_token: _, opt_ilike, opt_exclude, opt_except, opt_replace, opt_rename, opt_alias } = options;
    if opt_ilike.is_some() || opt_exclude.is_some() || opt_except.is_some() || opt_replace.is_some() || opt_rename.is_some() || opt_alias.is_some() {
        return refuse("wildcard options are not allowed");
    }
    Ok(())
}

fn literal(value: &Value) -> Result {
    match value {
        Value::Number(..) | Value::SingleQuotedString(_) | Value::DoubleQuotedString(_) | Value::Boolean(_) | Value::Null => Ok(()),
        other => refuse(format!("SQL literal form not allowed: {}", clip(&other.to_string()))),
    }
}

fn data_type_ok(data_type: &DataType) -> Result {
    use DataType::*;
    match data_type {
        Char(_)
        | Varchar(_)
        | CharacterVarying(_)
        | Text
        | Numeric(_)
        | Decimal(_)
        | Float(_)
        | Real
        | Double(_)
        | DoublePrecision
        | SmallInt(_)
        | Int(_)
        | Integer(_)
        | BigInt(_)
        | Signed
        | SignedInteger
        | Unsigned
        | UnsignedInteger
        | Bool
        | Boolean
        | Date
        | Time(..)
        | Datetime(_)
        | Timestamp(..)
        | Interval { .. } => Ok(()),
        other => refuse(format!("SQL type not allowed: {}", clip(&other.to_string()))),
    }
}

fn clip(text: &str) -> String {
    text.chars().take(80).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use SqlDialect::*;

    const ALL: [SqlDialect; 3] = [Sqlite, Postgres, Mysql];

    fn check(sql: &str, dialect: SqlDialect) -> Result<String> {
        check_sql(sql, &["orders".into(), "sales.items".into()], dialect)
    }

    #[track_caller]
    fn ok(sql: &str, dialects: &[SqlDialect]) {
        for d in dialects {
            check(sql, *d).unwrap_or_else(|e| panic!("{d:?}: {sql}: {e}"));
        }
    }

    #[track_caller]
    fn no(sql: &str, dialects: &[SqlDialect]) {
        for d in dialects {
            if let Ok(out) = check(sql, *d) {
                panic!("{d:?} allowed: {sql} -> {out}");
            }
        }
    }

    #[test]
    fn ordinary_queries_pass() {
        for sql in [
            "SELECT 1",
            "SELECT * FROM orders",
            "SELECT o.id, count(*) AS n FROM orders o WHERE o.total >= 10.5 AND o.name LIKE 'a%' GROUP BY o.id HAVING count(*) > 1 ORDER BY n DESC LIMIT 5 OFFSET 2",
            "SELECT * FROM orders a LEFT JOIN sales.items b ON a.id = b.order_id",
            "SELECT * FROM orders WHERE id IN (SELECT order_id FROM sales.items) OR NOT EXISTS (SELECT 1 FROM orders)",
            "WITH big AS (SELECT * FROM orders WHERE total > 5), two AS (SELECT * FROM big) SELECT * FROM two",
            "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM n WHERE x < 5) SELECT x FROM n",
            "SELECT CASE WHEN total IS NULL THEN 'none' ELSE 'it''s; -- fine' END FROM orders",
            "SELECT row_number() OVER (PARTITION BY a ORDER BY b) FROM orders",
            "SELECT CAST(total AS CHAR), coalesce(a, -1) FROM orders UNION SELECT a, b FROM (SELECT 1 AS a, 2 AS b) q",
            "SELECT * FROM orders;",
        ] {
            ok(sql, &ALL);
        }
    }

    #[test]
    fn writes_and_side_effects_are_refused() {
        for sql in [
            "",
            ";",
            "SELECT 1; SELECT 2",
            "SELECT 1; DROP TABLE orders",
            "INSERT INTO orders VALUES (1)",
            "UPDATE orders SET a = 1",
            "DELETE FROM orders",
            "DROP TABLE orders",
            "CREATE TABLE x AS SELECT * FROM orders",
            "SELECT * INTO x FROM orders",
            "SELECT * FROM orders FOR UPDATE",
            "SELECT * FROM orders FOR SHARE",
            "EXPLAIN SELECT 1",
            "PRAGMA table_info(orders)",
            "ATTACH DATABASE 'x' AS y",
            "SET a = 1",
            "TABLE orders",
            "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d",
            "WITH d AS (INSERT INTO orders VALUES (1) RETURNING *) SELECT * FROM d",
            "COPY orders TO '/tmp/x'",
            "CALL f()",
            "SELECT * FROM orders SETTINGS x = 1",
            "SELECT * FROM orders FORMAT JSON",
            "VACUUM",
            "SELECT * FROM orders FETCH FIRST 1 ROWS ONLY",
        ] {
            no(sql, &ALL);
        }
        no("SELECT * FROM orders INTO OUTFILE '/tmp/x'", &[Mysql]);
        no("SELECT 'x' INTO DUMPFILE '/tmp/x'", &[Mysql]);
        no("SELECT @a := 1", &[Mysql]);
        no("SELECT @@version", &[Mysql]);
        no("SELECT id INTO @a FROM orders", &[Mysql]);
    }

    #[test]
    fn functions_come_from_the_list() {
        for sql in [
            "SELECT load_extension('x')",
            "SELECT load_file('/etc/passwd')",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT pg_sleep(9)",
            "SELECT sleep(9)",
            "SELECT lo_import('/etc/passwd')",
            "SELECT query_to_xml('select * from secret', true, true, '')",
            "SELECT randomblob(999999999)",
            "SELECT pg_catalog.lower('x')",
            "SELECT benchmark(1, 2)",
            "SELECT nextval('s')",
            "SELECT current_setting('x')",
            "SELECT * FROM orders ORDER BY pg_sleep(9)",
            "SELECT count(*) FILTER (WHERE pg_sleep(1) IS NULL) FROM orders",
            "SELECT * FROM orders LIMIT (SELECT count(*) FROM secret)",
            "SELECT sum(a) OVER (ORDER BY pg_sleep(1)) FROM orders",
        ] {
            no(sql, &ALL);
        }
        no("SELECT \"lower\"('x')", &[Postgres, Sqlite]);
        ok("SELECT LOWER(name), Count(DISTINCT id) FROM orders", &ALL);
    }

    #[test]
    fn every_table_is_found() {
        for sql in [
            "SELECT * FROM secret",
            "SELECT * FROM orders, secret",
            "SELECT * FROM orders JOIN secret ON true",
            "SELECT (SELECT max(a) FROM secret)",
            "SELECT * FROM orders WHERE EXISTS (SELECT 1 FROM secret)",
            "SELECT * FROM (SELECT * FROM secret) s",
            "SELECT 1 UNION SELECT a FROM secret",
            "SELECT CASE WHEN (SELECT 1 FROM secret) = 1 THEN 1 END",
            "SELECT * FROM orders ORDER BY (SELECT a FROM secret)",
            "SELECT * FROM orders GROUP BY (SELECT a FROM secret)",
            "SELECT * FROM orders o JOIN orders p ON o.a = (SELECT a FROM secret)",
            "SELECT * FROM (orders JOIN secret ON true)",
            "VALUES ((SELECT a FROM secret))",
            "SELECT * FROM orders WHERE a IN secret",
            "SELECT * FROM other.orders",
            "SELECT * FROM items",
            "SELECT * FROM sqlite_master",
            "SELECT * FROM information_schema.tables",
            "SELECT * FROM pragma_table_info('orders')",
            "SELECT * FROM generate_series(1, 9)",
            "SELECT * FROM json_each('[1]')",
            "SELECT * FROM orders LIMIT 1 OFFSET (SELECT 1 FROM secret)",
            "SELECT concat((SELECT a FROM secret), 'x')",
        ] {
            no(sql, &ALL);
        }
    }

    #[test]
    fn cte_scope() {
        for sql in [
            "WITH secret AS (SELECT * FROM secret) SELECT * FROM secret",
            "WITH a AS (SELECT * FROM secret), secret AS (SELECT 1) SELECT * FROM a",
            "SELECT * FROM (WITH secret AS (SELECT 1 AS x) SELECT * FROM secret) q, secret",
            "WITH a AS (WITH secret AS (SELECT 1) SELECT * FROM secret) SELECT * FROM secret",
            "(WITH secret AS (SELECT 1) SELECT * FROM secret) UNION SELECT * FROM secret",
            "WITH secret AS (SELECT 1) SELECT * FROM main.secret",
        ] {
            no(sql, &ALL);
        }
        ok("WITH orders AS (SELECT * FROM orders) SELECT * FROM orders", &ALL);
        ok("WITH a AS (SELECT 1 AS x) SELECT * FROM orders WHERE id IN (SELECT x FROM a)", &ALL);
        // Quoted "Secret" is another table than secret in PostgreSQL, the same one in SQLite.
        no("WITH secret AS (SELECT 1) SELECT * FROM \"Secret\"", &[Postgres]);
        no("WITH \"Secret\" AS (SELECT 1) SELECT * FROM Secret", &[Postgres]);
        ok("WITH \"Secret\" AS (SELECT 1) SELECT * FROM secret", &[Sqlite]);
        no("WITH secret AS (SELECT 1) SELECT * FROM SECRET", &[Mysql]);
    }

    #[test]
    fn table_names_compare_as_the_server_does() {
        ok("SELECT * FROM ORDERS", &[Sqlite, Postgres]);
        no("SELECT * FROM ORDERS", &[Mysql]); // case-sensitive on Linux servers
        ok("SELECT * FROM \"orders\"", &[Sqlite, Postgres]);
        no("SELECT * FROM \"Orders\"", &[Postgres]);
        ok("SELECT * FROM `orders`", &[Mysql, Sqlite]);
        no("SELECT * FROM 'secret'", &ALL);
        no("SELECT * FROM [secret]", &ALL);
        no("SELECT * FROM \"sales.items\"", &ALL);
        no("SELECT * FROM \"orders\"", &[Mysql]);
        no("SELECT * FROM ord\u{212a}ers", &ALL);
    }

    #[test]
    fn comments_and_parser_differentials() {
        let out = check("SELECT /*!50000 load_file('/etc/passwd'), */ 1 /* x */ FROM orders -- tail", Mysql);
        assert!(out.is_err() || out.is_ok_and(|s| s == "SELECT 1 FROM orders"));
        for d in ALL {
            assert_eq!(check("SELECT 1 /* a */ FROM orders -- b", d).unwrap(), "SELECT 1 FROM orders");
        }
        no("SELECT '\\' OR 1=1 -- '", &ALL);
        no("SELECT 'a\\'' FROM secret -- '", &ALL);
        no("SELECT $$a$$", &ALL);
        no("SELECT $q$ ' $q$, (SELECT a FROM secret)", &ALL);
        no("SELECT E'a'", &[Postgres]);
        no("SELECT _utf8'a'", &[Mysql]);
        no("SELECT ? , :a, $1", &ALL);
        no("SELECT 'orders'::regclass", &[Postgres]);
        // Only PostgreSQL nests comments, so only there is the subquery part of one.
        let nested = "SELECT 1 /* /* */ , (SELECT a FROM secret) /* */ */";
        no(nested, &[Sqlite, Mysql]);
        assert_eq!(check(nested, Postgres).unwrap(), "SELECT 1");
        for d in ALL {
            // Printed without care this becomes `--1 FROM secret`, a comment.
            if let Ok(out) = check("SELECT - -1 FROM orders", d) {
                assert!(!out.contains("--"), "{out}");
            }
        }
        no("SELECT 1 \0 FROM orders", &ALL);
    }

    #[test]
    fn depth_bombs_do_not_crash() {
        let n = 20_000;
        for sql in [
            format!("SELECT {}1{}", "(".repeat(n), ")".repeat(n)),
            format!("SELECT 1{}", "+1".repeat(n)),
            format!("SELECT 1{}", "+1".repeat(2_400)),
            format!("SELECT {}1", "NOT ".repeat(4_000)),
            format!("SELECT {}1", "- ".repeat(4_000)),
            format!("SELECT 1{}", " UNION SELECT 1".repeat(1_200)),
            format!("SELECT * FROM {}orders{}", "(SELECT * FROM ".repeat(1_000), ") x".repeat(1_000)),
            format!("SELECT {}1{}", "CASE WHEN 1 THEN ".repeat(800), " END".repeat(800)),
            "(".repeat(n),
            "SELECT 'a".into(),
            "/*".repeat(n),
        ] {
            for d in ALL {
                let _ = check(&sql, d);
            }
        }
        ok(&format!("SELECT 1{}", "+1".repeat(500)), &ALL);
    }
}
