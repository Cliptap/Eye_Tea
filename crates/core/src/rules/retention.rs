//! Detector `retention_deletion`: borrado fisico de registros de tablas con un
//! plazo de retencion configurado.
//!
//! Es un detector heuristico: reconoce operaciones de borrado (`DELETE FROM`,
//! `.delete()`, `.destroy()`, `.deleteMany()`, etc.) sobre los modelos/tablas de
//! la politica. No puede saber si el borrado ocurre dentro del plazo, por eso
//! el hallazgo es `potential_risk` y pide revision humana.

use super::common::{build_context, is_comment_line, make_finding, trim_evidence};
use super::{CompiledPolicy, RuleSet};
use crate::contracts::{Finding, Outcome};
use crate::pack::CatalogControl;
use regex::Regex;
use std::sync::OnceLock;

fn route_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:^|[^A-Za-z0-9_])(?:app|router|server|api|routes?|blueprint|bp)\s*\.\s*(?:get|post|put|patch|delete|route|all)\s*\(\s*["'`/]"#,
        )
        .expect("regex rutas valida")
    })
}

pub fn scan(
    _rules: &RuleSet,
    policy: &CatalogControl,
    compiled: &CompiledPolicy,
    file: &str,
    content: &str,
) -> Vec<Finding> {
    let (Some(model_re), Some(deletion_re)) = (&compiled.model_re, &compiled.deletion_re) else {
        return Vec::new();
    };

    let lines: Vec<&str> = content.lines().collect();
    let mut findings = Vec::new();
    if file.to_ascii_lowercase().ends_with(".sql") {
        for (start_line, statement) in sql_statements(content) {
            if !deletion_re.is_match(&statement) || !model_re.is_match(&statement) {
                continue;
            }
            let table = compiled
                .retention_tables
                .iter()
                .find(|table| table_matches(table, &statement))
                .cloned()
                .unwrap_or_else(|| compiled.retention_tables.first().cloned().unwrap_or_default());
            let days = compiled.retention_days.unwrap_or(0);
            let message = format!(
                "Posible borrado físico de registros de '{}' sin guarda de retención verificable (plazo configurado: {} días).",
                table, days
            );
            findings.push(make_finding(
                policy,
                file,
                start_line,
                message,
                &trim_evidence(&statement),
                build_context(content, start_line),
                Outcome::PotentialRisk,
            ));
        }
        return findings;
    }
    let mut previous_code: Vec<usize> = Vec::new();

    for (index, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_comment_line(trimmed) {
            continue;
        }

        let previous = previous_code.last().copied();
        previous_code.push(index);
        if previous_code.len() > 3 {
            previous_code.remove(0);
        }

        // Las rutas HTTP (`@app.delete(...)`, `router.delete(...)`) no son
        // borrados de base de datos aunque compartan el nombre del metodo.
        if trimmed.starts_with('@') || route_regex().is_match(raw) {
            continue;
        }

        if !deletion_re.is_match(raw) {
            continue;
        }

        let prev_trimmed = previous.map(|pi| lines[pi].trim()).unwrap_or("");
        let is_chain = trimmed.starts_with('.')
            || prev_trimmed.ends_with('.')
            || prev_trimmed.ends_with('\\');
        let mut window = raw.to_string();
        if is_chain {
            if trimmed.starts_with('.') {
                // Encadena hasta dos lineas de codigo anteriores.
                for &pi in previous_code.iter().rev().skip(1).take(2) {
                    window = format!("{}\n{}", lines[pi], window);
                }
            } else if let Some(pi) = previous {
                window = format!("{}\n{}", lines[pi], window);
            }
        }

        if !model_re.is_match(&window) {
            continue;
        }

        let table = compiled
            .retention_tables
            .iter()
            .find(|table| table_matches(table, &window))
            .cloned()
            .unwrap_or_else(|| compiled.retention_tables.first().cloned().unwrap_or_default());
        let days = compiled.retention_days.unwrap_or(0);
        let message = format!(
            "Posible borrado físico de registros de '{}' sin guarda de retención verificable (plazo configurado: {} días).",
            table, days
        );
        let line_no = index + 1;
        findings.push(make_finding(
            policy,
            file,
            line_no,
            message,
            &trim_evidence(raw),
            build_context(content, line_no),
            Outcome::PotentialRisk,
        ));
    }

    findings
}

fn table_matches(table: &str, window: &str) -> bool {
    let window = window.to_ascii_lowercase();
    let table_lower = table.to_ascii_lowercase();
    let singular_lower = singular(&table_lower);
    let pascal = pascal_case(&singular_lower).to_ascii_lowercase();
    [table_lower, singular_lower, pascal]
        .iter()
        .any(|needle| contains_identifier(&window, needle))
}

/// Coincidencia por identificador completo: evita que `border.delete()`
/// active la politica de `orders` o que `reorder` active `order`.
fn contains_identifier(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let needle_bytes = needle.as_bytes();
    if needle_bytes.len() > bytes.len() {
        return false;
    }
    let boundary = |byte: u8| !(byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$');
    let mut start = 0usize;
    while start + needle_bytes.len() <= bytes.len() {
        if &bytes[start..start + needle_bytes.len()] == needle_bytes {
            let before_ok = start == 0 || boundary(bytes[start - 1]);
            let after = start + needle_bytes.len();
            let after_ok = after >= bytes.len() || boundary(bytes[after]);
            if before_ok && after_ok {
                return true;
            }
        }
        start += 1;
    }
    false
}

/// Agrupa sentencias SQL terminadas en `;` (ignorando comentarios `--`) para
/// detectar borrados partidos en varias lineas, reportando la linea inicial.
fn sql_statements(content: &str) -> Vec<(usize, String)> {
    let mut statements = Vec::new();
    let mut buffer = String::new();
    let mut start_line = 0usize;
    for (index, raw) in content.lines().enumerate() {
        let line_no = index + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with("--") {
            continue;
        }
        if buffer.is_empty() {
            start_line = line_no;
        } else {
            buffer.push(' ');
        }
        buffer.push_str(trimmed);
        if trimmed.ends_with(';') {
            statements.push((start_line, std::mem::take(&mut buffer)));
        }
    }
    if !buffer.trim().is_empty() {
        statements.push((start_line, buffer));
    }
    statements
}

fn singular(table: &str) -> String {
    if table.len() > 2 && table.ends_with('s') && !table.ends_with("ss") {
        table[..table.len() - 1].to_string()
    } else {
        table.to_string()
    }
}

fn pascal_case(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        Some(first) => {
            let mut out = first.to_ascii_uppercase().to_string();
            out.extend(chars);
            out
        }
        None => String::new(),
    }
}

/// Terminos (tabla, singular y PascalCase) que debe reconocer el regex de
/// modelos de una politica de retencion.
pub(crate) fn model_terms(tables: &[String]) -> Vec<String> {
    let mut terms: Vec<String> = Vec::new();
    for table in tables {
        let singular = singular(&table.to_ascii_lowercase());
        for term in [
            table.to_ascii_lowercase(),
            singular.clone(),
            pascal_case(&singular),
        ] {
            if !term.is_empty() && !terms.contains(&term) {
                terms.push(term);
            }
        }
    }
    terms
}

pub(crate) fn deletion_regex() -> Option<Regex> {
    Regex::new(
        r"(?i)(?:\.delete\s*\(|\.delete_all\b|\.deleteMany\s*\(|\.deleteOne\s*\(|\.destroy\s*\(|\.destroy_all\b|\.destroy!|\.findByIdAndDelete\s*\(|\.findOneAndDelete\s*\(|\.del\s*\(|\bdelete\s*\(|DELETE\s+FROM\b|TRUNCATE\s+(?:TABLE\s+)?)",
    )
    .ok()
}
