//! Utilidades compartidas por los detectores: contexto de codigo, taint simple,
//! categorias de datos sensibles y limpieza de llamadas a sanitizadores.

use crate::contracts::{ContextLine, Finding, Outcome};
use crate::pack::CatalogControl;
use regex::Regex;
use std::sync::OnceLock;

const MAX_EVIDENCE_CHARS: usize = 240;

pub fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
        || trimmed.starts_with("<!--")
}

pub fn should_skip_line(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty() || is_comment_line(trimmed)
}

pub fn trim_evidence(raw: &str) -> String {
    let redacted = redact_sensitive_line(raw);
    redacted.trim().chars().take(MAX_EVIDENCE_CHARS).collect()
}

/// Redacta credenciales y tokens en una linea de codigo antes de mostrarla como
/// evidencia o contexto (el informe nunca debe revelar el secreto real).
pub fn redact_sensitive_line(raw: &str) -> String {
    let mut line = raw.to_string();
    line = quoted_secret_re()
        .replace_all(&line, |caps: &regex::Captures| {
            let prefix = caps.get(1).map(|item| item.as_str()).unwrap_or("");
            let open = caps.get(2).map(|item| item.as_str()).unwrap_or("\"");
            let close = caps.get(4).map(|item| item.as_str()).unwrap_or(open);
            format!("{prefix}{open}***{close}")
        })
        .into_owned();
    line = unquoted_secret_re()
        .replace_all(&line, |caps: &regex::Captures| {
            format!("{}***", caps.get(1).map(|item| item.as_str()).unwrap_or(""))
        })
        .into_owned();
    for regex in token_patterns() {
        line = regex.replace_all(&line, "***").into_owned();
    }
    if let Some(caps) = bearer_re().captures(&line) {
        let prefix = caps.get(1).map(|item| item.as_str()).unwrap_or("");
        line = bearer_re()
            .replace_all(&line, format!("{prefix}***").as_str())
            .into_owned();
    }
    line
}

fn quoted_secret_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(\b[A-Za-z0-9_-]*(?:password|passwd|pwd|secret(?:[_-]?key)?|token|api[_-]?key|apikey|client_secret|private_key|access_key|auth_key|authorization|session[_-]?id)(?:[_-][A-Za-z0-9]+)*\b\s*[:=]\s*)(["'])([^"']{4,})(["'])"#,
        )
        .expect("regex secreto entrecomillado valida")
    })
}

fn unquoted_secret_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(\b[A-Za-z0-9_-]*(?:password|passwd|pwd|secret(?:[_-]?key)?|token|api[_-]?key|apikey|client_secret|private_key|access_key|auth_key)(?:[_-][A-Za-z0-9]+)*\b\s*[:=]\s*)([^\s,;'"`#){}]{6,})"#,
        )
        .expect("regex secreto sin comillas valida")
    })
}

fn bearer_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}").expect("regex bearer valida")
    })
}

fn token_patterns() -> Vec<&'static Regex> {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS
        .get_or_init(|| {
            [
                r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{8,}\b",
                r"\bsk-[A-Za-z0-9_-]{12,}\b",
                r"\bAKIA[0-9A-Z]{16}\b",
                r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
                r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
                r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            ]
            .iter()
            .filter_map(|pattern| Regex::new(pattern).ok())
            .collect()
        })
        .iter()
        .collect()
}

/// Devuelve hasta dos lineas antes y dos despues de la linea indicada (1-based).
/// Las lineas de contexto tambien pasan por redaccion de credenciales.
pub fn build_context(content: &str, line_no: usize) -> Vec<ContextLine> {
    let lines: Vec<&str> = content.lines().collect();
    if line_no == 0 || line_no > lines.len() {
        return Vec::new();
    }
    let start = line_no.saturating_sub(2).max(1);
    let end = (line_no + 2).min(lines.len());
    (start..=end)
        .map(|number| {
            let text: String = redact_sensitive_line(lines[number - 1])
                .chars()
                .take(MAX_EVIDENCE_CHARS)
                .collect();
            ContextLine {
                line: number,
                text,
                focus: number == line_no,
            }
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct LogicalLine {
    /// Linea fisica (1-based) donde comienza la sentencia.
    pub start_line: usize,
    /// Sentencia con continuaciones unidas por espacios (sin comentarios).
    pub text: String,
}

/// Agrupa lineas fisicas en sentencias logicas para detectar llamadas y
/// asignaciones partidas en varias lineas (parentesis/corchetes abiertos,
/// continuacion con `\`, operadores finales o comas). No une bloques `{}`
/// completos, para no mezclar funciones ni objetos de configuracion.
pub fn logical_lines(content: &str) -> Vec<LogicalLine> {
    let mut result = Vec::new();
    let mut buffer = String::new();
    let mut start_line = 1usize;
    let mut depth = 0i32;

    for (index, raw) in content.lines().enumerate() {
        let line_no = index + 1;
        let trimmed = raw.trim();
        if buffer.is_empty() {
            if should_skip_line(raw) {
                continue;
            }
            start_line = line_no;
        } else if trimmed.is_empty() || is_comment_line(trimmed) {
            continue;
        }

        let is_block = block_opener(trimmed);
        if !buffer.is_empty() {
            buffer.push(' ');
        }
        buffer.push_str(trimmed);
        let curly = if is_block { 0 } else { curly_delta(trimmed) };
        depth = (depth + bracket_delta(trimmed) + curly).max(0);
        if is_block {
            // El cuerpo de un bloque/callback se evalua en sus propias lineas;
            // no se concatena todo el cuerpo como si fuera una llamada.
            result.push(LogicalLine {
                start_line,
                text: std::mem::take(&mut buffer),
            });
            depth = 0;
            continue;
        }
        if (depth > 0 || ends_with_continuation(trimmed))
            && line_no.saturating_sub(start_line) < 40
            && buffer.chars().count() < 4000
        {
            continue;
        }
        result.push(LogicalLine {
            start_line,
            text: std::mem::take(&mut buffer),
        });
        depth = 0;
    }
    if !buffer.trim().is_empty() {
        result.push(LogicalLine {
            start_line,
            text: buffer,
        });
    }
    result
}

fn ends_with_continuation(trimmed: &str) -> bool {
    if trimmed.ends_with('\\')
        || trimmed.ends_with(',')
        || trimmed.ends_with('+')
        || trimmed.ends_with("&&")
        || trimmed.ends_with("||")
        || trimmed.ends_with(" and")
        || trimmed.ends_with(" or")
    {
        return true;
    }
    if trimmed.ends_with('=') {
        return !(trimmed.ends_with("==")
            || trimmed.ends_with("!=")
            || trimmed.ends_with(">=")
            || trimmed.ends_with("<="));
    }
    false
}

/// True si la linea abre un bloque/callback/declaracion con `{` al final, que
/// no debe concatenarse con las lineas del cuerpo.
fn block_opener(trimmed: &str) -> bool {
    if !trimmed.ends_with('{') {
        return false;
    }
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:=>\s*\{\s*|\b(?:function|if|for|while|switch|try|catch|else|do|class|def|elseif|else if)\b[^{;]*\{\s*|\)\s*\{\s*)$",
        )
        .expect("regex bloque valida")
    })
    .is_match(trimmed)
}

/// Balance de llaves `{}` ignorando literales de texto (para objetos/estructuras
/// de datos en asignaciones o `return {`).
fn curly_delta(line: &str) -> i32 {
    let chars: Vec<char> = line.chars().collect();
    let mut delta = 0i32;
    let mut quote: Option<char> = None;
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if let Some(active) = quote {
            if ch == '\\' {
                index += 2;
                continue;
            }
            if ch == active {
                quote = None;
            }
        } else if ch == '#' && (index == 0 || chars[index - 1].is_whitespace()) {
            break;
        } else if ch == '/' && index + 1 < chars.len() && chars[index + 1] == '/' {
            break;
        } else if ch == '\'' || ch == '"' || ch == '`' {
            quote = Some(ch);
        } else if ch == '{' {
            delta += 1;
        } else if ch == '}' {
            delta -= 1;
        }
        index += 1;
    }
    delta
}

/// Balance de parentesis/corchetes ignorando literales de texto.
fn bracket_delta(line: &str) -> i32 {
    let chars: Vec<char> = line.chars().collect();
    let mut delta = 0i32;
    let mut quote: Option<char> = None;
    let mut index = 0usize;
    while index < chars.len() {
        let ch = chars[index];
        if let Some(active) = quote {
            if ch == '\\' {
                index += 2;
                continue;
            }
            if ch == active {
                quote = None;
            }
        } else if ch == '#' && (index == 0 || chars[index - 1].is_whitespace()) {
            break;
        } else if ch == '/' && index + 1 < chars.len() && chars[index + 1] == '/' {
            break;
        } else if ch == '\'' || ch == '"' || ch == '`' {
            quote = Some(ch);
        } else if ch == '(' || ch == '[' {
            delta += 1;
        } else if ch == ')' || ch == ']' {
            delta -= 1;
        }
        index += 1;
    }
    delta
}

#[allow(clippy::too_many_arguments)]
pub fn make_finding(
    policy: &CatalogControl,
    file: &str,
    line: usize,
    message: impl Into<String>,
    evidence: &str,
    context: Vec<ContextLine>,
    outcome: Outcome,
) -> Finding {
    let remediation = super::spanish_remediation(&policy.id)
        .map(str::to_string)
        .or_else(|| policy.remediation.clone())
        .filter(|text| !text.trim().is_empty());

    Finding {
        id: String::new(),
        control_id: policy.pack_control.clone().unwrap_or_default(),
        policy_id: policy.id.clone(),
        severity: policy.severity,
        outcome,
        file: file.to_string(),
        line,
        message: message.into(),
        evidence: Some(evidence.to_string()),
        remediation,
        context,
    }
}

#[derive(Debug, Clone)]
pub struct AssignmentTarget {
    pub name: String,
    /// Campo original en destructuring (`{ email: correo }` -> `email`), util
    /// para reconocer que el dato es sensible aunque el alias no lo sea.
    pub field_hint: Option<String>,
}

fn valid_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' || first == '$' => {}
        _ => return false,
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$')
}

fn clean_rhs(raw: &str) -> &str {
    raw.trim().trim_end_matches(';').trim()
}

/// Reconoce asignaciones simples, destructuracion JS (`{ email } = user`,
/// `[a, b] = pair`) y asignaciones multiples (`email, phone = ...`). Devuelve
/// los nombres de variables a contaminar y el lado derecho.
pub fn assignment_targets(line: &str) -> Option<(Vec<AssignmentTarget>, &str)> {
    if let Some(caps) = assign_re().captures(line) {
        let variable = caps.get(1)?.as_str();
        let rhs = clean_rhs(caps.get(2)?.as_str());
        if !rhs.is_empty() && !rhs.starts_with('=') {
            return Some((
                vec![AssignmentTarget {
                    name: variable.to_string(),
                    field_hint: None,
                }],
                rhs,
            ));
        }
    }

    if let Some(caps) = destructure_object_re().captures(line) {
        let pattern = caps.get(1)?.as_str();
        let rhs = clean_rhs(caps.get(2)?.as_str());
        if rhs.is_empty() || rhs.starts_with('=') {
            return None;
        }
        let mut targets = Vec::new();
        for part in pattern.split(',') {
            let part = part.trim();
            if part.is_empty() || part.starts_with("...") {
                continue;
            }
            let (key, alias) = match part.split_once(':') {
                Some((key, alias)) => (key.trim(), alias.trim()),
                None => (part, part),
            };
            let key = key.trim_matches(['"', '\'', ' ']);
            let name = alias
                .split('=')
                .next()
                .unwrap_or(alias)
                .trim()
                .trim_matches(['"', '\'', ' ']);
            if valid_identifier(name) {
                targets.push(AssignmentTarget {
                    name: name.to_string(),
                    field_hint: if key.is_empty() { None } else { Some(key.to_string()) },
                });
            }
        }
        if !targets.is_empty() {
            return Some((targets, rhs));
        }
    }

    if let Some(caps) = destructure_array_re().captures(line) {
        let pattern = caps.get(1)?.as_str();
        let rhs = clean_rhs(caps.get(2)?.as_str());
        if rhs.is_empty() || rhs.starts_with('=') {
            return None;
        }
        let mut targets = Vec::new();
        for part in pattern.split(',') {
            let part = part.trim();
            if part.is_empty() || part.starts_with("...") {
                continue;
            }
            let name = part.split('=').next().unwrap_or(part).trim();
            if valid_identifier(name) {
                targets.push(AssignmentTarget {
                    name: name.to_string(),
                    field_hint: None,
                });
            }
        }
        if !targets.is_empty() {
            return Some((targets, rhs));
        }
    }

    if let Some(caps) = multi_assign_re().captures(line) {
        let names = caps.get(1)?.as_str();
        let rhs = clean_rhs(caps.get(2)?.as_str());
        if rhs.is_empty() || rhs.starts_with('=') {
            return None;
        }
        let targets: Vec<AssignmentTarget> = names
            .split(',')
            .map(str::trim)
            .filter(|name| valid_identifier(name))
            .map(|name| AssignmentTarget {
                name: name.to_string(),
                field_hint: None,
            })
            .collect();
        if !targets.is_empty() {
            return Some((targets, rhs));
        }
    }
    None
}

fn destructure_object_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^\s*(?:const|let|var)\s*\{\s*([^}]*)\}\s*=\s*(.+?)\s*$"#)
            .expect("regex destructuring objeto valida")
    })
}

fn destructure_array_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^\s*(?:const|let|var)\s*\[\s*([^\]]*)\]\s*=\s*(.+?)\s*$"#)
            .expect("regex destructuring arreglo valida")
    })
}

fn multi_assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*,\s*[A-Za-z_$][A-Za-z0-9_$]*)+)\s*=\s*(.+?)\s*$"#,
        )
        .expect("regex asignacion multiple valida")
    })
}

/// Nombres de parametros de una funcion/metodo (Python/JS/TS/Ruby), para
/// marcar como sensibles los parametros que por si solos ya indican PII o
/// credenciales (p. ej. `def log_it(token):`). No pretende ser un parser
/// completo: devuelve identificadores simples y campos de destructuring.
pub fn function_parameters(line: &str) -> Vec<String> {
    let mut names = Vec::new();
    let chars: Vec<char> = line.chars().collect();
    let open = chars.iter().position(|ch| *ch == '(');
    let inner = if let Some(open_index) = open {
        let mut depth = 0i32;
        let mut end = None;
        for (offset, ch) in chars[open_index..].iter().enumerate() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open_index + offset);
                        break;
                    }
                }
                _ => {}
            }
        }
        end.map(|end| chars[open_index + 1..end].iter().collect::<String>())
    } else {
        // Arrow de un solo parametro: `const fn = email => ...`
        line.split_once("=>").and_then(|(left, _)| {
            let token = left
                .rsplit(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'))
                .next()
                .unwrap_or("");
            if valid_identifier(token) {
                Some(token.to_string())
            } else {
                None
            }
        })
    };
    let Some(inner) = inner else {
        return names;
    };
    for part in inner.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let stripped = part.trim_start_matches(['*', '.']);
        // Destructuring simple `{ email, phone: celular }` / `[email, phone]`.
        if stripped.starts_with('{') || stripped.starts_with('[') {
            for token in stripped
                .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'))
            {
                let token = token.trim();
                if valid_identifier(token)
                    && !matches!(token, "const" | "let" | "var" | "async" | "await")
                    && !names.iter().any(|existing| existing == token)
                {
                    names.push(token.to_string());
                }
            }
            continue;
        }
        let name = stripped
            .split(':')
            .next()
            .unwrap_or(stripped)
            .split('=')
            .next()
            .unwrap_or(stripped)
            .trim();
        if valid_identifier(name) && !names.iter().any(|existing| existing == name) {
            names.push(name.to_string());
        }
    }
    names
}

/// `true` si la linea abre una funcion/metodo/clase; el taint local no debe
/// cruzar ese limite.
pub fn is_scope_boundary(line: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?:(?:async\s+)?def\s+[A-Za-z_][A-Za-z0-9_]*|class\s+[A-Za-z_][A-Za-z0-9_]*|(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+[A-Za-z_$][A-Za-z0-9_$]*|(?:export\s+)?(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][A-Za-z0-9_$]*\s*=>))"#,
        )
        .expect("regex limite de scope valida")
    })
    .is_match(line)
}

/// `true` si `identifier` aparece como token completo en `haystack`.
pub fn identifier_used(haystack: &str, identifier: &str) -> bool {
    let bytes = haystack.as_bytes();
    let id_bytes = identifier.as_bytes();
    if id_bytes.is_empty() || id_bytes.len() > bytes.len() {
        return false;
    }
    let mut start = 0;
    while start + id_bytes.len() <= bytes.len() {
        if &bytes[start..start + id_bytes.len()] == id_bytes {
            let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
            let after = start + id_bytes.len();
            let after_ok = after >= bytes.len() || !is_ident_byte(bytes[after]);
            if before_ok && after_ok {
                return true;
            }
        }
        start += 1;
    }
    false
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$'
}

/// Reemplaza el contenido de literales de texto planos por espacios para buscar
/// identificadores solo en codigo real (evita que `logger.info("email enviado")`
/// cuente como uso de una variable `email`). Los literales con interpolacion
/// (`f"{email}"`, `` `${email}` ``) se conservan porque contienen expresiones.
pub fn strip_static_strings(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut index = 0;
    while index < chars.len() {
        let current = chars[index];
        if current == '\'' || current == '"' || current == '`' {
            let quote = current;
            let mut cursor = index + 1;
            let mut content = String::new();
            while cursor < chars.len() {
                let ch = chars[cursor];
                if ch == '\\' && cursor + 1 < chars.len() {
                    content.push(ch);
                    content.push(chars[cursor + 1]);
                    cursor += 2;
                    continue;
                }
                if ch == quote {
                    break;
                }
                content.push(ch);
                cursor += 1;
            }
            let is_template = content.contains('{') || content.contains("${");
            let prev = chars[..index]
                .iter()
                .rev()
                .find(|ch| !ch.is_whitespace())
                .copied();
            let mut next_index = cursor + 1;
            while next_index < chars.len() && chars[next_index].is_whitespace() {
                next_index += 1;
            }
            let next = chars.get(next_index).copied();
            let next_after = chars.get(next_index + 1).copied();
            // Claves de objeto (`"email": ...`), accesos por indice/propiedad
            // (`user["email"]`, `obj."email"`) son codigo, no mensajes: se
            // conservan para detectar categorias de datos.
            let is_code_literal = matches!(prev, Some('[') | Some('.'))
                || matches!(next, Some(':'))
                || (next == Some('=') && next_after == Some('>'));
            out.push(quote);
            if is_template || is_code_literal {
                out.push_str(&content);
            } else {
                out.push_str(&" ".repeat(content.chars().count()));
            }
            out.push(quote);
            index = if cursor < chars.len() { cursor + 1 } else { cursor };
        } else {
            out.push(current);
            index += 1;
        }
    }
    out
}



// ---------------------------------------------------------------------------
// Sanitizadores
// ---------------------------------------------------------------------------

/// Reemplaza las llamadas a funciones sanitizadoras (p. ej. `mask_email(x)`,
/// `hashPassword(p)`) por `nombre()`, de modo que el argumento sensible deje de
/// contar como expuesto. Es un analisis sintactico ligero, no un AST completo.
pub fn strip_sanitizer_calls(line: &str, keywords: &[String]) -> String {
    if keywords.is_empty() || !line.contains('(') {
        return line.to_string();
    }
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut index = 0;
    while index < chars.len() {
        let current = chars[index];
        if current.is_ascii_alphabetic() || current == '_' || current == '$' {
            let start = index;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric() || chars[index] == '_' || chars[index] == '$')
            {
                index += 1;
            }
            let ident: String = chars[start..index].iter().collect();
            let mut cursor = index;
            while cursor < chars.len() && chars[cursor].is_whitespace() {
                cursor += 1;
            }
            if cursor < chars.len() && chars[cursor] == '(' && is_sanitizer_name(&ident, keywords) {
                let mut depth = 0i32;
                let mut scan = cursor;
                let mut quote: Option<char> = None;
                while scan < chars.len() {
                    let ch = chars[scan];
                    if let Some(active_quote) = quote {
                        if ch == '\\' {
                            scan += 1;
                        } else if ch == active_quote {
                            quote = None;
                        }
                    } else if ch == '\'' || ch == '"' || ch == '`' {
                        quote = Some(ch);
                    } else if ch == '(' {
                        depth += 1;
                    } else if ch == ')' {
                        depth -= 1;
                        if depth == 0 {
                            scan += 1;
                            break;
                        }
                    }
                    scan += 1;
                }
                if depth == 0 {
                    // El nombre de la funcion tambien puede contener la palabra
                    // sensible (p. ej. `mask_email`): se reemplaza completo.
                    out.push_str("safe()");
                    index = scan;
                    continue;
                }
            }
            out.push_str(&ident);
        } else {
            out.push(current);
            index += 1;
        }
    }
    out
}

fn is_sanitizer_name(identifier: &str, keywords: &[String]) -> bool {
    let lower = identifier.to_ascii_lowercase();
    if is_excluded_identifier(&lower) {
        return false;
    }
    keywords.iter().any(|keyword| {
        lower.starts_with(keyword.as_str())
            || lower.ends_with(keyword.as_str())
            || lower.contains(&format!("_{keyword}"))
    })
}

fn is_excluded_identifier(lower: &str) -> bool {
    lower == "hashmap"
        || lower == "hash_map"
        || lower == "anonymous"
        || lower.starts_with("anonymous_")
}

fn contains_sanitizer_keyword(lower: &str, keywords: &[String]) -> bool {
    if is_excluded_identifier(lower) {
        return false;
    }
    keywords.iter().any(|keyword| lower.contains(keyword.as_str()))
}

/// Reemplaza identificadores que ya expresan un dato enmascarado (p. ej.
/// `masked_email`, `email_redacted`, `rut_enmascarado`) por `safe`, siempre que
/// no sean credenciales: un `password_hash` sigue siendo una credencial que no
/// debe exponerse.
pub fn scrub_masked_identifiers<F>(
    line: &str,
    keywords: &[String],
    is_noncredential_sensitive: F,
) -> String
where
    F: Fn(&str) -> bool,
{
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut index = 0;
    while index < chars.len() {
        let current = chars[index];
        if current.is_ascii_alphabetic() || current == '_' || current == '$' {
            let start = index;
            while index < chars.len()
                && (chars[index].is_ascii_alphanumeric() || chars[index] == '_' || chars[index] == '$')
            {
                index += 1;
            }
            let ident: String = chars[start..index].iter().collect();
            let lower = ident.to_ascii_lowercase();
            if contains_sanitizer_keyword(&lower, keywords) && is_noncredential_sensitive(&lower) {
                out.push_str("safe");
            } else {
                out.push_str(&ident);
            }
        } else {
            out.push(current);
            index += 1;
        }
    }
    out
}

fn assign_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?:(?:let|const|var|final|val)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*[^=]+?)?\s*=\s*(.+?)\s*;?\s*$"#,
        )
        .expect("regex asignacion valida")
    })
}
