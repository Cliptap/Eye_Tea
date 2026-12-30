//! Detector `credential_exposure`: secretos hardcodeados y credenciales
//! (tokens de reseteo, claves API, secretos) que llegan a una respuesta,
//! redireccion o log.
//!
//! Las claves y el patron de valor salen del catalogo (`params.keys`,
//! `params.value_pattern`); los sumideros, de `detection.sinks`.

use super::common::{
    assignment_targets, build_context, function_parameters, identifier_used, is_scope_boundary,
    logical_lines, make_finding, strip_static_strings, trim_evidence,
};
use super::{CompiledPolicy, RuleSet};
use crate::contracts::{Finding, Outcome};
use crate::pack::CatalogControl;
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

pub fn scan(
    rules: &RuleSet,
    policy: &CatalogControl,
    compiled: &CompiledPolicy,
    file: &str,
    content: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();

    if policy.id == "v2.api_key" {
        findings.extend(scan_hardcoded_secrets(rules, policy, file, content));
    }
    findings.extend(scan_sink_credentials(rules, policy, compiled, file, content));

    findings
}

fn scan_hardcoded_secrets(
    _rules: &RuleSet,
    policy: &CatalogControl,
    file: &str,
    content: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for logical in logical_lines(content) {
        let raw = logical.text.as_str();
        let token_value = secret_literal_re()
            .captures(raw)
            .and_then(|captures| captures.get(1).map(|item| item.as_str().to_string()))
            .or_else(|| provider_token_re().find(raw).map(|item| item.as_str().to_string()));
        let Some(value) = token_value else {
            continue;
        };
        if is_placeholder_secret(&value) {
            continue;
        }
        let line_no = logical.start_line;
        findings.push(make_finding(
            policy,
            file,
            line_no,
            "Secreto o credencial hardcodeada en el código.",
            &trim_evidence(raw),
            build_context(content, line_no),
            Outcome::ConfirmedViolation,
        ));
    }
    findings
}

fn scan_sink_credentials(
    rules: &RuleSet,
    policy: &CatalogControl,
    compiled: &CompiledPolicy,
    file: &str,
    content: &str,
) -> Vec<Finding> {
    let Some(sink_re) = &compiled.sink_re else {
        return Vec::new();
    };

    let keys = param_keys(policy);
    let track_taint = policy.id == "v2.reset_token";
    let message = message_for(policy);
    let mut tainted: HashSet<String> = HashSet::new();
    let mut findings = Vec::new();

    for logical in logical_lines(content) {
        let raw = logical.text.as_str();
        if is_scope_boundary(raw) {
            tainted.clear();
            for param in function_parameters(raw) {
                if keys
                    .iter()
                    .any(|key| normalized(&param).ends_with(&normalized(key)))
                {
                    tainted.insert(param);
                }
            }
        }
        let sanitized = rules.strip_sanitizers(raw);
        let visible = strip_static_strings(&sanitized);

        if let Some((targets, rhs)) = assignment_targets(raw) {
            let rhs_clean = rules.strip_sanitizers(rhs);
            let rhs_visible = strip_static_strings(&rhs_clean);
            let rhs_sensitive = rules.matches_category(&rhs_visible, "CREDENTIAL")
                || token_generation_re().is_match(&rhs_visible);
            let rhs_tainted = tainted
                .iter()
                .any(|name| identifier_used(&rhs_visible, name));
            for target in targets {
                if target.name.len() < 2 {
                    continue;
                }
                let looks_like_key = keys
                    .iter()
                    .any(|key| normalized(&target.name).ends_with(&normalized(key)))
                    || target
                        .field_hint
                        .as_deref()
                        .map(|hint| {
                            keys.iter()
                                .any(|key| normalized(hint).ends_with(&normalized(key)))
                        })
                        .unwrap_or(false);
                if looks_like_key || rhs_sensitive || rhs_tainted {
                    tainted.insert(target.name);
                } else {
                    tainted.remove(&target.name);
                }
            }
        }

        if !sink_re.is_match(raw) {
            continue;
        }

        // Claves/valores se buscan solo en codigo visible (no en mensajes
        // estaticos): `logger.info("token=ok")` no es una fuga de credencial.
        let key_hit = compiled
            .key_re
            .as_ref()
            .map(|re| re.is_match(&visible))
            .unwrap_or(false);
        let value_hit = compiled
            .value_re
            .as_ref()
            .map(|re| re.is_match(&visible))
            .unwrap_or(false);
        let taint_hit = track_taint
            && tainted
                .iter()
                .any(|name| identifier_used(&visible, name));

        if key_hit || value_hit || taint_hit {
            let line_no = logical.start_line;
            findings.push(make_finding(
                policy,
                file,
                line_no,
                message.clone(),
                &trim_evidence(raw),
                build_context(content, line_no),
                Outcome::ConfirmedViolation,
            ));
        }
    }

    findings
}

fn param_keys(policy: &CatalogControl) -> Vec<String> {
    policy
        .detection
        .params
        .get("keys")
        .and_then(|keys| keys.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn message_for(policy: &CatalogControl) -> String {
    match policy.id.as_str() {
        "v2.reset_token" => {
            "Token de restablecimiento de contraseña expuesto al cliente.".to_string()
        }
        "v2.api_key" => {
            "Clave API o secreto expuesto en una respuesta, redirección o log.".to_string()
        }
        _ => policy.title.clone(),
    }
}

/// Compila la expresion que reconoce una clave del catalogo seguida de `:` o
/// `=` (objeto JSON, kwargs, query string, asignacion, etc.).
pub(crate) fn compile_key_regex(keys: &[String]) -> Option<Regex> {
    let variants = key_variants(keys);
    if variants.is_empty() {
        return None;
    }
    let alternatives: Vec<String> = variants.iter().map(|key| regex::escape(key)).collect();
    Regex::new(&format!(
        r#"(?i)\b(?:{})\b\s*["']?\s*[:=]"#,
        alternatives.join("|")
    ))
    .ok()
}

fn key_variants(keys: &[String]) -> Vec<String> {
    let mut variants: Vec<String> = Vec::new();
    for key in keys {
        variants.push(key.clone());
        let parts: Vec<&str> = key
            .split(|ch| ch == '_' || ch == '-')
            .filter(|part| !part.is_empty())
            .collect();
        if parts.len() > 1 {
            let mut camel = parts[0].to_ascii_lowercase();
            for part in &parts[1..] {
                let mut chars = part.chars();
                if let Some(first) = chars.next() {
                    camel.push(first.to_ascii_uppercase());
                    camel.extend(chars);
                }
            }
            variants.push(camel);
            variants.push(parts.join("-"));
        }
    }
    variants.sort();
    variants.dedup();
    variants
}

fn normalized(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .flat_map(|ch| ch.to_lowercase())
        .collect()
}

fn is_placeholder_secret(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    if lower.len() < 8 {
        return true;
    }
    const MARKERS: &[&str] = &[
        "your_",
        "your-",
        "changeme",
        "change_me",
        "placeholder",
        "example",
        "dummy",
        "replace",
        "todo",
        "xxxx",
        "****",
        "....",
        "redacted",
        "fake_",
        "fake-",
        "sample",
        "not_a_real",
        "insert_",
        "enter_",
        "token_here",
        "secret_here",
    ];
    if MARKERS.iter().any(|marker| lower.contains(marker)) {
        return true;
    }
    if lower.chars().all(|ch| ch == lower.chars().next().unwrap_or('\0')) {
        return true;
    }
    value.contains('<')
        || value.contains('>')
        || value.contains("${")
        || value.contains("{{")
        || value.contains("%(")
        || value.contains("%s")
}

fn secret_literal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b[A-Za-z0-9_-]*(?:password|passwd|pwd|secret(?:[_-]?key)?|client_secret|api[_-]?key|apikey|token|auth_key|access_key|private_key|signing_key|webhook_secret|jwt_secret|encryption_key|database_url|connection_string)(?:[_-][A-Za-z0-9]+)*\b\s*["']?\s*[:=]\s*[\(\[\{]?\s*["'`]([^"'`]{8,})["'`]"#,
        )
        .expect("regex secreto literal valida")
    })
}

fn provider_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:\bsk_(?:live|test)_[A-Za-z0-9]{8,}\b|\bsk-[A-Za-z0-9_-]{16,}\b|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bAIza[0-9A-Za-z_-]{30,}\b)",
        )
        .expect("regex token de proveedor valida")
    })
}

fn token_generation_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:token_hex|token_urlsafe|secrets\.|uuid|nanoid|jwt\.|itsdangerous|urandom|hexlify|randombytes|randomuuid|generate\w*(?:token|secret|key|password)|create\w*(?:token|secret|key))",
        )
        .expect("regex generacion de token valida")
    })
}
