//! Reglas de deteccion.
//!
//! El motor es guiado por datos: el catalogo embebido define que politica
//! (`sink_exposure`, `credential_exposure`, `retention_deletion`) aplica a cada
//! `control_id`, sus sumideros, categorias de datos y parametros. Aqui solo
//! viven los algoritmos que interpretan esas politicas.
//!
//! Cada detector referencia un `control_id` del pack; el scanner normaliza la
//! severidad con la del control normativo y descarta controles desconocidos.

mod common;
mod credentials;
mod indicators;
mod retention;
mod sink;

pub use indicators::IndicatorScanner;

use crate::contracts::Finding;
use crate::pack::{self, Catalog, CatalogControl};
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Conjunto de reglas compiladas a partir del catalogo embebido. Se construye
/// una vez por escaneo para no recompilar expresiones por archivo.
pub struct RuleSet {
    catalog: Catalog,
    sanitizer_keywords: Vec<String>,
    category_res: BTreeMap<String, Regex>,
    compiled: Vec<Option<CompiledPolicy>>,
}

pub(crate) struct CompiledPolicy {
    pub sink_re: Option<Regex>,
    pub value_re: Option<Regex>,
    pub key_re: Option<Regex>,
    pub model_re: Option<Regex>,
    pub deletion_re: Option<Regex>,
    pub retention_tables: Vec<String>,
    pub retention_days: Option<u64>,
}

impl RuleSet {
    pub fn new(catalog: Catalog) -> Self {
        let sanitizer_keywords = catalog.sanitizer_keywords();
        let category_res = compile_categories(&catalog);
        let compiled = catalog
            .controls
            .iter()
            .map(|policy| compile_policy(policy, &catalog))
            .collect();
        Self {
            catalog,
            sanitizer_keywords,
            category_res,
            compiled,
        }
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub(crate) fn strip_sanitizers(&self, line: &str) -> String {
        let without_calls = common::strip_sanitizer_calls(line, &self.sanitizer_keywords);
        common::scrub_masked_identifiers(&without_calls, &self.sanitizer_keywords, |ident| {
            ["IDENTIFIER_RUT", "PERSONAL_CONTACT", "SENSITIVE_HEALTH", "PAYMENT"]
                .iter()
                .any(|category| self.matches_category(ident, category))
        })
    }

    /// `true` si `text` contiene algun sinonimo de `category` segun el catalogo.
    pub(crate) fn matches_category(&self, text: &str, category: &str) -> bool {
        self.category_res
            .get(category)
            .map(|re| re.is_match(text))
            .unwrap_or(false)
    }

    pub(crate) fn matches_categories(&self, text: &str, categories: &[String]) -> bool {
        categories
            .iter()
            .any(|category| self.matches_category(text, category))
    }

    pub fn scan_file(&self, file: &str, content: &str) -> Vec<Finding> {
        let mut findings = Vec::new();

        for (index, policy) in self.catalog.controls.iter().enumerate() {
            if !policy.implemented {
                continue;
            }
            let Some(compiled) = self.compiled.get(index).and_then(|item| item.as_ref()) else {
                continue;
            };

            let mut found = match policy.detection.policy.as_str() {
                "sink_exposure" => sink::scan(self, policy, compiled, file, content),
                "credential_exposure" => credentials::scan(self, policy, compiled, file, content),
                "retention_deletion" => retention::scan(self, policy, compiled, file, content),
                _ => Vec::new(),
            };
            findings.append(&mut found);
        }

        // Si una misma linea dispara una politica especifica de credenciales
        // (token de reseteo o clave API), no repetimos el hallazgo con las
        // politicas genericas de credenciales en respuesta/log.
        let specific_lines: std::collections::BTreeSet<usize> = findings
            .iter()
            .filter(|finding| {
                matches!(
                    finding.policy_id.as_str(),
                    "v2.reset_token" | "v2.api_key"
                )
            })
            .map(|finding| finding.line)
            .collect();
        findings.retain(|finding| {
            if matches!(
                finding.policy_id.as_str(),
                "v2.credential_response" | "v2.log_pii"
            ) {
                !specific_lines.contains(&finding.line)
            } else {
                true
            }
        });

        findings.sort_by(|a, b| {
            (a.line, a.policy_id.as_str(), a.evidence.as_deref()).cmp(&(
                b.line,
                b.policy_id.as_str(),
                b.evidence.as_deref(),
            ))
        });
        findings.dedup_by(|a, b| {
            a.line == b.line && a.policy_id == b.policy_id && a.evidence == b.evidence
        });
        findings
    }
}

/// Punto de entrada para un archivo usando el catalogo embebido.
pub fn scan_file(file: &str, content: &str) -> Vec<Finding> {
    static DEFAULT_RULES: OnceLock<RuleSet> = OnceLock::new();
    let rules = DEFAULT_RULES.get_or_init(|| {
        let catalog = pack::load_catalog().expect("catalogo embebido valido");
        RuleSet::new(catalog)
    });
    rules.scan_file(file, content)
}

/// Traduccion al espanol de la remediacion de cada politica conocida. Si una
/// politica nueva no tiene traduccion se usa la remediacion del catalogo.
pub fn spanish_remediation(policy_id: &str) -> Option<&'static str> {
    match policy_id {
        "v2.log_pii" => Some(
            "Quita el dato del log o enmascáralo, hashealo o pseudonimízalo antes de registrar.",
        ),
        "v2.admin_exposure" => Some(
            "Devuelve solo los campos necesarios y enmascara RUT, email y teléfono en respuestas de administración.",
        ),
        "v2.customer_hard_delete" => Some(
            "Registra la solicitud de supresión y conserva el registro hasta cumplir el plazo de retención; evita el borrado físico.",
        ),
        "v2.billing_retention" => Some(
            "Compara el corte de borrado con el plazo de retención de facturación (6 años) en lugar de una ventana corta de limpieza.",
        ),
        "v2.reset_token" => Some(
            "Envía el token por el canal de recuperación; responde con un mensaje genérico y nunca lo incluyas en la respuesta o URL de redirección.",
        ),
        "v2.api_key" => Some(
            "Nunca devuelvas secretos; expón solo un indicador configurado/no configurado o un valor enmascarado. Mueve las claves hardcodeadas a variables de entorno o a un gestor de secretos.",
        ),
        "v2.credential_response" => Some(
            "Nunca devuelvas hashes de contraseña, tokens ni secretos; proyecta solo los campos necesarios.",
        ),
        "v2.cache_pii" => Some(
            "Evita guardar datos personales en caché; si es imprescindible, cífalos, aplícales un TTL corto y restringe el acceso.",
        ),
        "v2.export_pii" => Some(
            "Minimiza los campos exportados, cifra el archivo o restringe su acceso y deja registro de cada exportación.",
        ),
        "v2.third_party_pii" => Some(
            "Documenta el encargo o cesión (Art. 15° bis), minimiza los campos enviados y verifica si hay transferencia internacional (Art. 27°).",
        ),
        _ => None,
    }
}

fn compile_policy(policy: &CatalogControl, catalog: &Catalog) -> Option<CompiledPolicy> {
    let kind = policy.detection.policy.as_str();
    match kind {
        "sink_exposure" | "credential_exposure" => {
            let mut patterns: Vec<String> = Vec::new();
            for sink_name in &policy.detection.sinks {
                if let Some(group) = catalog.sinks.get(sink_name) {
                    patterns.extend(group.patterns.iter().cloned());
                }
            }
            let sink_re = build_sink_regex(&patterns);

            let keys = string_array(policy.detection.params.get("keys"));
            let key_re = if kind == "credential_exposure" {
                credentials::compile_key_regex(&keys)
            } else {
                None
            };
            let value_re = policy
                .detection
                .params
                .get("value_pattern")
                .and_then(|value| value.as_str())
                .and_then(|pattern| Regex::new(pattern).ok());

            Some(CompiledPolicy {
                sink_re,
                value_re,
                key_re,
                model_re: None,
                deletion_re: None,
                retention_tables: Vec::new(),
                retention_days: None,
            })
        }
        "retention_deletion" => {
            let tables = string_array(policy.detection.params.get("tables"));
            let terms = retention::model_terms(&tables);
            let model_re = if terms.is_empty() {
                None
            } else {
                let alternatives: Vec<String> =
                    terms.iter().map(|term| regex::escape(term)).collect();
                Regex::new(&format!(r"(?i)\b(?:{})\b", alternatives.join("|"))).ok()
            };
            let retention_days = policy
                .detection
                .params
                .get("retention_days")
                .and_then(|value| value.as_u64());
            Some(CompiledPolicy {
                sink_re: None,
                value_re: None,
                key_re: None,
                model_re,
                deletion_re: retention::deletion_regex(),
                retention_tables: tables,
                retention_days,
            })
        }
        _ => None,
    }
}

/// Compila un regex por categoria de dato usando los sinonimos del catalogo.
/// Los limites evitan falsos positivos dentro de identificadores mas largos,
/// pero permiten prefijos como `user_email` o `email_address`.
fn compile_categories(catalog: &Catalog) -> BTreeMap<String, Regex> {
    let mut compiled = BTreeMap::new();
    for (category, definition) in &catalog.data_categories {
        let mut alternatives: Vec<String> = Vec::new();
        for synonym in &definition.synonyms {
            let trimmed = synonym.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.eq_ignore_ascii_case("run") {
                // "run" a secas es demasiado generico (run(), npm run): solo
                // cuenta como RUN/RUT cuando acompana a un objeto o es explicito.
                alternatives.push(
                    r"(?:^|[^A-Za-z0-9])(?:user|person|client|customer|holder|employee|patient|paciente|usuario|titular)\.run(?:$|[^A-Za-z0-9])|\brun_number\b|\bnumero_run\b"
                        .to_string(),
                );
                continue;
            }
            let escaped = regex::escape(trimmed);
            alternatives.push(format!(
                r"(?:^|[^A-Za-z0-9]){}(?:s|es)?(?:$|[^A-Za-z0-9])",
                escaped
            ));
        }
        if alternatives.is_empty() {
            continue;
        }
        if let Ok(regex) = Regex::new(&format!("(?i)(?:{})", alternatives.join("|"))) {
            compiled.insert(category.clone(), regex);
        }
    }
    compiled
}

fn string_array(value: Option<&serde_json::Value>) -> Vec<String> {
    value
        .and_then(|item| item.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn build_sink_regex(patterns: &[String]) -> Option<Regex> {
    let mut parts: Vec<String> = Vec::new();
    for pattern in patterns {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            continue;
        }
        let escaped = regex::escape(trimmed);
        let wordish = trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        if wordish {
            parts.push(format!(r"\b{}\b", escaped));
        } else {
            parts.push(escaped);
        }
    }
    if parts.is_empty() {
        return None;
    }
    Regex::new(&format!("(?i)(?:{})", parts.join("|"))).ok()
}
