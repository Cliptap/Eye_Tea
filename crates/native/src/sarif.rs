//! F9: exportación SARIF 2.1.0 de un assessment nativo para CI.
//!
//! Genera un log SARIF autocontenido (sin dependencias externas) con reglas
//! derivadas de `source`/módulo/categoría, resultados con severidad mapeada a
//! `error`/`warning`/`note`, ubicación física cuando existe archivo o URL,
//! huellas estables y propiedades propias (CWE, control CORE, stack, evidencia
//! ya redactada por los módulos).

use crate::util::stable_hash;
use crate::{NativeAssessment, NativeFinding};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const SARIF_VERSION: &str = "2.1.0";
pub const TOOL_NAME: &str = "Compliance Harness Native";

pub fn sarif_level(severity: &str) -> &'static str {
    match severity.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" | "HIGH" => "error",
        "MEDIUM" => "warning",
        _ => "note",
    }
}

/// Identificador de regla estable y legible para SARIF.
pub fn rule_id(finding: &NativeFinding) -> String {
    let source = finding.source.as_deref().unwrap_or("").trim();
    if source.is_empty() {
        return format!("compliance-harness/{}/{}", finding.module, finding.category);
    }
    if source.starts_with("native-") && !source.contains('/') && !source.contains(':') {
        return format!("{}/{}", source, finding.category);
    }
    source.to_string()
}

fn rule_name(rule_id: &str, finding: &NativeFinding) -> String {
    let candidate = if finding.category.is_empty() {
        rule_id
    } else {
        &finding.category
    };
    let cleaned: String = candidate
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' { ch } else { '-' })
        .collect();
    if cleaned.is_empty() {
        "regla-nativa".to_string()
    } else {
        cleaned
    }
}

fn finding_fingerprint(finding: &NativeFinding) -> String {
    let key = [
        finding.module.as_str(),
        finding.category.as_str(),
        finding.title.as_str(),
        finding.file.as_deref().unwrap_or(""),
        finding.url.as_deref().unwrap_or(""),
        finding.evidence.as_deref().unwrap_or(&finding.detail),
    ]
    .join("|");
    format!("{:016x}", stable_hash(&key))
}

fn finding_location(finding: &NativeFinding) -> Option<Value> {
    if let Some(file) = finding.file.as_deref().filter(|value| !value.trim().is_empty()) {
        let uri = file.replace('\\', "/");
        let mut physical = serde_json::Map::new();
        physical.insert("artifactLocation".to_string(), json!({ "uri": uri }));
        if let Some(line) = finding.line {
            physical.insert(
                "region".to_string(),
                json!({ "startLine": line.max(1) as u64 }),
            );
        }
        return Some(json!([{ "physicalLocation": Value::Object(physical) }]));
    }
    if let Some(url) = finding.url.as_deref().filter(|value| !value.trim().is_empty()) {
        return Some(json!([{
            "physicalLocation": {
                "artifactLocation": { "uri": url }
            }
        }]));
    }
    None
}

fn finding_result(finding: &NativeFinding, rule_index: usize) -> Value {
    let mut result = serde_json::Map::new();
    result.insert("ruleId".to_string(), json!(rule_id(finding)));
    result.insert("ruleIndex".to_string(), json!(rule_index));
    result.insert("level".to_string(), json!(sarif_level(&finding.severity)));
    result.insert(
        "message".to_string(),
        json!({
            "text": format!("{} — {}", finding.title, finding.detail),
            "markdown": format!("**{}**\n\n{}", finding.title, finding.detail),
        }),
    );
    if let Some(locations) = finding_location(finding) {
        result.insert("locations".to_string(), locations);
    }
    result.insert(
        "partialFingerprints".to_string(),
        json!({ "complianceHarness/v1": finding_fingerprint(finding) }),
    );
    let mut properties = serde_json::Map::new();
    properties.insert("findingId".to_string(), json!(finding.id));
    properties.insert("severity".to_string(), json!(finding.severity));
    properties.insert("outcome".to_string(), json!(finding.outcome));
    properties.insert("module".to_string(), json!(finding.module));
    properties.insert("category".to_string(), json!(finding.category));
    properties.insert("title".to_string(), json!(finding.title));
    properties.insert("remediation".to_string(), json!(finding.remediation));
    if let Some(cwe) = &finding.cwe {
        properties.insert("cwe".to_string(), json!(cwe));
    }
    if let Some(control) = &finding.control_id {
        properties.insert("controlId".to_string(), json!(control));
    }
    if let Some(stack) = &finding.stack {
        properties.insert("stack".to_string(), json!(stack));
    }
    if let Some(source) = &finding.source {
        properties.insert("source".to_string(), json!(source));
    }
    if let Some(evidence) = &finding.evidence {
        properties.insert("evidence".to_string(), json!(evidence));
    }
    result.insert("properties".to_string(), Value::Object(properties));
    Value::Object(result)
}

/// Construye un documento SARIF 2.1.0 como `serde_json::Value`.
pub fn build_sarif(assessment: &NativeAssessment) -> Value {
    let mut rule_indexes: BTreeMap<String, usize> = BTreeMap::new();
    let mut rules: Vec<Value> = Vec::new();
    for finding in &assessment.findings {
        let id = rule_id(finding);
        if rule_indexes.contains_key(&id) {
            continue;
        }
        let index = rules.len();
        rule_indexes.insert(id.clone(), index);
        let tags: Vec<String> = [
            finding.module.clone(),
            finding.category.clone(),
            finding.cwe.clone().unwrap_or_default(),
            finding.control_id.clone().unwrap_or_default(),
        ]
        .into_iter()
        .filter(|value| !value.trim().is_empty())
        .collect();
        rules.push(json!({
            "id": id,
            "name": rule_name(&id, finding),
            "shortDescription": { "text": finding.title },
            "fullDescription": { "text": finding.detail },
            "help": { "text": finding.remediation },
            "defaultConfiguration": { "level": sarif_level(&finding.severity) },
            "properties": {
                "tags": tags,
                "module": finding.module,
                "category": finding.category,
                "cwe": finding.cwe,
                "controlId": finding.control_id,
                "source": finding.source,
            }
        }));
    }
    let results: Vec<Value> = assessment
        .findings
        .iter()
        .map(|finding| {
            let id = rule_id(finding);
            let index = *rule_indexes.get(&id).unwrap_or(&0);
            finding_result(finding, index)
        })
        .collect();
    let modules: Vec<Value> = assessment
        .modules
        .iter()
        .filter(|module| module.status == "ok")
        .map(|module| json!(module.id))
        .collect();
    let stacks: Vec<Value> = assessment
        .stacks
        .iter()
        .map(|stack| json!(stack.id))
        .collect();
    json!({
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "semanticVersion": env!("CARGO_PKG_VERSION"),
                    "rules": rules,
                }
            },
            "invocations": [{
                "executionSuccessful": true,
                "commandLine": "native-scan",
            }],
            "properties": {
                "disclaimer": "Herramienta de apoyo técnico. No constituye asesoría legal ni certificación de cumplimiento.",
                "target": assessment.target,
                "repo": assessment.repo,
                "modules": modules,
                "stacks": stacks,
                "findingsCount": assessment.findings.len(),
                "durationMs": assessment.duration_ms,
                "generatedAt": assessment.generated_at,
                "gitDiff": assessment.git_diff.as_ref().map(|diff| json!({
                    "baseRef": diff.base_ref,
                    "baseCommit": diff.base_commit,
                    "headRef": diff.head_ref,
                    "headCommit": diff.head_commit,
                    "changedFiles": diff.changed_files.len(),
                })),
            },
            "results": results,
        }]
    })
}

pub fn to_sarif_string(assessment: &NativeAssessment) -> Result<String, String> {
    let value = build_sarif(assessment);
    serde_json::to_string_pretty(&value)
        .map(|mut text| {
            text.push('\n');
            text
        })
        .map_err(|error| format!("No se pudo serializar SARIF: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NativeFinding, NativeModule, StackDetection};

    fn sample_assessment(findings: Vec<NativeFinding>) -> NativeAssessment {
        NativeAssessment {
            generated_at: 1_700_000_000,
            duration_ms: 42,
            target: Some("https://demo.example.com".to_string()),
            repo: Some("C:/repo/demo".to_string()),
            stacks: vec![StackDetection {
                id: "rails".to_string(),
                name: "Rails (Ruby)".to_string(),
                confidence: "high".to_string(),
                evidence: vec![],
            }],
            modules: vec![NativeModule {
                id: "web".to_string(),
                title: "Motor HTTP y sesiones".to_string(),
                status: "ok".to_string(),
                summary: "resumen".to_string(),
                findings: findings.len(),
                observations: 1,
                duration_ms: 42,
            }],
            findings,
            observations: vec![],
            routes: vec![],
            dependencies: vec![],
            matrix: vec![],
            request_log: vec![],
            hypotheses: vec![],
            git_diff: None,
        }
    }

    #[test]
    fn construye_sarif_2_1_con_reglas_resultados_y_ubicaciones() {
        let mut file_finding = NativeFinding::new(
            "web",
            "exposure",
            "Archivo .env expuesto",
            "CRITICAL",
            "confirmed",
            "El servidor publica .env",
            "Bloquea dotfiles y rota credenciales.",
        )
        .at_file(".env", Some(3))
        .cwe("CWE-538")
        .control("CORE-CHECK-002")
        .source("native-web")
        .evidence("HTTP 200; claves detectadas: APP_KEY");
        file_finding.id = "NAT-0001".to_string();
        file_finding.stack = Some("web".to_string());
        let url_finding = NativeFinding::new(
            "network",
            "tls",
            "Certificado TLS autofirmado en api.example.com:443",
            "MEDIUM",
            "confirmed",
            "Certificado autofirmado",
            "Usa una CA confiable.",
        )
        .at_url("tcp://api.example.com:443")
        .cwe("CWE-295")
        .source("native-network/tls");
        let mut no_location = NativeFinding::new(
            "whitebox",
            "sqli",
            "Consulta SQL con interpolación",
            "HIGH",
            "potential",
            "Posible inyección SQL",
            "Usa placeholders.",
        )
        .at_file("app/controllers/users_controller.rb", Some(12))
        .cwe("CWE-89")
        .source("regla:ruby.sql_interpolation");
        no_location.id = "NAT-0004".to_string();
        let mut duplicate_rule = NativeFinding::new(
            "web",
            "exposure",
            "Otro .env expuesto",
            "LOW",
            "potential",
            "Variante",
            "Revisa.",
        )
        .source("native-web");
        duplicate_rule.id = "NAT-0005".to_string();

        let assessment = sample_assessment(vec![
            file_finding,
            url_finding,
            no_location,
            duplicate_rule,
        ]);
        let sarif = build_sarif(&assessment);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["$schema"], SARIF_SCHEMA);
        let run = &sarif["runs"][0];
        assert_eq!(run["tool"]["driver"]["name"], TOOL_NAME);
        assert_eq!(run["tool"]["driver"]["semanticVersion"], env!("CARGO_PKG_VERSION"));
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        // native-web/exposure agrupa dos hallazgos; native-network/tls y la regla ruby son reglas propias.
        assert_eq!(rules.len(), 3);
        let rule_ids: Vec<&str> = rules.iter().map(|rule| rule["id"].as_str().unwrap()).collect();
        assert!(rule_ids.contains(&"native-web/exposure"));
        assert!(rule_ids.contains(&"native-network/tls"));
        assert!(rule_ids.contains(&"regla:ruby.sql_interpolation"));
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 4);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[0]["ruleId"], "native-web/exposure");
        assert_eq!(results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], ".env");
        assert_eq!(results[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 3);
        assert_eq!(results[0]["properties"]["severity"], "CRITICAL");
        assert_eq!(results[0]["properties"]["cwe"], "CWE-538");
        assert_eq!(results[0]["properties"]["controlId"], "CORE-CHECK-002");
        assert_eq!(results[0]["properties"]["stack"], "web");
        assert_eq!(results[0]["properties"]["evidence"], "HTTP 200; claves detectadas: APP_KEY");
        assert_eq!(results[1]["level"], "warning");
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "tcp://api.example.com:443"
        );
        assert_eq!(results[2]["level"], "error");
        assert_eq!(results[3]["level"], "note");
        let fingerprint0 = &results[0]["partialFingerprints"]["complianceHarness/v1"];
        let fingerprint3 = &results[3]["partialFingerprints"]["complianceHarness/v1"];
        assert_ne!(fingerprint0, fingerprint3);
        assert_eq!(fingerprint0.as_str().unwrap().len(), 16);
        let properties = &run["properties"];
        assert_eq!(properties["target"], "https://demo.example.com");
        assert_eq!(properties["findingsCount"], 4);
        assert_eq!(properties["modules"][0], "web");
        assert_eq!(properties["stacks"][0], "rails");

        let text = to_sarif_string(&assessment).expect("serializar");
        let reparsed: Value = serde_json::from_str(&text).expect("json valido");
        assert_eq!(reparsed["runs"][0]["results"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn sarif_sin_hallazgos_es_valido_y_mapea_niveles() {
        assert_eq!(sarif_level("CRITICAL"), "error");
        assert_eq!(sarif_level("HIGH"), "error");
        assert_eq!(sarif_level("MEDIUM"), "warning");
        assert_eq!(sarif_level("LOW"), "note");
        assert_eq!(sarif_level("INFO"), "note");
        let assessment = sample_assessment(vec![]);
        let sarif = build_sarif(&assessment);
        assert_eq!(sarif["version"], SARIF_VERSION);
        assert!(sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap().is_empty());
        assert!(sarif["runs"][0]["results"].as_array().unwrap().is_empty());
        assert_eq!(sarif["runs"][0]["properties"]["findingsCount"], 0);
    }
}
