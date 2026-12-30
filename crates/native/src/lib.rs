//! Suite nativa de pentesting asistido para Compliance Harness Desktop.
//!
//! Todo corre en Rust: sin binarios externos, sin Python/Node y sin depender
//! del PATH. Los modulos son:
//! - `web`: cliente HTTP con chequeos de cabeceras, cookies, CORS, CSRF,
//!   archivos/rutas sensibles y fingerprint de stack.
//! - `whitebox`: reglas de codigo multi-stack con foco inicial en Rails/Ruby.
//! - `secrets`: secretos en el arbol de trabajo y en el historial Git.
//! - `sca`: inventario de lockfiles y avisos offline.
//! - `advanced` + `engine`: sesiones A/B, matriz de autorizacion, IDOR/BOLA,
//!   mass assignment, CSRF activo, open redirect, metodos, rate limit, carreras
//!   y flujos multi-paso (modulo `authz`).

pub mod advanced;
pub mod browser;
pub mod config_profiles;
pub mod correlation;
pub mod engine;
pub mod gitdiff;
pub mod network;
pub mod routes_ast;
pub mod sarif;
pub mod sca;
pub mod secrets;
pub mod syntax;
pub mod taint;
pub mod util;
pub mod web;
pub mod whitebox;
pub mod wordpress;
#[cfg(test)]
mod f1_tests;
#[cfg(test)]
mod f2_tests;
#[cfg(test)]
mod fixtures;

use advanced::{AdvancedConfig, MatrixRow};
use engine::RequestLogEntry;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeOptions {
    #[serde(default = "default_true")]
    pub web: bool,
    #[serde(default = "default_true")]
    pub whitebox: bool,
    #[serde(default = "default_true")]
    pub secrets: bool,
    #[serde(default = "default_true")]
    pub sca: bool,
    /// Modulo F6: comprobaciones nativas de WordPress (remotas y locales).
    #[serde(default = "default_true")]
    pub wordpress: bool,
    /// Modulo F7: red/TLS/contenedores (escaneo TCP opt-in y auditoria local).
    #[serde(default)]
    pub network: bool,
    /// Configuracion del modulo network (host, puertos, timeout).
    #[serde(default)]
    pub network_options: Option<network::NetworkOptions>,
    /// Modulo F1: sesiones A/B, matriz de autorizacion, IDOR, CSRF activo, etc.
    #[serde(default)]
    pub authz: bool,
    /// Configuracion del modulo authz (sesiones, endpoints, checks).
    #[serde(default)]
    pub advanced: Option<AdvancedConfig>,
    /// Bases de avisos adicionales para SCA (archivos JSON locales; F4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_import_paths: Vec<String>,
    /// Modulo F5: verificacion XSS en ventana WebView aislada (solo app Tauri).
    #[serde(default)]
    pub browser: bool,
    /// Configuracion del modulo browser (sesion, parametros, XSS almacenado).
    #[serde(default)]
    pub browser_options: Option<browser::BrowserXssOptions>,
    /// Modulo F9: diff Git local entre ramas/commits y cruce con hallazgos.
    #[serde(default)]
    pub git_diff: bool,
    /// Configuracion del diff Git (base/head opcionales).
    #[serde(default)]
    pub git_options: Option<gitdiff::GitDiffOptions>,
}

fn default_true() -> bool {
    true
}

impl Default for NativeOptions {
    fn default() -> Self {
        Self {
            web: true,
            whitebox: true,
            secrets: true,
            sca: true,
            wordpress: true,
            network: false,
            network_options: None,
            authz: false,
            advanced: None,
            advisory_import_paths: Vec::new(),
            browser: false,
            browser_options: None,
            git_diff: false,
            git_options: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StackDetection {
    pub id: String,
    pub name: String,
    /// `high`, `medium` o `low`.
    pub confidence: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeModule {
    pub id: String,
    pub title: String,
    /// `ok`, `skipped` o `error`.
    pub status: String,
    pub summary: String,
    pub findings: usize,
    pub observations: usize,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeFinding {
    pub id: String,
    pub module: String,
    pub category: String,
    pub title: String,
    /// `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` o `INFO`.
    pub severity: String,
    /// `confirmed` o `potential`.
    pub outcome: String,
    pub detail: String,
    pub evidence: Option<String>,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub url: Option<String>,
    pub remediation: String,
    pub control_id: Option<String>,
    pub cwe: Option<String>,
    pub source: Option<String>,
    /// Stack o superficie asociada al hallazgo (F8: filtro por stack).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<String>,
}

impl NativeFinding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        module: &str,
        category: &str,
        title: impl Into<String>,
        severity: &str,
        outcome: &str,
        detail: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            id: String::new(),
            module: module.to_string(),
            category: category.to_string(),
            title: title.into(),
            severity: severity.to_string(),
            outcome: outcome.to_string(),
            detail: detail.into(),
            evidence: None,
            file: None,
            line: None,
            url: None,
            remediation: remediation.into(),
            control_id: None,
            cwe: None,
            source: None,
            stack: None,
        }
    }

    pub fn evidence(mut self, evidence: impl Into<String>) -> Self {
        let value = evidence.into();
        if !value.trim().is_empty() {
            self.evidence = Some(value);
        }
        self
    }

    pub fn at_file(mut self, file: impl Into<String>, line: Option<usize>) -> Self {
        self.file = Some(file.into());
        self.line = line;
        self
    }

    pub fn at_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    pub fn control(mut self, control_id: &str) -> Self {
        self.control_id = Some(control_id.to_string());
        self
    }

    pub fn cwe(mut self, cwe: &str) -> Self {
        self.cwe = Some(cwe.to_string());
        self
    }

    pub fn source(mut self, source: impl Into<String>) -> Self {
        self.source = Some(source.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RouteSummary {
    pub method: String,
    pub path: String,
    pub source: Option<String>,
    pub line: Option<usize>,
    /// Controlador/accion aproximado resuelto por el extractor AST.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    /// `rails`, `express`, `nestjs`, `nextjs`, `django`, `flask`, `fastapi`,
    /// `laravel`, `spring`, `aspnet`, `go`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework: Option<String>,
}

/// Hipotesis de correlacion ruta -> controlador -> vista/sink (F2). El estado
/// y la nota se persisten en el ledger SQLite de la app.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Hypothesis {
    /// Clave estable (hash) para el ledger.
    pub key: String,
    pub id: String,
    /// Ruta legible, p. ej. `GET /admin/users/:id`.
    pub route: String,
    pub method: String,
    pub path: String,
    pub framework: String,
    pub handler: String,
    pub file: String,
    pub line: Option<usize>,
    pub title: String,
    pub severity: String,
    pub category: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Archivo de vista asociado (Rails), si el sink esta en la vista.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DependencyInventory {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub source: String,
    /// true = directa, false = transitiva; None = no determinada por el lockfile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<bool>,
    /// Ruta de dependencia cuando el lockfile expone el grafo
    /// (p. ej. "root > express > qs").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeAssessment {
    pub generated_at: i64,
    pub duration_ms: u64,
    pub target: Option<String>,
    pub repo: Option<String>,
    pub stacks: Vec<StackDetection>,
    pub modules: Vec<NativeModule>,
    pub findings: Vec<NativeFinding>,
    pub observations: Vec<String>,
    pub routes: Vec<RouteSummary>,
    pub dependencies: Vec<DependencyInventory>,
    /// Matriz de autorizacion A/B (modulo `authz`).
    #[serde(default)]
    pub matrix: Vec<MatrixRow>,
    /// Registro redactado de solicitudes del modulo `authz`.
    #[serde(default)]
    pub request_log: Vec<RequestLogEntry>,
    /// Hipotesis ruta -> controlador -> sink correlacionadas por el whitebox AST.
    #[serde(default)]
    pub hypotheses: Vec<Hypothesis>,
    /// Diff Git local (F9) cuando el modulo `gitdiff` esta activo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_diff: Option<gitdiff::GitDiffSummary>,
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

pub fn run_assessment(
    target: Option<&str>,
    repo: Option<&str>,
    options: &NativeOptions,
    authorized: bool,
) -> Result<NativeAssessment, String> {
    if !authorized {
        return Err(
            "Debes confirmar que tienes autorización para probar este objetivo antes de ejecutar el análisis nativo."
                .to_string(),
        );
    }
    let target = target.map(str::trim).filter(|value| !value.is_empty());
    let repo = repo.map(str::trim).filter(|value| !value.is_empty());
    if target.is_none() && repo.is_none() {
        return Err("Indica una URL objetivo, un repositorio a analizar o ambos.".to_string());
    }
    if let Some(url) = target {
        web::validate_url(url)?;
    }
    if let Some(path) = repo {
        if !std::path::Path::new(path).is_dir() {
            return Err(format!(
                "El repositorio no existe o no es una carpeta: {path}"
            ));
        }
    }

    let started = Instant::now();
    let mut stacks: Vec<StackDetection> = Vec::new();
    let mut modules: Vec<NativeModule> = Vec::new();
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let mut routes: Vec<RouteSummary> = Vec::new();
    let mut dependencies: Vec<DependencyInventory> = Vec::new();
    let mut matrix: Vec<MatrixRow> = Vec::new();
    let mut request_log: Vec<RequestLogEntry> = Vec::new();
    let mut hypotheses: Vec<Hypothesis> = Vec::new();
    let mut git_diff: Option<gitdiff::GitDiffSummary> = None;

    if options.web {
        let module_started = Instant::now();
        match target {
            None => modules.push(NativeModule {
                id: "web".to_string(),
                title: "Motor HTTP y sesiones".to_string(),
                status: "skipped".to_string(),
                summary: "Requiere una URL objetivo http(s).".to_string(),
                findings: 0,
                observations: 0,
                duration_ms: 0,
            }),
            Some(url) => match web::assess(url) {
                Ok(outcome) => {
                    let count = outcome.findings.len();
                    let obs = outcome.observations.len();
                    findings.extend(outcome.findings);
                    observations.extend(outcome.observations.into_iter().map(|item| format!("[web] {item}")));
                    merge_stacks(&mut stacks, outcome.stacks);
                    modules.push(NativeModule {
                        id: "web".to_string(),
                        title: "Motor HTTP y sesiones".to_string(),
                        status: "ok".to_string(),
                        summary: format!(
                            "Chequeos HTTP, cabeceras/cookies, CORS, CSRF y rutas sensibles sobre {url}."
                        ),
                        findings: count,
                        observations: obs,
                        duration_ms: module_started.elapsed().as_millis() as u64,
                    });
                }
                Err(error) => {
                    observations.push(format!("[web] Error del módulo: {error}"));
                    modules.push(NativeModule {
                        id: "web".to_string(),
                        title: "Motor HTTP y sesiones".to_string(),
                        status: "error".to_string(),
                        summary: format!("No se pudo completar el análisis web: {error}"),
                        findings: 0,
                        observations: 1,
                        duration_ms: module_started.elapsed().as_millis() as u64,
                    });
                }
            },
        }
    } else {
        modules.push(skipped_module("web", "Motor HTTP y sesiones"));
    }

    if options.authz {
        let module_started = Instant::now();
        match target {
            None => modules.push(NativeModule {
                id: "authz".to_string(),
                title: "Sesiones y autorización A/B".to_string(),
                status: "skipped".to_string(),
                summary: "Requiere una URL objetivo http(s).".to_string(),
                findings: 0,
                observations: 0,
                duration_ms: 0,
            }),
            Some(url) => match options.advanced.as_ref() {
                None => modules.push(NativeModule {
                    id: "authz".to_string(),
                    title: "Sesiones y autorización A/B".to_string(),
                    status: "skipped".to_string(),
                    summary: "Configura sesiones A/B, endpoints y checks del módulo en la app o con --advanced <archivo.json>.".to_string(),
                    findings: 0,
                    observations: 0,
                    duration_ms: 0,
                }),
                Some(config) => match advanced::assess(url, config) {
                    Ok(outcome) => {
                        let count = outcome.findings.len();
                        let obs = outcome.observations.len();
                        findings.extend(outcome.findings);
                        observations.extend(outcome.observations.into_iter().map(|item| format!("[authz] {item}")));
                        matrix = outcome.matrix;
                        request_log = outcome.request_log;
                        modules.push(NativeModule {
                            id: "authz".to_string(),
                            title: "Sesiones y autorización A/B".to_string(),
                            status: "ok".to_string(),
                            summary: outcome.summary,
                            findings: count,
                            observations: obs,
                            duration_ms: module_started.elapsed().as_millis() as u64,
                        });
                    }
                    Err(error) => {
                        observations.push(format!("[authz] Error del módulo: {error}"));
                        modules.push(NativeModule {
                            id: "authz".to_string(),
                            title: "Sesiones y autorización A/B".to_string(),
                            status: "error".to_string(),
                            summary: format!("No se pudo completar el análisis de sesiones y autorización: {error}"),
                            findings: 0,
                            observations: 1,
                            duration_ms: module_started.elapsed().as_millis() as u64,
                        });
                    }
                },
            },
        }
    } else {
        modules.push(skipped_module("authz", "Sesiones y autorización A/B"));
    }

    if options.wordpress {
        let module_started = Instant::now();
        let repo_path_for_wp = repo.map(std::path::Path::new);
        match wordpress::assess(target, repo_path_for_wp) {
            Ok(outcome) => {
                let count = outcome.findings.len();
                let obs = outcome.observations.len();
                findings.extend(outcome.findings);
                observations.extend(
                    outcome
                        .observations
                        .into_iter()
                        .map(|item| format!("[wordpress] {item}")),
                );
                merge_stacks(&mut stacks, outcome.stacks);
                modules.push(NativeModule {
                    id: "wordpress".to_string(),
                    title: "WordPress nativo".to_string(),
                    status: "ok".to_string(),
                    summary: outcome.summary,
                    findings: count,
                    observations: obs,
                    duration_ms: module_started.elapsed().as_millis() as u64,
                });
            }
            Err(error) => {
                observations.push(format!("[wordpress] Error del módulo: {error}"));
                modules.push(NativeModule {
                    id: "wordpress".to_string(),
                    title: "WordPress nativo".to_string(),
                    status: "error".to_string(),
                    summary: format!("No se pudo completar la verificación WordPress: {error}"),
                    findings: 0,
                    observations: 1,
                    duration_ms: module_started.elapsed().as_millis() as u64,
                });
            }
        }
    } else {
        modules.push(skipped_module("wordpress", "WordPress nativo"));
    }

    if options.network {
        let module_started = Instant::now();
        let repo_path_for_network = repo.map(std::path::Path::new);
        let network_options = options.network_options.clone().unwrap_or_default();
        match network::assess(target, repo_path_for_network, &network_options) {
            Ok(outcome) => {
                let count = outcome.findings.len();
                let obs = outcome.observations.len();
                findings.extend(outcome.findings);
                observations.extend(
                    outcome
                        .observations
                        .into_iter()
                        .map(|item| format!("[network] {item}")),
                );
                modules.push(NativeModule {
                    id: "network".to_string(),
                    title: "Red, TLS y contenedores".to_string(),
                    status: "ok".to_string(),
                    summary: outcome.summary,
                    findings: count,
                    observations: obs,
                    duration_ms: module_started.elapsed().as_millis() as u64,
                });
            }
            Err(error) => {
                observations.push(format!("[network] Error del módulo: {error}"));
                modules.push(NativeModule {
                    id: "network".to_string(),
                    title: "Red, TLS y contenedores".to_string(),
                    status: "error".to_string(),
                    summary: format!("No se pudo completar el análisis de red/TLS/contenedores: {error}"),
                    findings: 0,
                    observations: 1,
                    duration_ms: module_started.elapsed().as_millis() as u64,
                });
            }
        }
    } else {
        modules.push(skipped_module("network", "Red, TLS y contenedores"));
    }

    if let Some(repo_path) = repo {
        let repo_started = Instant::now();
        let repo_result = whitebox::assess_repo_with_advisories(
            std::path::Path::new(repo_path),
            &whitebox::RepoOptions {
                whitebox: options.whitebox,
                secrets: options.secrets,
                sca: options.sca,
            },
            &options.advisory_import_paths,
        );
        match repo_result {
            Ok(outcome) => {
                merge_stacks(&mut stacks, outcome.stacks);
                routes.extend(outcome.routes);
                dependencies.extend(outcome.dependencies);
                hypotheses.extend(outcome.hypotheses);
                observations.extend(
                    outcome
                        .observations
                        .into_iter()
                        .map(|item| format!("[repo] {item}")),
                );
                for mut sub in outcome.modules {
                    let count = outcome
                        .findings
                        .iter()
                        .filter(|finding| finding.module == sub.id)
                        .count();
                    if sub.status != "skipped" {
                        sub.findings = count;
                        sub.duration_ms = if sub.id == "whitebox" {
                            repo_started.elapsed().as_millis() as u64
                        } else {
                            sub.duration_ms
                        };
                    }
                    modules.push(sub);
                }
                findings.extend(outcome.findings);
            }
            Err(error) => {
                observations.push(format!("[repo] Error del módulo: {error}"));
                modules.push(NativeModule {
                    id: "repo".to_string(),
                    title: "Análisis de repositorio".to_string(),
                    status: "error".to_string(),
                    summary: format!("No se pudo analizar el repositorio: {error}"),
                    findings: 0,
                    observations: 1,
                    duration_ms: repo_started.elapsed().as_millis() as u64,
                });
            }
        }
    } else {
        for (id, title) in [
            ("whitebox", "Whitebox de código"),
            ("secrets", "Secretos e historial Git"),
            ("sca", "Dependencias y SCA offline"),
        ] {
            if option_enabled(options, id) {
                modules.push(NativeModule {
                    id: id.to_string(),
                    title: title.to_string(),
                    status: "skipped".to_string(),
                    summary: "Requiere un repositorio local analizado o abierto.".to_string(),
                    findings: 0,
                    observations: 0,
                    duration_ms: 0,
                });
            }
        }
    }

    if options.git_diff {
        let module_started = Instant::now();
        if let Some(repo_path) = repo {
            let git_options = options.git_options.clone().unwrap_or_default();
            match gitdiff::assess(std::path::Path::new(repo_path), &git_options, &findings) {
                Ok(outcome) => {
                    let obs = outcome.observations.len();
                    observations.extend(
                        outcome
                            .observations
                            .into_iter()
                            .map(|item| format!("[gitdiff] {item}")),
                    );
                    git_diff = outcome.diff;
                    modules.push(NativeModule {
                        id: "gitdiff".to_string(),
                        title: "Diff Git y retest".to_string(),
                        status: "ok".to_string(),
                        summary: outcome.summary,
                        findings: 0,
                        observations: obs,
                        duration_ms: module_started.elapsed().as_millis() as u64,
                    });
                }
                Err(error) => {
                    observations.push(format!("[gitdiff] Error del módulo: {error}"));
                    modules.push(NativeModule {
                        id: "gitdiff".to_string(),
                        title: "Diff Git y retest".to_string(),
                        status: "error".to_string(),
                        summary: format!("No se pudo calcular el diff Git: {error}"),
                        findings: 0,
                        observations: 1,
                        duration_ms: module_started.elapsed().as_millis() as u64,
                    });
                }
            }
        } else {
            modules.push(NativeModule {
                id: "gitdiff".to_string(),
                title: "Diff Git y retest".to_string(),
                status: "skipped".to_string(),
                summary: "Requiere un repositorio local analizado o abierto.".to_string(),
                findings: 0,
                observations: 0,
                duration_ms: 0,
            });
        }
    } else {
        modules.push(skipped_module("gitdiff", "Diff Git y retest"));
    }

    // Asignar stack a cada hallazgo (para filtros F8), ordenar por severidad y
    // ubicacion, y asignar IDs estables.
    assign_finding_stacks(&mut findings);
    sort_and_number_findings(&mut findings);
    if let Some(diff) = git_diff.as_mut() {
        for item in &mut diff.findings_in_changes {
            if item.id.is_empty() {
                if let Some(finding) = findings.iter().find(|finding| {
                    finding.title == item.title
                        && finding
                            .file
                            .as_deref()
                            .map(|file| file.replace('\\', "/") == item.file)
                            .unwrap_or(false)
                }) {
                    item.id = finding.id.clone();
                }
            }
        }
    }
    modules.sort_by(|a, b| module_order(&a.id).cmp(&module_order(&b.id)));
    stacks.sort_by(|a, b| confidence_rank(&b.confidence).cmp(&confidence_rank(&a.confidence)).then(a.name.cmp(&b.name)));

    Ok(NativeAssessment {
        generated_at: now_unix(),
        duration_ms: started.elapsed().as_millis() as u64,
        target: target.map(str::to_string),
        repo: repo.map(str::to_string),
        stacks,
        modules,
        findings,
        observations,
        routes,
        dependencies,
        matrix,
        request_log,
        hypotheses,
        git_diff,
    })
}

fn option_enabled(options: &NativeOptions, id: &str) -> bool {
    match id {
        "web" => options.web,
        "whitebox" => options.whitebox,
        "secrets" => options.secrets,
        "sca" => options.sca,
        "authz" => options.authz,
        _ => false,
    }
}

fn skipped_module(id: &str, title: &str) -> NativeModule {
    NativeModule {
        id: id.to_string(),
        title: title.to_string(),
        status: "skipped".to_string(),
        summary: "Módulo desactivado para este análisis.".to_string(),
        findings: 0,
        observations: 0,
        duration_ms: 0,
    }
}

pub fn merge_stacks(target: &mut Vec<StackDetection>, incoming: Vec<StackDetection>) {
    for stack in incoming {
        if let Some(existing) = target.iter_mut().find(|item| item.id == stack.id) {
            if incoming_confidence_better(&stack.confidence, &existing.confidence) {
                existing.confidence = stack.confidence;
            }
            for evidence in stack.evidence {
                if existing.evidence.len() < 6 && !existing.evidence.contains(&evidence) {
                    existing.evidence.push(evidence);
                }
            }
        } else {
            target.push(stack);
        }
    }
}

fn incoming_confidence_better(new_confidence: &str, old_confidence: &str) -> bool {
    confidence_rank(new_confidence) > confidence_rank(old_confidence)
}

pub fn confidence_rank(confidence: &str) -> u8 {
    match confidence {
        "high" => 3,
        "medium" => 2,
        _ => 1,
    }
}

pub fn severity_rank(severity: &str) -> u8 {
    match severity.to_ascii_uppercase().as_str() {
        "CRITICAL" => 5,
        "HIGH" => 4,
        "MEDIUM" => 3,
        "LOW" => 2,
        _ => 1,
    }
}

fn module_order(id: &str) -> u8 {
    match id {
        "web" => 0,
        "authz" => 1,
        "wordpress" => 2,
        "network" => 3,
        "gitdiff" => 4,
        "whitebox" => 5,
        "secrets" => 6,
        "sca" => 7,
        "browser" => 8,
        "repo" => 9,
        _ => 10,
    }
}

fn stack_from_filename(file: &str) -> Option<&'static str> {
    let name = file
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(file)
        .to_ascii_lowercase();
    let known = match name.as_str() {
        "package-lock.json" | "npm-shrinkwrap.json" | "yarn.lock" | "pnpm-lock.yaml"
        | "bun.lock" | "bun.lockb" | "deno.lock" => Some("node"),
        "gemfile.lock" | "gems.locked" => Some("ruby"),
        "requirements.txt" | "uv.lock" | "pipfile.lock" | "poetry.lock" | "pdm.lock" => {
            Some("python")
        }
        "composer.lock" => Some("php"),
        "go.sum" | "go.mod" => Some("go"),
        "cargo.lock" => Some("rust"),
        "packages.lock.json" | "paket.lock" => Some("dotnet"),
        "pubspec.lock" => Some("dart"),
        "mix.lock" => Some("elixir"),
        "podfile.lock" | "package.resolved" => Some("swift"),
        "gradle.lockfile" | "build.gradle" | "build.gradle.kts" => Some("java"),
        _ => None,
    };
    if known.is_some() {
        return known;
    }
    match name.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("") {
        "rb" | "rake" | "gemspec" => Some("ruby"),
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "vue" | "svelte" => Some("node"),
        "py" => Some("python"),
        "php" => Some("php"),
        "java" | "kt" | "kts" | "gradle" => Some("java"),
        "cs" | "csproj" | "fsproj" | "vbproj" => Some("dotnet"),
        "go" => Some("go"),
        "rs" => Some("rust"),
        "sql" => Some("sql"),
        "tf" | "tfvars" | "dockerfile" => Some("infra"),
        "yml" | "yaml" => Some("config"),
        "env" => Some("env"),
        _ => None,
    }
}

fn stack_for_finding(finding: &NativeFinding) -> Option<&'static str> {
    match finding.module.as_str() {
        "wordpress" => return Some("wordpress"),
        "network" => return Some("network"),
        "web" | "authz" | "browser" => return Some("web"),
        "repo" => return Some("repo"),
        _ => {}
    }
    if let Some(file) = finding.file.as_deref() {
        if let Some(stack) = stack_from_filename(file) {
            return Some(stack);
        }
    }
    let source = finding.source.as_deref().unwrap_or("").to_ascii_lowercase();
    if source.contains("ruby") || source.contains("rails") {
        return Some("ruby");
    }
    if source.contains("javascript") || source.contains("node") || source.contains("typescript") {
        return Some("node");
    }
    if source.contains("python") {
        return Some("python");
    }
    if source.contains("java") || source.contains("spring") {
        return Some("java");
    }
    if source.contains("dotnet") || source.contains("csharp") || source.contains("c#") {
        return Some("dotnet");
    }
    if source.contains("golang") || source.ends_with(":go") {
        return Some("go");
    }
    if source.contains("php") || source.contains("laravel") {
        return Some("php");
    }
    Some("generic")
}

/// Asigna un stack/superficie estable a cada hallazgo sin sobrescribir uno ya
/// informado por un modulo.
pub fn assign_finding_stacks(findings: &mut [NativeFinding]) {
    for finding in findings {
        if finding.stack.is_none() {
            finding.stack = stack_for_finding(finding).map(str::to_string);
        }
    }
}

fn sort_and_number_findings(findings: &mut [NativeFinding]) {
    findings.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then(a.module.cmp(&b.module))
            .then(a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line))
            .then(a.title.cmp(&b.title))
    });
    for (index, finding) in findings.iter_mut().enumerate() {
        finding.id = format!("NAT-{:04}", index + 1);
    }
}

/// Agrega un modulo calculado fuera de `run_assessment` (p. ej. la ventana
/// WebView aislada del modulo browser) y reordena/renumera los hallazgos.
pub fn append_module(
    assessment: &mut NativeAssessment,
    mut module: NativeModule,
    findings: Vec<NativeFinding>,
    observations: Vec<String>,
) {
    let module_id = module.id.clone();
    module.findings = findings
        .iter()
        .filter(|finding| finding.module == module_id)
        .count();
    module.observations = observations.len();
    assessment.findings.extend(findings);
    assessment.observations.extend(observations);
    assessment.modules.push(module);
    assessment
        .modules
        .sort_by(|a, b| module_order(&a.id).cmp(&module_order(&b.id)));
    assign_finding_stacks(&mut assessment.findings);
    sort_and_number_findings(&mut assessment.findings);
}

/// Resumen legible para la UI / CLI.
pub fn summary_text(assessment: &NativeAssessment) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "Análisis nativo: {} hallazgo(s) en {} ms",
        assessment.findings.len(),
        assessment.duration_ms
    ));
    if let Some(target) = &assessment.target {
        lines.push(format!("Objetivo: {target}"));
    }
    if let Some(repo) = &assessment.repo {
        lines.push(format!("Repositorio: {repo}"));
    }
    if !assessment.stacks.is_empty() {
        let stacks: Vec<String> = assessment
            .stacks
            .iter()
            .map(|stack| format!("{} ({})", stack.name, stack.confidence))
            .collect();
        lines.push(format!("Stacks detectados: {}", stacks.join(", ")));
    }
    for module in &assessment.modules {
        lines.push(format!(
            "- [{}] {}: {} ({} hallazgos)",
            module.status, module.title, module.summary, module.findings
        ));
    }
    if !assessment.matrix.is_empty() {
        lines.push(format!("Matriz de autorización: {} fila(s).", assessment.matrix.len()));
    }
    if !assessment.request_log.is_empty() {
        lines.push(format!("Solicitudes registradas: {}.", assessment.request_log.len()));
    }
    if !assessment.hypotheses.is_empty() {
        lines.push(format!("Hipótesis ruta→controlador→sink: {}.", assessment.hypotheses.len()));
    }
    if let Some(diff) = &assessment.git_diff {
        lines.push(format!(
            "Diff Git {}..{}: {} archivo(s) cambiado(s); {} hallazgo(s) en archivos modificados.",
            diff.base_ref,
            diff.head_ref,
            diff.added + diff.modified + diff.deleted + diff.renamed + diff.other,
            diff.findings_in_changes.len()
        ));
    }
    for finding in &assessment.findings {
        let location = finding
            .file
            .as_deref()
            .map(|file| match finding.line {
                Some(line) => format!("{file}:{line}"),
                None => file.to_string(),
            })
            .or_else(|| finding.url.clone())
            .unwrap_or_default();
        lines.push(format!(
            "{} | {} | {} | {} | {}",
            finding.severity,
            finding.module,
            finding.title,
            location,
            finding.detail
        ));
    }
    let _ = Duration::from_secs(0);
    lines.join("\n")
}

#[cfg(test)]
mod module_tests {
    use super::*;

    fn empty_assessment() -> NativeAssessment {
        NativeAssessment {
            generated_at: 0,
            duration_ms: 0,
            target: None,
            repo: None,
            stacks: Vec::new(),
            modules: Vec::new(),
            findings: Vec::new(),
            observations: Vec::new(),
            routes: Vec::new(),
            dependencies: Vec::new(),
            matrix: Vec::new(),
            request_log: Vec::new(),
            hypotheses: Vec::new(),
            git_diff: None,
        }
    }

    fn module(id: &str, status: &str) -> NativeModule {
        NativeModule {
            id: id.to_string(),
            title: id.to_string(),
            status: status.to_string(),
            summary: String::new(),
            findings: 0,
            observations: 0,
            duration_ms: 0,
        }
    }

    #[test]
    fn append_module_ordena_modulos_y_renumera_hallazgos() {
        let mut assessment = empty_assessment();
        assessment.modules.push(module("web", "ok"));
        assessment.findings.push(
            NativeFinding::new("web", "web", "Hallazgo web medio", "MEDIUM", "confirmed", "detalle", "remedio")
                .at_url("https://example.test/"),
        );
        let browser_findings = vec![
            NativeFinding::new("browser", "xss-reflected", "XSS reflejado", "HIGH", "confirmed", "detalle", "remedio")
                .at_url("https://example.test/?q=<canario>"),
            NativeFinding::new("browser", "browser-csp", "CSP ausente", "MEDIUM", "confirmed", "detalle", "remedio")
                .at_url("https://example.test/"),
        ];
        append_module(
            &mut assessment,
            module("browser", "ok"),
            browser_findings,
            vec!["[browser] observación".to_string(), "[browser] otra".to_string()],
        );
        let order: Vec<&str> = assessment.modules.iter().map(|item| item.id.as_str()).collect();
        assert_eq!(order, vec!["web", "browser"]);
        let browser_module = assessment.modules.iter().find(|item| item.id == "browser").unwrap();
        assert_eq!(browser_module.findings, 2);
        assert_eq!(browser_module.observations, 2);
        assert_eq!(assessment.observations.len(), 2);
        assert_eq!(assessment.findings.len(), 3);
        assert_eq!(assessment.findings[0].id, "NAT-0001");
        assert_eq!(assessment.findings[0].title, "XSS reflejado");
        assert_eq!(assessment.findings[1].id, "NAT-0002");
        assert_eq!(assessment.findings[2].id, "NAT-0003");
        assert_eq!(assessment.findings[0].stack.as_deref(), Some("web"));
        assert_eq!(assessment.findings[1].stack.as_deref(), Some("web"));
    }

    #[test]
    fn asigna_stack_por_modulo_archivo_y_origen() {
        let mut findings = vec![
            NativeFinding::new("whitebox", "sqli", "Ruby", "HIGH", "potential", "d", "r")
                .at_file("app/controllers/users_controller.rb", Some(3)),
            NativeFinding::new("sca", "sca", "npm", "HIGH", "confirmed", "d", "r")
                .at_file("package-lock.json", None),
            NativeFinding::new("secrets", "secret", "env", "HIGH", "confirmed", "d", "r")
                .at_file(".env", Some(1)),
            NativeFinding::new("network", "tls", "TLS", "LOW", "potential", "d", "r"),
            NativeFinding::new("whitebox", "x", "Origen", "MEDIUM", "potential", "d", "r")
                .source("regla:ruby.sql"),
        ];
        assign_finding_stacks(&mut findings);
        let stacks: Vec<&str> = findings
            .iter()
            .map(|finding| finding.stack.as_deref().unwrap_or(""))
            .collect();
        assert_eq!(stacks, vec!["ruby", "node", "env", "network", "ruby"]);
    }
}
