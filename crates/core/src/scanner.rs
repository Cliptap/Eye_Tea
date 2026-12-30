//! Recorrido de un repositorio y ejecucion de reglas.

use crate::contracts::{
    ControlSummary, Finding, LanguageCount, ScanProgress, ScanReport, Signal,
};
use crate::pack;
use crate::rules::{self, IndicatorScanner, RuleSet};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use walkdir::{DirEntry, WalkDir};

pub(crate) const MAX_FILE_BYTES: u64 = 500_000;
/// Tope de senales por (control, indicador) para que el reporte no crezca sin
/// limite en repositorios grandes.
const MAX_SIGNALS_PER_INDICATOR: usize = 25;

/// Error reservado para distinguir una cancelacion del usuario de un fallo real.
pub const CANCELLED: &str = "cancelado";

pub(crate) const SKIP_DIRS: &[&str] = &[
    ".angular",
    ".bundle",
    ".cache",
    ".git",
    ".hg",
    ".idea",
    ".mypy_cache",
    ".next",
    ".nuxt",
    ".output",
    ".pytest_cache",
    ".svelte-kit",
    ".svn",
    ".tox",
    ".turbo",
    ".venv",
    ".vscode",
    "__pycache__",
    "bower_components",
    "build",
    "coverage",
    "dist",
    "log",
    "node_modules",
    "out",
    "public",
    "storage",
    "target",
    "tmp",
    "vendor",
    "venv",
];

pub(crate) const SUPPORTED_EXTENSIONS: &[&str] = &[
    "py", "js", "jsx", "ts", "tsx", "mjs", "cjs", "rb", "php", "vue", "svelte", "sql",
];

pub fn scan_repo(root: &Path) -> Result<ScanReport, String> {
    scan_repo_with_progress(root, |_| true)
}

/// Escanea `root` y llama `on_progress` antes de evaluar cada archivo. Si el
/// callback devuelve `false`, el escaneo se detiene y retorna `Err(CANCELLED)`.
pub fn scan_repo_with_progress<F>(
    root: &Path,
    mut on_progress: F,
) -> Result<ScanReport, String>
where
    F: FnMut(&ScanProgress) -> bool,
{
    let started = Instant::now();

    if !root.exists() {
        return Err(format!("La ruta no existe: {}", root.display()));
    }
    if !root.is_dir() {
        return Err(format!("La ruta no es una carpeta: {}", root.display()));
    }

    let root = root
        .canonicalize()
        .map_err(|e| format!("No se pudo resolver la ruta: {e}"))?;
    let display_root = display_path(&root);

    let pack = pack::load_pack().map_err(|e| format!("Pack embebido invalido: {e}"))?;
    let catalog = pack::load_catalog().map_err(|e| format!("Catalogo embebido invalido: {e}"))?;

    let controls_by_id: BTreeMap<&str, &pack::PackControl> =
        pack.controls.iter().map(|c| (c.id.as_str(), c)).collect();

    let ruleset = RuleSet::new(catalog);
    let policies_by_id: BTreeMap<&str, &pack::CatalogControl> = ruleset
        .catalog()
        .controls
        .iter()
        .map(|policy| (policy.id.as_str(), policy))
        .collect();
    let indicators = IndicatorScanner::new(&pack);

    let mut findings: Vec<Finding> = Vec::new();
    let mut signals: Vec<Signal> = Vec::new();
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut bytes_scanned = 0u64;
    let mut language_counts: BTreeMap<&'static str, usize> = BTreeMap::new();

    let walker = WalkDir::new(&root)
        .into_iter()
        .filter_entry(|entry| !is_skipped(entry));

    for entry in walker {
        let Ok(entry) = entry else {
            // Un directorio sin permisos no debe abortar todo el escaneo.
            files_skipped += 1;
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }

        let path = entry.path();
        let extension = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !SUPPORTED_EXTENSIONS.contains(&extension) {
            continue;
        }

        let metadata = match entry.metadata() {
            Ok(m) => m,
            Err(_) => {
                files_skipped += 1;
                continue;
            }
        };
        if metadata.len() > MAX_FILE_BYTES {
            files_skipped += 1;
            continue;
        }

        let content = match fs::read_to_string(path) {
            Ok(c) => c,
            Err(_) => {
                files_skipped += 1;
                continue;
            }
        };

        files_scanned += 1;
        bytes_scanned += content.len() as u64;
        if let Some(language) = language_for(extension) {
            *language_counts.entry(language).or_insert(0) += 1;
        }

        let relative = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");

        let progress = ScanProgress {
            files_scanned,
            bytes_scanned,
            findings: findings.len(),
            current_file: relative.clone(),
        };
        if !on_progress(&progress) {
            return Err(CANCELLED.to_string());
        }

        for mut finding in ruleset.scan_file(&relative, &content) {
            let Some(policy) = policies_by_id.get(finding.policy_id.as_str()) else {
                continue;
            };
            let Some(control_id) = policy.pack_control.as_deref() else {
                continue;
            };
            let Some(control) = controls_by_id.get(control_id) else {
                continue;
            };
            finding.control_id = control.id.clone();
            finding.severity = std::cmp::max(finding.severity, control.severity);
            if let Some(remediation) = rules::spanish_remediation(&finding.policy_id) {
                finding.remediation = Some(remediation.to_string());
            }
            findings.push(finding);
        }

        for signal in indicators.scan_file(&relative, &content) {
            if controls_by_id.contains_key(signal.control_id.as_str()) {
                signals.push(signal);
            }
        }
    }

    findings.sort_by(|a, b| {
        (
            a.file.as_str(),
            a.line,
            a.control_id.as_str(),
            a.policy_id.as_str(),
            a.evidence.as_deref(),
        )
            .cmp(&(
                b.file.as_str(),
                b.line,
                b.control_id.as_str(),
                b.policy_id.as_str(),
                b.evidence.as_deref(),
            ))
    });

    for (index, finding) in findings.iter_mut().enumerate() {
        finding.id = format!("FND-{:04}", index + 1);
    }

    signals.sort_by(|a, b| {
        (
            a.control_id.as_str(),
            a.indicator.as_str(),
            a.file.as_str(),
            a.line,
        )
            .cmp(&(
                b.control_id.as_str(),
                b.indicator.as_str(),
                b.file.as_str(),
                b.line,
            ))
    });
    let mut kept_per_indicator: BTreeMap<(String, String), usize> = BTreeMap::new();
    signals.retain(|signal| {
        let key = (signal.control_id.clone(), signal.indicator.clone());
        let count = kept_per_indicator.entry(key).or_insert(0);
        if *count >= MAX_SIGNALS_PER_INDICATOR {
            false
        } else {
            *count += 1;
            true
        }
    });

    let mut finding_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut affected_files: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for finding in &findings {
        *finding_counts.entry(finding.control_id.clone()).or_insert(0) += 1;
        affected_files
            .entry(finding.control_id.clone())
            .or_default()
            .insert(finding.file.clone());
    }
    let mut signal_counts: BTreeMap<String, usize> = BTreeMap::new();
    for signal in &signals {
        *signal_counts.entry(signal.control_id.clone()).or_insert(0) += 1;
    }

    let controls = pack
        .controls
        .iter()
        .map(|control| ControlSummary {
            id: control.id.clone(),
            title: control.title.clone(),
            severity: control.severity,
            findings: *finding_counts.get(&control.id).unwrap_or(&0),
            mode: control.effective_mode(ruleset.catalog()).to_string(),
            validation_mode: control.validation_mode.clone(),
            affected_files: affected_files
                .get(&control.id)
                .map(|files| files.len())
                .unwrap_or(0),
            signals: *signal_counts.get(&control.id).unwrap_or(&0),
        })
        .collect();

    let mut languages: Vec<LanguageCount> = language_counts
        .into_iter()
        .map(|(language, files)| LanguageCount {
            language: language.to_string(),
            files,
        })
        .collect();
    languages.sort_by(|a, b| b.files.cmp(&a.files).then(a.language.cmp(&b.language)));

    let generated_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);

    Ok(ScanReport {
        root: display_root,
        pack_id: pack.pack_id,
        pack_version: pack.version,
        files_scanned,
        findings,
        controls,
        generated_at,
        duration_ms: started.elapsed().as_millis() as u64,
        bytes_scanned,
        files_skipped,
        signals,
        languages,
    })
}

/// En Windows `canonicalize` devuelve rutas verbatim (`\\?\C:\...`). Para
/// mostrar, guardar en SQLite y exportar preferimos la ruta legible.
pub(crate) fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", rest)
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        text
    }
}

pub(crate) fn language_for(extension: &str) -> Option<&'static str> {
    match extension {
        "py" => Some("Python"),
        "js" | "jsx" | "mjs" | "cjs" | "vue" | "svelte" => Some("JavaScript"),
        "ts" | "tsx" => Some("TypeScript"),
        "rb" => Some("Ruby"),
        "php" => Some("PHP"),
        "sql" => Some("SQL"),
        _ => None,
    }
}

pub(crate) fn is_skipped(entry: &DirEntry) -> bool {
    if entry.depth() == 0 {
        return false;
    }
    if entry.file_type().is_dir() {
        let name = entry.file_name().to_string_lossy();
        return SKIP_DIRS.iter().any(|skipped| name == *skipped);
    }
    false
}
