//! Grafo de arquitectura del repositorio: un nodo por archivo analizable, con
//! sus imports/requieres resueltos dentro del proyecto y la capa a la que
//! pertenece (frontend, backend, datos, compartido, pruebas, infraestructura).
//!
//! Sobre ese grafo se anotan los hallazgos del escaneo: los archivos con
//! infracciones son nodos primarios y sus vecinos por imports (hasta 2 saltos)
//! se marcan como "alcance de flujo" para que la UI los distinga.

use crate::contracts::Severity;
use crate::scanner::{
    display_path, is_skipped, language_for, MAX_FILE_BYTES, SUPPORTED_EXTENSIONS,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

const MAX_GRAPH_FILES: usize = 5000;
const FLOW_MAX_DEPTH: u8 = 2;

pub const LAYERS: &[(&str, &str)] = &[
    ("frontend", "Frontend"),
    ("backend", "Backend"),
    ("data", "Datos"),
    ("shared", "Compartido"),
    ("tests", "Pruebas"),
    ("infra", "Infraestructura"),
    ("other", "Otros"),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoGraph {
    pub root: String,
    pub generated_at: i64,
    pub duration_ms: u64,
    pub total_files: usize,
    pub truncated: bool,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub layers: Vec<LayerCount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphNode {
    pub id: String,
    pub label: String,
    pub directory: String,
    pub language: String,
    pub layer: String,
    pub lines: usize,
    pub bytes: u64,
    pub imports: usize,
    pub imported_by: usize,
    pub findings: usize,
    pub max_severity: Option<Severity>,
    pub controls: Vec<String>,
    pub policies: Vec<String>,
    /// `Some(0)` = archivo con hallazgos; `Some(1|2)` = vecino por imports de
    /// un archivo con hallazgos; `None` = fuera del alcance del flujo.
    pub flow_depth: Option<u8>,
    pub flow_controls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GraphEdge {
    pub source: String,
    pub target: String,
    pub kind: String,
    pub flow: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LayerCount {
    pub layer: String,
    pub label: String,
    pub files: usize,
    pub primary_files: usize,
    pub findings: usize,
}

/// Entrada minima de un hallazgo para anotar el grafo (la envia la app con los
/// nombres snake_case del contrato `Finding`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphFinding {
    pub file: String,
    pub control_id: String,
    pub policy_id: String,
    pub severity: Severity,
}

struct SourceFile {
    id: String,
    ext: String,
    lines: usize,
    bytes: u64,
}

pub fn build_repo_graph(root: &Path) -> Result<RepoGraph, String> {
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

    let mut files: Vec<SourceFile> = Vec::new();
    let mut truncated = false;

    for entry in WalkDir::new(&root)
        .into_iter()
        .filter_entry(|entry| !is_skipped(entry))
    {
        let Ok(entry) = entry else {
            continue;
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let ext = path.extension().and_then(|value| value.to_str()).unwrap_or("");
        if !SUPPORTED_EXTENSIONS.contains(&ext) {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if metadata.len() > MAX_FILE_BYTES {
            continue;
        }
        if files.len() >= MAX_GRAPH_FILES {
            truncated = true;
            break;
        }
        let id = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        files.push(SourceFile {
            id,
            ext: ext.to_string(),
            lines: 0,
            bytes: metadata.len(),
        });
    }
    files.sort_by(|a, b| a.id.cmp(&b.id));
    let file_set: BTreeSet<String> = files.iter().map(|file| file.id.clone()).collect();

    let mut nodes: Vec<GraphNode> = Vec::with_capacity(files.len());
    let mut edge_set: BTreeSet<(String, String, &'static str)> = BTreeSet::new();

    for file in &mut files {
        let path = root.join(file.id.replace('/', std::path::MAIN_SEPARATOR_STR));
        let Ok(content) = fs::read_to_string(&path) else {
            file.lines = 1;
            continue;
        };
        file.lines = content.lines().count().max(1);
        file.bytes = content.len() as u64;

        let language = language_for(&file.ext).unwrap_or("Otro").to_string();
        let layer = classify_layer(&file.id, &file.ext).to_string();
        let label = file
            .id
            .rsplit('/')
            .next()
            .unwrap_or(&file.id)
            .to_string();
        let directory = file
            .id
            .rsplit_once('/')
            .map(|(dir, _)| dir.to_string())
            .unwrap_or_default();

        nodes.push(GraphNode {
            id: file.id.clone(),
            label,
            directory,
            language,
            layer,
            lines: file.lines,
            bytes: file.bytes,
            imports: 0,
            imported_by: 0,
            findings: 0,
            max_severity: None,
            controls: Vec::new(),
            policies: Vec::new(),
            flow_depth: None,
            flow_controls: Vec::new(),
        });

        for (target, kind) in extract_imports(&file.id, &file.ext, &content, &file_set) {
            if target != file.id {
                edge_set.insert((file.id.clone(), target, kind));
            }
        }
    }

    let node_index: HashMap<&str, usize> = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.id.as_str(), index))
        .collect();

    let mut edges: Vec<GraphEdge> = Vec::with_capacity(edge_set.len());
    let mut import_counts: Vec<usize> = vec![0; nodes.len()];
    let mut imported_counts: Vec<usize> = vec![0; nodes.len()];
    for (source, target, kind) in edge_set {
        if let (Some(&source_index), Some(&target_index)) =
            (node_index.get(source.as_str()), node_index.get(target.as_str()))
        {
            import_counts[source_index] += 1;
            imported_counts[target_index] += 1;
            edges.push(GraphEdge {
                source,
                target,
                kind: kind.to_string(),
                flow: false,
            });
        }
    }
    drop(node_index);
    for (index, node) in nodes.iter_mut().enumerate() {
        node.imports = import_counts[index];
        node.imported_by = imported_counts[index];
    }

    let generated_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);

    let mut graph = RepoGraph {
        root: display_root,
        generated_at,
        duration_ms: started.elapsed().as_millis() as u64,
        total_files: nodes.len(),
        truncated,
        nodes,
        edges,
        layers: Vec::new(),
    };
    graph.recompute_layers();
    Ok(graph)
}

impl RepoGraph {
    /// Marca archivos con hallazgos y su alcance de flujo por imports.
    pub fn annotate_findings(&mut self, findings: &[GraphFinding]) {
        let mut by_file: HashMap<String, Vec<&GraphFinding>> = HashMap::new();
        for finding in findings {
            by_file
                .entry(finding.file.replace('\\', "/"))
                .or_default()
                .push(finding);
        }

        for node in &mut self.nodes {
            node.findings = 0;
            node.max_severity = None;
            node.controls.clear();
            node.policies.clear();
            node.flow_depth = None;
            node.flow_controls.clear();

            let Some(items) = by_file.get(&node.id) else {
                continue;
            };
            node.findings = items.len();
            node.max_severity = items.iter().map(|finding| finding.severity).max();
            let controls: BTreeSet<String> = items
                .iter()
                .map(|finding| finding.control_id.clone())
                .collect();
            let policies: BTreeSet<String> = items
                .iter()
                .map(|finding| finding.policy_id.clone())
                .collect();
            node.controls = controls.into_iter().collect();
            node.policies = policies.into_iter().collect();
            node.flow_depth = Some(0);
            node.flow_controls = node.controls.clone();
        }

        let mut adjacency: HashMap<String, Vec<String>> = HashMap::new();
        for edge in &self.edges {
            adjacency
                .entry(edge.source.clone())
                .or_default()
                .push(edge.target.clone());
            adjacency
                .entry(edge.target.clone())
                .or_default()
                .push(edge.source.clone());
        }

        let primaries: Vec<(String, Vec<String>)> = self
            .nodes
            .iter()
            .filter(|node| node.findings > 0)
            .map(|node| (node.id.clone(), node.controls.clone()))
            .collect();

        let mut flow: HashMap<String, (u8, BTreeSet<String>)> = HashMap::new();
        for (primary_id, controls) in &primaries {
            let mut visited: HashSet<String> = HashSet::new();
            visited.insert(primary_id.clone());
            let mut queue: VecDeque<(String, u8)> = VecDeque::new();
            queue.push_back((primary_id.clone(), 0));
            while let Some((current, depth)) = queue.pop_front() {
                if depth >= FLOW_MAX_DEPTH {
                    continue;
                }
                let neighbors = adjacency.get(&current).cloned().unwrap_or_default();
                for neighbor in neighbors {
                    if !visited.insert(neighbor.clone()) {
                        continue;
                    }
                    let entry = flow
                        .entry(neighbor.clone())
                        .or_insert_with(|| (depth + 1, BTreeSet::new()));
                    if depth + 1 < entry.0 {
                        entry.0 = depth + 1;
                    }
                    entry.1.extend(controls.iter().cloned());
                    queue.push_back((neighbor, depth + 1));
                }
            }
        }

        for node in &mut self.nodes {
            if node.findings > 0 {
                continue;
            }
            if let Some((depth, controls)) = flow.get(&node.id) {
                node.flow_depth = Some(*depth);
                node.flow_controls = controls.iter().cloned().collect();
            }
        }

        let depth_by_id: HashMap<String, u8> = self
            .nodes
            .iter()
            .filter_map(|node| node.flow_depth.map(|depth| (node.id.clone(), depth)))
            .collect();
        for edge in &mut self.edges {
            edge.flow =
                depth_by_id.contains_key(&edge.source) && depth_by_id.contains_key(&edge.target);
        }

        self.recompute_layers();
    }

    fn recompute_layers(&mut self) {
        let mut counts: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
        for node in &self.nodes {
            let entry = counts.entry(node.layer.as_str()).or_insert((0, 0, 0));
            entry.0 += 1;
            if node.findings > 0 {
                entry.1 += 1;
                entry.2 += node.findings;
            }
        }
        self.layers = LAYERS
            .iter()
            .filter_map(|(layer, label)| {
                let (files, primary_files, findings) = counts.get(layer).copied().unwrap_or((0, 0, 0));
                if files == 0 {
                    return None;
                }
                Some(LayerCount {
                    layer: (*layer).to_string(),
                    label: (*label).to_string(),
                    files,
                    primary_files,
                    findings,
                })
            })
            .collect();
    }
}

// ---------------------------------------------------------------------------
// Clasificacion por capas
// ---------------------------------------------------------------------------

pub fn classify_layer(path: &str, ext: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').filter(|part| !part.is_empty()).collect();
    let file_name = segments.last().copied().unwrap_or("");
    let dirs = if segments.len() > 1 {
        &segments[..segments.len() - 1]
    } else {
        &[]
    };
    let has = |names: &[&str]| dirs.iter().any(|dir| names.contains(dir));

    if has(&["tests", "test", "__tests__", "spec", "specs", "e2e", "cypress"])
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
    {
        return "tests";
    }
    if ext == "sql"
        || has(&[
            "migrations",
            "migration",
            "seeds",
            "seeders",
            "fixtures",
            "database",
            "db",
        ])
    {
        return "data";
    }
    if has(&[
        "docker",
        "k8s",
        "kubernetes",
        "terraform",
        "infra",
        "infrastructure",
        "deploy",
        "deployment",
        ".github",
        "ci",
    ]) {
        return "infra";
    }
    let backend_names = [
        "backend",
        "back",
        "server",
        "api",
        "apis",
        "routes",
        "route",
        "controllers",
        "controller",
        "services",
        "service",
        "models",
        "model",
        "handlers",
        "handler",
        "domain",
        "usecases",
        "repositories",
        "endpoints",
        "middleware",
        "middlewares",
    ];
    let frontend_names = [
        "frontend",
        "front",
        "client",
        "web",
        "ui",
        "components",
        "pages",
        "views",
        "layouts",
        "hooks",
        "stores",
        "assets",
        "screens",
        "composables",
    ];
    if has(&frontend_names) && !has(&["backend", "server"]) {
        return "frontend";
    }
    if matches!(ext, "vue" | "svelte" | "jsx" | "tsx") && !has(&backend_names) {
        return "frontend";
    }
    if has(&backend_names) {
        return "backend";
    }
    if matches!(ext, "py" | "rb") {
        return "backend";
    }
    "shared"
}

// ---------------------------------------------------------------------------
// Extraccion y resolucion de imports
// ---------------------------------------------------------------------------

fn extract_imports(
    file_id: &str,
    ext: &str,
    content: &str,
    files: &BTreeSet<String>,
) -> Vec<(String, &'static str)> {
    let mut targets: BTreeSet<(String, &'static str)> = BTreeSet::new();
    match ext {
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "vue" | "svelte" => {
            for line in content.lines() {
                for spec in js_specifiers(line) {
                    for target in resolve_js(&spec, file_id, files) {
                        targets.insert((target, "import"));
                    }
                }
            }
        }
        "py" => {
            for line in content.lines() {
                for target in python_targets(line, file_id, files) {
                    targets.insert((target, "import"));
                }
            }
        }
        "rb" => {
            for line in content.lines() {
                for (spec, relative) in ruby_specifiers(line) {
                    for target in resolve_ruby(&spec, relative, file_id, files) {
                        targets.insert((target, "require"));
                    }
                }
            }
        }
        _ => {}
    }
    targets.into_iter().collect()
}

fn js_specifiers(line: &str) -> Vec<String> {
    let mut specs = Vec::new();
    if let Some(captures) = js_from_re().captures(line) {
        if let Some(spec) = captures.get(1) {
            specs.push(spec.as_str().to_string());
        }
    }
    if let Some(captures) = js_side_effect_re().captures(line) {
        if let Some(spec) = captures.get(1) {
            specs.push(spec.as_str().to_string());
        }
    }
    for captures in js_require_re().captures_iter(line) {
        if let Some(spec) = captures.get(1) {
            specs.push(spec.as_str().to_string());
        }
    }
    specs
}

fn python_targets(line: &str, file_id: &str, files: &BTreeSet<String>) -> Vec<String> {
    let mut targets = Vec::new();
    if let Some(captures) = py_from_re().captures(line) {
        let dots = captures.get(1).map(|m| m.as_str().len()).unwrap_or(0);
        let module = captures
            .get(2)
            .map(|m| m.as_str().trim().to_string())
            .unwrap_or_default();
        if !module.is_empty() {
            targets.extend(resolve_python(&module, dots, file_id, files));
        } else {
            // `from . import models, services` -> cada nombre puede ser modulo.
            let names = captures.get(3).map(|m| m.as_str()).unwrap_or("");
            for name in python_import_names(names) {
                targets.extend(resolve_python(&name, dots, file_id, files));
            }
        }
    } else if let Some(captures) = py_import_re().captures(line) {
        let names = captures.get(1).map(|m| m.as_str()).unwrap_or("");
        for name in python_import_names(names) {
            targets.extend(resolve_python(&name, 0, file_id, files));
        }
    }
    targets
}

fn python_import_names(raw: &str) -> Vec<String> {
    raw.trim_matches(|ch| ch == '(' || ch == ')' || ch == '\\')
        .split(',')
        .filter_map(|part| {
            let name = part.split(" as ").next().unwrap_or("").trim();
            if name.is_empty()
                || !name
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.')
            {
                None
            } else {
                Some(name.to_string())
            }
        })
        .collect()
}

fn ruby_specifiers(line: &str) -> Vec<(String, bool)> {
    let mut specs = Vec::new();
    if let Some(captures) = rb_require_relative_re().captures(line) {
        if let Some(spec) = captures.get(1) {
            specs.push((spec.as_str().to_string(), true));
        }
    } else if let Some(captures) = rb_require_re().captures(line) {
        if let Some(spec) = captures.get(1) {
            specs.push((spec.as_str().to_string(), false));
        }
    }
    specs
}

fn resolve_js(spec: &str, file_id: &str, files: &BTreeSet<String>) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::new();
    if spec.starts_with('.') {
        candidates.push(normalize_rel(&parent_dir(file_id), spec));
    } else if let Some(rest) = spec.strip_prefix("@/").or_else(|| spec.strip_prefix("~/")) {
        for prefix in ["", "src/", "web/src/", "frontend/src/", "app/"] {
            candidates.push(normalize_rel("", &format!("{prefix}{rest}")));
        }
    } else if spec.starts_with('/') {
        candidates.push(normalize_rel("", spec.trim_start_matches('/')));
    } else {
        return Vec::new();
    }
    candidates
        .into_iter()
        .find_map(|candidate| find_js_file(&candidate, files))
        .into_iter()
        .collect()
}

fn find_js_file(base: &str, files: &BTreeSet<String>) -> Option<String> {
    let base = base.trim_end_matches('/');
    if base.is_empty() {
        return None;
    }
    if files.contains(base) {
        return Some(base.to_string());
    }
    let extensions = ["js", "ts", "jsx", "tsx", "mjs", "cjs", "vue", "svelte", "json"];
    for ext in extensions {
        let candidate = format!("{base}.{ext}");
        if files.contains(&candidate) {
            return Some(candidate);
        }
    }
    // TypeScript ESM suele importar "./foo.js" cuando el archivo real es .ts/.tsx.
    for source_ext in [".js", ".jsx", ".mjs", ".cjs"] {
        if let Some(stem) = base.strip_suffix(source_ext) {
            for ext in ["ts", "tsx", "js", "jsx"] {
                let candidate = format!("{stem}.{ext}");
                if files.contains(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    for ext in extensions {
        let candidate = format!("{base}/index.{ext}");
        if files.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn resolve_python(
    module: &str,
    dots: usize,
    file_id: &str,
    files: &BTreeSet<String>,
) -> Vec<String> {
    let module_path = module.replace('.', "/");
    let mut candidates: Vec<String> = Vec::new();
    if dots > 0 {
        let mut dir = parent_dir(file_id);
        for _ in 1..dots {
            dir = parent_dir(&dir);
        }
        candidates.push(normalize_rel(&dir, &module_path));
    } else if !module_path.is_empty() {
        candidates.push(normalize_rel("", &module_path));
        for prefix in ["src/", "backend/", "app/", "api/", "server/", "lib/"] {
            candidates.push(normalize_rel("", &format!("{prefix}{module_path}")));
        }
        let dir = parent_dir(file_id);
        if !dir.is_empty() {
            candidates.push(normalize_rel(&dir, &module_path));
        }
    }
    candidates
        .into_iter()
        .find_map(|candidate| find_python_module(&candidate, files))
        .into_iter()
        .collect()
}

fn find_python_module(base: &str, files: &BTreeSet<String>) -> Option<String> {
    let base = base.trim_end_matches('/');
    if base.is_empty() {
        return None;
    }
    let module = format!("{base}.py");
    if files.contains(&module) {
        return Some(module);
    }
    let package = format!("{base}/__init__.py");
    if files.contains(&package) {
        return Some(package);
    }
    None
}

fn resolve_ruby(
    spec: &str,
    relative: bool,
    file_id: &str,
    files: &BTreeSet<String>,
) -> Vec<String> {
    let mut candidates: Vec<String> = Vec::new();
    if relative {
        candidates.push(normalize_rel(&parent_dir(file_id), spec));
    } else {
        for prefix in [
            "",
            "app/",
            "lib/",
            "app/services/",
            "app/models/",
            "app/controllers/",
            "config/",
        ] {
            candidates.push(normalize_rel(prefix.trim_end_matches('/'), spec));
        }
        candidates.push(normalize_rel(&parent_dir(file_id), spec));
    }
    candidates
        .into_iter()
        .find_map(|candidate| {
            let candidate = if candidate.ends_with(".rb") {
                candidate
            } else {
                format!("{candidate}.rb")
            };
            files.contains(&candidate).then_some(candidate)
        })
        .into_iter()
        .collect()
}

fn parent_dir(file_id: &str) -> String {
    file_id
        .rsplit_once('/')
        .map(|(dir, _)| dir.to_string())
        .unwrap_or_default()
}

/// Normaliza `base/spec` eliminando `.` y resolviendo `..` sin tocar el disco.
fn normalize_rel(base: &str, spec: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    if !spec.starts_with('/') {
        for part in base.split('/').filter(|part| !part.is_empty()) {
            parts.push(part);
        }
    }
    for segment in spec.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

// ---------------------------------------------------------------------------
// Regex de imports
// ---------------------------------------------------------------------------

fn js_from_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^\s*(?:import|export)\b[^;]*?\bfrom\s*["']([^"']+)["']"#)
            .expect("regex import-from valida")
    })
}

fn js_side_effect_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^\s*import\s*["']([^"']+)["']"#).expect("regex import side-effect valida")
    })
}

fn js_require_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"\b(?:require|import)\s*\(\s*["']([^"']+)["']\s*\)"#)
            .expect("regex require valida")
    })
}

fn py_from_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*from\s+(\.*)([A-Za-z_][A-Za-z0-9_.]*)?\s+import\s+(.+)$")
            .expect("regex from valida")
    })
}

fn py_import_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*import\s+(.+)$").expect("regex import valida")
    })
}

fn rb_require_relative_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^\s*require_relative\s+["']([^"']+)["']"#).expect("regex require_relative valida")
    })
}

fn rb_require_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"^\s*require\s+["']([^"']+)["']"#).expect("regex require valida")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normaliza_rutas_relativas() {
        assert_eq!(normalize_rel("web/src", "./utils/users.js"), "web/src/utils/users.js");
        assert_eq!(normalize_rel("web/src/components", "../utils/users.js"), "web/src/utils/users.js");
        assert_eq!(normalize_rel("", "utils/a"), "utils/a");
        assert_eq!(normalize_rel("backend", "../shared/util"), "shared/util");
    }

    #[test]
    fn clasifica_capas_por_ruta_y_extension() {
        assert_eq!(classify_layer("web/src/api.js", "js"), "frontend");
        assert_eq!(classify_layer("frontend/src/App.tsx", "tsx"), "frontend");
        assert_eq!(classify_layer("backend/app.py", "py"), "backend");
        assert_eq!(classify_layer("ruby/app/controllers/admin/users_controller.rb", "rb"), "backend");
        assert_eq!(classify_layer("db/migrations/003_cleanup.sql", "sql"), "data");
        assert_eq!(classify_layer("web/src/utils/users.test.js", "js"), "tests");
        assert_eq!(classify_layer("src/lib/shared.ts", "ts"), "shared");
    }
}
