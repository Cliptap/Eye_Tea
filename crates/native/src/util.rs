//! Utilidades compartidas por los modulos nativos.

use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub const MAX_TEXT_BYTES: u64 = 512_000;

pub const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".idea",
    ".vscode",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "bower_components",
    "vendor",
    "target",
    "dist",
    "build",
    "coverage",
    "tmp",
    "temp",
    "log",
    "logs",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".cache",
    ".turbo",
    ".bundle",
];

pub fn is_skipped_dir(name: &str) -> bool {
    SKIP_DIRS.iter().any(|skipped| *skipped == name)
}

/// Lista archivos del repositorio (sin entrar en carpetas vendidas), en orden
/// determinista por ruta relativa.
pub fn walk_repo_files(root: &Path, max_files: usize) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = WalkDir::new(root)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 {
                return true;
            }
            if entry.file_type().is_dir() {
                let name = entry.file_name().to_string_lossy();
                return !is_skipped_dir(&name);
            }
            true
        })
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_file())
        .map(|entry| entry.into_path())
        .collect();
    files.sort();
    if files.len() > max_files {
        files.truncate(max_files);
    }
    files
}

pub fn relative_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

pub fn extension(path: &Path) -> String {
    path.extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

pub fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|value| value.to_string_lossy().to_string())
        .unwrap_or_default()
}

/// Lee un archivo como texto si no es binario y no supera el limite.
pub fn read_text_limited(path: &Path, max_bytes: u64) -> Option<String> {
    let metadata = fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > max_bytes {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let probe_len = bytes.len().min(2048);
    if bytes[..probe_len].contains(&0) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).to_string())
}

pub fn truncate_chars(value: &str, max: usize) -> String {
    let clean = value.trim();
    if clean.chars().count() <= max {
        return clean.to_string();
    }
    let mut output: String = clean.chars().take(max.saturating_sub(1)).collect();
    output.push('…');
    output
}

pub fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.starts_with("--")
        || trimmed.starts_with("<!--")
}

/// Valores que son claramente placeholders o referencias a variables de
/// entorno y no secretos reales.
pub fn is_placeholder_value(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    if lower.len() < 4 {
        return true;
    }
    const MARKERS: &[&str] = &[
        "changeme",
        "change_me",
        "change-me",
        "your_",
        "your-",
        "placeholder",
        "example",
        "dummy",
        "replace",
        "todo",
        "xxxx",
        "****",
        "....",
        "redacted",
        "<%",
        "<%= ",
        "{{",
        "${",
        "process.env",
        "os.environ",
        "system.getenv",
        "env[",
        "env.fetch",
        "getenv(",
        "params[",
        "args[",
        "request.",
        "req.",
        "config.",
        "settings.",
        "secrets.",
        "params.",
        "options.",
        "process.env",
        "random",
        "uuid",
    ];
    if MARKERS.iter().any(|marker| lower.contains(marker)) {
        return true;
    }
    value.contains('<')
        || value.contains('>')
        || value.contains('\n')
        || value.starts_with('%')
        || value == "true"
        || value == "false"
        || value == "null"
        || value == "nil"
}

/// Enmascara un secreto para evidencia: nunca se guarda el valor completo.
pub fn mask_secret(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        return format!("*** ({} caracteres)", chars.len());
    }
    let prefix: String = chars.iter().take(4).collect();
    format!("{prefix}… ({} caracteres)", chars.len())
}

/// Normaliza un nombre de paquete para comparar avisos.
pub fn normalized_package(name: &str) -> String {
    name.trim().trim_start_matches('/').to_ascii_lowercase()
}

/// Version numerica simple: `1.2.3.pre` -> [1, 2, 3]. Ignora sufijos de
/// plataforma o prerelease. Devuelve `None` si no empieza con digitos.
pub fn parse_version(raw: &str) -> Option<Vec<u64>> {
    let cleaned = raw.trim().trim_start_matches('v').trim_start_matches('=');
    let core = cleaned
        .split(|ch: char| !(ch.is_ascii_digit() || ch == '.'))
        .next()
        .unwrap_or("");
    if core.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for piece in core.split('.') {
        if piece.is_empty() {
            continue;
        }
        parts.push(piece.parse::<u64>().ok()?);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

/// Compara dos versiones numericas componentes a componentes.
pub fn version_lt(a: &[u64], b: &[u64]) -> bool {
    let len = a.len().max(b.len());
    for index in 0..len {
        let left = a.get(index).copied().unwrap_or(0);
        let right = b.get(index).copied().unwrap_or(0);
        if left != right {
            return left < right;
        }
    }
    false
}

/// Extrae el primer numero de version que aparezca en un rango tipo
/// `1.2.3` o `v1.2`.
pub fn version_from_text(text: &str) -> Option<Vec<u64>> {
    parse_version(text)
}

/// Hash estable (FNV-1a 64) para deduplicar secretos sin guardar su valor.
pub fn stable_hash(value: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}
