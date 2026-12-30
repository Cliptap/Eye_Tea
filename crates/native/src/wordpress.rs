//! WordPress nativo (F6): deteccion remota y local de version, plugins/temas,
//! avisos locales, REST/XML-RPC/usuarios, backups, uploads/readme/debug.log y
//! revision de configuracion (wp-config.php, uploads, salts, app passwords).
//! Solo realiza peticiones GET y un POST XML-RPC inofensivo (system.listMethods).

use crate::util::{
    parse_version, read_text_limited, relative_path, truncate_chars, version_lt, walk_repo_files,
    MAX_TEXT_BYTES,
};
use crate::{NativeFinding, StackDetection};
use regex::Regex;
use reqwest::blocking::Client;
use reqwest::Method;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::time::Duration;
use url::Url;

const WP_ADVISORIES_JSON: &str = include_str!("../../../packs/wordpress.advisories.json");
const PROJECT_ADVISORIES_PATH: &str = ".compliance-harness/wordpress-advisories.json";
const MAX_BODY_BYTES: usize = 700_000;
const MAX_REQUESTS: usize = 110;
const USER_AGENT: &str = "ComplianceHarness-Native/0.9 (authorized-wordpress-assessment)";

const WP_BACKUP_PATHS: &[&str] = &[
    "wp-config.php.bak",
    "wp-config.php.old",
    "wp-config.php.save",
    "wp-config.php.txt",
    "wp-config.php~",
    "wp-config.php.swp",
    "wp-config.bak",
    "backup.wp-config.php",
    "wp-config.php.orig",
    "wp-config.php.backup",
    "wp-config.php.disabled",
];

const WP_SALT_CONSTANTS: &[&str] = &[
    "AUTH_KEY",
    "SECURE_AUTH_KEY",
    "LOGGED_IN_KEY",
    "NONCE_KEY",
    "AUTH_SALT",
    "SECURE_AUTH_SALT",
    "LOGGED_IN_SALT",
    "NONCE_SALT",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WpAdvisoryFile {
    #[serde(default)]
    version: String,
    advisories: Vec<WpAdvisory>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WpAdvisory {
    id: String,
    kind: String,
    slug: String,
    title: String,
    severity: String,
    vulnerable_below: String,
    remediation: String,
    reference: String,
    #[serde(default)]
    cwe: Option<String>,
    #[serde(skip)]
    origin: String,
}

#[derive(Debug, Clone)]
enum ComponentLocation {
    Remote(String),
    Local(String),
}

#[derive(Debug, Clone)]
struct Component {
    kind: String,
    slug: String,
    version: Option<String>,
    location: ComponentLocation,
}

pub struct WordPressOutcome {
    pub findings: Vec<NativeFinding>,
    pub observations: Vec<String>,
    pub stacks: Vec<StackDetection>,
    pub summary: String,
    pub detected: bool,
}

struct WpResponse {
    status: u16,
    body: String,
    location: Option<String>,
    final_url: String,
}

struct WpHttp {
    client: Client,
    base: Url,
    host: String,
    port: Option<u16>,
    used: usize,
}

fn redact_wp_url(raw: &str) -> String {
    let Ok(mut url) = Url::parse(raw) else {
        return truncate_chars(raw, 240);
    };
    let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    if !pairs.is_empty() {
        url.set_query(None);
        let mut query = url.query_pairs_mut();
        for (key, value) in pairs {
            let lower = key.to_ascii_lowercase();
            let sensitive = [
                "token", "secret", "password", "passwd", "pwd", "api_key", "apikey", "key",
                "session", "sessionid", "authorization", "signature", "sig", "nonce", "code",
            ]
            .iter()
            .any(|marker| lower == *marker || lower.ends_with(&format!("_{marker}")));
            if sensitive {
                query.append_pair(&key, "REDACTADO");
            } else {
                query.append_pair(&key, &value);
            }
        }
    }
    truncate_chars(&url.to_string(), 240)
}

fn normalize_base(raw: &str) -> Result<Url, String> {
    let mut parsed = Url::parse(raw).map_err(|error| format!("URL inválida: {error}"))?;
    if !parsed.path().ends_with('/') {
        let path = format!("{}/", parsed.path());
        parsed.set_path(&path);
    }
    parsed.set_fragment(None);
    Ok(parsed)
}

impl WpHttp {
    fn new(target: &str) -> Result<WpHttp, String> {
        let base = normalize_base(target)?;
        let host = base.host_str().unwrap_or("").to_string();
        let port = base.port_or_known_default();
        let client = Client::builder()
            .timeout(Duration::from_secs(8))
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(USER_AGENT)
            .build()
            .map_err(|error| format!("No se pudo inicializar el cliente HTTP: {error}"))?;
        Ok(WpHttp {
            client,
            base,
            host,
            port,
            used: 0,
        })
    }

    fn set_base_from_final(&mut self, final_url: &str) {
        if let Ok(parsed) = normalize_base(final_url) {
            self.host = parsed.host_str().unwrap_or("").to_string();
            self.port = parsed.port_or_known_default();
            self.base = parsed;
        }
    }

    fn resolve(&self, rel: &str) -> Option<Url> {
        self.base.join(rel).ok()
    }

    fn request(
        &mut self,
        method: Method,
        mut url: Url,
        body: Option<(String, String)>,
        follow: bool,
    ) -> Result<WpResponse, String> {
        let max_hops = if follow { 3 } else { 0 };
        for hop in 0..=max_hops {
            if self.used >= MAX_REQUESTS {
                return Err("límite de solicitudes de WordPress alcanzado".to_string());
            }
            self.used += 1;
            let mut request = self.client.request(method.clone(), url.clone());
            if let Some((content_type, data)) = &body {
                request = request.header("Content-Type", content_type).body(data.clone());
            }
            let response = request
                .send()
                .map_err(|error| format!("No se pudo conectar con {}: {error}", redact_wp_url(url.as_str())))?;
            let status = response.status().as_u16();
            let location = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            if hop < max_hops && matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let Some(location) = &location {
                    if let Ok(next) = url.join(location) {
                        let same_host = next.host_str() == Some(self.host.as_str());
                        let same_port = next.port_or_known_default() == self.port;
                        let upgrade = url.port_or_known_default() == Some(80)
                            && next.port_or_known_default() == Some(443)
                            && next.scheme() == "https";
                        if same_host && matches!(next.scheme(), "http" | "https") && (same_port || upgrade) {
                            url = next;
                            continue;
                        }
                        return Ok(WpResponse {
                            status,
                            body: String::new(),
                            location: Some(location.clone()),
                            final_url: url.to_string(),
                        });
                    }
                }
            }
            let mut bytes: Vec<u8> = Vec::new();
            response
                .take((MAX_BODY_BYTES as u64) + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| format!("No se pudo leer la respuesta: {error}"))?;
            if bytes.len() > MAX_BODY_BYTES {
                bytes.truncate(MAX_BODY_BYTES);
            }
            return Ok(WpResponse {
                status,
                body: String::from_utf8_lossy(&bytes).to_string(),
                location,
                final_url: url.to_string(),
            });
        }
        Err("demasiadas redirecciones".to_string())
    }

    fn get(&mut self, rel: &str, follow: bool) -> Option<WpResponse> {
        let url = self.resolve(rel)?;
        self.request(Method::GET, url, None, follow).ok()
    }

}

fn regex_is_match(pattern: &str, text: &str) -> bool {
    Regex::new(pattern).map(|re| re.is_match(text)).unwrap_or(false)
}

fn parse_meta_version(body: &str) -> Option<String> {
    let Ok(tag_re) = Regex::new(r"(?is)<meta\b[^>]*>") else {
        return None;
    };
    let name_re = Regex::new(r#"(?i)\bname\s*=\s*["']generator["']"#).ok()?;
    let content_re = Regex::new(r#"(?i)\bcontent\s*=\s*["']([^"']+)["']"#).ok()?;
    for tag in tag_re.find_iter(body) {
        if !name_re.is_match(tag.as_str()) {
            continue;
        }
        if let Some(caps) = content_re.captures(tag.as_str()) {
            let content = &caps[1];
            if let Ok(wp_re) = Regex::new(r"(?i)wordpress\s+([0-9][0-9A-Za-z.\-]*)") {
                if let Some(version) = wp_re.captures(content) {
                    return Some(version[1].to_string());
                }
            }
        }
    }
    None
}

fn parse_readme_version(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    if !lower.contains("wordpress") {
        return None;
    }
    let re = Regex::new(r"(?i)Version\s+([0-9]+\.[0-9][0-9A-Za-z.\-]*)").ok()?;
    re.captures(body).map(|caps| caps[1].to_string())
}

fn parse_feed_version(body: &str) -> Option<String> {
    let re = Regex::new(r"(?i)wordpress\.org/\?v=([0-9][0-9A-Za-z.\-]*)").ok()?;
    re.captures(body).map(|caps| caps[1].to_string())
}

fn parse_stable_tag(content: &str) -> Option<String> {
    let re = Regex::new(r"(?i)Stable tag:\s*([^\s<]+)").ok()?;
    re.captures(content)
        .map(|caps| caps[1].trim().to_string())
        .filter(|value| value.chars().next().map(|ch| ch.is_ascii_digit()).unwrap_or(false))
}

fn parse_php_plugin_version(content: &str) -> Option<String> {
    let head: String = content.chars().take(12_000).collect();
    let re = Regex::new(r"(?im)^\s*\*?\s*Version:\s*([^\s*]+)").ok()?;
    re.captures(&head).map(|caps| caps[1].trim().to_string())
}

fn parse_theme_css_version(content: &str) -> Option<String> {
    let head: String = content.chars().take(12_000).collect();
    let re = Regex::new(r"(?im)^\s*Version:\s*([^\s/*]+)").ok()?;
    re.captures(&head).map(|caps| caps[1].trim().to_string())
}

fn core_version_from_assets(body: &str) -> Option<String> {
    let re = Regex::new(r#"(?i)/wp-includes/[^"'\s>]*?[?&]ver=([0-9]+(?:\.[0-9]+){1,2})"#).ok()?;
    let mut counts: HashMap<String, usize> = HashMap::new();
    for caps in re.captures_iter(body) {
        *counts.entry(caps[1].to_string()).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0)))
        .map(|(version, _)| version)
}

fn extract_remote_components(
    body: &str,
    base: &Url,
    components: &mut BTreeMap<String, Component>,
    asset_versions: &mut HashMap<(String, String), String>,
) {
    let Ok(re) = Regex::new(r#"(?i)/wp-content/(plugins|themes)/([a-z0-9][a-z0-9_-]{0,60})/([^"'\s>]*)"#) else {
        return;
    };
    let ver_re = Regex::new(r"(?i)ver=([0-9][0-9A-Za-z.\-]*)").ok();
    for caps in re.captures_iter(body) {
        let is_plugin = caps[1].eq_ignore_ascii_case("plugins");
        let kind = if is_plugin { "plugin" } else { "theme" };
        let slug = caps[2].to_ascii_lowercase();
        let rest = &caps[3];
        let folder = if is_plugin { "plugins" } else { "themes" };
        let url = base
            .join(&format!("wp-content/{folder}/{slug}/"))
            .map(|value| value.to_string())
            .unwrap_or_default();
        components.entry(format!("{kind}:{slug}")).or_insert_with(|| Component {
            kind: kind.to_string(),
            slug: slug.clone(),
            version: None,
            location: ComponentLocation::Remote(url),
        });
        if let Some(ver_re) = &ver_re {
            if let Some(caps) = ver_re.captures(rest) {
                asset_versions
                    .entry((kind.to_string(), slug.clone()))
                    .or_insert_with(|| caps[1].to_string());
            }
        }
    }
}

fn looks_personal_document(filename: &str) -> bool {
    let lower = filename.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .collect();
    const MARKERS: &[&str] = &[
        "curriculum",
        "vitae",
        "cedula",
        "pasaporte",
        "contrato",
        "nomina",
        "liquidacion",
        "antecedente",
        "antecedentes",
        "diploma",
        "certificado",
        "rrhh",
        "empleado",
        "personal",
        "ficha",
    ];
    tokens.iter().any(|token| *token == "cv" || MARKERS.contains(token))
        || lower.contains("cv-")
        || lower.contains("cv_")
        || lower.contains("curriculum")
}

fn document_extension(rel: &str) -> bool {
    let ext = rel.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "pdf"
            | "doc"
            | "docx"
            | "odt"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
            | "csv"
            | "txt"
            | "rtf"
            | "jpg"
            | "jpeg"
            | "png"
            | "zip"
            | "rar"
            | "7z"
    )
}

struct LocalScan {
    detected: bool,
    version: Option<String>,
    components: BTreeMap<String, Component>,
    findings: Vec<NativeFinding>,
    observations: Vec<String>,
}

fn local_finding(
    category: &str,
    title: impl Into<String>,
    severity: &str,
    outcome: &str,
    detail: impl Into<String>,
    remediation: &str,
    evidence: String,
    file: Option<(&str, Option<usize>)>,
    cwe: &str,
    source: &str,
) -> NativeFinding {
    let mut finding = NativeFinding::new("wordpress", category, title, severity, outcome, detail, remediation)
        .evidence(evidence)
        .control("CORE-CHECK-002")
        .cwe(cwe)
        .source(source);
    if let Some((path, line)) = file {
        finding = finding.at_file(path.to_string(), line);
    }
    finding
}

fn scan_local(root: &Path) -> LocalScan {
    let files = walk_repo_files(root, 20_000);
    let rels: Vec<String> = files
        .iter()
        .map(|path| relative_path(root, path).replace('\\', "/"))
        .collect();
    let mut observations: Vec<String> = Vec::new();
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut components: BTreeMap<String, Component> = BTreeMap::new();
    let mut version: Option<String> = None;

    for (path, rel) in files.iter().zip(rels.iter()) {
        if rel == "wp-includes/version.php" || rel.ends_with("/wp-includes/version.php") {
            if let Some(content) = read_text_limited(path, 64_000) {
                if let Ok(re) = Regex::new(r#"\$wp_version\s*=\s*['"]([^'"]+)['"]"#) {
                    if let Some(caps) = re.captures(&content) {
                        version = Some(caps[1].to_string());
                    }
                }
            }
        }
        if let Some(rest) = rel.strip_prefix("wp-content/plugins/") {
            let Some((slug, file)) = rest.split_once('/') else {
                continue;
            };
            if slug.is_empty() || file.is_empty() {
                continue;
            }
            let slug = slug.to_ascii_lowercase();
            let component = components.entry(format!("plugin:{slug}")).or_insert_with(|| Component {
                kind: "plugin".to_string(),
                slug: slug.clone(),
                version: None,
                location: ComponentLocation::Local(format!("wp-content/plugins/{slug}")),
            });
            if component.version.is_some() {
                continue;
            }
            if file.eq_ignore_ascii_case("readme.txt") {
                if let Some(content) = read_text_limited(path, 64_000) {
                    component.version = parse_stable_tag(&content);
                }
            } else if file.ends_with(".php") && file.starts_with(slug.as_str()) {
                if let Some(content) = read_text_limited(path, 64_000) {
                    component.version = parse_php_plugin_version(&content);
                }
            }
        } else if let Some(rest) = rel.strip_prefix("wp-content/themes/") {
            let Some((slug, file)) = rest.split_once('/') else {
                continue;
            };
            if slug.is_empty() || file.is_empty() {
                continue;
            }
            let slug = slug.to_ascii_lowercase();
            let component = components.entry(format!("theme:{slug}")).or_insert_with(|| Component {
                kind: "theme".to_string(),
                slug: slug.clone(),
                version: None,
                location: ComponentLocation::Local(format!("wp-content/themes/{slug}")),
            });
            if component.version.is_none() && file.eq_ignore_ascii_case("style.css") {
                if let Some(content) = read_text_limited(path, 64_000) {
                    component.version = parse_theme_css_version(&content);
                }
            }
        }
    }

    let has_wp_files = rels.iter().any(|rel| {
        rel == "wp-config.php"
            || rel.ends_with("/wp-config.php")
            || rel.starts_with("wp-content/")
            || rel.starts_with("wp-includes/")
            || rel.ends_with("/wp-load.php")
            || rel == "wp-load.php"
    });
    let detected = has_wp_files || !components.is_empty() || version.is_some();
    if detected {
        let evidence = if version.is_some() {
            format!("wp-includes/version.php (versión {})", version.clone().unwrap_or_default())
        } else if !components.is_empty() {
            "wp-content/plugins o wp-content/themes detectados".to_string()
        } else {
            "wp-config.php / wp-content / wp-includes detectados".to_string()
        };
        observations.push(format!("WordPress local detectado: {evidence}."));
    }

    // --- wp-config.php ---
    let config_pos = rels
        .iter()
        .position(|rel| rel == "wp-config.php")
        .or_else(|| rels.iter().position(|rel| rel.ends_with("/wp-config.php")));
    if let Some(pos) = config_pos {
        let config_rel = rels[pos].clone();
        if let Some(content) = read_text_limited(&files[pos], MAX_TEXT_BYTES) {
            let mut defines: BTreeMap<String, (String, usize)> = BTreeMap::new();
            if let Ok(re) = Regex::new(r#"(?is)define\s*\(\s*['"]([A-Z0-9_]+)['"]\s*,\s*([^;]*?)\s*\)\s*;"#) {
                for caps in re.captures_iter(&content) {
                    let name = caps[1].to_string();
                    let raw = caps[2].trim().to_string();
                    let line = content[..caps.get(0).unwrap().start()].matches('\n').count() + 1;
                    defines.insert(name, (raw, line));
                }
            }
            let bool_of = |name: &str| -> Option<bool> {
                defines.get(name).and_then(|(raw, _)| match raw.trim().to_ascii_lowercase().as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                })
            };
            let line_of = |name: &str| defines.get(name).map(|(_, line)| *line);

            match bool_of("WP_DEBUG") {
                Some(true) => {
                    let display = bool_of("WP_DEBUG_DISPLAY").unwrap_or(true);
                    let line = line_of("WP_DEBUG");
                    if display {
                        findings.push(local_finding(
                            "wp-debug",
                            "WP_DEBUG activado con visualización de errores en WordPress",
                            "HIGH",
                            "confirmed",
                            "wp-config.php activa WP_DEBUG y no desactiva WP_DEBUG_DISPLAY; los errores, rutas y consultas pueden mostrarse a visitantes o quedar en logs.",
                            "En producción define WP_DEBUG en false; si necesitas depuración, usa WP_DEBUG_LOG=true y WP_DEBUG_DISPLAY=false en un entorno controlado.",
                            format!("wp-config.php: WP_DEBUG=true (WP_DEBUG_DISPLAY no está en false)"),
                            Some((config_rel.as_str(), line)),
                            "CWE-489",
                            "native-wordpress/local",
                        ));
                    } else {
                        findings.push(local_finding(
                            "wp-debug",
                            "WP_DEBUG activado en WordPress (errores en log)",
                            "MEDIUM",
                            "confirmed",
                            "wp-config.php activa WP_DEBUG; aunque WP_DEBUG_DISPLAY=false, los errores se registran y pueden exponer rutas o datos si el log es accesible.",
                            "Desactiva WP_DEBUG en producción y protege/rota los logs de depuración.",
                            "wp-config.php: WP_DEBUG=true, WP_DEBUG_DISPLAY=false".to_string(),
                            Some((config_rel.as_str(), line)),
                            "CWE-489",
                            "native-wordpress/local",
                        ));
                    }
                }
                _ => {}
            }
            if bool_of("DISALLOW_FILE_EDIT") != Some(true) {
                let present = defines.contains_key("DISALLOW_FILE_EDIT");
                let line = line_of("DISALLOW_FILE_EDIT");
                findings.push(local_finding(
                    "wp-file-edit",
                    "Edición de archivos desde el panel de WordPress habilitada",
                    "MEDIUM",
                    "confirmed",
                    if present {
                        "DISALLOW_FILE_EDIT está en false; un administrador comprometido puede editar plugins/temas desde el panel y ejecutar código."
                    } else {
                        "DISALLOW_FILE_EDIT no está definido en wp-config.php; por defecto WordPress permite editar plugins y temas desde el panel."
                    },
                    "Define DISALLOW_FILE_EDIT en true en wp-config.php y aplica mínimo privilegio a administradores.",
                    if present {
                        "wp-config.php: DISALLOW_FILE_EDIT=false".to_string()
                    } else {
                        "wp-config.php: DISALLOW_FILE_EDIT ausente".to_string()
                    },
                    Some((config_rel.as_str(), line)),
                    "CWE-94",
                    "native-wordpress/local",
                ));
            }
            if bool_of("FORCE_SSL_ADMIN") != Some(true) {
                let present = defines.contains_key("FORCE_SSL_ADMIN");
                findings.push(local_finding(
                    "wp-ssl",
                    "FORCE_SSL_ADMIN no está activado en WordPress",
                    "MEDIUM",
                    "confirmed",
                    "Sin FORCE_SSL_ADMIN en true, el panel /wp-admin y el login pueden servirse por HTTP y exponer credenciales o cookies de sesión.",
                    "Define FORCE_SSL_ADMIN en true, fuerza HTTPS en el servidor y usa cookies Secure.",
                    if present {
                        "wp-config.php: FORCE_SSL_ADMIN=false".to_string()
                    } else {
                        "wp-config.php: FORCE_SSL_ADMIN ausente".to_string()
                    },
                    Some((config_rel.as_str(), line_of("FORCE_SSL_ADMIN"))),
                    "CWE-319",
                    "native-wordpress/local",
                ));
            }
            let auto_disabled = bool_of("AUTOMATIC_UPDATER_DISABLED") == Some(true)
                || defines
                    .get("WP_AUTO_UPDATE_CORE")
                    .map(|(raw, _)| raw.to_ascii_lowercase().contains("false") || raw.to_ascii_lowercase().contains("disabled"))
                    .unwrap_or(false);
            if auto_disabled {
                findings.push(local_finding(
                    "wp-updates",
                    "Actualizaciones automáticas de WordPress deshabilitadas",
                    "MEDIUM",
                    "confirmed",
                    "wp-config.php desactiva las actualizaciones automáticas del núcleo; el sitio depende de parches manuales y queda expuesto si se retrasan.",
                    "Revisa la política de actualizaciones, habilita al menos actualizaciones de seguridad y mantén un proceso de parcheo con pruebas.",
                    "wp-config.php: AUTOMATIC_UPDATER_DISABLED=true o WP_AUTO_UPDATE_CORE=false".to_string(),
                    Some((config_rel.as_str(), None)),
                    "CWE-1104",
                    "native-wordpress/local",
                ));
            }
            let mut default_salts: Vec<&str> = Vec::new();
            let mut missing_salts: Vec<&str> = Vec::new();
            for name in WP_SALT_CONSTANTS {
                match defines.get(*name) {
                    Some((raw, _)) => {
                        let lower = raw.to_ascii_lowercase();
                        if lower.contains("put your unique phrase here") || lower.contains("generated by") {
                            default_salts.push(*name);
                        }
                    }
                    None => missing_salts.push(*name),
                }
            }
            if !default_salts.is_empty() {
                findings.push(local_finding(
                    "wp-salts",
                    "Salts de autenticación de WordPress por defecto",
                    "CRITICAL",
                    "confirmed",
                    format!(
                        "Las constantes {} conservan la frase por defecto de wp-config-sample.php; un atacante puede falsificar cookies de autenticación.",
                        default_salts.join(", ")
                    ),
                    "Genera salts aleatorios nuevos con la API de WordPress, actualiza wp-config.php, cierra todas las sesiones y revisa accesos.",
                    format!("wp-config.php: {} con frase por defecto (valores no mostrados)", default_salts.join(", ")),
                    Some((config_rel.as_str(), None)),
                    "CWE-798",
                    "native-wordpress/local",
                ));
            }
            if !missing_salts.is_empty() {
                findings.push(local_finding(
                    "wp-salts",
                    "Salts de autenticación de WordPress ausentes",
                    "HIGH",
                    "potential",
                    format!(
                        "No se encontraron definiciones para {} en wp-config.php; si están vacías o son predecibles, las cookies de sesión podrían falsificarse. Revisa también si se cargan desde otro archivo.",
                        missing_salts.join(", ")
                    ),
                    "Define los 8 salts/keys con valores aleatorios únicos en wp-config.php y rota las sesiones.",
                    format!("wp-config.php: faltan {}", missing_salts.join(", ")),
                    Some((config_rel.as_str(), None)),
                    "CWE-798",
                    "native-wordpress/local",
                ));
            }
            if default_salts.is_empty() && missing_salts.is_empty() {
                observations.push("Salts de autenticación: 8/8 definidos con valores distintos de la frase por defecto.".to_string());
            }
            if let Ok(re) = Regex::new(r#"(?i)\$table_prefix\s*=\s*['"]([^'"]*)['"]"#) {
                if let Some(caps) = re.captures(&content) {
                    if caps[1].eq_ignore_ascii_case("wp_") {
                        findings.push(local_finding(
                            "wp-table-prefix",
                            "Prefijo de tablas WordPress por defecto (wp_)",
                            "LOW",
                            "potential",
                            "wp-config.php usa $table_prefix = 'wp_'; el prefijo por defecto facilita ataques automatizados de inyección SQL y enumeración.",
                            "Usa un prefijo de tablas no estándar (requiere migrar las tablas y actualizar wp-config.php) y mantén las consultas parametrizadas.",
                            "wp-config.php: $table_prefix = 'wp_'".to_string(),
                            Some((config_rel.as_str(), None)),
                            "CWE-330",
                            "native-wordpress/local",
                        ));
                    }
                }
            }
            let app_passwords_restricted = content.contains("wp_is_application_passwords_available")
                || content.contains("application_passwords");
            let app_passwords_restricted = app_passwords_restricted
                || rels.iter().zip(files.iter()).any(|(rel, path)| {
                    (rel.starts_with("wp-content/mu-plugins/") || rel.starts_with("wp-content/plugins/"))
                        && rel.ends_with(".php")
                        && read_text_limited(path, 128_000)
                            .map(|text| {
                                text.contains("wp_is_application_passwords_available")
                                    || text.contains("application_passwords")
                            })
                            .unwrap_or(false)
                });
            if app_passwords_restricted {
                observations.push("Application Passwords: restricción por filtro/código detectada.".to_string());
            } else {
                let core_supports = version
                    .as_deref()
                    .and_then(parse_version)
                    .map(|parts| parts.first().copied().unwrap_or(0) > 5 || (parts.first().copied().unwrap_or(0) == 5 && parts.get(1).copied().unwrap_or(0) >= 6))
                    .unwrap_or(true);
                if core_supports {
                    findings.push(local_finding(
                        "wp-app-passwords",
                        "Application Passwords sin restricción detectada en el código",
                        "LOW",
                        "potential",
                        "El código revisado no restringe wp_is_application_passwords_available; en WordPress 5.6+ las contraseñas de aplicación pueden usarse en REST/XML-RPC si el usuario las crea.",
                        "Evalúa deshabilitar Application Passwords con add_filter('wp_is_application_passwords_available', '__return_false') si no se usan, exige 2FA y revisa revisiones de aplicaciones.",
                        "Sin filtro wp_is_application_passwords_available en wp-config.php ni wp-content/mu-plugins o plugins.".to_string(),
                        Some((config_rel.as_str(), None)),
                        "CWE-287",
                        "native-wordpress/local",
                    ));
                }
            }
            observations.push("users_can_register: no verificable en archivos locales; se comprueba en /wp-login.php?action=register si hay URL objetivo.".to_string());
        }
    } else if detected {
        observations.push("Sin wp-config.php local; no se evaluaron constantes de configuración de WordPress.".to_string());
    }

    // --- uploads y debug.log locales ---
    let mut uploads_total = 0usize;
    let mut personal_upload_findings = 0usize;
    for (path, rel) in files.iter().zip(rels.iter()) {
        if rel.starts_with("wp-content/uploads/") {
            uploads_total += 1;
            let filename = rel.rsplit('/').next().unwrap_or(rel);
            if document_extension(filename) && looks_personal_document(filename) && personal_upload_findings < 10 {
                personal_upload_findings += 1;
                let size = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
                findings.push(local_finding(
                    "wp-uploads",
                    format!("Posible documento personal/CV versionado en uploads ({filename})"),
                    "HIGH",
                    "potential",
                    "Se encontró un archivo con nombre de posible CV/documento personal dentro de wp-content/uploads versionado en el repositorio; podría exponer datos personales.",
                    "Retira el archivo del repositorio y del historial, bloquea el acceso directo a uploads sensibles, usa almacenamiento privado con control de acceso y revisa obligaciones de la Ley 21.719.",
                    format!("{} · {} bytes (contenido no mostrado)", rel, size),
                    Some((rel.as_str(), None)),
                    "CWE-359",
                    "native-wordpress/local",
                ));
            }
        }
        if rel == "wp-content/debug.log" || rel.ends_with("/wp-content/debug.log") {
            let size = std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
            if size > 0 {
                findings.push(local_finding(
                    "wp-debug",
                    "debug.log de WordPress presente en el repositorio",
                    "HIGH",
                    "confirmed",
                    "wp-content/debug.log está presente y contiene datos; los logs de depuración pueden incluir rutas, errores con datos personales o credenciales.",
                    "Elimina debug.log del repositorio y del historial, desactiva WP_DEBUG_LOG en producción y protege los logs.",
                    format!("{} · {} bytes (contenido no mostrado)", rel, size),
                    Some((rel.as_str(), None)),
                    "CWE-532",
                    "native-wordpress/local",
                ));
            }
        }
    }
    if uploads_total > 0 {
        observations.push(format!(
            "Uploads locales: {} archivo(s) bajo wp-content/uploads/; {} posible(s) documento(s) personal(es).",
            uploads_total, personal_upload_findings
        ));
    }

    LocalScan {
        detected,
        version,
        components,
        findings,
        observations,
    }
}

struct RemoteScan {
    detected: bool,
    version: Option<String>,
    components: BTreeMap<String, Component>,
    findings: Vec<NativeFinding>,
    observations: Vec<String>,
    stacks: Vec<StackDetection>,
}

fn remote_finding(
    category: &str,
    title: impl Into<String>,
    severity: &str,
    outcome: &str,
    detail: impl Into<String>,
    remediation: &str,
    evidence: String,
    url: Option<String>,
    cwe: &str,
    control: &str,
    source: &str,
) -> NativeFinding {
    let mut finding = NativeFinding::new("wordpress", category, title, severity, outcome, detail, remediation)
        .evidence(evidence)
        .control(control)
        .cwe(cwe)
        .source(source);
    if let Some(url) = url {
        finding = finding.at_url(url);
    }
    finding
}

fn scan_remote(target: &str) -> Result<RemoteScan, String> {
    let http = WpHttp::new(target)?;
    let start_url = http.base.clone();
    let mut http = http;
    let baseline = http
        .request(Method::GET, start_url.clone(), None, true)
        .map_err(|error| format!("No se pudo cargar la URL objetivo: {error}"))?;
    if baseline.status >= 500 {
        return Err(format!("El objetivo respondió HTTP {} al cargar la página inicial.", baseline.status));
    }
    http.set_base_from_final(&baseline.final_url);
    let base = http.base.clone();
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let mut components: BTreeMap<String, Component> = BTreeMap::new();
    let mut asset_versions: HashMap<(String, String), String> = HashMap::new();

    let body = baseline.body.clone();
    let lower_body = body.to_ascii_lowercase();
    let mut is_wp = lower_body.contains("/wp-content/")
        || lower_body.contains("/wp-includes/")
        || parse_meta_version(&body).is_some();

    let rest_root = http.get("wp-json/", true);
    if let Some(root) = &rest_root {
        if root.status == 200 && (root.body.contains("\"wp/v2\"") || root.body.contains("wp/v2")) {
            is_wp = true;
        }
    }
    let login_response = http.get("wp-login.php", true);
    if let Some(login) = &login_response {
        let lower = login.body.to_ascii_lowercase();
        if login.status == 200 && (lower.contains("wp-submit") || lower.contains("user_login") || lower.contains("wordpress")) {
            is_wp = true;
        }
    }
    let readme_response = http.get("readme.html", false);
    if let Some(readme) = &readme_response {
        if readme.status == 200 && readme.body.to_ascii_lowercase().contains("wordpress") {
            is_wp = true;
        }
    }

    observations.push(format!(
        "HTTP inicial: {} en {} (objetivo autorizado {}).",
        baseline.status,
        redact_wp_url(&baseline.final_url),
        redact_wp_url(start_url.as_str())
    ));

    if !is_wp {
        observations.push("No se detectaron señales claras de WordPress (HTML, /wp-json, /wp-login.php, /readme.html).".to_string());
        return Ok(RemoteScan {
            detected: false,
            version: None,
            components,
            findings,
            observations,
            stacks: Vec::new(),
        });
    }

    // --- Version WordPress ---
    let feed_response = http.get("feed/", true);
    let meta_version = parse_meta_version(&body);
    let readme_version = readme_response
        .as_ref()
        .filter(|res| res.status == 200)
        .and_then(|res| parse_readme_version(&res.body));
    let feed_version = feed_response
        .as_ref()
        .filter(|res| res.status == 200)
        .and_then(|res| parse_feed_version(&res.body));
    let asset_version = core_version_from_assets(&body);
    let mut version_sources: Vec<String> = Vec::new();
    let mut version: Option<String> = None;
    for (label, candidate) in [
        ("meta generator", meta_version.clone()),
        ("readme.html", readme_version.clone()),
        ("feed RSS", feed_version.clone()),
        ("assets ?ver", asset_version.clone()),
    ] {
        if let Some(value) = candidate {
            if !value.trim().is_empty() {
                if version.is_none() {
                    version = Some(value);
                }
                version_sources.push(label.to_string());
            }
        }
    }
    match &version {
        Some(version) => observations.push(format!(
            "Versión WordPress detectada: {} (fuentes: {}).",
            version,
            version_sources.join(", ")
        )),
        None => observations.push("Versión WordPress no determinada por HTML, readme.html, feed ni assets.".to_string()),
    }

    // --- Componentes remotos (plugins/temas) + REST namespaces ---
    extract_remote_components(&body, &base, &mut components, &mut asset_versions);
    if let Some(root) = &rest_root {
        if root.status == 200 {
            if let Ok(value) = serde_json::from_str::<Value>(&root.body) {
                let namespaces: Vec<String> = value
                    .get("namespaces")
                    .and_then(|item| item.as_array())
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let routes = value.get("routes").and_then(|item| item.as_object()).map(|map| map.len()).unwrap_or(0);
                observations.push(format!(
                    "REST API accesible: HTTP 200; {} namespace(s) y {} ruta(s).",
                    namespaces.len(),
                    routes
                ));
                for namespace in &namespaces {
                    let lower_ns = namespace.to_ascii_lowercase();
                    let slug = if lower_ns.starts_with("contact-form-7") {
                        Some("contact-form-7")
                    } else if lower_ns.contains("elementor") {
                        Some("elementor")
                    } else if lower_ns.starts_with("wc/") {
                        Some("woocommerce")
                    } else if lower_ns.starts_with("yoast") {
                        Some("wordpress-seo")
                    } else if lower_ns.starts_with("wpforms") {
                        Some("wpforms-lite")
                    } else {
                        None
                    };
                    if let Some(slug) = slug {
                        components.entry(format!("plugin:{slug}")).or_insert_with(|| Component {
                            kind: "plugin".to_string(),
                            slug: slug.to_string(),
                            version: None,
                            location: ComponentLocation::Remote(
                                base.join(&format!("wp-content/plugins/{slug}/"))
                                    .map(|url| url.to_string())
                                    .unwrap_or_default(),
                            ),
                        });
                    }
                }
            } else {
                observations.push("REST API: /wp-json/ respondió sin JSON válido.".to_string());
            }
        } else {
            observations.push(format!("REST API: /wp-json/ respondió HTTP {} (posiblemente deshabilitada o protegida).", root.status));
        }
    }
    let component_keys: Vec<String> = components.keys().cloned().collect();
    for key in component_keys {
        let Some(component) = components.get(&key) else {
            continue;
        };
        let kind = component.kind.clone();
        let slug = component.slug.clone();
        let mut detected_version: Option<String> = None;
        if kind == "plugin" {
            if let Some(readme) = http.get(&format!("wp-content/plugins/{slug}/readme.txt"), false) {
                if readme.status == 200 {
                    detected_version = parse_stable_tag(&readme.body);
                }
            }
        } else if kind == "theme" {
            if let Some(style) = http.get(&format!("wp-content/themes/{slug}/style.css"), false) {
                if style.status == 200 {
                    detected_version = parse_theme_css_version(&style.body);
                }
            }
        }
        if detected_version.is_none() {
            detected_version = asset_versions.get(&(kind.clone(), slug.clone())).cloned();
        }
        if let Some(component) = components.get_mut(&key) {
            if component.version.is_none() {
                component.version = detected_version;
            }
        }
    }

    // --- REST usuarios / settings / application passwords ---
    if let Some(users) = http.get("wp-json/wp/v2/users", false) {
        if users.status == 200 {
            match serde_json::from_str::<Value>(&users.body) {
                Ok(Value::Array(items)) if !items.is_empty() => {
                    let slugs: Vec<String> = items
                        .iter()
                        .filter_map(|item| item.get("slug").and_then(|v| v.as_str()).map(str::to_string))
                        .take(3)
                        .map(|slug| truncate_chars(&slug, 24))
                        .collect();
                    let evidence = if slugs.is_empty() {
                        format!("GET /wp-json/wp/v2/users → HTTP 200 con {} usuario(s)", items.len())
                    } else {
                        format!(
                            "GET /wp-json/wp/v2/users → HTTP 200 con {} usuario(s): {}",
                            items.len(),
                            slugs.join(", ")
                        )
                    };
                    findings.push(remote_finding(
                        "wp-rest-users",
                        "Enumeración de usuarios vía REST API de WordPress",
                        "MEDIUM",
                        "confirmed",
                        format!(
                            "El endpoint público /wp-json/wp/v2/users devuelve {} usuario(s) con slug/ nombre; facilita fuerza bruta y enumeración de cuentas.",
                            items.len()
                        ),
                        "Restringe el endpoint de usuarios a personal autenticado (filtro/plugin), usa nombres de login no predecibles, 2FA y limita intentos de autenticación.",
                        evidence,
                        base.join("wp-json/wp/v2/users").ok().map(|url| url.to_string()),
                        "CWE-200",
                        "CORE-CHECK-003",
                        "native-wordpress/rest",
                    ));
                }
                Ok(Value::Array(_)) => observations.push("REST usuarios: /wp-json/wp/v2/users respondió una lista vacía.".to_string()),
                _ => observations.push("REST usuarios: respuesta JSON inesperada en /wp-json/wp/v2/users.".to_string()),
            }
        } else {
            observations.push(format!("REST usuarios: /wp-json/wp/v2/users respondió HTTP {}.", users.status));
        }
    }
    if let Some(settings) = http.get("wp-json/wp/v2/settings", false) {
        if settings.status == 200 {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&settings.body) {
                if map.contains_key("title") || map.contains_key("description") || map.contains_key("url") {
                    findings.push(remote_finding(
                        "wp-rest-settings",
                        "Ajustes del sitio expuestos vía REST API sin autenticación",
                        "HIGH",
                        "confirmed",
                        "El endpoint /wp-json/wp/v2/settings devuelve ajustes del sitio sin autenticación; podría exponer configuración interna y facilitar cambios no autorizados si faltan controles.",
                        "Verifica la autorización del endpoint (debe exigir permisos de administrador), actualiza WordPress y revisa plugins que exponen REST.",
                        "GET /wp-json/wp/v2/settings → HTTP 200 con objeto de ajustes".to_string(),
                        base.join("wp-json/wp/v2/settings").ok().map(|url| url.to_string()),
                        "CWE-306",
                        "CORE-CHECK-003",
                        "native-wordpress/rest",
                    ));
                }
            }
        }
    }
    if let Some(app) = http.get("wp-json/wp/v2/users/me/application-passwords", false) {
        if app.status == 200 && !app.body.contains("rest_not_logged_in") {
            findings.push(remote_finding(
                "wp-app-passwords",
                "Endpoint de Application Passwords accesible sin autenticación",
                "HIGH",
                "confirmed",
                "El endpoint REST de Application Passwords respondió HTTP 200 sin sesión; revisa si expone o permite gestionar credenciales de aplicación.",
                "Exige autenticación en el endpoint, restringe Application Passwords si no se usan y habilita 2FA.",
                "GET /wp-json/wp/v2/users/me/application-passwords → HTTP 200 sin sesión".to_string(),
                base.join("wp-json/wp/v2/users/me/application-passwords").ok().map(|url| url.to_string()),
                "CWE-306",
                        "CORE-CHECK-003",
                "native-wordpress/rest",
            ));
        }
    }

    // --- Enumeracion ?author= ---
    let mut author_slugs: Vec<(usize, String)> = Vec::new();
    let author_re = Regex::new(r"(?i)/author/([^/?#]+)").ok();
    for id in 1..=3usize {
        let Some(response) = http.get(&format!("?author={id}"), false) else {
            continue;
        };
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = &response.location {
                if let Some(re) = &author_re {
                    if let Some(caps) = re.captures(location) {
                        author_slugs.push((id, truncate_chars(&caps[1], 24)));
                    }
                }
            }
        }
    }
    if !author_slugs.is_empty() {
        let evidence = author_slugs
            .iter()
            .map(|(id, slug)| format!("?author={id} → /author/{slug}/"))
            .collect::<Vec<_>>()
            .join("; ");
        findings.push(remote_finding(
            "wp-author-enum",
            "Enumeración de usuarios WordPress vía ?author=",
            "MEDIUM",
            "confirmed",
            "Las peticiones ?author=N redirigen a /author/<slug>/, revelando nombres de usuario válidos.",
            "Bloquea la enumeración por ?author (reglas del servidor/plugin), usa nombres de login distintos al nombre visible y 2FA.",
            evidence,
            base.join("?author=1").ok().map(|url| url.to_string()),
            "CWE-200",
            "CORE-CHECK-003",
            "native-wordpress/author",
        ));
    }

    // --- Feeds: version + autores ---
    if let Some(feed) = &feed_response {
        if feed.status == 200 {
            if let Ok(re) = Regex::new(r"(?is)<dc:creator>\s*(?:<!\[CDATA\[)?\s*([^<\]]+?)\s*(?:\]\]>)?\s*</dc:creator>") {
                let mut creators: Vec<String> = Vec::new();
                for caps in re.captures_iter(&feed.body) {
                    let creator = truncate_chars(caps[1].trim(), 24);
                    if !creator.is_empty() && !creators.contains(&creator) {
                        creators.push(creator);
                    }
                    if creators.len() >= 5 {
                        break;
                    }
                }
                if !creators.is_empty() {
                    findings.push(remote_finding(
                        "wp-feed-users",
                        "Enumeración de usuarios vía feed RSS de WordPress",
                        "MEDIUM",
                        "confirmed",
                        "El feed /feed/ expone nombres de autores (dc:creator), facilitando la enumeración de cuentas.",
                        "Restringe la exposición de autores en feeds o usa nombres de login no predecibles, 2FA y límites de intentos.",
                        format!("GET /feed/ → HTTP 200 con creator(s): {}", creators.join(", ")),
                        base.join("feed/").ok().map(|url| url.to_string()),
                        "CWE-200",
                        "CORE-CHECK-003",
                        "native-wordpress/feed",
                    ));
                }
            }
        }
    }

    // --- XML-RPC ---
    let xml_body = r#"<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>"#;
    let xmlrpc_url = http.resolve("xmlrpc.php");
    let mut xmlrpc_methods: Vec<String> = Vec::new();
    let mut xmlrpc_enabled = false;
    if let Some(url) = xmlrpc_url {
        if let Ok(response) = http.request(
            Method::POST,
            url.clone(),
            Some(("text/xml; charset=utf-8".to_string(), xml_body.to_string())),
            false,
        ) {
            if response.status == 200 && response.body.contains("<methodResponse>") {
                xmlrpc_enabled = true;
                if let Ok(re) = Regex::new(r"<string>\s*([^<]+?)\s*</string>") {
                    for caps in re.captures_iter(&response.body) {
                        let method = caps[1].trim().to_string();
                        if !method.is_empty() && !xmlrpc_methods.contains(&method) {
                            xmlrpc_methods.push(method);
                        }
                    }
                }
                let has_multicall = xmlrpc_methods.iter().any(|method| method == "system.multicall");
                let has_auth = xmlrpc_methods
                    .iter()
                    .any(|method| matches!(method.as_str(), "wp.getUsersBlogs" | "wp.getProfile" | "wp.getPosts" | "wp.getUsers"));
                if has_multicall && has_auth {
                    findings.push(remote_finding(
                        "wp-xmlrpc",
                        "XML-RPC con system.multicall y métodos autenticados (fuerza bruta amplificada)",
                        "HIGH",
                        "confirmed",
                        format!(
                            "xmlrpc.php expone system.multicall junto con métodos de autenticación ({}); permite empaquetar muchos intentos de contraseña en una solicitud y amplificar fuerza bruta.",
                            xmlrpc_methods.iter().filter(|m| m.starts_with("wp.")).take(4).cloned().collect::<Vec<_>>().join(", ")
                        ),
                        "Desactiva XML-RPC si no se usa (regla en servidor web/plugin), bloquea system.multicall, limita intentos y usa contraseñas fuertes + 2FA.",
                        format!("POST /xmlrpc.php → HTTP 200; {} método(s) listados; system.multicall y wp.getUsersBlogs/wp.* presentes", xmlrpc_methods.len()),
                        Some(url.to_string()),
                        "CWE-307",
                        "CORE-CHECK-003",
                        "native-wordpress/xmlrpc",
                    ));
                } else {
                    findings.push(remote_finding(
                        "wp-xmlrpc",
                        "XML-RPC de WordPress habilitado (xmlrpc.php)",
                        "MEDIUM",
                        "confirmed",
                        "xmlrpc.php acepta llamadas XML-RPC; amplía la superficie de ataque (autenticación, pingback/SSRF) aunque no se haya detectado system.multicall.",
                        "Desactiva XML-RPC si no se usa y limita intentos de autenticación.",
                        format!("POST /xmlrpc.php → HTTP 200; {} método(s) listados", xmlrpc_methods.len()),
                        Some(url.to_string()),
                        "CWE-200",
                        "CORE-CHECK-003",
                        "native-wordpress/xmlrpc",
                    ));
                }
                if xmlrpc_methods.iter().any(|method| method == "pingback.ping") {
                    findings.push(remote_finding(
                        "wp-pingback",
                        "XML-RPC expone pingback.ping (posible SSRF/amplificación)",
                        "HIGH",
                        "potential",
                        "El método pingback.ping está disponible en xmlrpc.php; si no se filtra, puede usarse para SSRF contra redes internas o para amplificar tráfico.",
                        "Desactiva pingback (filtro/plugin/regla) y XML-RPC si no es necesario; restringe conexiones salientes del servidor.",
                        "system.listMethods incluye pingback.ping".to_string(),
                        Some(url.to_string()),
                        "CWE-918",
                        "CORE-CHECK-003",
                        "native-wordpress/xmlrpc",
                    ));
                }
                observations.push(format!(
                    "XML-RPC: {} método(s) listado(s); system.multicall={}, wp.getUsersBlogs/wp.*={}, pingback.ping={}.",
                    xmlrpc_methods.len(),
                    has_multicall,
                    has_auth,
                    xmlrpc_methods.iter().any(|method| method == "pingback.ping")
                ));
            }
        }
    }
    if !xmlrpc_enabled {
        if let Some(res) = http.get("xmlrpc.php", false) {
            if res.status == 405 || res.body.to_ascii_lowercase().contains("xml-rpc server accepts post requests only") {
                findings.push(remote_finding(
                    "wp-xmlrpc",
                    "XML-RPC de WordPress habilitado (POST restringido)",
                    "MEDIUM",
                    "confirmed",
                    "El endpoint xmlrpc.php existe y responde a GET con el mensaje de XML-RPC; el método POST puede estar bloqueado o filtrado parcialmente.",
                    "Si no se usa, desactiva XML-RPC en el servidor web o con un plugin; limita intentos de autenticación.",
                    format!("GET /xmlrpc.php → HTTP {}", res.status),
                    Some(http.resolve("xmlrpc.php").map(|url| url.to_string()).unwrap_or_default()),
                    "CWE-200",
                    "CORE-CHECK-003",
                    "native-wordpress/xmlrpc",
                ));
            } else if res.status == 403 || res.status == 404 {
                observations.push(format!("XML-RPC: no habilitado o bloqueado (GET HTTP {}).", res.status));
            }
        }
    }

    // --- readme.html expuesto ---
    if let Some(readme) = &readme_response {
        if readme.status == 200 && readme.body.to_ascii_lowercase().contains("wordpress") {
            let readme_version = parse_readme_version(&readme.body);
            findings.push(remote_finding(
                "wp-readme",
                "readme.html de WordPress expuesto",
                "LOW",
                "confirmed",
                "readme.html revela que el sitio usa WordPress y puede incluir la versión del núcleo, facilitando la búsqueda de exploits conocidos.",
                "Elimina readme.html y license.txt de la raíz pública o bloquéalos en el servidor web; mantén WordPress actualizado.",
                match readme_version {
                    Some(version) => format!("GET /readme.html → HTTP 200; incluye versión {version}"),
                    None => "GET /readme.html → HTTP 200 con contenido de WordPress".to_string(),
                },
                Some(base.join("readme.html").map(|url| url.to_string()).unwrap_or_default()),
                "CWE-200",
                "CORE-CHECK-002",
                "native-wordpress/readme",
            ));
        }
    }

    // --- Backups de wp-config ---
    let mut backups_tested = 0usize;
    let mut exposed_backup: Option<String> = None;
    for backup in WP_BACKUP_PATHS {
        backups_tested += 1;
        let Some(response) = http.get(backup, false) else {
            continue;
        };
        if response.status != 200 {
            continue;
        }
        let lower = response.body.to_ascii_lowercase();
        let sensitive = lower.contains("db_password")
            || lower.contains("db_name")
            || lower.contains("table_prefix")
            || lower.contains("auth_key");
        if !sensitive {
            continue;
        }
        let markers: Vec<&str> = [
            ("DB_NAME", "db_name"),
            ("DB_PASSWORD", "db_password"),
            ("table_prefix", "table_prefix"),
            ("AUTH_KEY", "auth_key"),
        ]
        .iter()
        .filter(|(_, needle)| lower.contains(needle))
        .map(|(label, _)| *label)
        .collect();
        findings.push(remote_finding(
            "wp-backup",
            format!("Backup de wp-config.php expuesto (/{backup})"),
            "CRITICAL",
            "confirmed",
            format!(
                "El archivo /{backup} está accesible y contiene credenciales/configuración de WordPress ({}). Los valores no se muestran.",
                markers.join(", ")
            ),
            "Elimina el backup del servidor web, bloquea archivos *.bak/*.old/*.swp/~ en el servidor, rota credenciales de base de datos y salts, y revisa accesos.",
            format!("GET /{backup} → HTTP 200; contiene {} (valores redactados)", markers.join("/")),
            Some(base.join(backup).map(|url| url.to_string()).unwrap_or_default()),
            "CWE-538",
            "CORE-CHECK-002",
            "native-wordpress/backup",
        ));
        exposed_backup = Some((*backup).to_string());
        break;
    }
    observations.push(format!(
        "Backups wp-config probados: {} ruta(s); {}.",
        backups_tested,
        exposed_backup
            .as_ref()
            .map(|path| format!("expuesto /{path}"))
            .unwrap_or_else(|| "ninguno accesible".to_string())
    ));

    // --- Uploads (listado/CVs) y debug.log ---
    if let Some(uploads) = http.get("wp-content/uploads/", false) {
        if uploads.status == 200 {
            let lower = uploads.body.to_ascii_lowercase();
            let listing = lower.contains("index of /")
                || lower.contains("directory listing for")
                || lower.contains("[to parent directory]");
            if listing {
                let mut personal: Vec<String> = Vec::new();
                let mut total_files = 0usize;
                if let Ok(href_re) = Regex::new(r#"(?i)href\s*=\s*["']([^"']+)["']"#) {
                    for caps in href_re.captures_iter(&uploads.body) {
                        let href = caps[1].trim();
                        if href.is_empty() || href.starts_with('?') || href.starts_with('/') || href.starts_with("http") || href.ends_with('/') || href == "../" || href == ".." {
                            continue;
                        }
                        let filename = href.split('?').next().unwrap_or(href);
                        total_files += 1;
                        if document_extension(filename) && looks_personal_document(filename) && personal.len() < 5 {
                            personal.push(truncate_chars(filename, 60));
                        }
                    }
                }
                if !personal.is_empty() {
                    findings.push(remote_finding(
                        "wp-uploads",
                        "Documentos personales/CVs expuestos en /wp-content/uploads/",
                        "HIGH",
                        "confirmed",
                        "El listado abierto de uploads expone archivos con nombres de posibles CVs o documentos personales; puede constituir una exposición de datos personales.",
                        "Cierra el listado de directorios, bloquea acceso directo a documentos personales, usa almacenamiento privado con autorización y evalúa notificación según la Ley 21.719.",
                        format!("GET /wp-content/uploads/ → listado abierto; {} archivo(s); posibles documentos: {}", total_files, personal.join(", ")),
                        Some(base.join("wp-content/uploads/").map(|url| url.to_string()).unwrap_or_default()),
                        "CWE-359",
                        "CORE-CHECK-002",
                        "native-wordpress/uploads",
                    ));
                } else {
                    findings.push(remote_finding(
                        "wp-uploads",
                        "Listado de directorios de /wp-content/uploads/ expuesto",
                        "MEDIUM",
                        "confirmed",
                        "El servidor muestra un listado de directorios en /wp-content/uploads/, exponiendo nombres de archivos subidos.",
                        "Desactiva Options -Indexes (Apache) o autoindex (Nginx) en uploads y añade un archivo índice vacío.",
                        format!("GET /wp-content/uploads/ → HTTP 200 con listado abierto ({} archivo(s) visibles)", total_files),
                        Some(base.join("wp-content/uploads/").map(|url| url.to_string()).unwrap_or_default()),
                        "CWE-548",
                        "CORE-CHECK-002",
                        "native-wordpress/uploads",
                    ));
                }
            } else {
                observations.push("Uploads: /wp-content/uploads/ responde HTTP 200 sin listado de directorios abierto.".to_string());
            }
        } else {
            observations.push(format!("Uploads: /wp-content/uploads/ no listable (HTTP {}).", uploads.status));
        }
    }
    if let Some(debug) = http.get("wp-content/debug.log", false) {
        if debug.status == 200 && !debug.body.trim().is_empty() {
            let lower = debug.body.to_ascii_lowercase();
            if lower.contains(".php") || lower.contains("warning") || lower.contains("fatal") || lower.contains("notice") || lower.contains("stack trace") || lower.contains("debug") {
                findings.push(remote_finding(
                    "wp-debug",
                    "debug.log de WordPress expuesto",
                    "HIGH",
                    "confirmed",
                    "wp-content/debug.log es accesible públicamente y contiene errores de PHP; puede filtrar rutas, datos personales o credenciales.",
                    "Bloquea el acceso a debug.log, desactiva WP_DEBUG_LOG en producción, elimina el archivo y rota credenciales si aparecían en logs.",
                    format!("GET /wp-content/debug.log → HTTP 200; {} bytes (contenido no mostrado)", debug.body.len()),
                    Some(base.join("wp-content/debug.log").map(|url| url.to_string()).unwrap_or_default()),
                    "CWE-532",
                    "CORE-CHECK-002",
                    "native-wordpress/debug",
                ));
            }
        }
    }

    // --- Registro de usuarios ---
    if let Some(register) = http.get("wp-login.php?action=register", true) {
        let lower = register.body.to_ascii_lowercase();
        let open = register.status == 200
            && (lower.contains("registerform")
                || regex_is_match(r#"(?i)<form[^>]+action=["'][^"']*action=register"#, &register.body)
                || regex_is_match(r#"(?i)name=["']register["']"#, &register.body));
        if open {
            findings.push(remote_finding(
                "wp-registration",
                "Registro de usuarios abierto en WordPress",
                "MEDIUM",
                "confirmed",
                "El formulario /wp-login.php?action=register está disponible; si no es intencional, permite crear cuentas y amplía la superficie de abuso/spam.",
                "Desactiva el registro público en Ajustes → Generales o con un plugin, añade verificación de correo/captcha y revisa roles por defecto.",
                "GET /wp-login.php?action=register → HTTP 200 con formulario de registro".to_string(),
                Some(base.join("wp-login.php?action=register").map(|url| url.to_string()).unwrap_or_default()),
                "CWE-284",
                "CORE-CHECK-003",
                "native-wordpress/register",
            ));
        } else {
            observations.push(format!("Registro de usuarios: no abierto o no verificable (HTTP {}).", register.status));
        }
    }

    // --- Stack ---
    let mut stack_evidence: Vec<String> = Vec::new();
    if let Some(version) = &version {
        stack_evidence.push(format!("WordPress {version}"));
    }
    if rest_root.as_ref().map(|res| res.status == 200).unwrap_or(false) {
        stack_evidence.push("REST /wp-json presente".to_string());
    }
    if stack_evidence.is_empty() {
        stack_evidence.push("HTML/recursos de WordPress detectados".to_string());
    }
    let stacks = vec![StackDetection {
        id: "wordpress".to_string(),
        name: "WordPress (PHP)".to_string(),
        confidence: "high".to_string(),
        evidence: stack_evidence,
    }];

    Ok(RemoteScan {
        detected: true,
        version,
        components,
        findings,
        observations,
        stacks,
    })
}

fn load_advisories(root: Option<&Path>, observations: &mut Vec<String>) -> (String, Vec<WpAdvisory>) {
    let mut advisories: Vec<WpAdvisory> = Vec::new();
    let mut version = "desconocida".to_string();
    match serde_json::from_str::<WpAdvisoryFile>(WP_ADVISORIES_JSON) {
        Ok(file) => {
            version = file.version;
            for mut advisory in file.advisories {
                advisory.origin = "wordpress.advisories.json".to_string();
                advisories.push(advisory);
            }
        }
        Err(error) => observations.push(format!(
            "Base local de avisos WordPress inválida ({error}); no se contrastaron plugins/temas."
        )),
    }
    let base_count = advisories.len();
    let mut imported_count = 0usize;
    if let Some(root) = root {
        let path = root.join(PROJECT_ADVISORIES_PATH);
        if path.is_file() {
            match std::fs::read_to_string(&path)
                .map_err(|error| format!("no se pudo leer: {error}"))
                .and_then(|content| {
                    serde_json::from_str::<WpAdvisoryFile>(&content)
                        .map_err(|error| format!("JSON inválido: {error}"))
                }) {
                Ok(file) => {
                    let incoming: Vec<WpAdvisory> = file
                        .advisories
                        .into_iter()
                        .map(|mut advisory| {
                            advisory.origin = PROJECT_ADVISORIES_PATH.to_string();
                            advisory
                        })
                        .collect();
                    let keys: HashSet<(String, String, String)> = incoming
                        .iter()
                        .map(|advisory| {
                            (
                                advisory.id.to_ascii_lowercase(),
                                advisory.kind.to_ascii_lowercase(),
                                advisory.slug.to_ascii_lowercase(),
                            )
                        })
                        .collect();
                    advisories.retain(|advisory| {
                        !keys.contains(&(
                            advisory.id.to_ascii_lowercase(),
                            advisory.kind.to_ascii_lowercase(),
                            advisory.slug.to_ascii_lowercase(),
                        ))
                    });
                    imported_count = incoming.len();
                    advisories.extend(incoming);
                }
                Err(error) => observations.push(format!(
                    "No se pudo cargar {PROJECT_ADVISORIES_PATH}: {error}; se usó solo la base embebida."
                )),
            }
        }
    }
    observations.push(format!(
        "Avisos WordPress: {} ({} embebido(s) + {} de proyecto); {} activo(s).",
        version,
        base_count,
        imported_count,
        advisories.len()
    ));
    (version, advisories)
}

fn component_advisory_findings(
    components: &BTreeMap<String, Component>,
    advisories: &[WpAdvisory],
    observations: &mut Vec<String>,
) -> Vec<NativeFinding> {
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut unknown_version: Vec<String> = Vec::new();
    for component in components.values() {
        let kind_label = if component.kind == "theme" { "tema" } else { "plugin" };
        let Some(version) = component.version.as_deref() else {
            unknown_version.push(format!("{} {}", kind_label, component.slug));
            continue;
        };
        let Some(parsed) = parse_version(version) else {
            unknown_version.push(format!("{} {} (versión no numérica)", kind_label, component.slug));
            continue;
        };
        for advisory in advisories {
            if !advisory.kind.eq_ignore_ascii_case(&component.kind) {
                continue;
            }
            let advisory_slug = advisory.slug.trim().to_ascii_lowercase();
            if advisory_slug != component.slug.to_ascii_lowercase() {
                continue;
            }
            let Some(below) = parse_version(&advisory.vulnerable_below) else {
                continue;
            };
            if !version_lt(&parsed, &below) {
                continue;
            }
            let key = (
                advisory.id.to_ascii_lowercase(),
                advisory.kind.to_ascii_lowercase(),
                component.slug.to_ascii_lowercase(),
            );
            if !seen.insert(key) {
                continue;
            }
            let title = format!(
                "Componente WordPress vulnerable: {} {} {} ({})",
                kind_label, component.slug, version, advisory.id
            );
            let detail = format!(
                "{} Aviso local {}: afecta versiones < {} de {} '{}' (versión detectada {}). Referencia: {}.",
                advisory.title, advisory.id, advisory.vulnerable_below, kind_label, component.slug, version, advisory.reference
            );
            let evidence = format!(
                "{}: {} {} — aviso {} (fuente {})",
                component_location_label(&component.location),
                component.slug,
                version,
                advisory.id,
                advisory.origin
            );
            let mut finding = NativeFinding::new(
                "wordpress",
                "wp-component",
                title,
                &advisory.severity.to_ascii_uppercase(),
                "confirmed",
                detail,
                advisory.remediation.clone(),
            )
            .evidence(evidence)
            .control("CORE-CHECK-001")
            .source(&advisory.origin);
            match &component.location {
                ComponentLocation::Remote(url) => {
                    finding = finding.at_url(url.clone());
                }
                ComponentLocation::Local(path) => {
                    finding = finding.at_file(path.clone(), None);
                }
            }
            if let Some(cwe) = &advisory.cwe {
                if !cwe.trim().is_empty() {
                    finding = finding.cwe(cwe.trim());
                }
            }
            findings.push(finding);
        }
    }
    if !unknown_version.is_empty() {
        let mut list = unknown_version;
        list.sort();
        list.dedup();
        observations.push(format!(
            "Componentes sin versión determinada (no contrastados con avisos): {}.",
            list.join(", ")
        ));
    }
    findings
}

fn component_location_label(location: &ComponentLocation) -> String {
    match location {
        ComponentLocation::Remote(url) => redact_wp_url(url),
        ComponentLocation::Local(path) => path.clone(),
    }
}

/// Evaluacion WordPress remota y/o local. `target` y `repo` son opcionales
/// (al menos uno debe estar presente para obtener resultados utiles).
pub fn assess(target: Option<&str>, repo: Option<&Path>) -> Result<WordPressOutcome, String> {
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let mut stacks: Vec<StackDetection> = Vec::new();
    let mut components: BTreeMap<String, Component> = BTreeMap::new();
    let mut remote_version: Option<String> = None;
    let mut local_version: Option<String> = None;
    let mut remote_detected = false;
    let mut local_detected = false;

    if let Some(target) = target.map(str::trim).filter(|value| !value.is_empty()) {
        let remote = scan_remote(target)?;
        remote_detected = remote.detected;
        remote_version = remote.version;
        for component in remote.components.into_values() {
            components.insert(format!("{}:{}", component.kind, component.slug), component);
        }
        findings.extend(remote.findings);
        observations.extend(remote.observations);
        stacks.extend(remote.stacks);
    }
    if let Some(root) = repo {
        let local = scan_local(root);
        local_detected = local.detected;
        local_version = local.version;
        for (key, component) in local.components {
            match components.get_mut(&key) {
                Some(existing) => {
                    if existing.version.is_none() {
                        existing.version = component.version;
                    }
                    // Preferir ubicacion local (reproducible offline) si existe.
                    existing.location = component.location;
                }
                None => {
                    components.insert(key, component);
                }
            }
        }
        findings.extend(local.findings);
        observations.extend(local.observations);
        if local_detected && !stacks.iter().any(|stack| stack.id == "wordpress") {
            stacks.push(StackDetection {
                id: "wordpress".to_string(),
                name: "WordPress (PHP)".to_string(),
                confidence: "high".to_string(),
                evidence: vec!["wp-config.php / wp-content / wp-includes detectados".to_string()],
            });
        }
    }

    let detected = remote_detected || local_detected;
    let version = local_version.or(remote_version);
    let mut advisory_findings: Vec<NativeFinding> = Vec::new();
    if detected || !components.is_empty() || repo.is_some() || target.is_some() {
        let (_advisories_version, advisories) = load_advisories(repo, &mut observations);
        advisory_findings = component_advisory_findings(&components, &advisories, &mut observations);
    }
    if !components.is_empty() {
        let mut names: Vec<String> = components
            .values()
            .map(|component| {
                let kind_label = if component.kind == "theme" { "tema" } else { "plugin" };
                match &component.version {
                    Some(version) => format!("{kind_label} {} {}", component.slug, version),
                    None => format!("{kind_label} {} (versión ?)", component.slug),
                }
            })
            .collect();
        names.sort();
        observations.push(format!(
            "Componentes detectados: {} ({}).",
            names.len(),
            names.join(", ")
        ));
    }
    findings.extend(advisory_findings);

    if detected {
        observations.push(format!(
            "WordPress nativo: {} hallazgo(s); {} plugin(s)/tema(s) inventariado(s).",
            findings.len(),
            components.len()
        ));
    } else {
        observations.push("No se detectó WordPress en el objetivo ni en el repositorio; no se ejecutaron comprobaciones específicas.".to_string());
    }
    let plugin_count = components.values().filter(|component| component.kind == "plugin").count();
    let theme_count = components.values().filter(|component| component.kind == "theme").count();
    let summary = if detected {
        format!(
            "WordPress {}: {} plugin(s), {} tema(s); {} hallazgo(s) (versión, componentes, REST/XML-RPC, backups/uploads y configuración).",
            version.unwrap_or_else(|| "(versión no detectada)".to_string()),
            plugin_count,
            theme_count,
            findings.len()
        )
    } else {
        "WordPress no detectado en el objetivo/repositorio; sin comprobaciones específicas.".to_string()
    };

    Ok(WordPressOutcome {
        findings,
        observations,
        stacks,
        summary,
        detected,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write as _;
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};

    struct FixtureServer {
        base: String,
        shutdown: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl Drop for FixtureServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::SeqCst);
            let addr = self.base.trim_start_matches("http://");
            let _ = TcpStream::connect(addr);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn respond(stream: &mut TcpStream, status: &str, content_type: &str, headers: &[(&str, &str)], body: &str) {
        let mut head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.as_bytes().len()
        );
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(body.as_bytes());
        let _ = stream.flush();
    }

    fn handle(mut stream: TcpStream, kind: &str) {
        let mut buffer: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buffer.extend_from_slice(&chunk[..n]);
                    if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
            if buffer.len() > 128 * 1024 {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buffer).to_string();
        let mut lines = text.split("\r\n");
        let request_line = lines.next().unwrap_or("");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let target = parts.next().unwrap_or("/");
        let path = target.split('?').next().unwrap_or(target);
        let prg = target.ends_with(".php?action=register") || target.contains("action=register");
        if kind == "none" {
            if method == "GET" && path == "/" {
                respond(&mut stream, "200 OK", "text/html", &[], "<html><body>Sitio estático sin WordPress</body></html>");
            } else {
                respond(&mut stream, "404 Not Found", "text/plain", &[], "No encontrado");
            }
            return;
        }
        if method == "GET" && target.contains("author=") {
            if kind == "vuln" && target.contains("author=1") {
                respond(&mut stream, "301 Moved Permanently", "text/html", &[("Location", "/author/admin/")], "");
            } else if kind == "vuln" && target.contains("author=2") {
                respond(&mut stream, "301 Moved Permanently", "text/html", &[("Location", "/author/editor/")], "");
            } else {
                respond(&mut stream, "404 Not Found", "text/html", &[], "No encontrado");
            }
            return;
        }
        if kind == "safe" {
            match (method, path) {
                ("GET", "/") => {
                    let html = "<html><head><link rel='stylesheet' href='/wp-content/themes/bricks/style.css?ver=1.9.6.1'><link rel='stylesheet' href='/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.3.2'></head><body>Seguro</body></html>";
                    respond(&mut stream, "200 OK", "text/html", &[], html);
                }
                ("GET", "/wp-json/") => {
                    respond(&mut stream, "200 OK", "application/json", &[], r#"{"name":"Seguro","namespaces":["wp/v2"],"routes":{"/wp/v2":{},"/wp/v2/users":{}}}"#);
                }
                ("GET", "/wp-json/wp/v2/users") => respond(&mut stream, "401 Unauthorized", "application/json", &[], r#"{"code":"rest_not_logged_in","message":"No autenticado"}"#),
                ("GET", "/wp-json/wp/v2/settings") => respond(&mut stream, "401 Unauthorized", "application/json", &[], r#"{"code":"rest_not_logged_in"}"#),
                ("GET", "/wp-json/wp/v2/users/me/application-passwords") => respond(&mut stream, "401 Unauthorized", "application/json", &[], r#"{"code":"rest_not_logged_in"}"#),
                ("GET", _) if prg => respond(&mut stream, "404 Not Found", "text/html", &[], "Registro deshabilitado"),
                ("GET", "/wp-login.php") => respond(&mut stream, "200 OK", "text/html", &[], "<form action='/wp-login.php'><input name='log'><input name='pwd'><input type='submit' value='Log In'></form>"),
                ("GET", "/feed/") => respond(&mut stream, "200 OK", "application/rss+xml", &[], "<rss><channel><generator>https://wordpress.org/?v=6.5.2</generator></channel></rss>"),
                ("POST", "/xmlrpc.php") => respond(&mut stream, "403 Forbidden", "text/plain", &[], "XML-RPC deshabilitado"),
                ("GET", "/xmlrpc.php") => respond(&mut stream, "403 Forbidden", "text/plain", &[], "XML-RPC deshabilitado"),
                ("GET", "/readme.html") => respond(&mut stream, "404 Not Found", "text/html", &[], "No encontrado"),
                ("GET", "/wp-content/plugins/contact-form-7/readme.txt") => respond(&mut stream, "200 OK", "text/plain", &[], "=== Contact Form 7 ===\nStable tag: 5.3.2\n"),
                ("GET", "/wp-content/themes/bricks/style.css") => respond(&mut stream, "200 OK", "text/css", &[], "/*\nTheme Name: Bricks\nVersion: 1.9.6.1\n*/"),
                ("GET", "/wp-content/uploads/") => respond(&mut stream, "403 Forbidden", "text/html", &[], "Forbidden"),
                _ => respond(&mut stream, "404 Not Found", "text/plain", &[], "No encontrado"),
            }
            return;
        }
        match (method, path) {
            ("GET", "/") => {
                let html = "<html><head><meta name=\"generator\" content=\"WordPress 6.4.2\"><link rel='stylesheet' href='/wp-content/themes/bricks/style.css?ver=1.9.6'><script src='/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.3.1'></script><script src='/wp-content/plugins/wp-file-manager/js/script.js?ver=6.8'></script><script src='/wp-includes/js/jquery.js?ver=6.4.2'></script></head><body>Vulnerable</body></html>";
                respond(&mut stream, "200 OK", "text/html", &[], html);
            }
            ("GET", "/wp-json/") => {
                respond(&mut stream, "200 OK", "application/json", &[], r#"{"name":"Demo","namespaces":["wp/v2","contact-form-7/v1"],"routes":{"/wp/v2":{},"/wp/v2/users":{},"/wp/v2/settings":{}}}"#);
            }
            ("GET", "/wp-json/wp/v2/users") => {
                respond(&mut stream, "200 OK", "application/json", &[], r#"[{"id":1,"name":"Admin Demo","slug":"admin"},{"id":2,"name":"Editor Demo","slug":"editor"}]"#);
            }
            ("GET", "/wp-json/wp/v2/settings") => {
                respond(&mut stream, "200 OK", "application/json", &[], r#"{"title":"Demo","description":"Sitio demo","url":"http://demo.invalid"}"#);
            }
            ("GET", "/wp-json/wp/v2/users/me/application-passwords") => respond(&mut stream, "401 Unauthorized", "application/json", &[], r#"{"code":"rest_not_logged_in"}"#),
            ("GET", "/wp-login.php") if target.contains("action=register") => respond(&mut stream, "200 OK", "text/html", &[], "<form id='registerform' action='/wp-login.php?action=register'><input name='user_login'><input type='submit' name='wp-submit' value='Register'></form>"),
            ("GET", "/wp-login.php") => respond(&mut stream, "200 OK", "text/html", &[], "<form action='/wp-login.php'><input name='log'><input name='pwd'><input type='submit' value='Log In'></form>"),
            ("GET", "/feed/") => respond(&mut stream, "200 OK", "application/rss+xml", &[], "<rss><channel><generator>https://wordpress.org/?v=6.4.2</generator><item><dc:creator><![CDATA[admin]]></dc:creator></item><item><dc:creator><![CDATA[editor]]></dc:creator></item></channel></rss>"),
            ("POST", "/xmlrpc.php") => {
                let body = "<?xml version=\"1.0\"?><methodResponse><params><param><value><array><data><value><string>system.listMethods</string></value><value><string>system.multicall</string></value><value><string>wp.getUsersBlogs</string></value><value><string>pingback.ping</string></value></data></array></value></param></params></methodResponse>";
                respond(&mut stream, "200 OK", "text/xml", &[], body);
            }
            ("GET", "/xmlrpc.php") => respond(&mut stream, "405 Method Not Allowed", "text/plain", &[], "XML-RPC server accepts POST requests only."),
            ("GET", "/readme.html") => respond(&mut stream, "200 OK", "text/html", &[], "<html><body>WordPress<br /> Version 6.4.2</body></html>"),
            ("GET", "/wp-config.php.bak") => respond(&mut stream, "200 OK", "text/plain", &[], "<?php define('DB_NAME','secret_db'); define('DB_PASSWORD','SuperSecreta123'); $table_prefix='wp_'; ?>"),
            ("GET", "/wp-content/uploads/") => respond(&mut stream, "200 OK", "text/html", &[], "<html><title>Index of /wp-content/uploads/</title><body><h1>Index of /wp-content/uploads/</h1><a href='../'>Parent Directory</a><a href='cv-ana.pdf'>cv-ana.pdf</a><a href='foto.png'>foto.png</a></body></html>"),
            ("GET", "/wp-content/debug.log") => respond(&mut stream, "200 OK", "text/plain", &[], "[01-Jan-2026] PHP Warning: include(/var/www/wp-config.php): failed in /var/www/wp-content/plugins/x.php on line 3"),
            ("GET", "/wp-content/plugins/contact-form-7/readme.txt") => respond(&mut stream, "200 OK", "text/plain", &[], "=== Contact Form 7 ===\nStable tag: 5.3.1\n"),
            ("GET", "/wp-content/plugins/wp-file-manager/readme.txt") => respond(&mut stream, "200 OK", "text/plain", &[], "=== WP File Manager ===\nStable tag: 6.8\n"),
            ("GET", "/wp-content/themes/bricks/style.css") => respond(&mut stream, "200 OK", "text/css", &[], "/*\nTheme Name: Bricks\nVersion: 1.9.6\n*/"),
            _ => respond(&mut stream, "404 Not Found", "text/plain", &[], "No encontrado"),
        }
    }

    fn start_fixture(kind: &'static str) -> FixtureServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = shutdown.clone();
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if shutdown_clone.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = incoming {
                    handle(stream, kind);
                }
            }
        });
        FixtureServer {
            base: format!("http://{addr}"),
            shutdown,
            handle: Some(handle),
        }
    }

    fn temp_repo(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("harness-wordpress-{}-{}", name, std::process::id()));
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

    fn titles(outcome: &WordPressOutcome) -> Vec<String> {
        outcome.findings.iter().map(|finding| finding.title.clone()).collect()
    }

    #[test]
    fn replica_remota_vulnerable_detecta_version_componentes_y_superficie() {
        let server = start_fixture("vuln");
        let outcome = assess(Some(&server.base), None).expect("assess remoto");
        assert!(outcome.detected);
        let all = titles(&outcome);
        assert!(outcome.summary.contains("WordPress 6.4.2"), "{}", outcome.summary);
        assert!(outcome.observations.iter().any(|line| line.contains("contact-form-7 5.3.1")), "{:?}", outcome.observations);
        assert!(outcome.observations.iter().any(|line| line.contains("bricks 1.9.6")), "{:?}", outcome.observations);
        assert!(all.iter().any(|title| title.contains("contact-form-7 5.3.1") && title.contains("CVE-2020-35489")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("wp-file-manager 6.8") && title.contains("CVE-2020-25213")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("tema bricks 1.9.6") && title.contains("CVE-2024-25600")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("Enumeración de usuarios vía REST API")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("?author=")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("feed RSS")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("system.multicall")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("pingback.ping")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("readme.html")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("Backup de wp-config.php expuesto")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("Documentos personales/CVs expuestos")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("debug.log de WordPress expuesto")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("Registro de usuarios abierto")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("Ajustes del sitio expuestos")), "{all:?}");
        let dump = outcome
            .findings
            .iter()
            .map(|finding| format!("{} {} {}", finding.title, finding.detail, finding.evidence.clone().unwrap_or_default()))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!dump.contains("SuperSecreta123"), "no debe mostrar credenciales: {dump}");
        assert!(!dump.contains("secret_db"), "no debe mostrar DB_NAME: {dump}");
        assert!(outcome.findings.iter().all(|finding| finding.module == "wordpress"));
        assert!(outcome.stacks.iter().any(|stack| stack.id == "wordpress"));
    }

    #[test]
    fn replica_remota_endurecida_sin_hallazgos() {
        let server = start_fixture("safe");
        let outcome = assess(Some(&server.base), None).expect("assess remoto seguro");
        assert!(outcome.detected);
        assert!(outcome.findings.is_empty(), "{:?}", titles(&outcome));
        assert!(outcome.summary.contains("WordPress 6.5.2"), "{}", outcome.summary);
        assert!(outcome.observations.iter().any(|line| line.contains("REST usuarios") && line.contains("401")), "{:?}", outcome.observations);
        assert!(outcome.observations.iter().any(|line| line.contains("XML-RPC: no habilitado")), "{:?}", outcome.observations);
        assert!(outcome.observations.iter().any(|line| line.contains("Backups wp-config probados") && line.contains("ninguno")), "{:?}", outcome.observations);
    }

    #[test]
    fn detecta_wordpress_local_configuracion_componentes_y_uploads() {
        let dir = temp_repo("local-vuln");
        write_rel(&dir, "wp-includes/version.php", "<?php $wp_version = '6.4.2'; ?>\n");
        write_rel(
            &dir,
            "wp-config.php",
            "<?php\n// config demo\ndefine('DB_PASSWORD', 'ClaveSecretaLocal!');\ndefine('WP_DEBUG', true);\ndefine('DISALLOW_FILE_EDIT', false);\n// FORCE_SSL_ADMIN ausente\ndefine('AUTOMATIC_UPDATER_DISABLED', true);\ndefine('AUTH_KEY', 'put your unique phrase here');\ndefine('SECURE_AUTH_KEY', 'put your unique phrase here');\ndefine('LOGGED_IN_KEY', 'put your unique phrase here');\ndefine('NONCE_KEY', 'put your unique phrase here');\ndefine('AUTH_SALT', 'put your unique phrase here');\ndefine('SECURE_AUTH_SALT', 'put your unique phrase here');\ndefine('LOGGED_IN_SALT', 'put your unique phrase here');\ndefine('NONCE_SALT', 'put your unique phrase here');\n$table_prefix = 'wp_';\n",
        );
        write_rel(&dir, "wp-content/plugins/contact-form-7/readme.txt", "=== Contact Form 7 ===\nStable tag: 5.3.1\n");
        write_rel(&dir, "wp-content/plugins/custom-plugin/custom-plugin.php", "<?php\n/**\n * Plugin Name: Custom\n * Version: 1.0.0\n */\n");
        write_rel(&dir, "wp-content/themes/bricks/style.css", "/*\nTheme Name: Bricks\nVersion: 1.9.6\n*/\n");
        write_rel(&dir, ".compliance-harness/wordpress-advisories.json", r#"{"version":"test","advisories":[{"id":"TEST-WP-1","kind":"plugin","slug":"custom-plugin","title":"Aviso de proyecto","severity":"HIGH","vulnerableBelow":"1.2.0","remediation":"Actualiza custom-plugin.","reference":"https://example.invalid/TEST-WP-1","cwe":"CWE-79"}]}"#);
        write_rel(&dir, "wp-content/uploads/2026/01/cv-ana.pdf", "pdf");
        write_rel(&dir, "wp-content/debug.log", "PHP Warning: algo\n");
        let outcome = assess(None, Some(&dir)).expect("assess local");
        assert!(outcome.detected);
        let all = titles(&outcome);
        assert!(all.iter().any(|title| title.contains("WP_DEBUG activado")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("Edición de archivos desde el panel")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("FORCE_SSL_ADMIN")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("Actualizaciones automáticas")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("Salts de autenticación de WordPress por defecto")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("Prefijo de tablas WordPress por defecto")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("Application Passwords sin restricción")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("contact-form-7 5.3.1") && title.contains("CVE-2020-35489")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("custom-plugin 1.0.0") && title.contains("TEST-WP-1")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("tema bricks 1.9.6") && title.contains("CVE-2024-25600")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("Posible documento personal/CV")), "{all:?}");
        assert!(all.iter().any(|title| title.contains("debug.log de WordPress presente")), "{all:?}");
        let dump = outcome
            .findings
            .iter()
            .map(|finding| format!("{} {} {}", finding.title, finding.detail, finding.evidence.clone().unwrap_or_default()))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!dump.contains("ClaveSecretaLocal!"), "no debe mostrar credenciales: {dump}");
        assert!(outcome.observations.iter().any(|line| line.contains("Avisos WordPress") && line.contains("1 de proyecto")), "{:?}", outcome.observations);
        assert!(outcome.summary.contains("WordPress 6.4.2"), "{}", outcome.summary);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wordpress_local_endurecido_sin_hallazgos_y_no_wordpress() {
        let dir = temp_repo("local-safe");
        write_rel(&dir, "wp-includes/version.php", "<?php $wp_version = '6.5.2'; ?>\n");
        write_rel(
            &dir,
            "wp-config.php",
            "<?php\ndefine('WP_DEBUG', false);\ndefine('DISALLOW_FILE_EDIT', true);\ndefine('FORCE_SSL_ADMIN', true);\ndefine('AUTH_KEY', 'a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4');\ndefine('SECURE_AUTH_KEY', 'b1c2d3e4f5a6b1c2d3e4f5a6b1c2d3e4');\ndefine('LOGGED_IN_KEY', 'c1d2e3f4a5b6c1d2e3f4a5b6c1d2e3f4');\ndefine('NONCE_KEY', 'd1e2f3a4b5c6d1e2f3a4b5c6d1e2f3a4');\ndefine('AUTH_SALT', 'e1f2a3b4c5d6e1f2a3b4c5d6e1f2a3b4');\ndefine('SECURE_AUTH_SALT', 'f1a2b3c4d5e6f1a2b3c4d5e6f1a2b3c4');\ndefine('LOGGED_IN_SALT', 'a2b3c4d5e6f7a2b3c4d5e6f7a2b3c4d5');\ndefine('NONCE_SALT', 'b2c3d4e5f6a7b2c3d4e5f6a7b2c3d4e5');\n$table_prefix = 'wp_x9_';\n",
        );
        write_rel(&dir, "wp-content/mu-plugins/hardening.php", "<?php add_filter('wp_is_application_passwords_available', '__return_false');\n");
        write_rel(&dir, "wp-content/plugins/contact-form-7/readme.txt", "=== Contact Form 7 ===\nStable tag: 5.3.2\n");
        write_rel(&dir, "wp-content/themes/bricks/style.css", "/*\nTheme Name: Bricks\nVersion: 1.9.6.1\n*/\n");
        let outcome = assess(None, Some(&dir)).expect("assess local seguro");
        assert!(outcome.detected);
        assert!(outcome.findings.is_empty(), "{:?}", titles(&outcome));
        assert!(outcome.observations.iter().any(|line| line.contains("Salts de autenticación: 8/8")), "{:?}", outcome.observations);
        assert!(outcome.observations.iter().any(|line| line.contains("Application Passwords: restricción")), "{:?}", outcome.observations);
        let _ = fs::remove_dir_all(&dir);

        let plain = temp_repo("no-wp");
        write_rel(&plain, "index.html", "<html><body>Hola mundo</body></html>");
        write_rel(&plain, "package.json", "{\"name\":\"demo\"}");
        let server = start_fixture("none");
        let outcome = assess(Some(&server.base), Some(&plain)).expect("assess no wp");
        assert!(!outcome.detected);
        assert!(outcome.findings.is_empty(), "{:?}", titles(&outcome));
        assert!(outcome.summary.contains("no detectado"), "{}", outcome.summary);
        let local_only = assess(None, Some(&plain)).expect("assess local no wp");
        assert!(!local_only.detected);
        assert!(local_only.findings.is_empty(), "{:?}", titles(&local_only));
        let _ = fs::remove_dir_all(&plain);
    }
}
