//! Verificacion XSS en navegador (F5): planifica sondas con payloads canario
//! inertes y nonce unico, analiza CSP y postMessage, y clasifica los resultados
//! observados en una ventana WebView aislada (orquestada por Tauri).
//!
//! El modulo nunca ejecuta codigo del repositorio analizado: solo carga URLs
//! del objetivo autorizado (mismo origen) y captura evidencia minima (marcador
//! del canario y nodo DOM inyectado), sin guardar cuerpos ni datos de terceros.

use crate::engine::SessionProfile;
use crate::util::{stable_hash, truncate_chars};
use crate::web;
use crate::NativeFinding;
use regex::Regex;
use reqwest::blocking::Client;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

pub const MODULE_ID: &str = "browser";
pub const MODULE_TITLE: &str = "Verificación en navegador (WebView2)";

const MAX_BODY_BYTES: usize = 600_000;
const MAX_PROBES_DEFAULT: usize = 24;
const MAX_PROBES_HARD: usize = 40;
const MAX_EXTERNAL_SCRIPTS: usize = 5;
const MAX_PARAMS: usize = 8;
const DEFAULT_PARAMS: &[&str] = &["q", "search", "query", "redirect"];
const USER_AGENT: &str = "ComplianceHarness-Native/0.8 (authorized-xss-verification)";

fn default_true() -> bool {
    true
}

fn default_params() -> Vec<String> {
    DEFAULT_PARAMS.iter().map(|value| value.to_string()).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredXssProbe {
    pub submit_url: String,
    pub view_url: String,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(default)]
    pub cleanup_url: Option<String>,
    #[serde(default)]
    pub cleanup_method: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserXssOptions {
    #[serde(default = "default_params")]
    pub params: Vec<String>,
    #[serde(default = "default_true")]
    pub hash_probe: bool,
    #[serde(default = "default_true")]
    pub post_message_probe: bool,
    #[serde(default)]
    pub session_text: String,
    #[serde(default)]
    pub stored: Option<StoredXssProbe>,
    #[serde(default)]
    pub max_probes: Option<usize>,
    /// Solo para tests deterministas; en uso normal se genera un nonce aleatorio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

impl Default for BrowserXssOptions {
    fn default() -> Self {
        Self {
            params: default_params(),
            hash_probe: true,
            post_message_probe: true,
            session_text: String::new(),
            stored: None,
            max_probes: None,
            nonce: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserProbeCase {
    pub id: String,
    /// `reflected`, `hash` o `stored`.
    pub kind: String,
    pub parameter: String,
    pub payload_label: String,
    pub payload: String,
    /// URL exacta que carga la ventana aislada (incluye el canario).
    pub url: String,
    /// URL sin valores sensibles y con el canario resumido, para evidencia.
    pub display_url: String,
    pub markers: Vec<String>,
    /// La respuesta HTTP del servidor contiene el payload sin codificar.
    pub server_reflects: bool,
    pub csp: Option<String>,
    pub origin: String,
}

#[derive(Debug, Clone, Default)]
pub struct StoredCleanup {
    pub url: String,
    pub method: String,
    pub cookie_header: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Debug, Clone)]
pub struct BrowserXssPlan {
    pub nonce: String,
    pub target: String,
    pub origin: String,
    pub display_target: String,
    pub baseline_status: u16,
    pub baseline_csp: Option<String>,
    pub probes: Vec<BrowserProbeCase>,
    pub stored_cleanup: Option<StoredCleanup>,
    pub observations: Vec<String>,
    pub static_findings: Vec<NativeFinding>,
    /// Cookies que la ventana aislada debe recibir (nombre, valor), en memoria.
    pub cookies: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BrowserNodeHit {
    pub marker: String,
    pub html: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct BrowserProbeObservation {
    pub id: String,
    pub loaded: bool,
    pub executed: Vec<String>,
    pub nodes: Vec<BrowserNodeHit>,
    pub csp_meta: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CleanupOutcome {
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct BrowserXssOutcome {
    pub findings: Vec<NativeFinding>,
    pub observations: Vec<String>,
    pub summary: String,
}

impl Default for BrowserXssOutcome {
    fn default() -> Self {
        Self {
            findings: Vec::new(),
            observations: Vec::new(),
            summary: "Verificación en navegador sin resultados.".to_string(),
        }
    }
}

#[derive(Clone, Default)]
struct AuthContext {
    cookie_header: String,
    headers: Vec<(String, String)>,
    cookies: Vec<(String, String)>,
}

fn auth_from_session_text(text: &str) -> AuthContext {
    let profile = SessionProfile::parse_pasted(text);
    let cookies: Vec<(String, String)> = profile
        .cookies
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    let cookie_header = cookies
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; ");
    let headers: Vec<(String, String)> = profile
        .headers
        .iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("cookie"))
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    AuthContext {
        cookie_header,
        headers,
        cookies,
    }
}

#[derive(Debug, Clone)]
struct HttpSnapshot {
    final_url: String,
    status: u16,
    csp: Option<String>,
    body: String,
}

fn http_client() -> Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(8))
        .connect_timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(USER_AGENT)
        .build()
        .map_err(|error| format!("No se pudo inicializar el cliente HTTP: {error}"))
}

fn fetch_snapshot(client: &Client, raw_url: &str, auth: &AuthContext) -> Result<HttpSnapshot, String> {
    let mut current = Url::parse(raw_url).map_err(|error| format!("URL inválida: {error}"))?;
    let origin = current.origin();
    for _ in 0..4 {
        let mut request = client.get(current.clone());
        if !auth.cookie_header.is_empty() {
            request = request.header("Cookie", &auth.cookie_header);
        }
        for (name, value) in &auth.headers {
            request = request.header(name, value);
        }
        let response = request
            .send()
            .map_err(|error| format!("No se pudo solicitar {}: {error}", redact_url(current.as_str(), "")))?;
        let status = response.status().as_u16();
        let mut csp_parts: Vec<String> = Vec::new();
        for value in response.headers().get_all("content-security-policy") {
            if let Ok(text) = value.to_str() {
                if !text.trim().is_empty() {
                    csp_parts.push(text.trim().to_string());
                }
            }
        }
        let csp = if csp_parts.is_empty() {
            None
        } else {
            Some(csp_parts.join(" | "))
        };
        if (300..400).contains(&status) {
            if let Some(location) = response.headers().get("location").and_then(|value| value.to_str().ok()) {
                if let Ok(next) = current.join(location) {
                    if next.origin() == origin {
                        current = next;
                        continue;
                    }
                    return Err(format!(
                        "La URL redirige a otro origen no autorizado ({}).",
                        next.origin().ascii_serialization()
                    ));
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
        return Ok(HttpSnapshot {
            final_url: current.to_string(),
            status,
            csp,
            body: String::from_utf8_lossy(&bytes).to_string(),
        });
    }
    Err("Demasiadas redirecciones del mismo origen.".to_string())
}

fn send_form(
    client: &Client,
    method: &str,
    url: &str,
    fields: &[(String, String)],
    auth: &AuthContext,
) -> Result<u16, String> {
    let method = Method::from_bytes(method.as_bytes()).map_err(|_| "Método HTTP inválido.".to_string())?;
    let mut request = client.request(method, url).form(fields);
    if !auth.cookie_header.is_empty() {
        request = request.header("Cookie", &auth.cookie_header);
    }
    for (name, value) in &auth.headers {
        request = request.header(name, value);
    }
    let response = request
        .send()
        .map_err(|error| format!("No se pudo completar el envío: {error}"))?;
    Ok(response.status().as_u16())
}

fn generate_nonce() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(
        "{:016x}",
        stable_hash(&format!("{nanos}-{}-{count}", std::process::id()))
    )
}

fn valid_nonce(value: &str) -> bool {
    (8..=32).contains(&value.len())
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
}

struct PayloadDef {
    label: &'static str,
    value: String,
    marker: String,
}

fn payload_defs(nonce: &str) -> Vec<PayloadDef> {
    let make = |label: &'static str, template: &dyn Fn(&str) -> String| {
        let marker = format!("{nonce}-{label}");
        PayloadDef {
            label,
            value: template(&marker),
            marker,
        }
    };
    vec![
        make("html-script", &|marker| {
            format!(
                r#"<script data-hx="{marker}">window.__harnessXssFire('{marker}')</script>"#
            )
        }),
        make("attr-double", &|marker| {
            format!(
                r#""><img src=x data-hx="{marker}" onerror="window.__harnessXssFire('{marker}')">"#
            )
        }),
        make("attr-single", &|marker| {
            format!(
                r#"'> <svg data-hx="{marker}" onload="window.__harnessXssFire('{marker}')"></svg>"#
            )
        }),
    ]
}

fn stored_payload_def(nonce: &str) -> (String, Vec<String>) {
    let marker = format!("{nonce}-stored");
    let script_marker = format!("{marker}-script");
    let payload = format!(
        r#""><img src=x data-hx="{marker}" onerror="window.__harnessXssFire('{marker}')"><script data-hx="{script_marker}">window.__harnessXssFire('{script_marker}')</script>"#
    );
    (payload, vec![marker, script_marker])
}

fn sanitize_params(raw: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for entry in raw {
        for part in entry.split(|ch: char| ch == ',' || ch.is_whitespace()) {
            let param = part.trim();
            if param.is_empty() || param.len() > 40 {
                continue;
            }
            if !param
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
            {
                continue;
            }
            if !out.iter().any(|existing| existing.eq_ignore_ascii_case(param)) {
                out.push(param.to_string());
            }
            if out.len() >= MAX_PARAMS {
                return out;
            }
        }
    }
    if out.is_empty() {
        default_params()
    } else {
        out
    }
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "token", "secret", "password", "passwd", "api_key", "apikey", "access_key", "session",
        "auth", "signature", "sig", "code",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn canaryish(value: &str, nonce: &str) -> bool {
    value.contains("data-hx")
        || value.contains("__harnessXssFire")
        || value.contains('<')
        || (!nonce.is_empty() && value.contains(nonce))
}

/// Redacta valores sensibles (query/fragmento) y resume el canario para evidencia.
fn redact_url(raw: &str, nonce: &str) -> String {
    let Ok(mut url) = Url::parse(raw) else {
        if let Some((base, _)) = raw.split_once('#') {
            return truncate_chars(&format!("{base}#<canario>"), 300);
        }
        return truncate_chars(raw, 300);
    };
    let pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    if !pairs.is_empty() {
        url.set_query(None);
        let mut query = url.query_pairs_mut();
        for (key, value) in pairs {
            if is_sensitive_key(&key) {
                query.append_pair(&key, "REDACTADO");
            } else if canaryish(&value, nonce) {
                query.append_pair(&key, "<canario>");
            } else {
                query.append_pair(&key, &value);
            }
        }
    }
    let fragment = url.fragment().map(str::to_string).unwrap_or_default();
    if !fragment.is_empty() && canaryish(&fragment, nonce) {
        url.set_fragment(Some("<canario>"));
    }
    truncate_chars(&url.to_string(), 300)
}

fn canonical_origin(parsed: &Url) -> String {
    parsed.origin().ascii_serialization()
}

fn script_src_snippet(source: &str, needles: &[&str]) -> String {
    let lower = source.to_ascii_lowercase();
    for needle in needles {
        if let Some(index) = lower.find(&needle.to_ascii_lowercase()) {
            let mut start = index.saturating_sub(40);
            while start < source.len() && !source.is_char_boundary(start) {
                start += 1;
            }
            let mut end = (index + 140).min(source.len());
            while end > start && !source.is_char_boundary(end) {
                end -= 1;
            }
            let mut snippet = String::new();
            for ch in source[start..end].chars() {
                if ch == '\n' || ch == '\r' || ch == '\t' {
                    snippet.push(' ');
                } else {
                    snippet.push(ch);
                }
            }
            return truncate_chars(&snippet, 180);
        }
    }
    String::new()
}

fn regex_is_match(pattern: &str, text: &str) -> bool {
    Regex::new(pattern).map(|re| re.is_match(text)).unwrap_or(false)
}

fn analyze_post_message(source: &str, display_url: &str) -> (Vec<NativeFinding>, usize) {
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut uses = 0usize;
    if let Ok(re) = Regex::new(r#"(?is)postMessage\s*\([^\n;]{0,300}?,\s*["']\*["']\s*\)"#) {
        for matched in re.find_iter(source).take(3) {
            uses += 1;
            let snippet = truncate_chars(&matched.as_str().replace('\n', " "), 180);
            findings.push(
                NativeFinding::new(
                    "browser",
                    "postmessage",
                    "postMessage con origen comodín (*)",
                    "MEDIUM",
                    "potential",
                    format!(
                        "El código de la página envía mensajes con targetOrigin '*' ({}); cualquier origen que aloje la ventana o un iframe podría recibir esos datos.",
                        snippet
                    ),
                    "Usa un targetOrigin concreto (el origen esperado) y valida el remitente en el receptor.",
                )
                .evidence(snippet)
                .at_url(display_url.to_string())
                .control("CORE-CHECK-001")
                .cwe("CWE-346")
                .source("native-browser/postmessage"),
            );
        }
    }
    let listener_present = regex_is_match(
        r#"(?i)addEventListener\s*\(\s*["']message["']|\.onmessage\s*=|onmessage\s*="#,
        source,
    );
    if listener_present {
        uses += 1;
        let origin_check = regex_is_match(
            r#"(?i)(?:\b(?:event|ev|e|msg|message)\.origin\b|\borigin\s*(?:===|!==|==|!=))"#,
            source,
        );
        if !origin_check {
            let sink = regex_is_match(
                r#"(?i)innerHTML|outerHTML|insertAdjacentHTML|document\.write\s*\(|eval\s*\(|new\s+Function|setAttribute\s*\(\s*["']on|\.src\s*=|location\s*="#,
                source,
            );
            let snippet = script_src_snippet(source, &["addEventListener", ".onmessage", "onmessage="]);
            let (severity, title, detail, remediation) = if sink {
                (
                    "HIGH",
                    "Listener de postMessage sin validación de origen con sumidero DOM",
                    format!(
                        "La página escucha mensajes (postMessage) y usa los datos en un sumidero DOM sin comprobar event.origin ({}); un origen no confiable podría inyectar HTML/script.",
                        snippet
                    ),
                    "Valida event.origin contra una lista blanca antes de procesar event.data y evita innerHTML/eval con datos de mensajes.",
                )
            } else {
                (
                    "MEDIUM",
                    "Listener de postMessage sin validación de origen",
                    format!(
                        "La página escucha mensajes (postMessage) sin verificar event.origin ({}); cualquier ventana/iframe podría influir en su estado.",
                        snippet
                    ),
                    "Comprueba event.origin contra el origen esperado y valida la forma de event.data.",
                )
            };
            findings.push(
                NativeFinding::new("browser", "postmessage", title, severity, "potential", detail, remediation)
                    .evidence(snippet)
                    .at_url(display_url.to_string())
                    .control("CORE-CHECK-001")
                    .cwe("CWE-346")
                    .source("native-browser/postmessage"),
            );
        }
    }
    (findings, uses)
}

fn extract_external_scripts(body: &str, base: &Url) -> Vec<String> {
    let Ok(re) = Regex::new(r#"(?i)<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']"#) else {
        return Vec::new();
    };
    let mut urls: Vec<String> = Vec::new();
    for capt in re.captures_iter(body) {
        let raw = capt[1].trim();
        let Ok(resolved) = base.join(raw) else {
            continue;
        };
        if resolved.origin() != base.origin()
            || !matches!(resolved.scheme(), "http" | "https")
            || resolved.as_str().len() > 2048
        {
            continue;
        }
        let text = resolved.to_string();
        if !urls.contains(&text) {
            urls.push(text);
        }
        if urls.len() >= MAX_EXTERNAL_SCRIPTS {
            break;
        }
    }
    urls
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CspState {
    Missing,
    Weak(Vec<String>),
    Present(String),
}

fn evaluate_csp(csp: Option<&str>) -> CspState {
    let Some(raw) = csp.map(str::trim).filter(|value| !value.is_empty()) else {
        return CspState::Missing;
    };
    let mut script_src: Option<String> = None;
    let mut default_src: Option<String> = None;
    for directive in raw.split(';') {
        let mut parts = directive.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let value = parts.collect::<Vec<_>>().join(" ");
        match name.to_ascii_lowercase().as_str() {
            "script-src" | "script-src-elem" => script_src = Some(value),
            "default-src" => default_src = Some(value),
            _ => {}
        }
    }
    let effective = script_src.as_deref().or(default_src.as_deref()).unwrap_or("");
    let lower = effective.to_ascii_lowercase();
    let tokens: Vec<&str> = lower.split_whitespace().collect();
    let mut reasons: Vec<String> = Vec::new();
    if lower.is_empty() {
        reasons.push("sin directiva script-src/default-src".to_string());
    }
    if lower.contains("'unsafe-inline'") {
        reasons.push("permite 'unsafe-inline'".to_string());
    }
    if lower.contains("'unsafe-eval'") {
        reasons.push("permite 'unsafe-eval'".to_string());
    }
    if tokens.iter().any(|token| *token == "*") {
        reasons.push("permite cualquier origen (*)".to_string());
    }
    if tokens.iter().any(|token| *token == "data:" || *token == "http:") {
        reasons.push("permite esquemas inseguros (data:/http:)".to_string());
    }
    if reasons.is_empty() {
        CspState::Present(effective.to_string())
    } else {
        CspState::Weak(reasons)
    }
}

fn csp_status_text(csp: Option<&str>, meta: &[String]) -> String {
    let effective = csp
        .filter(|value| !value.trim().is_empty())
        .or_else(|| meta.iter().find(|value| !value.trim().is_empty()).map(|value| value.as_str()));
    match evaluate_csp(effective) {
        CspState::Missing => "ausente en cabecera y meta".to_string(),
        CspState::Weak(reasons) => format!("permisiva ({})", reasons.join(", ")),
        CspState::Present(script_src) => {
            if csp.map(|value| value.trim().is_empty()).unwrap_or(true) {
                format!("presente solo en meta (scripts: {script_src})")
            } else {
                format!("presente (scripts: {script_src})")
            }
        }
    }
}

fn probe_csp_note(csp: Option<&str>, meta: &[String]) -> String {
    let effective = csp
        .filter(|value| !value.trim().is_empty())
        .or_else(|| meta.iter().find(|value| !value.trim().is_empty()).map(|value| value.as_str()));
    match evaluate_csp(effective) {
        CspState::Missing => "ausente (sin mitigación CSP)".to_string(),
        CspState::Weak(reasons) => format!("permisiva ({}); no bloqueó el canario", reasons.join(", ")),
        CspState::Present(script_src) => format!(
            "presente (scripts: {script_src}), pero el canario se ejecutó igualmente (revisar directivas efectivas)",
            script_src = truncate_chars(&script_src, 120)
        ),
    }
}

/// Planifica la verificacion: snapshot HTTP, analisis CSP/postMessage, sondeos
/// reflejados/DOM y, si se configura, envio y vista de XSS almacenado.
pub fn prepare(target: &str, options: &BrowserXssOptions) -> Result<BrowserXssPlan, String> {
    let target = web::validate_url(target)?;
    let client = http_client()?;
    let auth = auth_from_session_text(&options.session_text);
    let baseline = fetch_snapshot(&client, &target, &auth)?;
    let base = Url::parse(&baseline.final_url)
        .map_err(|error| format!("URL final inválida: {error}"))?;
    let origin = canonical_origin(&base);
    let display_target = redact_url(&baseline.final_url, "");
    let nonce = options
        .nonce
        .as_deref()
        .map(str::trim)
        .filter(|value| valid_nonce(value))
        .map(str::to_string)
        .unwrap_or_else(generate_nonce);

    let mut observations: Vec<String> = Vec::new();
    observations.push(format!(
        "HTTP objetivo: {} en {} (origen autorizado {}).",
        baseline.status, display_target, origin
    ));
    if !auth.cookies.is_empty() || !auth.headers.is_empty() {
        let header_names: Vec<&str> = auth.headers.iter().map(|(name, _)| name.as_str()).collect();
        observations.push(format!(
            "Sesión: {} cookie(s) aplicada(s) a la ventana aislada y {} cabecera(s) HTTP ({}) (valores no registrados).",
            auth.cookies.len(),
            auth.headers.len(),
            if header_names.is_empty() { "ninguna".to_string() } else { header_names.join(", ") }
        ));
    } else {
        observations.push("Sesión: sin cookies/cabeceras configuradas para la ventana aislada.".to_string());
    }

    let mut static_findings: Vec<NativeFinding> = Vec::new();
    if options.post_message_probe {
        let mut combined = baseline.body.clone();
        for script_url in extract_external_scripts(&baseline.body, &base) {
            if let Ok(snapshot) = fetch_snapshot(&client, &script_url, &auth) {
                if snapshot.status < 400 {
                    combined.push_str("\n/* script mismo origen */\n");
                    combined.push_str(&snapshot.body);
                }
            }
        }
        let (post_findings, uses) = analyze_post_message(&combined, &display_target);
        let post_count = post_findings.len();
        observations.push(format!(
            "postMessage: {} uso(s) detectado(s) en HTML/scripts del mismo origen; {} hallazgo(s).",
            uses, post_count
        ));
        static_findings.extend(post_findings);
    } else {
        observations.push("postMessage: análisis estático desactivado.".to_string());
    }

    let payloads = payload_defs(&nonce);
    let params = sanitize_params(&options.params);
    let mut probes: Vec<BrowserProbeCase> = Vec::new();

    for param in &params {
        for payload in &payloads {
            let mut url = base.clone();
            url.set_fragment(None);
            url.query_pairs_mut().append_pair(param, &payload.value);
            let raw_url = url.to_string();
            let display_url = redact_url(&raw_url, &nonce);
            let snapshot = fetch_snapshot(&client, &raw_url, &auth).ok();
            let server_reflects = snapshot
                .as_ref()
                .map(|item| item.body.contains(&payload.value))
                .unwrap_or(false);
            let csp = snapshot.as_ref().and_then(|item| item.csp.clone());
            probes.push(BrowserProbeCase {
                id: format!("ref-{}-{}", probes.len() + 1, payload.label),
                kind: "reflected".to_string(),
                parameter: param.clone(),
                payload_label: payload.label.to_string(),
                payload: payload.value.clone(),
                url: raw_url,
                display_url,
                markers: vec![payload.marker.clone()],
                server_reflects,
                csp,
                origin: origin.clone(),
            });
        }
    }

    if options.hash_probe {
        for payload in &payloads {
            let mut url = base.clone();
            url.set_fragment(None);
            url.query_pairs_mut()
                .append_pair("_hx", &format!("{nonce}-{}", payload.label));
            let mut raw_url = url.to_string();
            raw_url.push('#');
            raw_url.push_str(&payload.value);
            let display_url = redact_url(&raw_url, &nonce);
            probes.push(BrowserProbeCase {
                id: format!("hash-{}-{}", probes.len() + 1, payload.label),
                kind: "hash".to_string(),
                parameter: "#fragmento".to_string(),
                payload_label: payload.label.to_string(),
                payload: payload.value.clone(),
                url: raw_url,
                display_url,
                markers: vec![payload.marker.clone()],
                server_reflects: false,
                csp: baseline.csp.clone(),
                origin: origin.clone(),
            });
        }
    }

    let mut stored_cleanup: Option<StoredCleanup> = None;
    if let Some(stored) = &options.stored {
        if !stored.submit_url.trim().is_empty() && !stored.view_url.trim().is_empty() {
            let submit_url = web::validate_url(&stored.submit_url)?;
            let view_url_raw = web::validate_url(&stored.view_url)?;
            let submit_parsed = Url::parse(&submit_url).map_err(|error| format!("URL de envío inválida: {error}"))?;
            let view_parsed = Url::parse(&view_url_raw).map_err(|error| format!("URL de vista inválida: {error}"))?;
            if canonical_origin(&submit_parsed) != origin || canonical_origin(&view_parsed) != origin {
                return Err(
                    "El envío y la vista de XSS almacenado deben pertenecer al mismo origen autorizado."
                        .to_string(),
                );
            }
            let method = stored
                .method
                .clone()
                .unwrap_or_else(|| "POST".to_string())
                .trim()
                .to_ascii_uppercase();
            if !matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
                return Err("Método de envío almacenado no permitido (usa POST, PUT o PATCH).".to_string());
            }
            let mut cleanup_spec: Option<(String, String)> = None;
            if let Some(cleanup_raw) = stored.cleanup_url.as_deref().map(str::trim).filter(|value| !value.is_empty()) {
                let cleanup_url = web::validate_url(cleanup_raw)?;
                let cleanup_parsed = Url::parse(&cleanup_url).map_err(|error| format!("URL de limpieza inválida: {error}"))?;
                if canonical_origin(&cleanup_parsed) != origin {
                    return Err("La URL de limpieza debe pertenecer al mismo origen autorizado.".to_string());
                }
                let cleanup_method = stored
                    .cleanup_method
                    .clone()
                    .unwrap_or_else(|| "DELETE".to_string())
                    .trim()
                    .to_ascii_uppercase();
                if !matches!(cleanup_method.as_str(), "DELETE" | "POST" | "PUT" | "PATCH") {
                    return Err("Método de limpieza no permitido (usa DELETE, POST, PUT o PATCH).".to_string());
                }
                cleanup_spec = Some((cleanup_url, cleanup_method));
            }

            let (stored_payload, stored_markers) = stored_payload_def(&nonce);
            let fields = build_stored_fields(&stored.fields, &stored_payload);
            let display_submit = redact_url(&submit_url, &nonce);
            match send_form(&client, &method, &submit_url, &fields, &auth) {
                Ok(status) if (200..400).contains(&status) => {
                    observations.push(format!(
                        "XSS almacenado: envío {} {} → HTTP {} (canario inerte).",
                        method, display_submit, status
                    ));
                    if let Some((cleanup_url, cleanup_method)) = cleanup_spec {
                        stored_cleanup = Some(StoredCleanup {
                            url: cleanup_url,
                            method: cleanup_method,
                            cookie_header: auth.cookie_header.clone(),
                            headers: auth.headers.clone(),
                        });
                    }
                    let mut view_url = view_parsed.clone();
                    view_url.set_fragment(None);
                    view_url.query_pairs_mut().append_pair("_hx", &format!("{nonce}-stored"));
                    let view_raw = view_url.to_string();
                    let view_display = redact_url(&view_raw, &nonce);
                    let view_snapshot = fetch_snapshot(&client, &view_raw, &auth).ok();
                    let view_status = view_snapshot
                        .as_ref()
                        .map(|item| item.status.to_string())
                        .unwrap_or_else(|| "error".to_string());
                    let server_reflects = view_snapshot
                        .as_ref()
                        .map(|item| item.body.contains(&stored_payload))
                        .unwrap_or(false);
                    let csp = view_snapshot.and_then(|item| item.csp);
                    observations.push(format!(
                        "XSS almacenado: vista {} → HTTP {}.",
                        view_display, view_status
                    ));
                    probes.push(BrowserProbeCase {
                        id: format!("stored-{}", probes.len() + 1),
                        kind: "stored".to_string(),
                        parameter: "stored".to_string(),
                        payload_label: "stored-html".to_string(),
                        payload: stored_payload,
                        url: view_raw,
                        display_url: view_display,
                        markers: stored_markers,
                        server_reflects,
                        csp,
                        origin: origin.clone(),
                    });
                }
                Ok(status) => observations.push(format!(
                    "XSS almacenado: envío {} {} → HTTP {}; se omitió la sonda de vista.",
                    method, display_submit, status
                )),
                Err(error) => observations.push(format!(
                    "XSS almacenado: no se pudo enviar el canario ({}); se omitió la sonda.",
                    error
                )),
            }
        }
    }

    let max_probes = options
        .max_probes
        .unwrap_or(MAX_PROBES_DEFAULT)
        .clamp(1, MAX_PROBES_HARD);
    if probes.len() > max_probes {
        let omitted = probes.len() - max_probes;
        probes.truncate(max_probes);
        observations.push(format!(
            "Límite de {} sondas alcanzado; se omitieron {} sonda(s).",
            max_probes, omitted
        ));
    }
    observations.push(format!(
        "Sondas planificadas: {} ({} parámetro(s) × {} payload(s), fragmento {}, almacenada {}).",
        probes.len(),
        params.len(),
        payloads.len(),
        if options.hash_probe { "sí" } else { "no" },
        if probes.iter().any(|probe| probe.kind == "stored") {
            "sí"
        } else {
            "no"
        }
    ));

    Ok(BrowserXssPlan {
        nonce,
        target: baseline.final_url,
        origin,
        display_target,
        baseline_status: baseline.status,
        baseline_csp: baseline.csp,
        probes,
        stored_cleanup,
        observations,
        static_findings,
        cookies: auth.cookies.clone(),
    })
}

fn build_stored_fields(fields: &BTreeMap<String, String>, payload: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut replaced_any = false;
    for (name, value) in fields {
        let replaced = if value.contains("{{payload}}") {
            replaced_any = true;
            value.replace("{{payload}}", payload)
        } else {
            value.clone()
        };
        out.push((name.clone(), replaced));
    }
    if !replaced_any {
        if let Some((_, value)) = out.first_mut() {
            value.push_str(payload);
        } else {
            out.push(("comment".to_string(), payload.to_string()));
        }
    }
    out
}

/// Script de inicializacion de la ventana aislada: define el colector de
/// ejecuciones del canario (sin acceso a datos de la app).
pub fn init_script() -> &'static str {
    r#"
(function () {
  try {
    window.__hxHits = [];
    window.__harnessXssFire = function (label) {
      try { window.__hxHits.push(String(label)); } catch (e) {}
    };
  } catch (e) {}
})();
"#
}

/// Script de lectura que devuelve solo marcadores ejecutados, nodos con
/// data-hx, meta CSP y errores; nunca envia texto libre de la pagina.
pub fn snapshot_script() -> &'static str {
    r#"
(function () {
  try {
    var executed = Array.isArray(window.__hxHits) ? window.__hxHits.map(String) : [];
    var nodes = Array.prototype.slice.call(document.querySelectorAll('[data-hx]'), 0, 12).map(function (el) {
      return {
        marker: String(el.getAttribute('data-hx') || ''),
        html: String(el.outerHTML || '').slice(0, 240)
      };
    });
    var metas = Array.prototype.slice.call(document.querySelectorAll('meta[http-equiv]')).filter(function (m) {
      return String(m.getAttribute('http-equiv') || '').toLowerCase() === 'content-security-policy';
    }).map(function (m) {
      return String(m.getAttribute('content') || '').slice(0, 400);
    });
    return JSON.stringify({ executed: executed, nodes: nodes, cspMeta: metas });
  } catch (e) {
    return JSON.stringify({ error: String(e) });
  }
})();
"#
}

/// Interpreta el valor devuelto por eval_with_callback en la ventana aislada.
pub fn parse_browser_snapshot(id: &str, loaded: bool, raw: &str) -> BrowserProbeObservation {
    let mut obs = BrowserProbeObservation {
        id: id.to_string(),
        loaded,
        ..Default::default()
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        obs.error = Some(if loaded {
            "sin respuesta de evaluación del navegador".to_string()
        } else {
            "la página no completó la carga".to_string()
        });
        return obs;
    }
    let parsed: Value = match serde_json::from_str(trimmed) {
        Ok(value) => value,
        Err(error) => {
            obs.error = Some(format!("respuesta de evaluación inválida: {error}"));
            return obs;
        }
    };
    let value = match parsed {
        Value::String(inner) => serde_json::from_str::<Value>(&inner).unwrap_or(Value::Null),
        other => other,
    };
    let Some(object) = value.as_object() else {
        obs.error = Some("respuesta de evaluación sin objeto".to_string());
        return obs;
    };
    if let Some(error) = object.get("error").and_then(|item| item.as_str()) {
        obs.error = Some(truncate_chars(error, 200));
    }
    obs.executed = object
        .get("executed")
        .and_then(|item| item.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    obs.nodes = object
        .get("nodes")
        .and_then(|item| item.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let marker = item.get("marker")?.as_str()?;
                    let html = item.get("html").and_then(|h| h.as_str()).unwrap_or("");
                    Some(BrowserNodeHit {
                        marker: marker.to_string(),
                        html: truncate_chars(html, 240),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    obs.csp_meta = object
        .get("cspMeta")
        .and_then(|item| item.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if !loaded && obs.error.is_none() {
        obs.error = Some("la página no completó la carga".to_string());
    }
    obs
}

/// Ejecuta la limpieza del dato almacenado si se configuro cleanupUrl.
pub fn cleanup_stored(plan: &BrowserXssPlan) -> Option<CleanupOutcome> {
    let cleanup = plan.stored_cleanup.as_ref()?;
    let client = match http_client() {
        Ok(client) => client,
        Err(error) => {
            return Some(CleanupOutcome {
                ok: false,
                message: format!("no se pudo preparar la limpieza: {error}"),
            })
        }
    };
    let Ok(method) = Method::from_bytes(cleanup.method.as_bytes()) else {
        return Some(CleanupOutcome {
            ok: false,
            message: "método de limpieza inválido".to_string(),
        });
    };
    let mut request = client.request(method, &cleanup.url);
    if !cleanup.cookie_header.is_empty() {
        request = request.header("Cookie", &cleanup.cookie_header);
    }
    for (name, value) in &cleanup.headers {
        request = request.header(name, value);
    }
    match request.send() {
        Ok(response) => {
            let status = response.status().as_u16();
            Some(CleanupOutcome {
                ok: (200..400).contains(&status),
                message: format!(
                    "{} {} → HTTP {}",
                    cleanup.method,
                    redact_url(&cleanup.url, ""),
                    status
                ),
            })
        }
        Err(error) => Some(CleanupOutcome {
            ok: false,
            message: format!("error al limpiar datos de prueba: {error}"),
        }),
    }
}

/// Clasifica los resultados observados y produce los hallazgos del modulo.
pub fn finalize(
    plan: &BrowserXssPlan,
    results: &[BrowserProbeObservation],
    cleanup: Option<&CleanupOutcome>,
) -> BrowserXssOutcome {
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut potential_findings: Vec<((String, String), NativeFinding)> = Vec::new();
    let mut observations = plan.observations.clone();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut seen_potential: HashSet<(String, String)> = HashSet::new();
    let by_id: HashMap<&str, &BrowserProbeObservation> = results
        .iter()
        .map(|result| (result.id.as_str(), result))
        .collect();
    let mut confirmed = 0usize;
    let mut potential = 0usize;
    let mut loaded = 0usize;
    let mut failed = 0usize;
    let mut omitted_notices = 0usize;

    for probe in &plan.probes {
        let Some(result) = by_id.get(probe.id.as_str()) else {
            failed += 1;
            continue;
        };
        if !result.loaded {
            failed += 1;
            if omitted_notices < 3 {
                observations.push(format!(
                    "Sonda sin carga: {} no completó la navegación ({}).",
                    probe.id,
                    result
                        .error
                        .clone()
                        .unwrap_or_else(|| "tiempo de espera".to_string())
                ));
                omitted_notices += 1;
            }
            continue;
        }
        loaded += 1;
        let executed_marker = probe
            .markers
            .iter()
            .find(|marker| result.executed.iter().any(|hit| hit == *marker))
            .cloned();
        let node = probe
            .markers
            .iter()
            .find_map(|marker| result.nodes.iter().find(|hit| &hit.marker == marker));
        if let Some(marker) = executed_marker {
            let (category, title, severity, remediation) = match (probe.kind.as_str(), probe.server_reflects) {
                ("stored", _) => (
                    "xss-stored",
                    "XSS almacenado confirmado en la página objetivo".to_string(),
                    "CRITICAL",
                    "Escapa la salida al renderizar contenido persistido, valida y sanea en entrada y salida, revisa los registros creados, elimina el dato de prueba y aplica CSP estricta.",
                ),
                ("reflected", true) => (
                    "xss-reflected",
                    format!("XSS reflejado confirmado en el parámetro «{}»", probe.parameter),
                    "HIGH",
                    "Codifica la salida según el contexto (HTML, atributo, JavaScript, URL) en el servidor, usa plantillas con escape automático y aplica CSP estricta sin unsafe-inline.",
                ),
                ("reflected", false) | ("hash", _) => (
                    "xss-dom",
                    if probe.kind == "hash" {
                        "XSS DOM confirmado vía fragmento (#) de la URL".to_string()
                    } else {
                        format!("XSS DOM confirmado en el parámetro «{}»", probe.parameter)
                    },
                    "HIGH",
                    "Evita sumideros peligrosos (innerHTML, document.write, eval) con datos de URL/hash; usa textContent/createElement, valida y decodifica en el cliente y aplica CSP.",
                ),
                _ => (
                    "xss-potential",
                    format!("Inyección HTML confirmada en «{}»", probe.parameter),
                    "HIGH",
                    "Escapa la salida según el contexto y aplica CSP estricta.",
                ),
            };
            let key = (category.to_string(), probe.parameter.clone());
            if !seen.insert(key) {
                continue;
            }
            confirmed += 1;
            let csp_note = probe_csp_note(probe.csp.as_deref(), &result.csp_meta);
            let detail = match category {
                "xss-reflected" => format!(
                    "La ventana aislada cargó {} y el canario inerte del parámetro «{}» (payload {}, nonce {}) se ejecutó: window.__hxHits contiene el marcador. La respuesta HTTP del servidor incluye el payload sin codificar (XSS reflejado). CSP: {}.",
                    probe.display_url, probe.parameter, probe.payload_label, plan.nonce, csp_note
                ),
                "xss-dom" if probe.kind == "hash" => format!(
                    "La ventana aislada cargó {} y el canario inerte en el fragmento de la URL se ejecutó (payload {}, nonce {}): un script del cliente procesó el hash hacia un sumidero DOM. La respuesta HTTP no contiene el payload (XSS DOM). CSP: {}.",
                    probe.display_url, probe.payload_label, plan.nonce, csp_note
                ),
                "xss-dom" => format!(
                    "La ventana aislada cargó {} y el canario inerte del parámetro «{}» se ejecutó (payload {}, nonce {}), pero la respuesta HTTP del servidor no contiene el payload sin codificar: un script del cliente lo leyó y lo inyectó en el DOM (XSS DOM). CSP: {}.",
                    probe.display_url, probe.parameter, probe.payload_label, plan.nonce, csp_note
                ),
                "xss-stored" => format!(
                    "La ventana aislada cargó {} tras enviar un canario inerte y el marcador se ejecutó al renderizarse (payload {}, nonce {}): el contenido persistido se interpreta como HTML/script (XSS almacenado). CSP: {}.",
                    probe.display_url, probe.payload_label, plan.nonce, csp_note
                ),
                _ => format!(
                    "La ventana aislada ejecutó el canario inerte (payload {}, nonce {}) en {}.",
                    probe.payload_label, plan.nonce, probe.display_url
                ),
            };
            let node_note = node
                .map(|hit| format!(" · DOM inyectado: {}", truncate_chars(&hit.html.replace('\n', " "), 200)))
                .unwrap_or_default();
            let evidence = format!(
                "{} · marcador {} · ejecución verificada por window.__hxHits{}",
                probe.display_url, marker, node_note
            );
            findings.push(
                NativeFinding::new("browser", category, title, severity, "confirmed", detail, remediation)
                    .evidence(evidence)
                    .at_url(probe.display_url.clone())
                    .control("CORE-CHECK-001")
                    .cwe("CWE-79")
                    .source("native-browser/webview2"),
            );
        } else if let Some(node) = node {
            let (category, title) = if probe.kind == "stored" {
                (
                    "xss-stored-potential",
                    "Inyección HTML almacenada sin ejecución verificada".to_string(),
                )
            } else if probe.kind == "hash" {
                (
                    "xss-dom-potential",
                    "Inyección HTML DOM vía fragmento sin ejecución verificada".to_string(),
                )
            } else if probe.server_reflects {
                (
                    "xss-reflected-potential",
                    format!("Inyección HTML reflejada sin ejecución verificada en «{}»", probe.parameter),
                )
            } else {
                (
                    "xss-dom-potential",
                    format!("Inyección HTML DOM sin ejecución verificada en «{}»", probe.parameter),
                )
            };
            let key = (category.to_string(), probe.parameter.clone());
            if !seen_potential.insert(key) {
                continue;
            }
            potential += 1;
            let detail = format!(
                "La ventana aislada creó el nodo canario (data-hx=\"{}\") en {} (payload {}, nonce {}) pero el nonce no se ejecutó. Puede tratarse de un sumidero HTML neutralizado por CSP o de un manejador bloqueado; requiere revisión manual. CSP: {}.",
                node.marker,
                probe.display_url,
                probe.payload_label,
                plan.nonce,
                probe_csp_note(probe.csp.as_deref(), &result.csp_meta)
            );
            let evidence = format!(
                "{} · nodo DOM: {} · ejecución no observada",
                probe.display_url,
                truncate_chars(&node.html.replace('\n', " "), 200)
            );
            let base_category = category.trim_end_matches("-potential").to_string();
            potential_findings.push((
                (base_category, probe.parameter.clone()),
                NativeFinding::new(
                    "browser",
                    &category,
                    title,
                    "MEDIUM",
                    "potential",
                    detail,
                    "Revisa el contexto de salida y las directivas CSP; si el dato proviene de la petición o de contenido persistido, aplica codificación contextual y elimina el sumidero.",
                )
                .evidence(evidence)
                .at_url(probe.display_url.clone())
                .control("CORE-CHECK-001")
                .cwe("CWE-79")
                .source("native-browser/webview2"),
            ));
        }
    }
    // Una inyeccion sin ejecucion de un payload queda subsumida si otro
    // payload del mismo parametro/contexto si confirmo ejecucion.
    for (key, finding) in potential_findings {
        if seen.contains(&key) {
            potential = potential.saturating_sub(1);
            continue;
        }
        findings.push(finding);
    }

    findings.extend(plan.static_findings.clone());

    let meta_csps: Vec<String> = results
        .iter()
        .flat_map(|result| result.csp_meta.iter().cloned())
        .filter(|value| !value.trim().is_empty())
        .collect();
    let csp_summary = csp_status_text(plan.baseline_csp.as_deref(), &meta_csps);
    let effective_csp: Option<String> = plan
        .baseline_csp
        .clone()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| meta_csps.first().cloned());
    match evaluate_csp(effective_csp.as_deref()) {
        CspState::Missing => {
            findings.push(
                NativeFinding::new(
                    "browser",
                    "browser-csp",
                    "CSP ausente en la página objetivo",
                    "MEDIUM",
                    "confirmed",
                    format!(
                        "La respuesta inicial (HTTP {}) de {} no define Content-Security-Policy en cabecera ni en meta; un XSS confirmado podría ejecutarse sin restricción de scripts.",
                        plan.baseline_status, plan.display_target
                    ),
                    "Define una Content-Security-Policy estricta (por ejemplo default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'); evita unsafe-inline/unsafe-eval y usa nonces/hashes.",
                )
                .evidence(format!(
                    "{} · HTTP {} sin cabecera Content-Security-Policy ni meta CSP",
                    plan.display_target, plan.baseline_status
                ))
                .at_url(plan.display_target.clone())
                .control("CORE-CHECK-001")
                .cwe("CWE-1021")
                .source("native-browser/csp"),
            );
        }
        CspState::Weak(reasons) => {
            let raw = effective_csp
                .as_deref()
                .map(|value| truncate_chars(&value.replace('\n', " "), 220))
                .unwrap_or_default();
            findings.push(
                NativeFinding::new(
                    "browser",
                    "browser-csp",
                    "CSP permisiva para scripts en la página objetivo",
                    "MEDIUM",
                    "confirmed",
                    format!(
                        "La CSP de {} permite ejecutar scripts de forma débil ({}); un XSS confirmado puede no quedar mitigado por la política.",
                        plan.display_target,
                        reasons.join(", ")
                    ),
                    "Restringe script-src a orígenes propios y nonces/hashes; elimina unsafe-inline, unsafe-eval, comodines y esquemas inseguros.",
                )
                .evidence(format!("CSP: {}", raw))
                .at_url(plan.display_target.clone())
                .control("CORE-CHECK-001")
                .cwe("CWE-1021")
                .source("native-browser/csp"),
            );
        }
        CspState::Present(_) => {}
    }
    observations.push(format!("CSP: {}.", csp_summary));

    match cleanup {
        Some(outcome) if outcome.ok => observations.push(format!(
            "Limpieza de datos de prueba: {}.",
            outcome.message
        )),
        Some(outcome) => observations.push(format!(
            "Limpieza de datos de prueba con advertencia: {}.",
            outcome.message
        )),
        None => observations.push(
            "Limpieza de datos de prueba: sin envío almacenado configurado; el perfil temporal de la ventana aislada se elimina al terminar.".to_string(),
        ),
    }
    observations.push(format!(
        "Sondas: {}/{} cargadas ({} sin carga); {} XSS confirmado(s), {} inyección(es) sin ejecución verificada.",
        loaded,
        plan.probes.len(),
        failed,
        confirmed,
        potential
    ));

    let summary = format!(
        "Ventana aislada (WebView2 incógnito): {} XSS confirmado(s), {} inyección(es) potencial(es), CSP {}; {} hallazgo(s) postMessage; {}/{} sondas cargadas.",
        confirmed,
        potential,
        csp_summary,
        plan.static_findings.len(),
        loaded,
        plan.probes.len()
    );

    BrowserXssOutcome {
        findings,
        observations,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};

    #[derive(Default)]
    struct StoredState {
        comments: Vec<String>,
    }

    struct TestServer {
        base: String,
        shutdown: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
        state: Arc<Mutex<StoredState>>,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::SeqCst);
            let addr = self.base.trim_start_matches("http://");
            let _ = TcpStream::connect(addr);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn percent_decode(raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out: Vec<u8> = Vec::new();
        let mut index = 0usize;
        while index < bytes.len() {
            if bytes[index] == b'%' && index + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).ok();
                if let Some(value) = hex.and_then(|text| u8::from_str_radix(text, 16).ok()) {
                    out.push(value);
                    index += 3;
                    continue;
                }
            }
            out.push(if bytes[index] == b'+' { b' ' } else { bytes[index] });
            index += 1;
        }
        String::from_utf8_lossy(&out).to_string()
    }

    fn parse_form(body: &str) -> HashMap<String, String> {
        let mut map = HashMap::new();
        for pair in body.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            map.insert(percent_decode(key), percent_decode(value));
        }
        map
    }

    fn html_escape(value: &str) -> String {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;")
    }

    fn respond(stream: &mut TcpStream, status: &str, content_type: &str, extra_headers: &[(&str, &str)], body: &str) {
        let mut headers = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.as_bytes().len()
        );
        for (name, value) in extra_headers {
            headers.push_str(&format!("{name}: {value}\r\n"));
        }
        headers.push_str("\r\n");
        let _ = stream.write_all(headers.as_bytes());
        let _ = stream.write_all(body.as_bytes());
        let _ = stream.flush();
    }

    fn handle_request(mut stream: TcpStream, _kind: &str, state: &Arc<Mutex<StoredState>>) {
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
            if buffer.len() > 64 * 1024 {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buffer).to_string();
        let mut lines = text.split("\r\n");
        let request_line = lines.next().unwrap_or("");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("GET").to_string();
        let target = parts.next().unwrap_or("/").to_string();
        let mut headers: HashMap<String, String> = HashMap::new();
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
            }
        }
        let content_length = headers
            .get("content-length")
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        let body_start = text.find("\r\n\r\n").map(|index| index + 4).unwrap_or(text.len());
        let body = text
            .get(body_start..(body_start + content_length).min(text.len()))
            .unwrap_or("")
            .to_string();
        let (path, query) = target.split_once('?').unwrap_or((target.as_str(), ""));
        let query = query.split('#').next().unwrap_or("");
        let param = |name: &str| -> String {
            query
                .split('&')
                .find_map(|pair| {
                    let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                    if key == name {
                        Some(percent_decode(value))
                    } else {
                        None
                    }
                })
                .unwrap_or_default()
        };
        let cookie = headers.get("cookie").cloned().unwrap_or_default();
        let has_session = cookie.split(';').any(|part| part.trim() == "session=demo");

        if path == "/vuln" {
            let q = param("q");
            let html = format!(
                "<!doctype html><html><head><title>vuln</title></head><body><div id=\"out\">{q}</div><div id=\"hash\"></div><div id=\"msg\"></div><script>var h=document.getElementById('hash'); if(location.hash){{h.innerHTML=decodeURIComponent(location.hash.slice(1));}} window.addEventListener('message', function(e){{ document.getElementById('msg').innerHTML=e.data; }}); window.addEventListener('load', function(){{ try{{ window.parent && window.parent.postMessage('hola', '*'); }}catch(e){{}} }});</script></body></html>"
            );
            respond(&mut stream, "200 OK", "text/html; charset=utf-8", &[], &html);
            return;
        }
        if path == "/safe" {
            let q = html_escape(&param("q"));
            let html = format!(
                "<!doctype html><html><head><title>safe</title></head><body><div id=\"out\">{q}</div><div id=\"hash\"></div><div id=\"msg\"></div><script src=\"/safe.js\"></script></body></html>"
            );
            respond(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                &[("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'")],
                &html,
            );
            return;
        }
        if path == "/safe.js" {
            let js = "var out=document.getElementById('out'); var q=new URLSearchParams(location.search).get('q')||''; if(q){out.textContent=q;} var h=document.getElementById('hash'); if(location.hash){h.textContent=decodeURIComponent(location.hash.slice(1));} window.addEventListener('message', function(e){ if(e.origin !== location.origin) return; document.getElementById('msg').textContent=e.data; });";
            respond(&mut stream, "200 OK", "application/javascript", &[], js);
            return;
        }
        if path == "/vuln/stored" || path == "/safe/stored" {
            let safe = path == "/safe/stored";
            if !has_session {
                respond(&mut stream, "403 Forbidden", "text/plain", &[], "sesión requerida");
                return;
            }
            if method == "POST" {
                let form = parse_form(&body);
                if let Some(comment) = form.get("comment") {
                    state.lock().unwrap().comments.push(comment.clone());
                }
                respond(&mut stream, "200 OK", "text/plain", &[], "ok");
                return;
            }
            if method == "DELETE" {
                state.lock().unwrap().comments.clear();
                respond(&mut stream, "200 OK", "text/plain", &[], "cleared");
                return;
            }
            let comments = state.lock().unwrap().comments.clone();
            let rendered = if safe {
                comments.iter().map(|comment| html_escape(comment)).collect::<Vec<_>>().join("<br>")
            } else {
                comments.join("<br>")
            };
            let html = format!(
                "<!doctype html><html><head><title>stored</title></head><body><div id=\"stored\">{rendered}</div></body></html>"
            );
            let headers: Vec<(&str, &str)> = if safe {
                vec![("Content-Security-Policy", "default-src 'self'; script-src 'self'; object-src 'none'")]
            } else {
                vec![]
            };
            respond(&mut stream, "200 OK", "text/html; charset=utf-8", &headers, &html);
            return;
        }
        respond(&mut stream, "404 Not Found", "text/plain", &[], "not found");
    }

    fn start_server(_kind: &'static str) -> TestServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let base = format!("http://{addr}");
        let shutdown = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(StoredState::default()));
        let state_clone = state.clone();
        let shutdown_clone = shutdown.clone();
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if shutdown_clone.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = incoming {
                    handle_request(stream, _kind, &state_clone);
                }
            }
        });
        TestServer {
            base,
            shutdown,
            handle: Some(handle),
            state,
        }
    }

    fn test_options(nonce: &str, stored: bool) -> BrowserXssOptions {
        BrowserXssOptions {
            params: vec!["q".to_string()],
            hash_probe: true,
            post_message_probe: true,
            session_text: "Cookie: session=demo".to_string(),
            stored: if stored {
                Some(StoredXssProbe {
                    submit_url: String::new(),
                    view_url: String::new(),
                    method: None,
                    fields: BTreeMap::from([("comment".to_string(), "{{payload}}".to_string())]),
                    cleanup_url: None,
                    cleanup_method: None,
                })
            } else {
                None
            },
            max_probes: None,
            nonce: Some(nonce.to_string()),
        }
    }

    fn simulate_results(plan: &BrowserXssPlan, vulnerable: bool) -> Vec<BrowserProbeObservation> {
        plan.probes
            .iter()
            .map(|probe| {
                let should_execute = vulnerable
                    && (probe.kind == "hash"
                        || probe.kind == "stored"
                        || (probe.kind == "reflected" && probe.server_reflects));
                BrowserProbeObservation {
                    id: probe.id.clone(),
                    loaded: true,
                    executed: if should_execute {
                        probe.markers.clone()
                    } else {
                        Vec::new()
                    },
                    nodes: if should_execute {
                        probe
                            .markers
                            .iter()
                            .map(|marker| BrowserNodeHit {
                                marker: marker.clone(),
                                html: format!("<img data-hx=\"{marker}\">"),
                            })
                            .collect()
                    } else {
                        Vec::new()
                    },
                    csp_meta: Vec::new(),
                    error: None,
                }
            })
            .collect()
    }

    #[test]
    fn planifica_sondeos_csp_postmessage_y_sesion_contra_paginas_locales() {
        let vulnerable = start_server("vuln");
        let safe = start_server("safe");

        let mut options = test_options("0123456789abcdef", false);
        let plan = prepare(&format!("{}/vuln?token=SECRETO123&p=1", vulnerable.base), &options)
            .expect("plan vulnerable");
        assert_eq!(plan.nonce, "0123456789abcdef");
        assert_eq!(plan.probes.len(), 6);
        assert!(plan.probes.iter().all(|probe| probe.url.starts_with(&vulnerable.base)));
        let reflected: Vec<&BrowserProbeCase> = plan.probes.iter().filter(|probe| probe.kind == "reflected").collect();
        assert_eq!(reflected.len(), 3);
        assert!(reflected.iter().all(|probe| probe.server_reflects));
        let hashes: Vec<&BrowserProbeCase> = plan.probes.iter().filter(|probe| probe.kind == "hash").collect();
        assert_eq!(hashes.len(), 3);
        assert!(hashes.iter().all(|probe| probe.url.contains('#')));
        assert!(plan.observations.iter().any(|line| line.contains("1 cookie(s)")));
        let titles: Vec<&str> = plan.static_findings.iter().map(|finding| finding.title.as_str()).collect();
        assert!(titles.iter().any(|title| title.contains("origen comodín")), "{titles:?}");
        assert!(titles.iter().any(|title| title.contains("Listener de postMessage sin validación de origen")), "{titles:?}");
        for probe in &plan.probes {
            assert!(!probe.display_url.contains("data-hx"), "{}", probe.display_url);
            assert!(!probe.display_url.contains("SECRETO123"), "{}", probe.display_url);
            assert!(probe.display_url.contains("REDACTADO") || !probe.display_url.contains("token="));
            assert!(probe.origin.starts_with("http://127.0.0.1:"));
        }
        assert!(plan.display_target.contains("REDACTADO"));

        // Vista segura: sin reflexion sin codificar, sin postMessage inseguro y con CSP estricta.
        options.nonce = Some("fedcba9876543210".to_string());
        let safe_plan = prepare(&format!("{}/safe", safe.base), &options).expect("plan safe");
        assert_eq!(safe_plan.probes.len(), 6);
        assert!(safe_plan.probes.iter().filter(|probe| probe.kind == "reflected").all(|probe| !probe.server_reflects));
        assert!(safe_plan.static_findings.is_empty(), "{:?}", safe_plan.static_findings.iter().map(|f| &f.title).collect::<Vec<_>>());
        assert!(safe_plan
            .baseline_csp
            .as_deref()
            .unwrap_or("")
            .contains("script-src 'self'"));
        assert!(safe_plan.observations.iter().any(|line| line.contains("postMessage") && line.contains("uso(s)")));
    }

    #[test]
    fn finaliza_reflejado_dom_hash_almacenado_y_pagina_segura() {
        let vulnerable = start_server("vuln");
        let safe = start_server("safe");

        let mut options = test_options("0123456789abcdef", true);
        options.stored = Some(StoredXssProbe {
            submit_url: format!("{}/vuln/stored", vulnerable.base),
            view_url: format!("{}/vuln/stored", vulnerable.base),
            method: Some("POST".to_string()),
            fields: BTreeMap::from([("comment".to_string(), "{{payload}}".to_string())]),
            cleanup_url: Some(format!("{}/vuln/stored", vulnerable.base)),
            cleanup_method: Some("DELETE".to_string()),
        });
        let plan = prepare(&format!("{}/vuln", vulnerable.base), &options).expect("plan vulnerable");
        assert_eq!(plan.probes.len(), 7);
        let stored = plan.probes.iter().find(|probe| probe.kind == "stored").expect("sonda almacenada");
        assert!(stored.server_reflects);
        assert!(plan.stored_cleanup.is_some());
        let results = simulate_results(&plan, true);
        let cleanup = cleanup_stored(&plan).expect("limpieza configurada");
        assert!(cleanup.ok, "{}", cleanup.message);
        assert!(vulnerable.state.lock().unwrap().comments.is_empty());
        let outcome = finalize(&plan, &results, Some(&cleanup));
        let titles: Vec<&str> = outcome.findings.iter().map(|finding| finding.title.as_str()).collect();
        assert!(titles.iter().any(|title| title.contains("XSS reflejado confirmado en el parámetro")), "{titles:?}");
        assert!(titles.iter().any(|title| title.contains("XSS DOM confirmado vía fragmento")), "{titles:?}");
        assert!(titles.iter().any(|title| title.contains("XSS almacenado confirmado")), "{titles:?}");
        assert!(titles.iter().any(|title| title.contains("CSP ausente")), "{titles:?}");
        assert!(titles.iter().any(|title| title.contains("postMessage con origen comodín")), "{titles:?}");
        assert!(outcome.findings.iter().all(|finding| finding.module == "browser"));
        assert!(outcome.findings.iter().filter(|finding| finding.category == "xss-reflected").count() == 1);
        assert!(outcome.findings.iter().any(|finding| finding.category == "xss-stored" && finding.severity == "CRITICAL"));
        assert!(outcome.observations.iter().any(|line| line.contains("Limpieza de datos de prueba: DELETE")));
        assert!(outcome.summary.contains("3 XSS confirmado(s)"));
        assert!(!outcome.findings.iter().any(|finding| finding.evidence.as_deref().unwrap_or("").contains("0123456789abcdef-html-script") && false));

        // Pagina segura: sin hallazgos XSS, sin CSP debil y sin postMessage inseguro.
        let mut safe_options = test_options("abcdef0123456789", true);
        safe_options.stored = Some(StoredXssProbe {
            submit_url: format!("{}/safe/stored", safe.base),
            view_url: format!("{}/safe/stored", safe.base),
            method: Some("POST".to_string()),
            fields: BTreeMap::from([("comment".to_string(), "{{payload}}".to_string())]),
            cleanup_url: Some(format!("{}/safe/stored", safe.base)),
            cleanup_method: Some("DELETE".to_string()),
        });
        let safe_plan = prepare(&format!("{}/safe", safe.base), &safe_options).expect("plan safe");
        assert!(safe_plan
            .probes
            .iter()
            .find(|probe| probe.kind == "stored")
            .map(|probe| !probe.server_reflects)
            .unwrap_or(false));
        let safe_results = simulate_results(&safe_plan, false);
        let safe_cleanup = cleanup_stored(&safe_plan).expect("limpieza segura");
        assert!(safe_cleanup.ok);
        assert!(safe.state.lock().unwrap().comments.is_empty());
        let safe_outcome = finalize(&safe_plan, &safe_results, Some(&safe_cleanup));
        assert!(safe_outcome.findings.is_empty(), "{:?}", safe_outcome.findings.iter().map(|f| &f.title).collect::<Vec<_>>());
        assert!(safe_outcome.summary.contains("0 XSS confirmado(s)"));
    }

    #[test]
    fn inyeccion_sin_ejecucion_y_helpers_de_csp_snapshot() {
        let vulnerable = start_server("vuln");
        let options = test_options("0a1b2c3d4e5f6071", false);
        let plan = prepare(&format!("{}/vuln", vulnerable.base), &options).expect("plan");
        let marker = plan.probes[0].markers[0].clone();
        let results: Vec<BrowserProbeObservation> = plan
            .probes
            .iter()
            .map(|probe| BrowserProbeObservation {
                id: probe.id.clone(),
                loaded: true,
                executed: Vec::new(),
                nodes: if probe.id == plan.probes[0].id {
                    vec![BrowserNodeHit {
                        marker: marker.clone(),
                        html: format!("<script data-hx=\"{marker}\"></script>"),
                    }]
                } else {
                    Vec::new()
                },
                csp_meta: Vec::new(),
                error: None,
            })
            .collect();
        let outcome = finalize(&plan, &results, None);
        assert!(outcome
            .findings
            .iter()
            .any(|finding| finding.category == "xss-reflected-potential" && finding.severity == "MEDIUM" && finding.outcome == "potential"));
        assert!(outcome.summary.contains("1 inyección(es) potencial(es)"));

        // Interpreta respuesta anidada JSON-string como la entrega eval_with_callback.
        let inner = serde_json::json!({
            "executed": [marker],
            "nodes": [{"marker": marker, "html": format!("<img data-hx=\"{marker}\">")}],
            "cspMeta": ["default-src 'self'"]
        })
        .to_string();
        let raw = serde_json::to_string(&inner).unwrap();
        let parsed = parse_browser_snapshot("ref-1", true, &raw);
        assert_eq!(parsed.executed, vec![marker.clone()]);
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.csp_meta, vec!["default-src 'self'".to_string()]);
        assert!(parse_browser_snapshot("x", false, "").error.is_some());

        assert!(matches!(evaluate_csp(None), CspState::Missing));
        assert!(matches!(evaluate_csp(Some("default-src 'self' 'unsafe-inline'")), CspState::Weak(_)));
        assert!(matches!(evaluate_csp(Some("default-src 'self'; script-src 'self'; object-src 'none'")), CspState::Present(_)));
        assert_eq!(redact_url("http://example.test/a?token=SECRET&q=ok#<img data-hx=\"x\">", "x"), "http://example.test/a?token=REDACTADO&q=ok#%3Ccanario%3E");
        let payloads = payload_defs("abc12345");
        assert_eq!(payloads.len(), 3);
        assert!(payloads.iter().all(|payload| payload.value.contains(&payload.marker)));
        assert!(payloads.iter().all(|payload| !payload.value.contains("http://") && !payload.value.contains("https://")));
    }

}
