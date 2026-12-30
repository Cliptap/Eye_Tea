//! Motor HTTP avanzado de la suite nativa (F1): perfiles de sesión aislados,
//! cookies/cabeceras/Bearer, cosecha de token CSRF, presupuesto de solicitudes,
//! registro de evidencia redactada, cancelación cooperativa y envío concurrente
//! acotado para pruebas de carrera.
//!
//! Reglas de seguridad:
//! - nunca sigue redirecciones (las inspecciona el modulo que corresponda);
//! - solo permite URLs del mismo origen que el objetivo autorizado;
//! - cada solicitud consume presupuesto y respeta una pausa minima;
//! - los valores sensibles de query/URL se redactan en el registro.

use crate::util::stable_hash;
use regex::Regex;
use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_TYPE, LOCATION};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use url::Url;

const USER_AGENT: &str = "ComplianceHarness-Native/0.4 (authorized-security-assessment)";
pub const DEFAULT_MAX_REQUESTS: u32 = 200;
pub const DEFAULT_DELAY_MS: u64 = 60;
pub const MAX_BODY_BYTES: usize = 400_000;
const MAX_RACE_CONCURRENCY: usize = 10;

static CANCEL_FLAG: AtomicBool = AtomicBool::new(false);

/// Marca el analisis avanzado en curso para que se detenga tras la solicitud actual.
pub fn request_cancel() {
    CANCEL_FLAG.store(true, Ordering::SeqCst);
}

/// Limpia la marca de cancelacion antes de un nuevo analisis.
pub fn reset_cancel() {
    CANCEL_FLAG.store(false, Ordering::SeqCst);
}

pub fn cancel_requested() -> bool {
    CANCEL_FLAG.load(Ordering::SeqCst)
}

pub fn default_max_requests() -> u32 {
    DEFAULT_MAX_REQUESTS
}

pub fn default_delay_ms() -> u64 {
    DEFAULT_DELAY_MS
}

// ---------------------------------------------------------------------------
// Sesiones
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SessionInput {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SessionProfile {
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub csrf_token: Option<String>,
    #[serde(default)]
    pub csrf_header: Option<String>,
    #[serde(default)]
    pub csrf_field: Option<String>,
}

const SKIPPED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "accept-encoding",
    "transfer-encoding",
    "upgrade",
    "keep-alive",
];

const CSRF_FIELDS: &[&str] = &[
    "authenticity_token",
    "_token",
    "csrf_token",
    "csrfmiddlewaretoken",
    "__requestverificationtoken",
    "_csrf",
];

impl SessionProfile {
    /// Construye un perfil a partir del texto pegado por el usuario: cookie
    /// cruda, bloque de cabeceras (`Cookie:`, `Authorization:`, `X-...`) o JSON.
    pub fn from_input(input: &SessionInput) -> SessionProfile {
        let mut profile = SessionProfile::parse_pasted(&input.raw);
        if !input.label.trim().is_empty() {
            profile.label = input.label.trim().to_string();
        }
        if !input.role.trim().is_empty() {
            profile.role = input.role.trim().to_string();
        }
        profile.normalize();
        profile
    }

    pub fn parse_pasted(raw: &str) -> SessionProfile {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return SessionProfile::default();
        }
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            if let Some(profile) = parse_json_session(trimmed) {
                return profile;
            }
        }
        let mut profile = SessionProfile::default();
        let mut cookie_lines: Vec<String> = Vec::new();
        let header_like = Regex::new(r"^([A-Za-z][A-Za-z0-9-]{1,40})\s*:\s*(.*)$").ok();

        for line in trimmed.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let matched = header_like
                .as_ref()
                .and_then(|regex| regex.captures(line))
                .map(|caps| (caps[1].to_string(), caps[2].trim().to_string()));
            let Some((name, value)) = matched else {
                cookie_lines.push(line.to_string());
                continue;
            };
            if value.is_empty() {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if SKIPPED_HEADERS.contains(&lower.as_str()) {
                continue;
            }
            if lower == "cookie" {
                parse_cookie_header(&value, &mut profile.cookies);
            } else if matches!(lower.as_str(), "x-csrf-token" | "x-csrftoken" | "x-xsrf-token") {
                profile.csrf_token = Some(value);
                profile.csrf_header = Some(canonical_header(&lower));
            } else if lower == "authorization" {
                profile.headers.insert("Authorization".to_string(), value);
            } else {
                profile.headers.insert(canonical_header(&lower), value);
            }
        }
        if !cookie_lines.is_empty() {
            parse_cookie_header(&cookie_lines.join("; "), &mut profile.cookies);
        }
        profile.normalize();
        profile
    }

    /// Mueve una cabecera Cookie de `headers` al mapa de cookies y limpia valores.
    pub fn normalize(&mut self) {
        let cookie_keys: Vec<String> = self
            .headers
            .keys()
            .filter(|key| key.eq_ignore_ascii_case("cookie"))
            .cloned()
            .collect();
        for key in cookie_keys {
            if let Some(value) = self.headers.remove(&key) {
                parse_cookie_header(&value, &mut self.cookies);
            }
        }
        self.cookies.retain(|name, _| {
            !name.trim().is_empty()
                && !matches!(
                    name.trim().to_ascii_lowercase().as_str(),
                    "path" | "domain" | "expires" | "max-age" | "httponly" | "secure" | "samesite" | "priority"
                )
        });
        self.headers.retain(|name, value| {
            !name.trim().is_empty()
                && !value.trim().is_empty()
                && !name.eq_ignore_ascii_case("cookie")
        });
    }

    pub fn has_credentials(&self) -> bool {
        !self.cookies.is_empty() || !self.headers.is_empty() || self.csrf_token.is_some()
    }

    pub fn display_label(&self) -> String {
        if self.label.trim().is_empty() {
            "sesión".to_string()
        } else {
            self.label.trim().to_string()
        }
    }

    pub fn role_or_desconocido(&self) -> String {
        if self.role.trim().is_empty() {
            "no especificado".to_string()
        } else {
            self.role.trim().to_string()
        }
    }

    /// Registra cookies nuevas o actualizadas de una respuesta (p. ej. tras un paso de flujo).
    pub fn absorb_response_cookies(&mut self, headers: &HeaderMap) {
        for value in headers.get_all("set-cookie") {
            let Ok(text) = value.to_str() else { continue };
            let first = text.split(';').next().unwrap_or("").trim();
            let Some((name, cookie_value)) = first.split_once('=') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            let lower = text.to_ascii_lowercase();
            if lower.contains("max-age=0") || cookie_value.trim().is_empty() && lower.contains("expires=thu, 01 jan 1970") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_string(), cookie_value.trim().to_string());
            }
        }
    }

    /// Extrae el token CSRF visible (meta o campo oculto) de una pagina HTML.
    pub fn harvest_csrf(&mut self, html: &str) {
        let mut candidates: Vec<(String, Option<String>, Option<String>)> = Vec::new();

        // 1) <meta name="csrf-token" content="..."> (atributos en cualquier orden).
        for tag in html_tags(html, "meta") {
            let lower = tag.to_ascii_lowercase();
            if lower.contains("csrf-token") || lower.contains("csrf-param") {
                if let Some(content) = extract_attr(&tag, "content") {
                    if !content.trim().is_empty() {
                        candidates.push((content, Some("X-CSRF-Token".to_string()), None));
                    }
                }
            }
        }

        // 2) Campos ocultos de formularios.
        for tag in html_tags(html, "input") {
            let Some(name) = extract_attr(&tag, "name") else {
                continue;
            };
            let lower = name.trim().to_ascii_lowercase();
            if !CSRF_FIELDS.contains(&lower.as_str()) {
                continue;
            }
            let Some(value) = extract_attr(&tag, "value") else {
                continue;
            };
            if value.trim().is_empty() {
                continue;
            }
            let header = match lower.as_str() {
                "csrfmiddlewaretoken" => Some("X-CSRFToken".to_string()),
                "_token" => Some("X-CSRF-TOKEN".to_string()),
                "__requestverificationtoken" => None,
                _ => Some("X-CSRF-Token".to_string()),
            };
            candidates.push((value, header, Some(name.trim().to_string())));
        }

        // 3) Cookies conocidas (Laravel XSRF-TOKEN / Django csrftoken).
        if candidates.is_empty() {
            if let Some(value) = self.cookies.get("XSRF-TOKEN") {
                candidates.push((value.clone(), Some("X-XSRF-TOKEN".to_string()), None));
            } else if let Some(value) = self.cookies.get("csrftoken") {
                candidates.push((value.clone(), Some("X-CSRFToken".to_string()), None));
            }
        }

        if let Some((token, header, field)) = candidates.into_iter().next() {
            self.csrf_token = Some(token);
            if header.is_some() || self.csrf_header.is_none() {
                self.csrf_header = header;
            }
            if field.is_some() || self.csrf_field.is_none() {
                self.csrf_field = field;
            }
        }
    }
}

fn canonical_header(lower: &str) -> String {
    match lower {
        "authorization" => "Authorization".to_string(),
        "x-csrf-token" => "X-CSRF-Token".to_string(),
        "x-csrftoken" => "X-CSRFToken".to_string(),
        "x-xsrf-token" => "X-XSRF-TOKEN".to_string(),
        other => other
            .split('-')
            .map(|part| {
                let mut chars = part.chars();
                match chars.next() {
                    Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join("-"),
    }
}

fn parse_cookie_header(value: &str, cookies: &mut BTreeMap<String, String>) {
    for part in value.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((name, cookie_value)) = part.split_once('=') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        cookies.insert(name.to_string(), cookie_value.trim().to_string());
    }
}

fn parse_json_session(raw: &str) -> Option<SessionProfile> {
    if let Ok(profile) = serde_json::from_str::<SessionProfile>(raw) {
        if !profile.cookies.is_empty() || !profile.headers.is_empty() || profile.csrf_token.is_some() {
            return Some(profile);
        }
    }
    let value: serde_json::Value = serde_json::from_str(raw).ok()?;
    let mut profile = SessionProfile::default();
    match value {
        serde_json::Value::Array(items) => {
            let lines: Vec<String> = items
                .into_iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect();
            return Some(SessionProfile::parse_pasted(&lines.join("\n")));
        }
        serde_json::Value::Object(map) => {
            if let Some(label) = map.get("label").or_else(|| map.get("name")).and_then(|v| v.as_str()) {
                profile.label = label.to_string();
            }
            if let Some(role) = map.get("role").and_then(|v| v.as_str()) {
                profile.role = role.to_string();
            }
            for key in ["cookies", "cookiesMap"] {
                match map.get(key) {
                    Some(serde_json::Value::Object(cookies)) => {
                        for (name, value) in cookies {
                            if let Some(value) = value.as_str() {
                                profile.cookies.insert(name.clone(), value.to_string());
                            }
                        }
                    }
                    Some(serde_json::Value::String(text)) => parse_cookie_header(text, &mut profile.cookies),
                    _ => {}
                }
            }
            for key in ["cookie", "cookieHeader"] {
                if let Some(text) = map.get(key).and_then(|v| v.as_str()) {
                    parse_cookie_header(text, &mut profile.cookies);
                }
            }
            if let Some(serde_json::Value::Object(headers)) = map.get("headers") {
                for (name, value) in headers {
                    if let Some(value) = value.as_str() {
                        if name.eq_ignore_ascii_case("cookie") {
                            parse_cookie_header(value, &mut profile.cookies);
                        } else {
                            profile.headers.insert(canonical_header(&name.to_ascii_lowercase()), value.to_string());
                        }
                    }
                }
            }
            for key in ["authorization", "bearer", "bearerToken", "token", "accessToken"] {
                if let Some(value) = map.get(key).and_then(|v| v.as_str()) {
                    if !value.trim().is_empty() && key != "token" {
                        let header_value = if value.to_ascii_lowercase().starts_with("bearer ") {
                            value.to_string()
                        } else {
                            format!("Bearer {}", value.trim())
                        };
                        profile.headers.insert("Authorization".to_string(), header_value);
                    } else if key == "token" && !value.trim().is_empty() {
                        let header_value = if value.to_ascii_lowercase().starts_with("bearer ") {
                            value.to_string()
                        } else {
                            format!("Bearer {}", value.trim())
                        };
                        profile.headers.insert("Authorization".to_string(), header_value);
                    }
                }
            }
            if let Some(token) = map
                .get("csrfToken")
                .or_else(|| map.get("csrf_token"))
                .and_then(|v| v.as_str())
            {
                profile.csrf_token = Some(token.to_string());
                if let Some(header) = map
                    .get("csrfHeader")
                    .or_else(|| map.get("csrf_header"))
                    .and_then(|v| v.as_str())
                {
                    profile.csrf_header = Some(header.to_string());
                }
            }
            if profile.cookies.is_empty() && profile.headers.is_empty() && profile.csrf_token.is_none() {
                return None;
            }
            profile.normalize();
            Some(profile)
        }
        _ => None,
    }
}

fn html_tags(html: &str, tag: &str) -> Vec<String> {
    let pattern = format!(r"(?is)<{}\b[^>]*>", regex::escape(tag));
    let Ok(regex) = Regex::new(&pattern) else {
        return Vec::new();
    };
    regex.find_iter(html).map(|item| item.as_str().to_string()).collect()
}

pub(crate) fn extract_attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{}", name.to_ascii_lowercase());
    let bytes = lower.as_bytes();
    let mut index = 0usize;
    while let Some(found) = lower[index..].find(&needle) {
        let start = index + found;
        let end = start + needle.len();
        let before_ok = start == 0
            || !matches!(bytes[start - 1], b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_');
        if before_ok {
            let mut cursor = end;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor] == b'=' {
                cursor += 1;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < tag.len() {
                    let quote = tag.as_bytes()[cursor];
                    if quote == b'"' || quote == b'\'' {
                        let value_start = cursor + 1;
                        let mut value_end = value_start;
                        let raw = tag.as_bytes();
                        while value_end < raw.len() && raw[value_end] != quote {
                            value_end += 1;
                        }
                        return Some(decode_basic_entities(&tag[value_start..value_end.min(tag.len())]));
                    }
                    let value_start = cursor;
                    let mut value_end = value_start;
                    let raw = tag.as_bytes();
                    while value_end < raw.len()
                        && !raw[value_end].is_ascii_whitespace()
                        && raw[value_end] != b'>'
                    {
                        value_end += 1;
                    }
                    return Some(decode_basic_entities(&tag[value_start..value_end.min(tag.len())]));
                }
            }
        }
        index = end;
        if index >= lower.len() {
            break;
        }
    }
    None
}

fn decode_basic_entities(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

// ---------------------------------------------------------------------------
// Solicitudes y respuestas
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum Body {
    None,
    Form(Vec<(String, String)>),
    Json(serde_json::Value),
    Raw { content_type: String, data: String },
}

impl Body {
    pub fn from_value(content_type: &str, value: &serde_json::Value) -> Body {
        let trimmed = content_type.trim().to_ascii_lowercase();
        if trimmed.contains("form") {
            let mut pairs: Vec<(String, String)> = Vec::new();
            if let Some(map) = value.as_object() {
                for (key, item) in map {
                    pairs.push((key.clone(), value_to_form_string(item)));
                }
            }
            Body::Form(pairs)
        } else if value.is_null() {
            Body::None
        } else {
            Body::Json(value.clone())
        }
    }

    fn encode(&self) -> Option<(Vec<u8>, String)> {
        match self {
            Body::None => None,
            Body::Form(pairs) => {
                let mut serializer = url::form_urlencoded::Serializer::new(String::new());
                for (key, value) in pairs {
                    serializer.append_pair(key, value);
                }
                Some((
                    serializer.finish().into_bytes(),
                    "application/x-www-form-urlencoded".to_string(),
                ))
            }
            Body::Json(value) => serde_json::to_vec(value)
                .ok()
                .map(|bytes| (bytes, "application/json".to_string())),
            Body::Raw { content_type, data } => {
                Some((data.as_bytes().to_vec(), content_type.clone()))
            }
        }
    }
}

pub fn value_to_form_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

#[derive(Debug, Clone)]
pub struct OwnedRequest {
    pub method: String,
    pub path_or_url: String,
    pub session: Option<SessionProfile>,
    pub body: Body,
    pub headers: Vec<(String, String)>,
    pub include_csrf: bool,
}

impl OwnedRequest {
    pub fn new(method: &str, path_or_url: &str) -> Self {
        Self {
            method: method.trim().to_ascii_uppercase(),
            path_or_url: path_or_url.trim().to_string(),
            session: None,
            body: Body::None,
            headers: Vec::new(),
            include_csrf: true,
        }
    }

    pub fn with_session(mut self, session: Option<&SessionProfile>) -> Self {
        self.session = session.cloned();
        self
    }

    pub fn with_body(mut self, body: Body) -> Self {
        self.body = body;
        self
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    pub fn with_csrf(mut self, include: bool) -> Self {
        self.include_csrf = include;
        self
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: String,
    pub final_url: String,
    pub location: Option<String>,
    pub elapsed_ms: u64,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(name)
            .iter()
            .next()
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    }

    pub fn header_all(&self, name: &str) -> Vec<String> {
        self.headers
            .get_all(name)
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_string))
            .collect()
    }

    pub fn header_joined(&self, name: &str) -> Option<String> {
        let values = self.header_all(name);
        if values.is_empty() {
            None
        } else {
            Some(values.join(", "))
        }
    }

    pub fn success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn is_redirect(&self) -> bool {
        (300..400).contains(&self.status)
    }

    pub fn status_class(&self) -> &'static str {
        match self.status {
            200..=299 => "ok",
            300..=399 => "redirect",
            401 | 403 => "denied",
            404 => "not_found",
            429 => "rate_limited",
            500..=599 => "error",
            _ => "other",
        }
    }

    /// Huella comparable sin exponer el cuerpo: estado, bytes y hash corto.
    pub fn fingerprint(&self) -> String {
        let hash = stable_hash(self.body.trim()) as u32;
        format!("{}|{}|{:08x}", self.status, self.body.len(), hash)
    }

    pub fn body_hash(&self) -> String {
        format!("{:016x}", stable_hash(self.body.trim()))
    }
}

#[derive(Debug, Clone)]
pub enum SendError {
    Cancelled,
    Budget,
    Scope(String),
    Invalid(String),
    Network(String),
}

impl SendError {
    pub fn is_stop(&self) -> bool {
        matches!(self, SendError::Cancelled | SendError::Budget)
    }
}

impl std::fmt::Display for SendError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Cancelled => write!(formatter, "Análisis cancelado por el usuario."),
            SendError::Budget => write!(formatter, "Presupuesto de solicitudes agotado."),
            SendError::Scope(message) | SendError::Invalid(message) | SendError::Network(message) => {
                write!(formatter, "{message}")
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestLogEntry {
    pub seq: u32,
    pub at: i64,
    pub check: String,
    pub session: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub bytes: usize,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// Motor
// ---------------------------------------------------------------------------

pub struct NativeEngine {
    client: Client,
    base: Url,
    max_requests: u32,
    used: u32,
    delay: Duration,
    last_request: Option<Instant>,
    log: Vec<RequestLogEntry>,
    seq: u32,
}

impl NativeEngine {
    pub fn new(base_url: &str, max_requests: u32, delay_ms: u64) -> Result<Self, String> {
        let parsed = Url::parse(base_url.trim()).map_err(|_| "La URL objetivo no es válida.".to_string())?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err("La URL objetivo debe comenzar con http:// o https://.".to_string());
        }
        let mut base = parsed;
        base.set_path("/");
        base.set_query(None);
        base.set_fragment(None);
        let client = Client::builder()
            .timeout(Duration::from_secs(12))
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(USER_AGENT)
            .build()
            .map_err(|error| format!("No se pudo inicializar el cliente HTTP: {error}"))?;
        Ok(Self {
            client,
            base,
            max_requests: max_requests.clamp(1, 1000),
            used: 0,
            delay: Duration::from_millis(delay_ms.min(5_000)),
            last_request: None,
            log: Vec::new(),
            seq: 0,
        })
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn base_url(&self) -> &str {
        self.base.as_str()
    }

    pub fn max_requests(&self) -> u32 {
        self.max_requests
    }

    pub fn used(&self) -> u32 {
        self.used
    }

    pub fn remaining(&self) -> u32 {
        self.max_requests.saturating_sub(self.used)
    }

    pub fn stop_reason(&self) -> Option<String> {
        if cancel_requested() {
            Some("cancelado por el usuario".to_string())
        } else if self.used >= self.max_requests {
            Some(format!("presupuesto de {} solicitudes agotado", self.max_requests))
        } else {
            None
        }
    }

    pub fn log(&self) -> Vec<RequestLogEntry> {
        self.log.clone()
    }

    pub fn take_log(&mut self) -> Vec<RequestLogEntry> {
        std::mem::take(&mut self.log)
    }

    /// Resuelve una ruta relativa contra el origen objetivo y rechaza otro origen.
    pub fn resolve(&self, input: &str) -> Result<Url, SendError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(SendError::Invalid("Ruta vacía.".to_string()));
        }
        let parsed = if trimmed.to_ascii_lowercase().starts_with("http://")
            || trimmed.to_ascii_lowercase().starts_with("https://")
        {
            Url::parse(trimmed).map_err(|_| SendError::Invalid("URL inválida.".to_string()))?
        } else {
            self.base
                .join(trimmed)
                .map_err(|_| SendError::Invalid("Ruta inválida.".to_string()))?
        };
        if parsed.origin() != self.base.origin() {
            return Err(SendError::Scope(format!(
                "Fuera de alcance (otro origen): {}",
                redact_url(parsed.as_str())
            )));
        }
        Ok(parsed)
    }

    pub fn send(&mut self, check: &str, request: OwnedRequest) -> Result<HttpResponse, SendError> {
        if cancel_requested() {
            return Err(SendError::Cancelled);
        }
        if self.used >= self.max_requests {
            return Err(SendError::Budget);
        }
        let url = self.resolve(&request.path_or_url)?;
        let method = parse_method(&request.method)?;
        let headers = build_headers(&request, &url);
        let encoded = request.body.encode();
        let session_label = session_label(request.session.as_ref());

        self.wait_delay();
        if cancel_requested() {
            return Err(SendError::Cancelled);
        }
        self.used += 1;
        let started = Instant::now();
        let result = execute_once(
            &self.client,
            &method,
            &url,
            &headers,
            encoded.as_ref().map(|(bytes, _)| bytes.as_slice()),
            encoded.as_ref().map(|(_, content_type)| content_type.as_str()),
        );
        match result {
            Ok(mut response) => {
                response.elapsed_ms = started.elapsed().as_millis() as u64;
                self.push_log(RequestLogEntry {
                    seq: 0,
                    at: crate::now_unix(),
                    check: check.to_string(),
                    session: session_label,
                    method: method.as_str().to_string(),
                    url: redact_url(url.as_str()),
                    status: Some(response.status),
                    bytes: response.body.len(),
                    elapsed_ms: response.elapsed_ms,
                    error: None,
                });
                Ok(response)
            }
            Err(error) => {
                let clean = clean_error(&error);
                self.push_log(RequestLogEntry {
                    seq: 0,
                    at: crate::now_unix(),
                    check: check.to_string(),
                    session: session_label,
                    method: method.as_str().to_string(),
                    url: redact_url(url.as_str()),
                    status: None,
                    bytes: 0,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    error: Some(clean.clone()),
                });
                Err(SendError::Network(clean))
            }
        }
    }

    /// Envía `count` copias concurrentes de la misma solicitud (carreras controladas).
    /// Devuelve como maximo las solicitudes que el presupuesto permitio ejecutar.
    pub fn send_parallel(
        &mut self,
        check: &str,
        request: OwnedRequest,
        count: usize,
    ) -> Vec<Result<HttpResponse, SendError>> {
        let count = count.clamp(1, MAX_RACE_CONCURRENCY);
        if cancel_requested() {
            return vec![Err(SendError::Cancelled); count];
        }
        let remaining = self.max_requests.saturating_sub(self.used);
        let granted = (count as u32).min(remaining) as usize;
        if granted == 0 {
            return vec![Err(SendError::Budget); count];
        }
        let url = match self.resolve(&request.path_or_url) {
            Ok(url) => url,
            Err(error) => return vec![Err(error); count],
        };
        let method = match parse_method(&request.method) {
            Ok(method) => method,
            Err(error) => return vec![Err(error); count],
        };
        let headers = build_headers(&request, &url);
        let encoded = request.body.encode();
        let session_label = session_label(request.session.as_ref());

        if cancel_requested() {
            return vec![Err(SendError::Cancelled); count];
        }
        self.used += granted as u32;
        let client = self.client.clone();
        let results: Vec<Result<HttpResponse, SendError>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(granted);
            for _ in 0..granted {
                let client = client.clone();
                let method = method.clone();
                let url = url.clone();
                let headers = headers.clone();
                let body = encoded.as_ref().map(|(bytes, _)| bytes.clone());
                let content_type = encoded.as_ref().map(|(_, ct)| ct.clone());
                handles.push(scope.spawn(move || {
                    let started = Instant::now();
                    match execute_once(
                        &client,
                        &method,
                        &url,
                        &headers,
                        body.as_deref(),
                        content_type.as_deref(),
                    ) {
                        Ok(mut response) => {
                            response.elapsed_ms = started.elapsed().as_millis() as u64;
                            Ok(response)
                        }
                        Err(error) => Err(SendError::Network(clean_error(&error))),
                    }
                }));
            }
            handles
                .into_iter()
                .map(|handle| {
                    handle.join().unwrap_or_else(|_| {
                        Err(SendError::Network("El hilo de la solicitud concurrente falló.".to_string()))
                    })
                })
                .collect()
        });

        let redacted = redact_url(url.as_str());
        for result in &results {
            match result {
                Ok(response) => self.push_log(RequestLogEntry {
                    seq: 0,
                    at: crate::now_unix(),
                    check: check.to_string(),
                    session: session_label.clone(),
                    method: method.as_str().to_string(),
                    url: redacted.clone(),
                    status: Some(response.status),
                    bytes: response.body.len(),
                    elapsed_ms: response.elapsed_ms,
                    error: None,
                }),
                Err(SendError::Network(error)) => self.push_log(RequestLogEntry {
                    seq: 0,
                    at: crate::now_unix(),
                    check: check.to_string(),
                    session: session_label.clone(),
                    method: method.as_str().to_string(),
                    url: redacted.clone(),
                    status: None,
                    bytes: 0,
                    elapsed_ms: 0,
                    error: Some(error.clone()),
                }),
                Err(_) => {}
            }
        }
        results
    }

    fn push_log(&mut self, mut entry: RequestLogEntry) {
        self.seq += 1;
        entry.seq = self.seq;
        self.log.push(entry);
    }

    fn wait_delay(&mut self) {
        if self.delay.is_zero() {
            self.last_request = Some(Instant::now());
            return;
        }
        if let Some(last) = self.last_request {
            let mut remaining = self.delay.saturating_sub(last.elapsed());
            while !remaining.is_zero() && !cancel_requested() {
                let chunk = remaining.min(Duration::from_millis(25));
                std::thread::sleep(chunk);
                remaining = remaining.saturating_sub(chunk);
            }
        }
        self.last_request = Some(Instant::now());
    }
}

fn parse_method(raw: &str) -> Result<Method, SendError> {
    let upper = raw.trim().to_ascii_uppercase();
    let upper = if upper.is_empty() { "GET".to_string() } else { upper };
    Method::from_bytes(upper.as_bytes()).map_err(|_| SendError::Invalid(format!("Método HTTP inválido: {raw}")))
}

fn session_label(session: Option<&SessionProfile>) -> String {
    match session {
        Some(profile) => profile.display_label(),
        None => "anónimo".to_string(),
    }
}

fn build_headers(request: &OwnedRequest, _url: &Url) -> HeaderMap {
    let mut map = HeaderMap::new();
    if let Some(session) = &request.session {
        for (name, value) in &session.headers {
            insert_header(&mut map, name, value);
        }
        if request.include_csrf {
            if let Some(token) = &session.csrf_token {
                let header = session.csrf_header.as_deref().unwrap_or("X-CSRF-Token");
                insert_header(&mut map, header, token);
            }
        }
        if !session.cookies.is_empty() {
            let cookie = session
                .cookies
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("; ");
            insert_header(&mut map, "Cookie", &cookie);
        } else if let Some(cookie) = session
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("cookie"))
            .map(|(_, value)| value)
        {
            insert_header(&mut map, "Cookie", cookie);
        }
    }
    for (name, value) in &request.headers {
        insert_header(&mut map, name, value);
    }
    map
}

fn insert_header(map: &mut HeaderMap, name: &str, value: &str) {
    let name = name.trim();
    let value = value.trim();
    if name.is_empty() || value.is_empty() {
        return;
    }
    let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) else {
        return;
    };
    let Ok(header_value) = HeaderValue::from_str(value) else {
        return;
    };
    map.insert(header_name, header_value);
}

fn execute_once(
    client: &Client,
    method: &Method,
    url: &Url,
    headers: &HeaderMap,
    body: Option<&[u8]>,
    content_type: Option<&str>,
) -> Result<HttpResponse, String> {
    let mut builder = client.request(method.clone(), url.clone());
    // Para cabeceras repetidas (p. ej. Cookie) se reemplaza el mapa completo.
    builder = builder.headers(headers.clone());
    if let Some(bytes) = body {
        if let Some(content_type) = content_type {
            if !headers.contains_key(CONTENT_TYPE) {
                builder = builder.header(CONTENT_TYPE, content_type);
            }
        }
        builder = builder.body(bytes.to_vec());
    }
    let started = Instant::now();
    let response = builder.send().map_err(|error| format_reqwest_error(&error))?;
    let status = response.status().as_u16();
    let resp_headers = response.headers().clone();
    let location = resp_headers
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let mut buffer = Vec::new();
    let mut limited = response.take((MAX_BODY_BYTES + 1) as u64);
    let _ = limited.read_to_end(&mut buffer);
    if buffer.len() > MAX_BODY_BYTES {
        buffer.truncate(MAX_BODY_BYTES);
    }
    let body = String::from_utf8_lossy(&buffer).to_string();
    Ok(HttpResponse {
        status,
        headers: resp_headers,
        body,
        final_url: url.to_string(),
        location,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn format_reqwest_error(error: &reqwest::Error) -> String {
    let base = error.to_string();
    let mut text = base
        .split(" for url (")
        .next()
        .unwrap_or("error de red")
        .trim()
        .to_string();
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        let detail = cause.to_string();
        let detail = detail.split(" for url (").next().unwrap_or("").trim();
        if !detail.is_empty() && !text.contains(detail) {
            text.push_str(" :: ");
            text.push_str(&crate::util::truncate_chars(detail, 120));
        }
        source = cause.source();
    }
    text
}

fn clean_error(error: &str) -> String {
    let mut text = error.lines().next().unwrap_or("error de red").trim().to_string();
    if let Some(index) = text.find(" for url (") {
        text.truncate(index);
    }
    if text.is_empty() {
        text = "error de red".to_string();
    }
    crate::util::truncate_chars(&text, 200)
}

/// Redacta valores de query potencialmente sensibles y quita el fragmento.
pub fn redact_url(url: &str) -> String {
    let Ok(mut parsed) = Url::parse(url) else {
        return crate::util::truncate_chars(url, 200);
    };
    parsed.set_fragment(None);
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(key, value)| {
            let lower = key.to_ascii_lowercase();
            let sensitive = [
                "token", "password", "passwd", "secret", "otp", "code", "key", "session", "auth",
                "jwt", "sig", "signature", "reset", "invite", "credential", "csrf", "nonce",
            ]
            .iter()
            .any(|marker| lower.contains(marker));
            (key.to_string(), if sensitive { "REDACTADO".to_string() } else { value.to_string() })
        })
        .collect();
    if !pairs.is_empty() {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in &pairs {
            serializer.append_pair(key, value);
        }
        parsed.set_query(Some(&serializer.finish()));
    }
    parsed.to_string()
}

/// Redacta valores sensibles de la query en una ruta relativa (para mensajes).
pub fn redact_path(path: &str) -> String {
    let prefixed = if path.starts_with('/') {
        format!("http://redaction.invalid{path}")
    } else {
        format!("http://redaction.invalid/{path}")
    };
    redact_url(&prefixed)
        .trim_start_matches("http://redaction.invalid")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsea_cookies_cabeceras_y_bearer() {
        let raw = "Cookie: sessionid=abc123; theme=dark\nAuthorization: Bearer eyJhbGciOi.payload.firma\nX-Tenant: acme\nAccept-Encoding: gzip\n";
        let profile = SessionProfile::parse_pasted(raw);
        assert_eq!(profile.cookies.get("sessionid").map(String::as_str), Some("abc123"));
        assert_eq!(profile.cookies.get("theme").map(String::as_str), Some("dark"));
        assert_eq!(profile.headers.get("Authorization").map(String::as_str), Some("Bearer eyJhbGciOi.payload.firma"));
        assert_eq!(profile.headers.get("X-Tenant").map(String::as_str), Some("acme"));
        assert!(!profile.headers.keys().any(|key| key.eq_ignore_ascii_case("accept-encoding")));

        let plain = SessionProfile::parse_pasted("sessionid=xyz; tenant=1");
        assert_eq!(plain.cookies.len(), 2);
        assert_eq!(plain.cookies.get("tenant").map(String::as_str), Some("1"));
    }

    #[test]
    fn importa_json_y_normaliza_cookie_en_headers() {
        let raw = r#"{"label":"A","role":"viewer","cookies":{"sessionid":"abc"},"headers":{"Cookie":"tenant=2","X-Test":"1"},"csrfToken":"tok-123"}"#;
        let input = SessionInput {
            label: "A".to_string(),
            role: String::new(),
            raw: raw.to_string(),
        };
        let profile = SessionProfile::from_input(&input);
        assert_eq!(profile.role, "viewer");
        assert_eq!(profile.cookies.get("sessionid").map(String::as_str), Some("abc"));
        assert_eq!(profile.cookies.get("tenant").map(String::as_str), Some("2"));
        assert!(!profile.headers.keys().any(|key| key.eq_ignore_ascii_case("cookie")));
        assert_eq!(profile.csrf_token.as_deref(), Some("tok-123"));

        let bearer = SessionProfile::parse_pasted(r#"{"bearer":"abc.def","role":"api"}"#);
        assert_eq!(bearer.headers.get("Authorization").map(String::as_str), Some("Bearer abc.def"));
        assert_eq!(bearer.role, "api");
    }

    #[test]
    fn cosecha_csrf_de_meta_y_formularios() {
        let html = r#"<html><head><meta content="meta-token-1" name="csrf-token"></head><body>
            <form method="post"><input type="hidden" name="authenticity_token" value="form-token-2"></form>
        </body></html>"#;
        let mut profile = SessionProfile::default();
        profile.harvest_csrf(html);
        assert_eq!(profile.csrf_token.as_deref(), Some("meta-token-1"));
        assert_eq!(profile.csrf_header.as_deref(), Some("X-CSRF-Token"));

        let mut form_only = SessionProfile::default();
        form_only.harvest_csrf(html.split("</head>").nth(1).unwrap_or(""));
        assert_eq!(form_only.csrf_token.as_deref(), Some("form-token-2"));
        assert_eq!(form_only.csrf_field.as_deref(), Some("authenticity_token"));
    }

    #[test]
    fn redacta_valores_sensibles_en_urls() {
        let redacted = redact_url("https://example.com/reset?token=abc123&page=2&password=xyz#frag");
        assert!(redacted.contains("token=REDACTADO"));
        assert!(redacted.contains("password=REDACTADO"));
        assert!(redacted.contains("page=2"));
        assert!(!redacted.contains("abc123"));
        assert!(!redacted.contains("frag"));
    }

    #[test]
    fn presupuesto_y_resolucion_de_mismo_origen() {
        let mut engine = NativeEngine::new("http://127.0.0.1:9", 2, 0).unwrap();
        assert!(engine.resolve("/api/users").is_ok());
        assert!(engine.resolve("http://other.invalid/x").is_err());
        assert_eq!(engine.remaining(), 2);
        let first = engine.send("test", OwnedRequest::new("GET", "/"));
        assert!(matches!(first, Err(SendError::Network(_))));
        let second = engine.send("test", OwnedRequest::new("GET", "/"));
        assert!(matches!(second, Err(SendError::Network(_))));
        let third = engine.send("test", OwnedRequest::new("GET", "/"));
        assert!(matches!(third, Err(SendError::Budget)));
        assert_eq!(engine.used(), 2);
        assert_eq!(engine.take_log().len(), 2);
    }
}
