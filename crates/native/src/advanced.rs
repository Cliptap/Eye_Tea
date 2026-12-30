//! Modulo F1 de la suite nativa: motor HTTP con sesiones A/B, matriz de
//! autorizacion (BFLA/BOLA), IDOR con IDs numericos/UUID/no numericos, mass
//! assignment con rollback, CSRF activo, open redirect, metodos/CORS, rate
//! limit con ventana configurable, carreras controladas y flujos multi-paso.
//!
//! Solo opera contra el origen autorizado. Todas las pruebas activas requieren
//! que el usuario configure explicitamente los endpoints, sesiones y cuerpos;
//! el modulo no adivina rutas mutantes ni ejecuta fuerza bruta masiva.

use crate::engine::{
    default_delay_ms, default_max_requests, extract_attr, value_to_form_string, Body,
    NativeEngine, OwnedRequest, RequestLogEntry, SessionInput, SessionProfile,
};
use crate::NativeFinding;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use url::Url;

fn default_true() -> bool {
    true
}

fn default_rate_limit_requests() -> u32 {
    15
}

fn default_race_count() -> u32 {
    5
}

fn default_post() -> String {
    "POST".to_string()
}

const CSRF_FIELD_NAMES: &[&str] = &[
    "authenticity_token",
    "_token",
    "csrf_token",
    "csrfmiddlewaretoken",
    "__requestverificationtoken",
    "_csrf",
];

// ---------------------------------------------------------------------------
// Configuracion
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RaceConfig {
    #[serde(default = "default_post")]
    pub method: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub body: serde_json::Value,
    #[serde(default = "default_race_count")]
    pub count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FlowStepConfig {
    #[serde(default = "default_post")]
    pub method: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub body: serde_json::Value,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub include_csrf: bool,
    #[serde(default)]
    pub extract_regex: Option<String>,
    #[serde(default)]
    pub save_as: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FlowConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub steps: Vec<FlowStepConfig>,
    #[serde(default = "default_true")]
    pub replay_last: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MassAssignmentConfig {
    #[serde(default = "default_post")]
    pub method: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub content_type: String,
    #[serde(default)]
    pub base_fields: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub sensitive_fields: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub restore_fields: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    pub verify_path: Option<String>,
    #[serde(default)]
    pub verify_method: Option<String>,
    #[serde(default)]
    pub verify_content_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvancedConfig {
    #[serde(default)]
    pub session_a: Option<SessionInput>,
    #[serde(default)]
    pub session_b: Option<SessionInput>,
    #[serde(default)]
    pub endpoints: Vec<String>,
    #[serde(default = "default_true")]
    pub check_matrix: bool,
    #[serde(default = "default_true")]
    pub check_idor: bool,
    #[serde(default = "default_true")]
    pub check_csrf: bool,
    #[serde(default = "default_true")]
    pub check_redirect: bool,
    #[serde(default = "default_true")]
    pub check_methods: bool,
    #[serde(default = "default_true")]
    pub check_rate_limit: bool,
    #[serde(default)]
    pub csrf_paths: Vec<String>,
    #[serde(default)]
    pub redirect_paths: Vec<String>,
    #[serde(default = "default_max_requests")]
    pub max_requests: u32,
    #[serde(default = "default_delay_ms")]
    pub delay_ms: u64,
    #[serde(default = "default_rate_limit_requests")]
    pub rate_limit_requests: u32,
    #[serde(default)]
    pub rate_limit_path: Option<String>,
    #[serde(default = "default_true")]
    pub xff_bypass: bool,
    #[serde(default)]
    pub mass_assignment: Option<MassAssignmentConfig>,
    #[serde(default)]
    pub races: Vec<RaceConfig>,
    #[serde(default)]
    pub flows: Vec<FlowConfig>,
}

impl Default for AdvancedConfig {
    fn default() -> Self {
        Self {
            session_a: None,
            session_b: None,
            endpoints: Vec::new(),
            check_matrix: true,
            check_idor: true,
            check_csrf: true,
            check_redirect: true,
            check_methods: true,
            check_rate_limit: true,
            csrf_paths: Vec::new(),
            redirect_paths: Vec::new(),
            max_requests: default_max_requests(),
            delay_ms: default_delay_ms(),
            rate_limit_requests: default_rate_limit_requests(),
            rate_limit_path: None,
            xff_bypass: true,
            mass_assignment: None,
            races: Vec::new(),
            flows: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MatrixRow {
    pub method: String,
    pub path: String,
    pub session: String,
    pub role: String,
    pub status: Option<u16>,
    pub status_class: String,
    pub bytes: usize,
    pub fingerprint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

pub struct AdvancedOutcome {
    pub findings: Vec<NativeFinding>,
    pub observations: Vec<String>,
    pub matrix: Vec<MatrixRow>,
    pub request_log: Vec<RequestLogEntry>,
    pub summary: String,
}

// ---------------------------------------------------------------------------
// Orquestacion
// ---------------------------------------------------------------------------

pub fn assess(base_url: &str, config: &AdvancedConfig) -> Result<AdvancedOutcome, String> {
    let mut engine = NativeEngine::new(base_url, config.max_requests, config.delay_ms)?;
    let mut observations: Vec<String> = Vec::new();
    let mut findings: Vec<NativeFinding> = Vec::new();

    let build_session = |input: &SessionInput, fallback_label: &str| -> SessionProfile {
        let label = if input.label.trim().is_empty() {
            fallback_label.to_string()
        } else {
            input.label.trim().to_string()
        };
        let mut profile = SessionProfile::from_input(&SessionInput {
            label,
            role: input.role.clone(),
            raw: input.raw.clone(),
        });
        if profile.label.trim().is_empty() {
            profile.label = fallback_label.to_string();
        }
        profile
    };
    let mut session_a = config.session_a.as_ref().map(|input| build_session(input, "A"));
    let mut session_b = config.session_b.as_ref().map(|input| build_session(input, "B"));

    for (label, session) in [("A", &session_a), ("B", &session_b)] {
        if let Some(session) = session {
            if !session.has_credentials() {
                observations.push(format!(
                    "Sesión {label}: no se reconocieron cookies, cabeceras ni token CSRF en el texto; revisa el formato pegado."
                ));
            }
        }
    }

    // Cosecha de token CSRF por sesion en la pagina base.
    if session_a.is_some() || session_b.is_some() {
        for slot in [&mut session_a, &mut session_b] {
            if let Some(session) = slot.as_mut() {
                if engine.stop_reason().is_some() {
                    break;
                }
                let request = OwnedRequest::new("GET", "/")
                    .with_session(Some(session))
                    .with_csrf(false);
                if let Ok(response) = engine.send("session", request) {
                    if response.success() {
                        session.harvest_csrf(&response.body);
                        if let Some(header) = &session.csrf_header {
                            observations.push(format!(
                                "Sesión {}: token CSRF cosechado (se enviará en {} en peticiones que lo requieran).",
                                session.display_label(),
                                header
                            ));
                        } else if session.csrf_token.is_some() {
                            observations.push(format!(
                                "Sesión {}: token CSRF cosechado (sin cabecera asociada; úsalo en el cuerpo de tus flujos con {{{{csrf}}}}).",
                                session.display_label()
                            ));
                        }
                    }
                } else if engine.stop_reason().is_some() {
                    break;
                }
            }
        }
    }

    let mut ctx = Ctx {
        config,
        session_a,
        session_b,
        matrix: Vec::new(),
        findings: Vec::new(),
        observations: Vec::new(),
    };

    if config.check_matrix {
        check_matrix(&mut engine, &mut ctx);
    }
    if config.check_idor {
        check_idor(&mut engine, &mut ctx);
    }
    if config.mass_assignment.is_some() {
        check_mass_assignment(&mut engine, &mut ctx);
    }
    if config.check_csrf {
        check_csrf(&mut engine, &mut ctx);
    }
    if config.check_redirect {
        check_redirect(&mut engine, &mut ctx);
    }
    if config.check_methods {
        check_methods(&mut engine, &mut ctx);
    }
    if config.check_rate_limit {
        check_rate_limit(&mut engine, &mut ctx);
    }
    check_races(&mut engine, &mut ctx);
    check_flows(&mut engine, &mut ctx);

    let request_log = engine.take_log();
    if let Some(reason) = engine.stop_reason() {
        ctx.observations.push(format!(
            "Análisis avanzado detenido: {}; {} solicitud(es) ejecutadas de {} de presupuesto.",
            reason,
            engine.used(),
            engine.max_requests()
        ));
    }
    findings.extend(ctx.findings);
    observations.extend(ctx.observations);

    let summary = format!(
        "Sesiones A/B y autorización: {} hallazgo(s), {} fila(s) de matriz y {} solicitud(es) de {} de presupuesto.",
        findings.len(),
        ctx.matrix.len(),
        engine.used(),
        engine.max_requests()
    );

    Ok(AdvancedOutcome {
        findings,
        observations,
        matrix: ctx.matrix,
        request_log,
        summary,
    })
}

struct Ctx<'a> {
    config: &'a AdvancedConfig,
    session_a: Option<SessionProfile>,
    session_b: Option<SessionProfile>,
    matrix: Vec<MatrixRow>,
    findings: Vec<NativeFinding>,
    observations: Vec<String>,
}

impl<'a> Ctx<'a> {
    fn sessions(&self) -> Vec<SessionProfile> {
        let mut list = Vec::new();
        if let Some(session) = &self.session_a {
            list.push(session.clone());
        }
        if let Some(session) = &self.session_b {
            list.push(session.clone());
        }
        list
    }

    fn default_session(&self) -> Option<&SessionProfile> {
        self.session_a.as_ref().or(self.session_b.as_ref())
    }

    fn pick_session(&self, name: &Option<String>) -> Option<SessionProfile> {
        let key = name
            .as_deref()
            .map(|value| value.trim().to_ascii_lowercase())
            .unwrap_or_default();
        match key.as_str() {
            "a" | "sesion_a" | "sesión_a" | "session_a" => self.session_a.clone(),
            "b" | "sesion_b" | "sesión_b" | "session_b" => self.session_b.clone(),
            "none" | "anon" | "anónimo" | "anonimo" => None,
            _ => self
                .session_a
                .clone()
                .or_else(|| self.session_b.clone()),
        }
    }

    fn absorb_session_cookies(&mut self, label: &str, headers: &reqwest::header::HeaderMap) {
        let key = label.trim().to_ascii_lowercase();
        for slot in [&mut self.session_a, &mut self.session_b] {
            if let Some(session) = slot.as_mut() {
                if session.display_label().to_ascii_lowercase() == key {
                    session.absorb_response_cookies(headers);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Utilidades de rutas, roles y metodos
// ---------------------------------------------------------------------------

fn parse_endpoints(lines: &[String]) -> Vec<(String, String)> {
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut endpoints = Vec::new();
    for line in lines {
        let Some((method, path)) = parse_endpoint(line) else {
            continue;
        };
        if seen.insert((method.clone(), path.clone())) {
            endpoints.push((method, path));
        }
        if endpoints.len() >= 40 {
            break;
        }
    }
    endpoints
}

fn parse_endpoint(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let first = parts.next().unwrap_or("").trim();
    let rest = parts.next().unwrap_or("").trim();
    let method = first.to_ascii_uppercase();
    if METHODS.contains(&method.as_str()) && !rest.is_empty() {
        return Some((method, rest.to_string()));
    }
    Some(("GET".to_string(), trimmed.to_string()))
}

fn normalize_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

fn split_path_query(path: &str) -> (&str, Option<&str>) {
    match path.split_once('?') {
        Some((path_only, query)) => (path_only, Some(query)),
        None => (path, None),
    }
}

fn rebuild_path(original: &str, segments: &[String]) -> String {
    let (_, query) = split_path_query(original);
    let joined = segments.join("/");
    match query {
        Some(query) => format!("{joined}?{query}"),
        None => joined,
    }
}

fn looks_privileged_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let path_only = lower.split('?').next().unwrap_or(&lower);
    let segments: Vec<&str> = path_only.split('/').filter(|segment| !segment.is_empty()).collect();
    const SEGMENTS: &[&str] = &[
        "admin",
        "admins",
        "administrator",
        "internal",
        "manage",
        "management",
        "staff",
        "superuser",
        "backoffice",
        "actuator",
        "sidekiq",
    ];
    if segments.iter().any(|segment| SEGMENTS.contains(segment)) {
        return true;
    }
    ["/admin", "/internal", "/manage", "/staff", "/superuser", "/backoffice", "/rails/info", "/actuator", "/sidekiq"]
        .iter()
        .any(|prefix| path_only.starts_with(prefix))
}

fn role_is_privileged(role: &str) -> bool {
    let lower = role.to_ascii_lowercase();
    ["admin", "administrador", "super", "root", "staff", "owner", "manager", "gestor"]
        .iter()
        .any(|marker| lower.contains(marker))
}

fn role_is_low_privileged(role: &str) -> bool {
    let lower = role.to_ascii_lowercase();
    [
        "viewer", "user", "usuario", "tenant", "member", "miembro", "cliente", "client", "guest",
        "invitado", "readonly", "read_only", "solo_lectura", "basico", "básico", "low", "student",
        "estudiante", "publico", "público",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn display_role(role: &str) -> String {
    if role.trim().is_empty() {
        "no especificado".to_string()
    } else {
        role.trim().to_string()
    }
}

fn append_query_param(path: &str, key: &str, value: &str) -> String {
    let encoded = url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>();
    let separator = if path.contains('?') { '&' } else { '?' };
    format!("{path}{separator}{key}={encoded}")
}

fn summarize_statuses(statuses: &[u16]) -> String {
    let mut counts: BTreeMap<u16, usize> = BTreeMap::new();
    for status in statuses {
        *counts.entry(*status).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .map(|(status, count)| format!("{status}×{count}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn short_text(value: &str, max: usize) -> String {
    let clean = value.trim().replace(['\r', '\n'], " ");
    if clean.chars().count() <= max {
        clean
    } else {
        let mut output: String = clean.chars().take(max.saturating_sub(1)).collect();
        output.push('…');
        output
    }
}

// ---------------------------------------------------------------------------
// Matriz de autorizacion / BFLA
// ---------------------------------------------------------------------------

fn check_matrix(engine: &mut NativeEngine, ctx: &mut Ctx) {
    let endpoints = parse_endpoints(&ctx.config.endpoints);
    let sessions = ctx.sessions();
    if endpoints.is_empty() {
        ctx.observations.push(
            "Matriz de autorización: sin endpoints configurados; agrega líneas 'MÉTODO /ruta' o usa las rutas del análisis whitebox."
                .to_string(),
        );
        return;
    }
    if sessions.is_empty() {
        ctx.observations.push(
            "Matriz de autorización omitida: configura al menos una sesión A o B para comparar roles."
                .to_string(),
        );
        return;
    }
    let mut rows = 0usize;
    let mut access_findings = 0usize;
    let any_privileged_session = sessions.iter().any(|session| role_is_privileged(&session.role));
    for (method, path) in &endpoints {
        if engine.stop_reason().is_some() {
            break;
        }
        for session in &sessions {
            if engine.stop_reason().is_some() {
                break;
            }
            let label = session.display_label();
            let role = session.role.trim().to_string();
            let request = OwnedRequest::new(method, path).with_session(Some(session));
            match engine.send("matrix", request) {
                Ok(response) => {
                    let mut note: Option<String> = None;
                    let privileged_path = looks_privileged_path(path);
                    let accessible = response.success() || (response.is_redirect() && response.location.is_some());
                    if privileged_path && accessible {
                        if role_is_privileged(&role) {
                            note = Some("ruta privilegiada con rol privilegiado".to_string());
                        } else if role_is_low_privileged(&role) || any_privileged_session {
                            note = Some("ruta privilegiada accesible con rol no privilegiado".to_string());
                            access_findings += 1;
                            ctx.findings.push(
                                NativeFinding::new(
                                    "authz",
                                    "bfla",
                                    format!("Posible BFLA: la sesión {} accede a una ruta privilegiada", label),
                                    "HIGH",
                                    "potential",
                                    format!(
                                        "La sesión {} (rol {}) obtuvo HTTP {} en {} {}, una ruta de apariencia administrativa o interna. Podría faltar control de autorización a nivel de función (BFLA).",
                                        label,
                                        display_role(&role),
                                        response.status,
                                        method,
                                        path
                                    ),
                                    "Verifica la autorización por rol en el servidor para cada método y ruta (no solo en la navegación), deniega por defecto y agrega pruebas de matriz de roles.",
                                )
                                .evidence(format!(
                                    "{} {} · sesión {} (rol {}) → HTTP {} ({} bytes)",
                                    method,
                                    path,
                                    label,
                                    display_role(&role),
                                    response.status,
                                    response.body.len()
                                ))
                                .control("CORE-CHECK-003")
                                .cwe("CWE-285")
                                .source("native-advanced/matrix"),
                            );
                        } else {
                            note = Some("ruta privilegiada: rol no especificado, revisar manualmente".to_string());
                        }
                    }
                    ctx.matrix.push(MatrixRow {
                        method: method.clone(),
                        path: path.clone(),
                        session: label.clone(),
                        role: display_role(&role),
                        status: Some(response.status),
                        status_class: response.status_class().to_string(),
                        bytes: response.body.len(),
                        fingerprint: response.fingerprint(),
                        note,
                    });
                    rows += 1;
                }
                Err(error) => {
                    if error.is_stop() {
                        break;
                    }
                    ctx.matrix.push(MatrixRow {
                        method: method.clone(),
                        path: path.clone(),
                        session: label.clone(),
                        role: display_role(&role),
                        status: None,
                        status_class: "network_error".to_string(),
                        bytes: 0,
                        fingerprint: String::new(),
                        note: Some(error.to_string()),
                    });
                    rows += 1;
                }
            }
        }
    }

    // Resumen de diferenciales A/B por endpoint (util para evidencia).
    let mut diffs = 0usize;
    for (method, path) in &endpoints {
        if diffs >= 6 {
            break;
        }
        let a_row = ctx.matrix.iter().find(|row| row.method == *method && row.path == *path && row.session == "A");
        let b_row = ctx.matrix.iter().find(|row| row.method == *method && row.path == *path && row.session == "B");
        if let (Some(a_row), Some(b_row)) = (a_row, b_row) {
            let a_ok = matches!(a_row.status_class.as_str(), "ok" | "redirect");
            let b_ok = matches!(b_row.status_class.as_str(), "ok" | "redirect");
            if a_ok != b_ok {
                diffs += 1;
                ctx.observations.push(format!(
                    "Diferencial A/B en {} {}: A (rol {}) → HTTP {}; B (rol {}) → HTTP {}.",
                    method,
                    path,
                    a_row.role,
                    a_row.status.map(|s| s.to_string()).unwrap_or_else(|| "error".to_string()),
                    b_row.role,
                    b_row.status.map(|s| s.to_string()).unwrap_or_else(|| "error".to_string())
                ));
            }
        }
    }

    ctx.observations.push(format!(
        "Matriz de autorización: {} fila(s) en {} endpoint(s) y {} sesión(es); {} hallazgo(s) de acceso a rutas privilegiadas.",
        rows,
        endpoints.len(),
        sessions.len(),
        access_findings
    ));
}

// ---------------------------------------------------------------------------
// IDOR / BOLA
// ---------------------------------------------------------------------------

enum IdTarget {
    Numeric { index: usize, value: String },
    Uuid { index: usize, value: String },
    Placeholder { index: usize, raw: String },
}

fn is_uuid_segment(segment: &str) -> bool {
    let parts: Vec<&str> = segment.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    if parts.iter().map(|part| part.len()).collect::<Vec<_>>() != vec![8, 4, 4, 4, 12] {
        return false;
    }
    segment.chars().all(|ch| ch.is_ascii_hexdigit() || ch == '-')
}

fn extract_id_target(path: &str) -> Option<IdTarget> {
    let (path_only, _) = split_path_query(path);
    let segments: Vec<&str> = path_only.split('/').collect();
    for (index, segment) in segments.iter().enumerate() {
        if segment.is_empty() || index == 0 {
            continue;
        }
        let trimmed = segment.trim();
        if (trimmed.starts_with(':') && trimmed.len() > 1)
            || (trimmed.starts_with('{') && trimmed.ends_with('}') && trimmed.len() > 2)
            || (trimmed.starts_with('<') && trimmed.ends_with('>') && trimmed.len() > 2)
        {
            return Some(IdTarget::Placeholder {
                index,
                raw: trimmed.to_string(),
            });
        }
        if is_uuid_segment(trimmed) {
            return Some(IdTarget::Uuid {
                index,
                value: trimmed.to_string(),
            });
        }
        if !trimmed.is_empty() && trimmed.len() <= 9 && trimmed.chars().all(|ch| ch.is_ascii_digit()) {
            if let Ok(number) = trimmed.parse::<u64>() {
                // Evita confundir anos (2024) con identificadores.
                if trimmed.len() == 4 && (1900..=2100).contains(&number) {
                    continue;
                }
                return Some(IdTarget::Numeric {
                    index,
                    value: trimmed.to_string(),
                });
            }
        }
    }
    None
}

fn numeric_variant(path: &str, index: usize, value: &str, delta: i64) -> String {
    let (path_only, _) = split_path_query(path);
    let mut segments: Vec<String> = path_only.split('/').map(str::to_string).collect();
    if index >= segments.len() {
        return path.to_string();
    }
    let parsed = value.parse::<i64>().unwrap_or(0);
    let next = parsed.saturating_add(delta).max(0);
    segments[index] = next.to_string();
    rebuild_path(path, &segments)
}

fn non_numeric_variant(path: &str, index: usize, value: &str) -> String {
    let (path_only, _) = split_path_query(path);
    let mut segments: Vec<String> = path_only.split('/').map(str::to_string).collect();
    if index >= segments.len() {
        return path.to_string();
    }
    segments[index] = format!("{value}x");
    rebuild_path(path, &segments)
}

fn mutate_uuid(value: &str) -> String {
    let mut chars: Vec<char> = value.chars().collect();
    for index in (0..chars.len()).rev() {
        let Some(next) = (match chars[index] {
            '0'..='8' => char::from_u32(chars[index] as u32 + 1),
            '9' => Some('a'),
            'a'..='e' => char::from_u32(chars[index] as u32 + 1),
            'f' => Some('0'),
            'A'..='E' => char::from_u32(chars[index] as u32 + 1),
            'F' => Some('0'),
            _ => None,
        }) else {
            continue;
        };
        chars[index] = next;
        break;
    }
    chars.into_iter().collect()
}

fn uuid_variant(path: &str, index: usize, value: &str) -> String {
    let (path_only, _) = split_path_query(path);
    let mut segments: Vec<String> = path_only.split('/').map(str::to_string).collect();
    if index >= segments.len() {
        return path.to_string();
    }
    segments[index] = mutate_uuid(value);
    rebuild_path(path, &segments)
}

fn placeholder_variant(path: &str, index: usize, replacement: &str) -> String {
    let (path_only, _) = split_path_query(path);
    let mut segments: Vec<String> = path_only.split('/').map(str::to_string).collect();
    if index >= segments.len() {
        return path.to_string();
    }
    segments[index] = replacement.to_string();
    rebuild_path(path, &segments)
}

fn check_idor(engine: &mut NativeEngine, ctx: &mut Ctx) {
    let endpoints = parse_endpoints(&ctx.config.endpoints);
    let Some(session) = ctx.default_session().cloned() else {
        if !endpoints.is_empty() {
            ctx.observations.push(
                "IDOR/BOLA omitido: requiere una sesión A o B para comparar accesos."
                    .to_string(),
            );
        }
        return;
    };
    let label = session.display_label();
    let role = display_role(&session.role);
    let mut analyzed = 0usize;
    let mut requests = 0usize;
    let mut mutation_skipped = 0usize;

    for (method, path) in endpoints.iter().take(12) {
        if engine.stop_reason().is_some() {
            break;
        }
        let Some(target) = extract_id_target(path) else {
            continue;
        };
        if method != "GET" && method != "HEAD" {
            mutation_skipped += 1;
            ctx.observations.push(format!(
                "IDOR omitido para {} {}: solo se sustituyen IDs en GET/HEAD para no mutar estado.",
                method, path
            ));
            continue;
        }
        analyzed += 1;
        match target {
            IdTarget::Numeric { index, value } => {
                let baseline = match engine.send("idor", OwnedRequest::new(method, path).with_session(Some(&session))) {
                    Ok(response) => response,
                    Err(error) => {
                        if error.is_stop() {
                            break;
                        }
                        continue;
                    }
                };
                requests += 1;
                let baseline_fp = baseline.fingerprint();

                // 1) ID vecino
                let neighbor = numeric_variant(path, index, &value, 1);
                if engine.stop_reason().is_some() {
                    break;
                }
                match engine.send("idor", OwnedRequest::new(method, &neighbor).with_session(Some(&session))) {
                    Ok(response) => {
                        requests += 1;
                        if response.success() && response.fingerprint() != baseline_fp {
                            ctx.findings.push(
                                NativeFinding::new(
                                    "authz",
                                    "idor",
                                    format!("Posible IDOR/BOLA: el ID vecino {} devuelve otro objeto", short_text(&neighbor, 80)),
                                    "HIGH",
                                    "potential",
                                    format!(
                                        "La sesión {} (rol {}) obtuvo HTTP {} en {} {} con un contenido distinto al de su propio ID ({} devolvió HTTP {}). Si el ID no pertenece a su usuario/tenant, hay acceso horizontal o vertical indebido (IDOR/BOLA).",
                                        label, role, response.status, method, neighbor, path, baseline.status
                                    ),
                                    "Verifica la propiedad del recurso en el servidor (scope por usuario/tenant + authorize por registro), usa identificadores no enumerables cuando aplique y agrega pruebas de acceso cruzado A/B.",
                                )
                                .evidence(format!(
                                    "{} {} → HTTP {} ({} bytes, huella {}); {} → HTTP {} ({} bytes, huella {}); sesión {}",
                                    method, path, baseline.status, baseline.body.len(), baseline_fp, neighbor, response.status, response.body.len(), response.fingerprint(), label
                                ))
                                .control("CORE-CHECK-003")
                                .cwe("CWE-639")
                                .source("native-advanced/idor"),
                            );
                        } else if response.success() && response.fingerprint() == baseline_fp {
                            ctx.observations.push(format!(
                                "IDOR {}: el ID vecino devuelve el mismo contenido que el original (posible ruta pública o página genérica).",
                                short_text(&neighbor, 80)
                            ));
                        }
                    }
                    Err(error) => {
                        if error.is_stop() {
                            break;
                        }
                    }
                }

                // 2) Variante no numerica (p. ej. 1x)
                let weird = non_numeric_variant(path, index, &value);
                if engine.stop_reason().is_some() {
                    break;
                }
                match engine.send("idor", OwnedRequest::new(method, &weird).with_session(Some(&session))) {
                    Ok(response) => {
                        requests += 1;
                        if response.success() {
                            if response.fingerprint() == baseline_fp {
                                ctx.findings.push(
                                    NativeFinding::new(
                                        "authz",
                                        "idor-type-confusion",
                                        format!("ID no numérico aceptado como el mismo recurso ({})", short_text(&weird, 80)),
                                        "HIGH",
                                        "potential",
                                        format!(
                                            "La variante no numérica {} devolvió HTTP {} con el mismo contenido que el ID numérico {}, lo que sugiere coerción de tipos (p. ej. to_i en Ruby) antes del control de autorización. Un atacante podría saltarse scopes que comparan o validan el ID original.",
                                            weird, response.status, path
                                        ),
                                        "Valida que el identificador sea estrictamente numérico/UUID antes de buscar el recurso, aplica el control de autorización sobre el registro ya resuelto y no confíes en comparaciones de cadenas con coerción implícita.",
                                    )
                                    .evidence(format!(
                                        "{} {} → HTTP {} (huella {}); {} → HTTP {} (misma huella); sesión {}",
                                        method, path, baseline.status, baseline_fp, weird, response.status, label
                                    ))
                                    .control("CORE-CHECK-003")
                                    .cwe("CWE-639")
                                    .source("native-advanced/idor"),
                                );
                            } else if !baseline.success() {
                                ctx.findings.push(
                                    NativeFinding::new(
                                        "authz",
                                        "idor-type-confusion",
                                        format!("ID no numérico es aceptado donde el original fue denegado ({})", short_text(&weird, 80)),
                                        "HIGH",
                                        "potential",
                                        format!(
                                            "El ID original {} devolvió HTTP {} mientras la variante no numérica {} devolvió HTTP {}. Podría existir una validación inconsistente del identificador o un bypass de control de acceso.",
                                            path, baseline.status, weird, response.status
                                        ),
                                        "Valida estrictamente el formato del identificador y aplica la misma autorización sin importar su representación; rechaza valores no numéricos con 400/404.",
                                    )
                                    .evidence(format!(
                                        "{} {} → HTTP {}; {} → HTTP {} ({} bytes); sesión {}",
                                        method, path, baseline.status, weird, response.status, response.body.len(), label
                                    ))
                                    .control("CORE-CHECK-003")
                                    .cwe("CWE-639")
                                    .source("native-advanced/idor"),
                                );
                            } else {
                                ctx.observations.push(format!(
                                    "IDOR: la variante no numérica {} devolvió HTTP {} con contenido distinto al original; revisar si es un identificador alternativo válido.",
                                    short_text(&weird, 80), response.status
                                ));
                            }
                        } else if response.status >= 500 {
                            ctx.findings.push(
                                NativeFinding::new(
                                    "authz",
                                    "input-validation",
                                    format!("ID no numérico provoca error del servidor ({})", short_text(&weird, 80)),
                                    "LOW",
                                    "potential",
                                    format!(
                                        "La variante no numérica {} devolvió HTTP {}; una entrada inválida no debería producir un error interno (posible excepción no controlada o fuga de trazas).",
                                        weird, response.status
                                    ),
                                    "Valida el formato del identificador en el borde (400/404) y maneja la conversión sin excepciones; desactiva páginas de error detalladas en producción.",
                                )
                                .evidence(format!("{} {} → HTTP {}", method, weird, response.status))
                                .control("CORE-CHECK-002")
                                .cwe("CWE-20")
                                .source("native-advanced/idor"),
                            );
                        }
                    }
                    Err(error) => {
                        if error.is_stop() {
                            break;
                        }
                    }
                }
            }
            IdTarget::Uuid { index, value } => {
                let baseline = match engine.send("idor", OwnedRequest::new(method, path).with_session(Some(&session))) {
                    Ok(response) => response,
                    Err(error) => {
                        if error.is_stop() {
                            break;
                        }
                        continue;
                    }
                };
                requests += 1;
                let baseline_fp = baseline.fingerprint();
                let variant = uuid_variant(path, index, &value);
                if variant == *path || engine.stop_reason().is_some() {
                    continue;
                }
                if let Ok(response) = engine.send("idor", OwnedRequest::new(method, &variant).with_session(Some(&session))) {
                    requests += 1;
                    if response.success() && response.fingerprint() != baseline_fp {
                        ctx.findings.push(
                            NativeFinding::new(
                                "authz",
                                "idor",
                                format!("Posible IDOR/BOLA con UUID vecino ({})", short_text(&variant, 80)),
                                "HIGH",
                                "potential",
                                format!(
                                    "La sesión {} (rol {}) obtuvo HTTP {} en {} {} con un contenido distinto al de su UUID original ({} devolvió HTTP {}). Revisa si el objeto pertenece a otro usuario/tenant.",
                                    label, role, response.status, method, variant, path, baseline.status
                                ),
                                "Verifica la propiedad del recurso en el servidor (scope por usuario/tenant + authorize por registro); los UUID no reemplazan el control de autorización.",
                            )
                            .evidence(format!(
                                "{} {} → HTTP {} (huella {}); {} → HTTP {} (huella {}); sesión {}",
                                method, path, baseline.status, baseline_fp, variant, response.status, response.fingerprint(), label
                            ))
                            .control("CORE-CHECK-003")
                            .cwe("CWE-639")
                            .source("native-advanced/idor"),
                        );
                    }
                }
            }
            IdTarget::Placeholder { index, raw } => {
                let path_one = placeholder_variant(path, index, "1");
                let path_two = placeholder_variant(path, index, "2");
                let first = engine.send("idor", OwnedRequest::new(method, &path_one).with_session(Some(&session)));
                let first = match first {
                    Ok(response) => {
                        requests += 1;
                        response
                    }
                    Err(error) => {
                        if error.is_stop() {
                            break;
                        }
                        continue;
                    }
                };
                if engine.stop_reason().is_some() {
                    break;
                }
                let second = engine.send("idor", OwnedRequest::new(method, &path_two).with_session(Some(&session)));
                let second = match second {
                    Ok(response) => {
                        requests += 1;
                        response
                    }
                    Err(error) => {
                        if error.is_stop() {
                            break;
                        }
                        continue;
                    }
                };
                if first.success() && second.success() && first.fingerprint() != second.fingerprint() {
                    ctx.findings.push(
                        NativeFinding::new(
                            "authz",
                            "idor",
                            format!("Posible IDOR/BOLA en {}: IDs consecutivos devuelven objetos distintos", short_text(path, 80)),
                            "HIGH",
                            "potential",
                            format!(
                                "El placeholder '{}' se sustituyó por 1 y 2 en {} {}; ambos devolvieron HTTP {} con contenidos distintos. La sesión {} (rol {}) podría acceder a recursos de otros usuarios/tenants con solo incrementar el ID.",
                                raw, method, path, first.status, label, role
                            ),
                            "Verifica la propiedad del recurso en el servidor y aplica scope por usuario/tenant; si el rol no debe listar objetos ajenos, devuelve 403/404.",
                        )
                        .evidence(format!(
                            "{} → HTTP {} ({} bytes, huella {}); {} → HTTP {} ({} bytes, huella {}); sesión {}",
                            path_one, first.status, first.body.len(), first.fingerprint(), path_two, second.status, second.body.len(), second.fingerprint(), label
                        ))
                        .control("CORE-CHECK-003")
                        .cwe("CWE-639")
                        .source("native-advanced/idor"),
                    );
                } else {
                    ctx.observations.push(format!(
                        "IDOR: placeholder '{}' probado con 1 y 2 → HTTP {}/{}; sin evidencia de objetos ajenos.",
                        raw, first.status, second.status
                    ));
                }
            }
        }
    }

    if analyzed == 0 {
        if !endpoints.is_empty() && mutation_skipped == 0 {
            ctx.observations.push(
                "IDOR/BOLA: no se encontraron IDs numéricos, UUID ni placeholders (:id, {id}, <id>) en los endpoints GET configurados."
                    .to_string(),
            );
        }
    } else {
        ctx.observations.push(format!(
            "IDOR/BOLA: {} endpoint(s) con identificador analizados ({} solicitudes de variantes); {} hallazgo(s).",
            analyzed,
            requests,
            ctx.findings.iter().filter(|finding| finding.source.as_deref() == Some("native-advanced/idor")).count()
        ));
    }
}

// ---------------------------------------------------------------------------
// Mass assignment
// ---------------------------------------------------------------------------

fn find_json_values<'a>(
    value: &'a serde_json::Value,
    key: &str,
    out: &mut Vec<&'a serde_json::Value>,
    depth: usize,
) {
    if depth > 6 {
        return;
    }
    match value {
        serde_json::Value::Object(map) => {
            for (name, item) in map {
                if name.eq_ignore_ascii_case(key) {
                    out.push(item);
                }
                find_json_values(item, key, out, depth + 1);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                find_json_values(item, key, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn extract_json_field(body: &str, key: &str) -> Option<serde_json::Value> {
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    let mut found = Vec::new();
    find_json_values(&parsed, key, &mut found, 0);
    found.first().map(|value| (*value).clone())
}

fn json_value_matches(found: &serde_json::Value, injected: &serde_json::Value) -> bool {
    if found == injected {
        return true;
    }
    let left = value_to_form_string(found).to_ascii_lowercase();
    let right = value_to_form_string(injected).to_ascii_lowercase();
    !right.is_empty() && left == right
}

fn field_reflects(body: &str, key: &str, injected: &serde_json::Value) -> bool {
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body) {
        let mut found = Vec::new();
        find_json_values(&parsed, key, &mut found, 0);
        if found.iter().any(|value| json_value_matches(value, injected)) {
            return true;
        }
    }
    let lower_body = body.to_ascii_lowercase();
    let key_lower = key.to_ascii_lowercase();
    let value_lower = value_to_form_string(injected).to_ascii_lowercase();
    if value_lower.is_empty() {
        return false;
    }
    if let Some(index) = lower_body.find(&key_lower) {
        let end = (index + key_lower.len() + 180).min(lower_body.len());
        return lower_body[index..end].contains(&value_lower);
    }
    false
}

fn check_mass_assignment(engine: &mut NativeEngine, ctx: &mut Ctx) {
    let Some(spec) = ctx.config.mass_assignment.clone() else {
        return;
    };
    if spec.path.trim().is_empty() || spec.sensitive_fields.is_empty() {
        ctx.observations.push(
            "Mass assignment omitido: define path y al menos un campo en sensitiveFields.".to_string(),
        );
        return;
    }
    let method = if spec.method.trim().is_empty() {
        "PATCH".to_string()
    } else {
        spec.method.trim().to_ascii_uppercase()
    };
    if !matches!(method.as_str(), "POST" | "PATCH" | "PUT") {
        ctx.observations.push(format!(
            "Mass assignment omitido: método {} no soportado (usa POST, PATCH o PUT).",
            method
        ));
        return;
    }
    let content_type = if spec.content_type.trim().is_empty() {
        "json".to_string()
    } else {
        spec.content_type.clone()
    };
    let verify_path = spec
        .verify_path
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| spec.path.clone());
    let verify_method = spec
        .verify_method
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "GET".to_string());
    let session = ctx.pick_session(&spec.session);
    let sensitive_names: Vec<String> = spec.sensitive_fields.keys().cloned().collect();
    let sensitive_list = sensitive_names.join(", ");

    // 1) Antes: valores originales para rollback.
    let mut before_originals = serde_json::Map::new();
    if engine.stop_reason().is_none() {
        if let Ok(response) = engine.send(
            "mass-before",
            OwnedRequest::new(&verify_method, &verify_path).with_session(session.as_ref()),
        ) {
            if response.success() {
                for key in &sensitive_names {
                    if let Some(value) = extract_json_field(&response.body, key) {
                        before_originals.insert(key.clone(), value);
                    }
                }
            }
        }
    }
    if engine.stop_reason().is_some() {
        return;
    }

    // 2) Inyeccion: baseFields + sensitiveFields.
    let mut body_map = spec.base_fields.clone();
    for (key, value) in &spec.sensitive_fields {
        body_map.insert(key.clone(), value.clone());
    }
    let body = Body::from_value(&content_type, &serde_json::Value::Object(body_map));
    let injection = engine.send(
        "mass-assignment",
        OwnedRequest::new(&method, &spec.path)
            .with_session(session.as_ref())
            .with_body(body),
    );
    let injection = match injection {
        Ok(response) => response,
        Err(error) => {
            ctx.observations.push(format!(
                "Mass assignment: no se pudo completar la petición a {} {} ({}).",
                method, spec.path, error
            ));
            return;
        }
    };
    if !(injection.success() || injection.is_redirect()) {
        ctx.observations.push(format!(
            "Mass assignment: {} {} devolvió HTTP {}; la inyección de campos sensibles ({}) no fue aceptada.",
            method, spec.path, injection.status, sensitive_list
        ));
        return;
    }

    // 3) Despues: verificacion.
    let mut after_ok = false;
    let mut after_body = String::new();
    if engine.stop_reason().is_none() {
        if let Ok(response) = engine.send(
            "mass-after",
            OwnedRequest::new(&verify_method, &verify_path).with_session(session.as_ref()),
        ) {
            if response.success() {
                after_ok = true;
                after_body = response.body;
            }
        }
    }
    let candidate_body = if after_ok {
        after_body
    } else {
        injection.body.clone()
    };
    let mut reflected: Vec<String> = Vec::new();
    for (key, injected) in &spec.sensitive_fields {
        if field_reflects(&candidate_body, key, injected) {
            let display = value_to_form_string(injected);
            reflected.push(if display.is_empty() || display.len() > 24 {
                key.clone()
            } else {
                format!("{key}={display}")
            });
        }
    }

    if !reflected.is_empty() {
        ctx.findings.push(
            NativeFinding::new(
                "authz",
                "mass-assignment",
                format!("Posible mass assignment: campos sensibles aceptados ({})", sensitive_names.join(", ")),
                "HIGH",
                "potential",
                format!(
                    "La petición {} {} con {} devolvió HTTP {} y la verificación refleja el valor inyectado para: {}. Si el servidor asigna estos campos sin lista blanca, un usuario podría elevar privilegios o cambiar de tenant.",
                    method, spec.path, sensitive_list, injection.status, reflected.join(", ")
                ),
                "Usa strong parameters/allowlist en el servidor (nunca permitas role/admin/tenant_id desde el cliente), valida el esquema del cuerpo y rechaza campos desconocidos; asigna el tenant y el rol solo desde el servidor.",
            )
            .evidence(format!(
                "{} {} → HTTP {}; verificación {}/{} refleja {}",
                method,
                spec.path,
                injection.status,
                verify_method,
                verify_path,
                reflected.join(", ")
            ))
            .control("CORE-CHECK-003")
            .cwe("CWE-915")
            .source("native-advanced/mass-assignment"),
        );
    } else {
        ctx.observations.push(format!(
            "Mass assignment: {} {} devolvió HTTP {} pero no se observó reflexión de {} en la verificación; revisar manualmente (puede persistirse sin mostrarse).",
            method, spec.path, injection.status, sensitive_list
        ));
    }

    // 4) Rollback seguro (si hay valores para restaurar).
    let mut restore = spec.restore_fields.clone().unwrap_or_default();
    for (key, value) in &before_originals {
        restore.entry(key.clone()).or_insert_with(|| value.clone());
    }
    if restore.is_empty() {
        ctx.observations.push(
            "Mass assignment: sin valores de rollback (define restoreFields o expón los valores originales en verifyPath); limpia manualmente los datos de prueba."
                .to_string(),
        );
    } else if engine.stop_reason().is_none() {
        let mut rollback_map = spec.base_fields.clone();
        for (key, value) in &restore {
            rollback_map.insert(key.clone(), value.clone());
        }
        let rollback_body = Body::from_value(&content_type, &serde_json::Value::Object(rollback_map));
        match engine.send(
            "mass-rollback",
            OwnedRequest::new(&method, &spec.path)
                .with_session(session.as_ref())
                .with_body(rollback_body),
        ) {
            Ok(response) => ctx.observations.push(format!(
                "Mass assignment: rollback de {} campo(s) ejecutado con {} {} → HTTP {}.",
                restore.len(),
                method,
                spec.path,
                response.status
            )),
            Err(error) => ctx.observations.push(format!(
                "Mass assignment: no se pudo ejecutar el rollback ({}); restaura manualmente los campos.",
                error
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// CSRF activo
// ---------------------------------------------------------------------------

struct ParsedField {
    name: String,
    kind: String,
    value: String,
}

struct ParsedForm {
    action: Option<String>,
    method: String,
    fields: Vec<ParsedField>,
    has_token_field: bool,
}

impl ParsedForm {
    fn probe_pairs(&self) -> Vec<(String, String)> {
        let mut pairs = Vec::new();
        for field in &self.fields {
            if matches!(
                field.kind.as_str(),
                "submit" | "button" | "reset" | "image" | "file" | "checkbox" | "radio"
            ) {
                continue;
            }
            let value = match field.kind.as_str() {
                "password" => String::new(),
                "email" => "csrf-probe@example.invalid".to_string(),
                "hidden" => field.value.clone(),
                _ => "csrf-probe".to_string(),
            };
            pairs.push((field.name.clone(), value));
        }
        pairs
    }
}

fn extract_forms(html: &str) -> Vec<ParsedForm> {
    let Ok(form_re) = Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>") else {
        return Vec::new();
    };
    let Ok(input_re) = Regex::new(r"(?is)<input\b[^>]*>") else {
        return Vec::new();
    };
    let Ok(method_re) = Regex::new(r#"(?i)\bmethod\s*=\s*["']?([a-zA-Z]+)"#) else {
        return Vec::new();
    };
    let Ok(action_re) = Regex::new(r#"(?i)\baction\s*=\s*["']([^"']*)["']"#) else {
        return Vec::new();
    };
    let mut forms = Vec::new();
    for captures in form_re.captures_iter(html) {
        let attrs = captures.get(1).map(|m| m.as_str()).unwrap_or("");
        let inner = captures.get(2).map(|m| m.as_str()).unwrap_or("");
        let method = method_re
            .captures(attrs)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().to_ascii_uppercase())
            .unwrap_or_else(|| "GET".to_string());
        let action = action_re
            .captures(attrs)
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().trim().to_string())
            .filter(|value| !value.is_empty());
        let mut fields = Vec::new();
        let mut has_token_field = false;
        for tag_match in input_re.find_iter(inner) {
            let tag = tag_match.as_str();
            let Some(name) = extract_attr(tag, "name") else {
                continue;
            };
            let name = name.trim().to_string();
            if name.is_empty() {
                continue;
            }
            let lower_name = name.to_ascii_lowercase();
            if CSRF_FIELD_NAMES.contains(&lower_name.as_str()) || lower_name.contains("csrf") {
                has_token_field = true;
                continue;
            }
            let kind = extract_attr(tag, "type")
                .unwrap_or_else(|| "text".to_string())
                .trim()
                .to_ascii_lowercase();
            let value = extract_attr(tag, "value").unwrap_or_default();
            fields.push(ParsedField { name, kind, value });
            if fields.len() >= 30 {
                break;
            }
        }
        forms.push(ParsedForm {
            action,
            method,
            fields,
            has_token_field,
        });
        if forms.len() >= 30 {
            break;
        }
    }
    forms
}

fn action_looks_sensitive(action: &str) -> bool {
    let lower = action.to_ascii_lowercase();
    [
        "login", "signin", "sign_in", "sign-in", "session", "register", "signup", "sign_up",
        "invite", "reset", "password", "otp", "verify", "account", "transfer", "payment", "checkout",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn check_csrf(engine: &mut NativeEngine, ctx: &mut Ctx) {
    let mut pages: Vec<String> = vec!["/".to_string()];
    for raw in &ctx.config.csrf_paths {
        let page = normalize_path(raw);
        if !page.is_empty() && !pages.contains(&page) {
            pages.push(page);
        }
    }
    pages.truncate(5);
    let session = ctx.default_session().cloned();
    let session_label = session
        .as_ref()
        .map(|profile| profile.display_label())
        .unwrap_or_else(|| "anónimo".to_string());
    let mut forms_tested = 0usize;
    let mut pages_scanned = 0usize;
    let mut protected = 0usize;
    let mut forms_with_token_field = 0usize;

    for page in &pages {
        if engine.stop_reason().is_some() || forms_tested >= 4 {
            break;
        }
        let page_response = match engine.send(
            "csrf-discovery",
            OwnedRequest::new("GET", page).with_session(session.as_ref()),
        ) {
            Ok(response) => response,
            Err(error) => {
                if error.is_stop() {
                    break;
                }
                continue;
            }
        };
        if !page_response.success() {
            continue;
        }
        pages_scanned += 1;
        let forms = extract_forms(&page_response.body);
        for form in forms.into_iter().filter(|form| form.method == "POST") {
            if forms_tested >= 4 || engine.stop_reason().is_some() {
                break;
            }
            if form.has_token_field {
                forms_with_token_field += 1;
                continue;
            }
            let action = form.action.clone().unwrap_or_else(|| page.clone());
            let resolved = match engine.resolve(&action) {
                Ok(url) => url,
                Err(_) => {
                    ctx.observations.push(format!(
                        "CSRF activo: se omitió el formulario hacia '{}' por estar fuera del origen autorizado.",
                        short_text(&action, 80)
                    ));
                    continue;
                }
            };
            let request = OwnedRequest::new("POST", resolved.as_str())
                .with_session(session.as_ref())
                .with_csrf(false)
                .with_body(Body::Form(form.probe_pairs()));
            match engine.send("csrf-active", request) {
                Ok(response) => {
                    forms_tested += 1;
                    if response.success() || response.is_redirect() {
                        let sensitive = action_looks_sensitive(&action);
                        let severity = if sensitive { "HIGH" } else { "MEDIUM" };
                        ctx.findings.push(
                            NativeFinding::new(
                                "authz",
                                "csrf",
                                format!("Formulario POST sin token CSRF activo ({})", short_text(&action, 60)),
                                severity,
                                "potential",
                                format!(
                                    "El formulario POST de {} hacia {} se envió sin token CSRF y con valores de prueba (sin credenciales reales); el servidor respondió HTTP {} en lugar de rechazarlo con 403/422. Si la sesión viaja en cookies, podría ser explotable vía CSRF o login CSRF.",
                                    page, action, response.status
                                ),
                                "Exige y valida un token CSRF por sesión en todos los POST (protect_from_forgery / middleware CSRF) y usa cookies SameSite=Lax/Strict; no omitas el control en login ni en endpoints con cookies ambientales.",
                            )
                            .evidence(format!(
                                "POST {} sin token (sesión {}) → HTTP {} (se esperaba 403/422)",
                                crate::engine::redact_url(&response.final_url),
                                session_label,
                                response.status
                            ))
                            .control("CORE-CHECK-003")
                            .cwe("CWE-352")
                            .source("native-advanced/csrf"),
                        );
                    } else if matches!(response.status, 400 | 401 | 403 | 419 | 422) {
                        protected += 1;
                        ctx.observations.push(format!(
                            "CSRF activo: POST {} sin token rechazado con HTTP {} (protección aparente).",
                            short_text(&action, 80),
                            response.status
                        ));
                    } else if response.status >= 500 {
                        ctx.observations.push(format!(
                            "CSRF activo: POST {} sin token devolvió HTTP {}; revisar manualmente.",
                            short_text(&action, 80),
                            response.status
                        ));
                    }
                }
                Err(error) => {
                    if error.is_stop() {
                        break;
                    }
                }
            }
        }
    }

    if forms_tested == 0 {
        ctx.observations.push(format!(
            "CSRF activo: {} página(s) revisada(s); sin formularios POST sin token para probar ({} formulario(s) con token visible).",
            pages_scanned, forms_with_token_field
        ));
    } else {
        ctx.observations.push(format!(
            "CSRF activo: {} formulario(s) POST sin token probados ({} rechazado(s) con 4xx, {} con token visible omitido(s)).",
            forms_tested, protected, forms_with_token_field
        ));
    }
}

// ---------------------------------------------------------------------------
// Open redirect
// ---------------------------------------------------------------------------

fn location_points_to(location: &str, base: &str, host: &str) -> bool {
    let Ok(base_url) = Url::parse(base) else {
        return false;
    };
    let Ok(target) = base_url.join(location) else {
        return false;
    };
    target
        .host_str()
        .map(|target_host| target_host.eq_ignore_ascii_case(host) || target_host.to_ascii_lowercase().ends_with(&format!(".{host}")))
        .unwrap_or(false)
}

fn body_redirects_to(body: &str, host: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    let mut start = 0usize;
    while let Some(found) = lower[start..].find(host) {
        let index = start + found;
        let window_start = index.saturating_sub(180);
        let window_end = (index + host.len() + 60).min(lower.len());
        let window = &lower[window_start..window_end];
        if window.contains("location")
            || window.contains("refresh")
            || window.contains("window.open")
        {
            return true;
        }
        start = index + host.len();
        if start >= lower.len() {
            break;
        }
    }
    false
}

fn check_redirect(engine: &mut NativeEngine, ctx: &mut Ctx) {
    let mut paths: Vec<String> = ctx
        .config
        .redirect_paths
        .iter()
        .map(|raw| normalize_path(raw))
        .filter(|path| !path.is_empty())
        .collect();
    if paths.is_empty() {
        paths.push("/".to_string());
    }
    paths.truncate(4);
    let params = ["next", "return_to", "redirect_to", "redirect", "url", "return"];
    let probe_host = "redirect-probe.invalid";
    let payload = "https://redirect-probe.invalid/";
    let session = ctx.default_session().cloned();
    let mut probed = 0usize;
    let mut found_any = 0usize;

    for path in &paths {
        if engine.stop_reason().is_some() {
            break;
        }
        let mut found_for_path = false;
        for param in params {
            if engine.stop_reason().is_some() || found_for_path {
                break;
            }
            let target = append_query_param(path, param, payload);
            let response = match engine.send(
                "redirect",
                OwnedRequest::new("GET", &target).with_session(session.as_ref()),
            ) {
                Ok(response) => response,
                Err(error) => {
                    if error.is_stop() {
                        break;
                    }
                    continue;
                }
            };
            probed += 1;
            if response.is_redirect() {
                if let Some(location) = &response.location {
                    if location_points_to(location, &response.final_url, probe_host) {
                        found_any += 1;
                        found_for_path = true;
                        ctx.findings.push(
                            NativeFinding::new(
                                "authz",
                                "open-redirect",
                                format!("Posible open redirect mediante el parámetro '{}'", param),
                                "HIGH",
                                "potential",
                                format!(
                                    "La solicitud GET {} con el parámetro {}={} respondió HTTP {} redirigiendo a un dominio externo. Un atacante podría usar el sitio como puente de confianza para phishing o robo de tokens.",
                                    short_text(path, 80), param, payload, response.status
                                ),
                                "Acepta solo rutas relativas o destinos de una lista blanca de hosts; rechaza URLs absolutas y esquemas alternativos, y no uses el parámetro directamente en Location.",
                            )
                            .evidence(format!(
                                "GET {} → HTTP {} · Location: {} (host externo de prueba)",
                                crate::engine::redact_url(&response.final_url),
                                response.status,
                                short_text(location, 120)
                            ))
                            .control("CORE-CHECK-003")
                            .cwe("CWE-601")
                            .source("native-advanced/redirect"),
                        );
                    }
                }
            } else if response.success() && body_redirects_to(&response.body, probe_host) {
                found_any += 1;
                found_for_path = true;
                ctx.findings.push(
                    NativeFinding::new(
                        "authz",
                        "open-redirect",
                        format!("Redirección en cliente con parámetro '{}'", param),
                        "MEDIUM",
                        "potential",
                        format!(
                            "La respuesta GET {} con {}={} contiene una redirección JavaScript/meta hacia un dominio externo. El impacto depende de si el parámetro se usa sin validación en el navegador.",
                            short_text(path, 80), param, payload
                        ),
                        "Valida el destino contra una lista blanca o usa rutas relativas antes de asignar location/refresh.",
                    )
                    .evidence(format!(
                        "GET {} → HTTP {} con referencia externa en el cuerpo",
                        crate::engine::redact_url(&response.final_url),
                        response.status
                    ))
                    .control("CORE-CHECK-003")
                    .cwe("CWE-601")
                    .source("native-advanced/redirect"),
                );
            }
        }

        // Referer como fuente de redireccion.
        if !engine.stop_reason().is_some() {
            let request = OwnedRequest::new("GET", path)
                .with_session(session.as_ref())
                .with_header("Referer", "https://redirect-probe.invalid/");
            if let Ok(response) = engine.send("redirect-referer", request) {
                probed += 1;
                if response.is_redirect() {
                    if let Some(location) = &response.location {
                        if location_points_to(location, &response.final_url, probe_host) && !found_for_path {
                            found_any += 1;
                            ctx.findings.push(
                                NativeFinding::new(
                                    "authz",
                                    "open-redirect",
                                    "Posible open redirect basado en la cabecera Referer",
                                    "MEDIUM",
                                    "potential",
                                    format!(
                                        "La solicitud GET {} con Referer externo respondió HTTP {} redirigiendo al host del Referer; algunos flujos usan Referer como destino de retorno.",
                                        short_text(path, 80), response.status
                                    ),
                                    "No uses Referer como destino de redirección; si es imprescindible, valida contra una lista blanca de hosts propios.",
                                )
                                .evidence(format!(
                                    "GET {} (Referer externo) → HTTP {} · Location: {}",
                                    short_text(path, 80),
                                    response.status,
                                    short_text(location, 120)
                                ))
                                .control("CORE-CHECK-003")
                                .cwe("CWE-601")
                                .source("native-advanced/redirect"),
                            );
                        }
                    }
                }
            } else if engine.stop_reason().is_some() {
                break;
            }
        }
    }

    ctx.observations.push(format!(
        "Open redirect: {} ruta(s) y {} solicitud(es) probadas; {} hallazgo(s).",
        paths.len(), probed, found_any
    ));
}

// ---------------------------------------------------------------------------
// Metodos HTTP y preflight CORS
// ---------------------------------------------------------------------------

fn check_methods(engine: &mut NativeEngine, ctx: &mut Ctx) {
    if !engine.stop_reason().is_some() {
        match engine.send("methods", OwnedRequest::new("OPTIONS", "/")) {
            Ok(response) => {
                let allow = response.header_joined("allow");
                let has_trace = allow
                    .as_deref()
                    .map(|value| value.split(',').any(|method| method.trim().eq_ignore_ascii_case("TRACE")))
                    .unwrap_or(false);
                match &allow {
                    Some(value) => ctx.observations.push(format!(
                        "Métodos HTTP: OPTIONS / → HTTP {} · Allow: {}",
                        response.status,
                        short_text(value, 120)
                    )),
                    None => ctx.observations.push(format!(
                        "Métodos HTTP: OPTIONS / → HTTP {} (sin cabecera Allow).",
                        response.status
                    )),
                }
                if has_trace {
                    ctx.findings.push(
                        NativeFinding::new(
                            "authz",
                            "http-methods",
                            "OPTIONS anuncia el método TRACE",
                            "LOW",
                            "potential",
                            "La cabecera Allow de OPTIONS incluye TRACE; si el servidor lo acepta puede facilitar Cross-Site Tracing (XST).",
                            "Deshabilita TRACE en el servidor web o balanceador (TraceEnable off en Apache; limit_except en Nginx).",
                        )
                        .evidence(format!(
                            "OPTIONS / → HTTP {} · Allow: {}",
                            response.status,
                            short_text(allow.as_deref().unwrap_or(""), 120)
                        ))
                        .control("CORE-CHECK-001")
                        .cwe("CWE-693")
                        .source("native-advanced/methods"),
                    );
                }
            }
            Err(error) => {
                if error.is_stop() {
                    return;
                }
                ctx.observations.push(format!(
                    "Métodos HTTP: error de red al consultar OPTIONS / ({}).",
                    error
                ));
            }
        }
    }
    if !engine.stop_reason().is_some() {
        match engine.send("methods", OwnedRequest::new("TRACE", "/")) {
            Ok(response) => {
                if response.success() {
                    ctx.findings.push(
                        NativeFinding::new(
                            "authz",
                            "http-methods",
                            "Método TRACE habilitado",
                            "MEDIUM",
                            "potential",
                            "El servidor respondió 2xx a TRACE /. Si refleja las cabeceras de la solicitud puede facilitar Cross-Site Tracing (XST) o la exposición de cabeceras sensibles a través de proxies mal configurados.",
                            "Deshabilita TRACE en el servidor web o balanceador (TraceEnable off en Apache; limit_except en Nginx).",
                        )
                        .evidence(format!("TRACE / → HTTP {}", response.status))
                        .control("CORE-CHECK-001")
                        .cwe("CWE-693")
                        .source("native-advanced/methods"),
                    );
                } else {
                    ctx.observations.push(format!(
                        "Métodos HTTP: TRACE / rechazado con HTTP {}.",
                        response.status
                    ));
                }
            }
            Err(error) => {
                if error.is_stop() {
                    return;
                }
                ctx.observations.push(format!(
                    "Métodos HTTP: error de red al consultar TRACE / ({}).",
                    error
                ));
            }
        }
    }
    if engine.stop_reason().is_some() {
        return;
    }

    // Preflight CORS con metodo de escritura.
    let probe_origin = "https://cors-probe.invalid";
    let request = OwnedRequest::new("OPTIONS", "/")
        .with_header("Origin", probe_origin)
        .with_header("Access-Control-Request-Method", "DELETE")
        .with_header("Access-Control-Request-Headers", "authorization,content-type");
    match engine.send("cors-preflight", request) {
        Ok(response) => {
            let acao = response.header("access-control-allow-origin");
            let acac = response
                .header("access-control-allow-credentials")
                .map(|value| value.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let methods = response.header("access-control-allow-methods").unwrap_or_default();
            let origin_allowed = acao
                .as_deref()
                .map(|value| value.trim() == "*" || value.trim() == probe_origin)
                .unwrap_or(false);
            let write_methods: Vec<&str> = methods
                .split(',')
                .map(str::trim)
                .filter(|method| {
                    *method == "*"
                        || matches!(method.to_ascii_uppercase().as_str(), "PUT" | "PATCH" | "DELETE")
                })
                .collect();
            if origin_allowed && !write_methods.is_empty() {
                if acac {
                    ctx.observations.push(format!(
                        "Preflight CORS: origen de prueba permitido con credenciales y métodos de escritura ({}); revisa también el hallazgo CORS del módulo HTTP.",
                        short_text(&methods, 100)
                    ));
                    ctx.findings.push(
                        NativeFinding::new(
                            "authz",
                            "cors",
                            "Preflight CORS permite métodos de escritura con credenciales",
                            "HIGH",
                            "confirmed",
                            format!(
                                "El preflight OPTIONS autoriza el origen de prueba con credenciales y métodos de escritura ({}); un sitio externo podría enviar PUT/PATCH/DELETE autenticados.",
                                short_text(&methods, 100)
                            ),
                            "Restringe Access-Control-Allow-Origin a orígenes confiables, no combines credenciales con orígenes arbitrarios y limita Access-Control-Allow-Methods a los métodos realmente necesarios.",
                        )
                        .evidence(format!(
                            "OPTIONS / (Origin cors-probe.invalid, ACRM DELETE) → Allow-Origin: {}; Allow-Methods: {}; Allow-Credentials: true",
                            acao.as_deref().unwrap_or(""),
                            short_text(&methods, 100)
                        ))
                        .control("CORE-CHECK-003")
                        .cwe("CWE-942")
                        .source("native-advanced/cors"),
                    );
                } else {
                    ctx.findings.push(
                        NativeFinding::new(
                            "authz",
                            "cors",
                            "Preflight CORS permite métodos de escritura desde orígenes arbitrarios",
                            "MEDIUM",
                            "potential",
                            format!(
                                "El preflight OPTIONS autoriza el origen de prueba con métodos de escritura ({}) sin credenciales. Si algún endpoint acepta cookies o datos sensibles, amplía la superficie de ataque.",
                                write_methods.join(", ")
                            ),
                            "Restringe Access-Control-Allow-Origin a una lista blanca y limita Access-Control-Allow-Methods/Headers a lo mínimo necesario.",
                        )
                        .evidence(format!(
                            "OPTIONS / (Origin cors-probe.invalid, ACRM DELETE) → Allow-Origin: {}; Allow-Methods: {}; Allow-Credentials: false",
                            acao.as_deref().unwrap_or(""),
                            short_text(&methods, 100)
                        ))
                        .control("CORE-CHECK-003")
                        .cwe("CWE-942")
                        .source("native-advanced/cors"),
                    );
                }
            }
        }
        Err(error) => {
            if error.is_stop() {
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Rate limit / 429 / X-Forwarded-For
// ---------------------------------------------------------------------------

fn check_rate_limit(engine: &mut NativeEngine, ctx: &mut Ctx) {
    let path = ctx
        .config
        .rate_limit_path
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(normalize_path)
        .unwrap_or_else(|| "/".to_string());
    let shown_path = crate::engine::redact_path(&path);
    let count = ctx.config.rate_limit_requests.clamp(3, 60);
    let session = ctx.default_session().cloned();
    let mut statuses: Vec<u16> = Vec::new();
    let mut first_429: Option<usize> = None;
    let mut retry_after_present: Option<bool> = None;

    for index in 0..count {
        if engine.stop_reason().is_some() {
            break;
        }
        match engine.send(
            "rate-limit",
            OwnedRequest::new("GET", &path).with_session(session.as_ref()),
        ) {
            Ok(response) => {
                statuses.push(response.status);
                if response.status == 429 && first_429.is_none() {
                    first_429 = Some(index as usize + 1);
                    retry_after_present = Some(
                        response.header("retry-after").is_some()
                            || response.header("x-ratelimit-reset").is_some(),
                    );
                }
            }
            Err(error) => {
                if error.is_stop() {
                    break;
                }
                statuses.push(0);
            }
        }
    }
    let sent = statuses.len();
    if sent == 0 {
        return;
    }
    match first_429 {
        None => {
            ctx.observations.push(format!(
                "Rate limit: {} petición(es) GET a {} sin HTTP 429.",
                sent, shown_path
            ));
            ctx.findings.push(
                NativeFinding::new(
                    "authz",
                    "rate-limit",
                    format!("No se observó limitación de tasa tras {} peticiones a {}", sent, shown_path),
                    "INFO",
                    "potential",
                    format!(
                        "Se enviaron {} solicitud(es) GET a {} sin recibir HTTP 429. Si es una ruta sensible (login, OTP, recuperación), podría facilitar fuerza bruta o abuso; confirma la ventana real y si el límite está en otra capa (WAF/CDN).",
                        sent, shown_path
                    ),
                    "Configura rate limiting por cuenta/IP/usuario en rutas sensibles (Rack::Attack, middleware) con respuestas 429 y Retry-After; si ya existe, documenta la ventana y repite con más peticiones o menor intervalo.",
                )
                .evidence(format!("{} × GET {} → {}", sent, shown_path, summarize_statuses(&statuses)))
                .cwe("CWE-770")
                .source("native-advanced/rate-limit"),
            );
        }
        Some(first) => {
            ctx.observations.push(format!(
                "Rate limit: HTTP 429 observado tras {} de {} peticiones a {}.",
                first, sent, shown_path
            ));
            if !retry_after_present.unwrap_or(false) {
                ctx.findings.push(
                    NativeFinding::new(
                        "authz",
                        "rate-limit",
                        "Respuesta 429 sin Retry-After",
                        "LOW",
                        "confirmed",
                        "El servidor limita la tasa con HTTP 429 pero no indica cuándo reintentar, lo que dificulta un manejo correcto por clientes legítimos.",
                        "Incluye Retry-After (segundos) o RateLimit-Reset en las respuestas 429 y documenta la ventana del límite.",
                    )
                    .evidence(format!(
                        "GET {} → HTTP 429 tras {} peticiones (sin Retry-After)",
                        shown_path, first
                    ))
                    .cwe("CWE-770")
                    .source("native-advanced/rate-limit"),
                );
            }
            if ctx.config.xff_bypass && engine.stop_reason().is_none() {
                let mut bypass_statuses: Vec<u16> = Vec::new();
                for offset in 0..3 {
                    if engine.stop_reason().is_some() {
                        break;
                    }
                    let spoof = format!("203.0.113.{}", 10 + offset);
                    let request = OwnedRequest::new("GET", &path)
                        .with_session(session.as_ref())
                        .with_header("X-Forwarded-For", &spoof);
                    if let Ok(response) = engine.send("rate-limit-xff", request) {
                        bypass_statuses.push(response.status);
                    } else if engine.stop_reason().is_some() {
                        break;
                    }
                }
                let bypassed = !bypass_statuses.is_empty()
                    && bypass_statuses.iter().all(|status| *status != 429);
                if bypassed {
                    ctx.findings.push(
                        NativeFinding::new(
                            "authz",
                            "rate-limit",
                            "Posible bypass de limitación de tasa con X-Forwarded-For",
                            "MEDIUM",
                            "potential",
                            format!(
                                "Tras recibir HTTP 429 en la petición {}, tres solicitudes con X-Forwarded-For rotativo (203.0.113.10-12) devolvieron HTTP {}. Si el servidor confía en X-Forwarded-For enviado directamente por el cliente (sin proxy confiable que lo sobrescriba), el límite puede evadirse.",
                                first,
                                bypass_statuses.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
                            ),
                            "Configura el servidor/proxy para confiar solo en cabeceras X-Forwarded-For de proxies conocidos y usa la IP de la conexión como clave del límite; valida también X-Real-IP y Forwarded.",
                        )
                        .evidence(format!(
                            "429 tras {} petición(es); con X-Forwarded-For rotativo: HTTP {}",
                            first,
                            bypass_statuses.iter().map(u16::to_string).collect::<Vec<_>>().join(", ")
                        ))
                        .control("CORE-CHECK-003")
                        .cwe("CWE-290")
                        .source("native-advanced/rate-limit"),
                    );
                } else if !bypass_statuses.is_empty() {
                    ctx.observations.push(format!(
                        "Rate limit: X-Forwarded-For rotativo siguió recibiendo HTTP {} (sin evidencia de bypass).",
                        bypass_statuses.iter().map(u16::to_string).collect::<Vec<_>>().join("/")
                    ));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Carreras controladas
// ---------------------------------------------------------------------------

fn check_races(engine: &mut NativeEngine, ctx: &mut Ctx) {
    for (index, race) in ctx.config.races.iter().take(5).enumerate() {
        if engine.stop_reason().is_some() {
            break;
        }
        if race.path.trim().is_empty() {
            ctx.observations.push(format!("Carrera #{}: falta path.", index + 1));
            continue;
        }
        let count = race.count.clamp(2, 8) as usize;
        let method = if race.method.trim().is_empty() {
            "POST".to_string()
        } else {
            race.method.trim().to_ascii_uppercase()
        };
        let session = ctx.pick_session(&race.session);
        let body = Body::from_value(
            if race.content_type.trim().is_empty() {
                "json"
            } else {
                race.content_type.as_str()
            },
            &race.body,
        );
        let request = OwnedRequest::new(&method, &race.path)
            .with_session(session.as_ref())
            .with_body(body);
        let results = engine.send_parallel(&format!("race-{}", index + 1), request, count);
        let mut statuses: Vec<u16> = Vec::new();
        let mut network_errors = 0usize;
        for result in &results {
            match result {
                Ok(response) => statuses.push(response.status),
                Err(_) => network_errors += 1,
            }
        }
        if statuses.is_empty() {
            if engine.stop_reason().is_none() {
                ctx.observations.push(format!(
                    "Carrera #{}: {} {} sin respuestas ({} error(es) de red).",
                    index + 1, method, race.path, network_errors
                ));
            }
            continue;
        }
        let sent = statuses.len();
        let successes = statuses.iter().filter(|status| (200..400).contains(*status)).count();
        let summary = summarize_statuses(&statuses);
        if successes >= 2 {
            ctx.findings.push(
                NativeFinding::new(
                    "authz",
                    "race-condition",
                    format!("Posible condición de carrera en {} {}", method, short_text(&race.path, 70)),
                    "HIGH",
                    "potential",
                    format!(
                        "Se enviaron {} solicitudes concurrentes idénticas a {} {} y {} devolvieron 2xx/3xx ({}). Si la operación debía ser de un solo uso o idempotente (canje, aprobación, saldo, OTP), el procesamiento no es atómico y podría ejecutarse más de una vez.",
                        results.len(), method, race.path, successes, summary
                    ),
                    "Usa transacciones con bloqueo (SELECT ... FOR UPDATE / índice único), consumo atómico de tokens (UPDATE ... WHERE used_at IS NULL) e idempotency keys; limita la concurrencia por usuario y verifica el estado con datos de prueba.",
                )
                .evidence(format!(
                    "{} {} ×{} concurrentes → {} ({} con 2xx/3xx)",
                    method, race.path, sent, summary, successes
                ))
                .control("CORE-CHECK-003")
                .cwe("CWE-362")
                .source("native-advanced/race"),
            );
        } else {
            ctx.observations.push(format!(
                "Carrera #{}: {} {} ×{} concurrentes → {} ({} con 2xx/3xx; sin evidencia de carrera).",
                index + 1, method, race.path, sent, summary, successes
            ));
        }
        ctx.observations.push(format!(
            "Carrera #{}: verifica el estado del recurso y limpia los datos de prueba generados.",
            index + 1
        ));
    }
}

// ---------------------------------------------------------------------------
// Flujos multi-paso y replay de token
// ---------------------------------------------------------------------------

fn substitute_vars(text: &str, vars: &BTreeMap<String, String>, session: Option<&SessionProfile>) -> String {
    let Ok(regex) = Regex::new(r"\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}") else {
        return text.to_string();
    };
    regex
        .replace_all(text, |captures: &regex::Captures| {
            let name = captures.get(1).map(|m| m.as_str()).unwrap_or("");
            if name.eq_ignore_ascii_case("csrf") {
                if let Some(token) = session.and_then(|profile| profile.csrf_token.clone()) {
                    return token;
                }
            }
            vars.get(name).cloned().unwrap_or_else(|| captures[0].to_string())
        })
        .to_string()
}

fn substitute_json(
    value: &serde_json::Value,
    vars: &BTreeMap<String, String>,
    session: Option<&SessionProfile>,
) -> serde_json::Value {
    match value {
        serde_json::Value::String(text) => serde_json::Value::String(substitute_vars(text, vars, session)),
        serde_json::Value::Array(items) => serde_json::Value::Array(
            items
                .iter()
                .map(|item| substitute_json(item, vars, session))
                .collect(),
        ),
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(key, item)| (key.clone(), substitute_json(item, vars, session)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn looks_single_use(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "reset", "otp", "verify", "confirm", "invite", "invitation", "token", "password",
        "recover", "activ", "redeem", "coupon",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn check_flows(engine: &mut NativeEngine, ctx: &mut Ctx) {
    for (index, flow) in ctx.config.flows.iter().take(5).enumerate() {
        if engine.stop_reason().is_some() {
            break;
        }
        let name = if flow.name.trim().is_empty() {
            format!("flujo-{}", index + 1)
        } else {
            flow.name.trim().to_string()
        };
        if flow.steps.is_empty() || flow.steps.len() > 12 {
            ctx.observations.push(format!(
                "Flujo '{}': debe tener entre 1 y 12 pasos.",
                name
            ));
            continue;
        }
        let mut vars: BTreeMap<String, String> = BTreeMap::new();
        let mut statuses: Vec<Option<u16>> = Vec::new();
        let mut last_call: Option<OwnedRequest> = None;
        let mut last_status: Option<u16> = None;
        let mut failed = false;

        for (step_index, step) in flow.steps.iter().enumerate() {
            if engine.stop_reason().is_some() {
                failed = true;
                break;
            }
            let session = ctx.pick_session(&step.session);
            let method = if step.method.trim().is_empty() {
                "POST".to_string()
            } else {
                step.method.trim().to_ascii_uppercase()
            };
            let path = substitute_vars(&step.path, &vars, session.as_ref());
            let body_value = substitute_json(&step.body, &vars, session.as_ref());
            let content_type = if step.content_type.trim().is_empty() {
                "json"
            } else {
                step.content_type.as_str()
            };
            let mut request = OwnedRequest::new(&method, &path)
                .with_session(session.as_ref())
                .with_body(Body::from_value(content_type, &body_value))
                .with_csrf(step.include_csrf);
            for (header_name, header_value) in &step.headers {
                request = request.with_header(
                    header_name,
                    &substitute_vars(header_value, &vars, session.as_ref()),
                );
            }
            match engine.send(&format!("flow:{name}"), request.clone()) {
                Ok(response) => {
                    statuses.push(Some(response.status));
                    if let Some(profile) = &session {
                        ctx.absorb_session_cookies(&profile.display_label(), &response.headers);
                    }
                    if let Some(var_name) = &step.save_as {
                        let extracted = match step.extract_regex.as_deref() {
                            Some(pattern) => Regex::new(pattern).ok().and_then(|regex| {
                                regex
                                    .captures(&response.body)
                                    .and_then(|captures| {
                                        captures
                                            .get(1)
                                            .or_else(|| captures.get(0))
                                            .map(|matched| matched.as_str().to_string())
                                    })
                            }),
                            None => None,
                        }
                        .or_else(|| response.location.clone());
                        match extracted {
                            Some(value) if !value.trim().is_empty() => {
                                vars.insert(var_name.clone(), value);
                            }
                            _ => {
                                ctx.observations.push(format!(
                                    "Flujo '{}': no se pudo extraer '{}' en el paso {} (HTTP {}).",
                                    name,
                                    var_name,
                                    step_index + 1,
                                    response.status
                                ));
                                failed = true;
                            }
                        }
                    }
                    last_status = Some(response.status);
                    last_call = Some(request);
                }
                Err(error) => {
                    statuses.push(None);
                    if error.is_stop() {
                        failed = true;
                        break;
                    }
                    ctx.observations.push(format!(
                        "Flujo '{}': error de red en el paso {} ({}).",
                        name,
                        step_index + 1,
                        error
                    ));
                    failed = true;
                    break;
                }
            }
        }

        let sequence = statuses
            .iter()
            .map(|status| status.map(|value| value.to_string()).unwrap_or_else(|| "error".to_string()))
            .collect::<Vec<_>>()
            .join(" → ");
        ctx.observations.push(format!(
            "Flujo '{}': {} de {} paso(s) ejecutado(s) (HTTP {}).",
            name,
            statuses.len(),
            flow.steps.len(),
            sequence
        ));

        if flow.replay_last && !failed && engine.stop_reason().is_none() {
            if let (Some(request), Some(first_status)) = (last_call, last_status) {
                let replay_request = request.clone();
                match engine.send(&format!("flow:{name}:replay"), replay_request) {
                    Ok(replay) => {
                        if (200..300).contains(&first_status) && replay.success() {
                            let last_step = flow.steps.last();
                            let combined = format!(
                                "{} {}",
                                last_step.map(|step| step.path.as_str()).unwrap_or(""),
                                name
                            );
                            let severity = if looks_single_use(&combined) { "HIGH" } else { "MEDIUM" };
                            ctx.findings.push(
                                NativeFinding::new(
                                    "authz",
                                    "token-reuse",
                                    format!("Posible reutilización de token/paso de un solo uso en flujo '{}'", name),
                                    severity,
                                    "potential",
                                    format!(
                                        "El último paso del flujo '{}' ({} {}) respondió HTTP {} en su primera ejecución y HTTP {} al repetirlo con los mismos datos. Si consume un token de un solo uso (reset, invitación, OTP, confirmación), el servidor no lo invalida tras usarlo.",
                                        name,
                                        request.method,
                                        short_text(&request.path_or_url, 80),
                                        first_status,
                                        replay.status
                                    ),
                                    "Marca los tokens como usados de forma atómica al consumirlos, con TTL corto, un solo uso ligado a usuario/sesión y respuesta 409/410 en reutilización; invalida también sesiones/OTP relacionadas.",
                                )
                                .evidence(format!(
                                    "{} {} · primera ejecución HTTP {}; replay HTTP {}",
                                    request.method,
                                    crate::engine::redact_url(&request.path_or_url),
                                    first_status,
                                    replay.status
                                ))
                                .control("CORE-CHECK-003")
                                .cwe("CWE-294")
                                .source("native-advanced/flow"),
                            );
                        } else {
                            ctx.observations.push(format!(
                                "Flujo '{}': replay del último paso → HTTP {} (no se repitió el éxito; comportamiento esperado).",
                                name, replay.status
                            ));
                        }
                    }
                    Err(error) => {
                        if !error.is_stop() {
                            ctx.observations.push(format!(
                                "Flujo '{}': error de red en el replay ({}).",
                                name, error
                            ));
                        }
                    }
                }
            }
        }
        ctx.observations.push(format!(
            "Flujo '{}': usa datos de prueba y limpia tokens/usuarios creados al terminar.",
            name
        ));
    }
}
