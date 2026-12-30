//! Fixtures HTTP locales (solo tests) que simulan una app multi-tenant con
//! roles viewer/admin en dos variantes:
//! - `hardened = false`: vulnerable (BFLA, IDOR, coerción de ID, CSRF ausente,
//!   open redirect, TRACE, rate limit con bypass por X-Forwarded-For, carrera y
//!   reutilización de token).
//! - `hardened = true`: controles correctos para verificar ausencia de falsos
//!   positivos.
//!
//! Ningún fixture usa datos reales ni sale de 127.0.0.1.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const HARDENED_CSRF: &str = "csrf-hardened-token";
const RESET_TOKEN: &str = "reset-token-demo";

pub struct FixtureServer {
    addr: SocketAddr,
    base_url: String,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FixtureServer {
    pub fn start(hardened: bool) -> FixtureServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fixture");
        let addr = listener.local_addr().expect("addr fixture");
        let shutdown = Arc::new(AtomicBool::new(false));
        let state = Arc::new(State {
            hardened,
            redeemed: Mutex::new(0),
            profile: Mutex::new(("Demo".to_string(), "viewer".to_string(), "tenant_a".to_string())),
            used_reset_tokens: Mutex::new(HashSet::new()),
            rate: Mutex::new(HashMap::new()),
        });
        let flag = shutdown.clone();
        let handle = thread::spawn(move || {
            for incoming in listener.incoming() {
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                match incoming {
                    Ok(stream) => {
                        if flag.load(Ordering::SeqCst) {
                            break;
                        }
                        let state = state.clone();
                        thread::spawn(move || handle_connection(stream, state));
                    }
                    Err(_) => {
                        if flag.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                }
            }
        });
        FixtureServer {
            addr,
            base_url: format!("http://{}", addr),
            shutdown,
            handle: Some(handle),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }
}

impl Drop for FixtureServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct State {
    hardened: bool,
    redeemed: Mutex<u32>,
    profile: Mutex<(String, String, String)>,
    used_reset_tokens: Mutex<HashSet<String>>,
    rate: Mutex<HashMap<String, u32>>,
}

struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn text(status: u16, body: impl Into<String>) -> Response {
        Response {
            status,
            headers: vec![("Content-Type".to_string(), "text/plain; charset=utf-8".to_string())],
            body: body.into().into_bytes(),
        }
    }

    fn html(status: u16, body: impl Into<String>) -> Response {
        Response {
            status,
            headers: vec![("Content-Type".to_string(), "text/html; charset=utf-8".to_string())],
            body: body.into().into_bytes(),
        }
    }

    fn json(status: u16, value: serde_json::Value) -> Response {
        Response {
            status,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: value.to_string().into_bytes(),
        }
    }

    fn header(mut self, name: &str, value: &str) -> Response {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    fn redirect(location: &str) -> Response {
        Response {
            status: 302,
            headers: vec![
                ("Content-Type".to_string(), "text/plain; charset=utf-8".to_string()),
                ("Location".to_string(), location.to_string()),
            ],
            body: Vec::new(),
        }
    }

    fn render(&self) -> Vec<u8> {
        let reason = match self.status {
            200 => "OK",
            302 => "Found",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            409 => "Conflict",
            410 => "Gone",
            422 => "Unprocessable Entity",
            429 => "Too Many Requests",
            _ => "Error",
        };
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.status,
            reason,
            self.body.len()
        );
        for (name, value) in &self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(&self.body);
        bytes
    }
}

fn handle_connection(mut stream: TcpStream, state: Arc<State>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut raw: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 4096];
    let mut header_end: Option<usize> = None;
    while header_end.is_none() {
        match stream.read(&mut buffer) {
            Ok(0) => return,
            Ok(read) => {
                raw.extend_from_slice(&buffer[..read]);
                if let Some(position) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
                    header_end = Some(position);
                } else if raw.len() > 128 * 1024 {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let Some(end) = header_end else { return };
    let head = String::from_utf8_lossy(&raw[..end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let target = parts.next().unwrap_or("/").to_string();
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers
                .entry(name.trim().to_ascii_lowercase())
                .or_insert_with(|| value.trim().to_string());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let mut body = raw[(end + 4).min(raw.len())..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => body.extend_from_slice(&buffer[..read]),
            Err(_) => break,
        }
    }
    body.truncate(content_length);

    let response = route(&method, &target, &headers, &body, &state);
    let _ = stream.write_all(&response.render());
    let _ = stream.flush();
    // Cierre ordenado: enviar FIN (shutdown de escritura) y drenar lo que el
    // cliente cierre, evitando RST/ECONNABORTED esporadicos en loopback Windows.
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let mut sink = [0u8; 512];
    for _ in 0..4 {
        match stream.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(_) => continue,
        }
    }
}

fn parse_query(target: &str) -> (String, HashMap<String, String>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut params = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        params.insert(key.to_string(), value.to_string());
    }
    (path.to_string(), params)
}

fn session_for(headers: &HashMap<String, String>) -> Option<(&'static str, &'static str, &'static str)> {
    let cookie = headers.get("cookie")?;
    let value = cookie
        .split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(name, _)| name.trim() == "sessionid")
        .map(|(_, value)| value.trim().to_string())?;
    match value.as_str() {
        "sess_viewer_a" => Some(("viewer_a", "viewer", "tenant_a")),
        "sess_viewer_b" => Some(("viewer_b", "viewer", "tenant_b")),
        "sess_admin" => Some(("admin", "admin", "tenant_a")),
        _ => None,
    }
}

fn csrf_valid(headers: &HashMap<String, String>, body: &[u8]) -> bool {
    if headers.get("x-csrf-token").map(String::as_str) == Some(HARDENED_CSRF) {
        return true;
    }
    let text = String::from_utf8_lossy(body);
    url::form_urlencoded::parse(text.as_bytes())
        .any(|(key, value)| key == "authenticity_token" && value == HARDENED_CSRF)
}

fn json_body(body: &[u8]) -> serde_json::Value {
    serde_json::from_slice(body).unwrap_or(serde_json::Value::Null)
}

fn route(
    method: &str,
    target: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    state: &State,
) -> Response {
    let (path, query) = parse_query(target);
    let session = session_for(headers);
    let hardened = state.hardened;

    if method == "OPTIONS" {
        let mut response = Response::text(200, "");
        if hardened {
            response = response.header("Allow", "GET, POST, OPTIONS");
        } else {
            response = response.header("Allow", "GET, POST, OPTIONS, TRACE");
            if let Some(origin) = headers.get("origin") {
                response = response
                    .header("Access-Control-Allow-Origin", origin)
                    .header("Access-Control-Allow-Methods", "GET, POST, DELETE");
            }
        }
        return response;
    }
    if method == "TRACE" {
        if hardened {
            return Response::text(405, "Method Not Allowed");
        }
        return Response::text(200, format!("TRACE {}", target));
    }

    match (method, path.as_str()) {
        ("GET", "/") => {
            let form = if hardened {
                format!(
                    r#"<form method="post" action="/login"><input type="hidden" name="authenticity_token" value="{HARDENED_CSRF}"><input type="email" name="email"><input type="password" name="password"><button type="submit">Entrar</button></form>"#
                )
            } else {
                r#"<form method="post" action="/login"><input type="email" name="email"><input type="password" name="password"><button type="submit">Entrar</button></form>"#.to_string()
            };
            let meta = if hardened {
                format!(r#"<meta name="csrf-token" content="{HARDENED_CSRF}">"#)
            } else {
                String::new()
            };
            Response::html(
                200,
                format!("<html><head>{meta}<title>Demo</title></head><body>{form}</body></html>"),
            )
        }
        ("GET", "/login") => {
            if !hardened {
                for name in ["next", "return_to", "redirect_to", "redirect", "url", "return"] {
                    if let Some(value) = query.get(name) {
                        if value.starts_with("http://") || value.starts_with("https://") || value.starts_with("//") {
                            return Response::redirect(value);
                        }
                    }
                }
                if let Some(referer) = headers.get("referer") {
                    if referer.contains("redirect-probe.invalid") {
                        return Response::redirect(referer);
                    }
                }
            }
            let form = if hardened {
                format!(
                    r#"<form method="post" action="/login"><input type="hidden" name="authenticity_token" value="{HARDENED_CSRF}"><input type="email" name="email"><input type="password" name="password"></form>"#
                )
            } else {
                r#"<form method="post" action="/login"><input type="email" name="email"><input type="password" name="password"></form>"#.to_string()
            };
            Response::html(200, format!("<html><body>{form}</body></html>"))
        }
        ("GET", "/after-login") => {
            if !hardened {
                if let Some(referer) = headers.get("referer") {
                    if referer.contains("redirect-probe.invalid") {
                        return Response::redirect(referer);
                    }
                }
            }
            Response::text(200, "ok")
        }
        ("POST", "/login") => {
            if hardened && !csrf_valid(headers, body) {
                return Response::json(422, serde_json::json!({"error": "InvalidAuthenticityToken"}));
            }
            Response::text(200, "Credenciales inválidas")
        }
        ("GET", "/admin/users") => {
            let Some((_user, role, _tenant)) = session else {
                return Response::json(401, serde_json::json!({"error": "no autenticado"}));
            };
            if hardened && role != "admin" {
                return Response::json(403, serde_json::json!({"error": "prohibido"}));
            }
            Response::json(200, serde_json::json!({"users": ["viewer_a", "viewer_b", "admin"]}))
        }
        ("GET", path) if path.starts_with("/api/projects/") => {
            let rest = path.trim_start_matches("/api/projects/");
            let Some((_user, role, tenant)) = session else {
                return Response::json(401, serde_json::json!({"error": "no autenticado"}));
            };
            if hardened {
                if rest.is_empty() || !rest.chars().all(|ch| ch.is_ascii_digit()) {
                    return Response::json(400, serde_json::json!({"error": "ID inválido"}));
                }
                let owner_tenant = match rest {
                    "1" => "tenant_a",
                    "2" => "tenant_b",
                    _ => "tenant_z",
                };
                if role != "admin" && tenant != owner_tenant {
                    return Response::json(403, serde_json::json!({"error": "prohibido"}));
                }
                let name = match rest {
                    "1" => "Proyecto Alfa".to_string(),
                    "2" => "Proyecto Beta".to_string(),
                    other => format!("Proyecto {other}"),
                };
                return Response::json(
                    200,
                    serde_json::json!({"id": rest, "tenant": owner_tenant, "name": name}),
                );
            }
            // Vulnerable: coercion de "1x" a 1 y sin control de tenant.
            let digits: String = rest.chars().take_while(|ch| ch.is_ascii_digit()).collect();
            if digits.is_empty() {
                return Response::json(404, serde_json::json!({"error": "no encontrado"}));
            }
            let (name, owner_tenant, owner) = match digits.as_str() {
                "1" => ("Proyecto Alfa".to_string(), "tenant_a", "viewer_a"),
                "2" => ("Proyecto Beta".to_string(), "tenant_b", "viewer_b"),
                other => (format!("Proyecto {other}"), "tenant_x", "otro"),
            };
            // Vulnerable: "1x" se coerciona a 1 y devuelve exactamente el mismo objeto.
            Response::json(
                200,
                serde_json::json!({"id": digits, "tenant": owner_tenant, "name": name, "owner": owner}),
            )
        }
        ("GET", path) if path.starts_with("/api/items/") => {
            let rest = path.trim_start_matches("/api/items/");
            let Some((_user, _role, tenant)) = session else {
                return Response::json(401, serde_json::json!({"error": "no autenticado"}));
            };
            if hardened {
                if rest == "1" {
                    return Response::json(200, serde_json::json!({"id": "1", "tenant": "tenant_a"}));
                }
                if rest == "2" {
                    return Response::json(403, serde_json::json!({"error": "prohibido"}));
                }
                if rest.len() == 36 && rest.chars().all(|ch| ch.is_ascii_hexdigit() || ch == '-') {
                    return Response::json(404, serde_json::json!({"error": "no encontrado"}));
                }
                return Response::json(400, serde_json::json!({"error": "ID inválido"}));
            }
            if rest.is_empty() {
                return Response::json(404, serde_json::json!({"error": "no encontrado"}));
            }
            Response::json(
                200,
                serde_json::json!({"id": rest, "tenant": "tenant_b", "tenant_actual": tenant}),
            )
        }
        ("GET", "/api/profile") => {
            let Some(_session) = session else {
                return Response::json(401, serde_json::json!({"error": "no autenticado"}));
            };
            let profile = state.profile.lock().expect("profile lock");
            Response::json(
                200,
                serde_json::json!({"name": profile.0, "role": profile.1, "tenant_id": profile.2}),
            )
        }
        ("PATCH", "/api/profile") | ("PUT", "/api/profile") | ("POST", "/api/profile") => {
            let Some(_session) = session else {
                return Response::json(401, serde_json::json!({"error": "no autenticado"}));
            };
            if hardened && !csrf_valid(headers, body) {
                return Response::json(422, serde_json::json!({"error": "InvalidAuthenticityToken"}));
            }
            let value = json_body(body);
            let mut profile = state.profile.lock().expect("profile lock");
            if let Some(name) = value.get("name").and_then(|item| item.as_str()) {
                profile.0 = name.to_string();
            }
            if !hardened {
                if let Some(role) = value.get("role").and_then(|item| item.as_str()) {
                    profile.1 = role.to_string();
                }
                if let Some(tenant) = value.get("tenant_id").and_then(|item| item.as_str()) {
                    profile.2 = tenant.to_string();
                }
            }
            Response::json(
                200,
                serde_json::json!({"name": profile.0, "role": profile.1, "tenant_id": profile.2}),
            )
        }
        ("POST", "/api/coupons/redeem") => {
            if hardened && session.is_some() && !csrf_valid(headers, body) {
                return Response::json(422, serde_json::json!({"error": "InvalidAuthenticityToken"}));
            }
            if hardened {
                let mut redeemed = state.redeemed.lock().expect("redeem lock");
                if *redeemed == 0 {
                    *redeemed = 1;
                    return Response::json(200, serde_json::json!({"status": "redeemed"}));
                }
                return Response::json(409, serde_json::json!({"error": "ya canjeado"}));
            }
            // Vulnerable: lectura y escritura no atómicas con ventana de carrera.
            let already = {
                let redeemed = state.redeemed.lock().expect("redeem lock");
                *redeemed >= 1
            };
            if already {
                return Response::json(409, serde_json::json!({"error": "ya canjeado"}));
            }
            thread::sleep(Duration::from_millis(70));
            let mut redeemed = state.redeemed.lock().expect("redeem lock");
            *redeemed += 1;
            Response::json(200, serde_json::json!({"status": "redeemed"}))
        }
        ("POST", "/api/password/forgot") => {
            if hardened && session.is_some() && !csrf_valid(headers, body) {
                return Response::json(422, serde_json::json!({"error": "InvalidAuthenticityToken"}));
            }
            Response::json(200, serde_json::json!({"ok": true, "token": RESET_TOKEN}))
        }
        ("POST", "/api/password/reset") => {
            if hardened && session.is_some() && !csrf_valid(headers, body) {
                return Response::json(422, serde_json::json!({"error": "InvalidAuthenticityToken"}));
            }
            let value = json_body(body);
            let token = value.get("token").and_then(|item| item.as_str()).unwrap_or("");
            if token != RESET_TOKEN {
                return Response::json(400, serde_json::json!({"error": "token inválido"}));
            }
            if hardened {
                let mut used = state.used_reset_tokens.lock().expect("tokens lock");
                if used.insert(token.to_string()) {
                    return Response::json(200, serde_json::json!({"ok": true}));
                }
                return Response::json(410, serde_json::json!({"error": "token ya utilizado"}));
            }
            Response::json(200, serde_json::json!({"ok": true}))
        }
        ("GET", "/api/limited") => {
            let key = if hardened {
                "peer:127.0.0.1".to_string()
            } else {
                headers
                    .get("x-forwarded-for")
                    .cloned()
                    .unwrap_or_else(|| "peer:127.0.0.1".to_string())
            };
            let count = {
                let mut rate = state.rate.lock().expect("rate lock");
                let entry = rate.entry(key).or_insert(0);
                *entry += 1;
                *entry
            };
            if count > 2 {
                let response = Response::json(429, serde_json::json!({"error": "demasiadas peticiones"}));
                return if hardened {
                    response.header("Retry-After", "60")
                } else {
                    response
                };
            }
            Response::text(200, "ok")
        }
        _ => Response::text(404, "not found"),
    }
}
