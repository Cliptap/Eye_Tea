//! Motor HTTP nativo: un solo GET principal, chequeos de cabeceras/cookies,
//! CORS, CSRF heuristico y sondas GET seguras a rutas conocidas (Rails,
//! WordPress, Spring, archivos sensibles). Respeta el alcance: solo sigue
//! redirecciones dentro del mismo origen.

use crate::{merge_stacks, NativeFinding, StackDetection};
use regex::Regex;
use reqwest::blocking::Client;
use reqwest::header::HeaderMap;
use reqwest::Method;
use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::time::Duration;
use url::Url;

const MAX_BODY_BYTES: usize = 600_000;
const MAX_REDIRECTS: usize = 5;
const PROBE_DELAY_MS: u64 = 45;
const USER_AGENT: &str = "ComplianceHarness-Native/0.3 (authorized-security-assessment)";

pub struct WebOutcome {
    pub findings: Vec<NativeFinding>,
    pub observations: Vec<String>,
    pub stacks: Vec<StackDetection>,
}

#[derive(Debug, Clone)]
struct Fetched {
    status: u16,
    headers: HeaderMap,
    body: String,
    final_url: String,
    redirects: Vec<(u16, String)>,
}

pub fn validate_url(target: &str) -> Result<String, String> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err("Indica una URL objetivo http(s).".to_string());
    }
    if trimmed.len() > 2048 {
        return Err("La URL es demasiado larga.".to_string());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '"' | '\'' | '`' | '\\'))
    {
        return Err("La URL contiene caracteres no permitidos.".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|_| "La URL no es válida.".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("La URL debe comenzar con http:// o https://.".to_string());
    }
    let host = parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| "La URL no tiene un host válido.".to_string())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("La URL objetivo no debe incluir credenciales.".to_string());
    }
    if crate::network::is_blocked_host(host) {
        return Err("La URL apunta a un host de metadatos o link-local bloqueado.".to_string());
    }
    Ok(trimmed.to_string())
}

fn build_client(timeout_secs: u64) -> Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .connect_timeout(Duration::from_secs(6))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(USER_AGENT)
        .build()
        .map_err(|error| format!("No se pudo inicializar el cliente HTTP: {error}"))
}

fn fetch(
    client: &Client,
    method: Method,
    url: &str,
    extra_headers: &[(&str, &str)],
    follow_same_origin: bool,
    max_redirects: usize,
    read_body: bool,
) -> Result<Fetched, String> {
    let mut current = Url::parse(url).map_err(|error| format!("URL inválida: {error}"))?;
    let origin = current.origin();
    let mut redirects: Vec<(u16, String)> = Vec::new();

    for _ in 0..=max_redirects {
        let mut request = client.request(method.clone(), current.clone());
        for (name, value) in extra_headers {
            request = request.header(*name, *value);
        }
        let response = request
            .send()
            .map_err(|error| format!("No se pudo conectar con {current}: {error}"))?;
        let status = response.status().as_u16();
        let headers = response.headers().clone();

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = header_first(&headers, "location") {
                let next = current
                    .join(&location)
                    .map_err(|error| format!("Redirección inválida: {error}"))?;
                redirects.push((status, next.to_string()));
                if follow_same_origin && next.origin() == origin && redirects.len() <= max_redirects {
                    current = next;
                    continue;
                }
                return Ok(Fetched {
                    status,
                    headers,
                    body: String::new(),
                    final_url: current.to_string(),
                    redirects,
                });
            }
        }

        let body = if read_body {
            let mut buffer = Vec::new();
            let _ = response.take(MAX_BODY_BYTES as u64).read_to_end(&mut buffer);
            String::from_utf8_lossy(&buffer).to_string()
        } else {
            String::new()
        };
        return Ok(Fetched {
            status,
            headers,
            body,
            final_url: current.to_string(),
            redirects,
        });
    }

    Err("Demasiadas redirecciones.".to_string())
}

fn header_first(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(name)
        .iter()
        .next()
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
        .filter(|value| !value.trim().is_empty())
}

fn header_joined(headers: &HeaderMap, name: &str) -> Option<String> {
    let values: Vec<String> = headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok().map(str::to_string))
        .filter(|value| !value.trim().is_empty())
        .collect();
    if values.is_empty() {
        None
    } else {
        Some(values.join(", "))
    }
}

fn header_values(headers: &HeaderMap, name: &str) -> Vec<String> {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok().map(str::to_string))
        .collect()
}

fn sanitize_cookie(cookie: &str) -> String {
    let parts: Vec<&str> = cookie.split(';').collect();
    let first = parts.first().copied().unwrap_or(cookie).trim();
    let name = first.split('=').next().unwrap_or("cookie").trim();
    let mut output = format!("{name}=<redactado>");
    for attr in parts.iter().skip(1) {
        let attr = attr.trim();
        if !attr.is_empty() {
            output.push_str("; ");
            output.push_str(attr);
        }
    }
    output
}

fn cookie_name(cookie: &str) -> String {
    cookie
        .split(';')
        .next()
        .unwrap_or(cookie)
        .split('=')
        .next()
        .unwrap_or("cookie")
        .trim()
        .to_string()
}

pub fn assess(target: &str) -> Result<WebOutcome, String> {
    let start_url = validate_url(target)?;
    let client = build_client(14)?;
    let probe_client = build_client(8)?;

    let main = fetch(&client, Method::GET, &start_url, &[], true, MAX_REDIRECTS, true)?;
    let final_parsed = Url::parse(&main.final_url).map_err(|error| error.to_string())?;
    let final_https = final_parsed.scheme() == "https";
    let initial_https = start_url.to_ascii_lowercase().starts_with("https://");

    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let mut stacks: Vec<StackDetection> = Vec::new();
    let mut stack_evidence: BTreeMap<&'static str, (&'static str, &'static str, Vec<String>)> =
        BTreeMap::new();

    observations.push(format!(
        "GET {} -> HTTP {} (respuesta final {}).",
        start_url, main.status, main.final_url
    ));
    if !main.redirects.is_empty() {
        let chain: Vec<String> = main
            .redirects
            .iter()
            .map(|(status, location)| format!("{status} -> {location}"))
            .collect();
        observations.push(format!("Redirecciones: {}", chain.join(" | ")));
    }
    let cross_origin_redirect = main
        .redirects
        .iter()
        .any(|(_, location)| !same_origin(&final_parsed, location));
    if cross_origin_redirect {
        observations.push(
            "Se detectó una redirección a otro origen; no se siguió para respetar el alcance."
                .to_string(),
        );
    }

    // ------------------------------------------------------------------
    // HTTPS / cabeceras de seguridad
    // ------------------------------------------------------------------
    if !initial_https && !final_https {
        let redirected_https = main
            .redirects
            .iter()
            .any(|(_, location)| location.to_ascii_lowercase().starts_with("https://"));
        if !redirected_https {
            findings.push(
                NativeFinding::new(
                    "web",
                    "transport",
                    "Objetivo servido sin HTTPS",
                    "MEDIUM",
                    "confirmed",
                    "La URL final no usa HTTPS ni redirige a HTTPS; credenciales y datos personales podrían viajar sin cifrado.",
                    "Fuerza HTTPS con redirección 301 desde HTTP y HSTS; revisa contenido mixto.",
                )
                .at_url(main.final_url.clone())
                .control("CORE-CHECK-002")
                .cwe("CWE-319")
                .source("native-web"),
            );
        }
    }

    let headers = &main.headers;
    let csp = header_joined(headers, "content-security-policy");
    match &csp {
        None => findings.push(
            NativeFinding::new(
                "web",
                "headers",
                "Falta Content-Security-Policy",
                "MEDIUM",
                "confirmed",
                "La respuesta no define Content-Security-Policy, lo que facilita XSS y la carga de terceros no controlados.",
                "Define una CSP restrictiva (default-src 'self'; evita unsafe-inline/unsafe-eval) y ajusta solo las fuentes necesarias.",
            )
            .at_url(main.final_url.clone())
            .evidence("Cabecera Content-Security-Policy ausente")
            .control("CORE-CHECK-001")
            .cwe("CWE-1021")
            .source("native-web"),
        ),
        Some(value) => {
            let lower = value.to_ascii_lowercase();
            let unsafe_inline = lower.contains("unsafe-inline");
            let unsafe_eval = lower.contains("unsafe-eval");
            let wildcard_script = lower
                .split(';')
                .any(|directive| directive.trim_start().starts_with("script-src") && directive.contains('*'));
            if unsafe_inline || unsafe_eval || wildcard_script {
                let mut flags: Vec<&str> = Vec::new();
                if unsafe_inline {
                    flags.push("unsafe-inline");
                }
                if unsafe_eval {
                    flags.push("unsafe-eval");
                }
                if wildcard_script {
                    flags.push("script-src con *");
                }
                findings.push(
                    NativeFinding::new(
                        "web",
                        "headers",
                        "Content-Security-Policy débil",
                        "MEDIUM",
                        "potential",
                        format!(
                            "La CSP contiene directivas débiles ({}), lo que reduce la protección contra XSS.",
                            flags.join(", ")
                        ),
                        "Elimina unsafe-inline/unsafe-eval usando nonces o hashes y restringe script-src a orígenes propios.",
                    )
                    .at_url(main.final_url.clone())
                    .evidence(format!("content-security-policy: {}", truncate(&value, 200)))
                    .control("CORE-CHECK-001")
                    .cwe("CWE-1021")
                    .source("native-web"),
                );
            }
        }
    }

    if final_https {
        match header_first(headers, "strict-transport-security") {
            None => findings.push(
                NativeFinding::new(
                    "web",
                    "headers",
                    "Falta Strict-Transport-Security (HSTS)",
                    "MEDIUM",
                    "confirmed",
                    "El sitio HTTPS no declara HSTS; un primer acceso por HTTP podría ser interceptado antes de la redirección.",
                    "Envía Strict-Transport-Security con max-age de al menos 6 meses e includeSubDomains cuando aplique.",
                )
                .at_url(main.final_url.clone())
                .evidence("Cabecera Strict-Transport-Security ausente")
                .control("CORE-CHECK-002")
                .cwe("CWE-319")
                .source("native-web"),
            ),
            Some(value) => {
                let lower = value.to_ascii_lowercase();
                let max_age = lower
                    .split(';')
                    .find_map(|part| part.trim().strip_prefix("max-age="))
                    .and_then(|number| number.trim().parse::<u64>().ok());
                match max_age {
                    Some(age) if age >= 15_552_000 => {}
                    _ => {
                        let mut finding = NativeFinding::new(
                            "web",
                            "headers",
                            "HSTS con duración insuficiente",
                            "LOW",
                            "potential",
                            "La cabecera HSTS falta o tiene max-age menor a 180 días.",
                            "Configura max-age=31536000; includeSubDomains; preload cuando todos los subdominios usen HTTPS.",
                        )
                        .at_url(main.final_url.clone())
                        .evidence(format!("strict-transport-security: {}", truncate(&value, 160)))
                        .control("CORE-CHECK-002")
                        .cwe("CWE-319")
                        .source("native-web");
                        if !lower.contains("includesubdomains") {
                            finding = finding.evidence(format!(
                                "strict-transport-security: {} (sin includeSubDomains)",
                                truncate(&value, 150)
                            ));
                        }
                        findings.push(finding);
                    }
                }
            }
        }
    }

    if !header_first(headers, "x-content-type-options")
        .map(|value| value.eq_ignore_ascii_case("nosniff"))
        .unwrap_or(false)
    {
        findings.push(
            NativeFinding::new(
                "web",
                "headers",
                "Falta X-Content-Type-Options: nosniff",
                "LOW",
                "confirmed",
                "El navegador podría interpretar respuestas con un tipo MIME distinto al declarado.",
                "Añade la cabecera X-Content-Type-Options: nosniff en todas las respuestas.",
            )
            .at_url(main.final_url.clone())
            .control("CORE-CHECK-001")
            .cwe("CWE-436")
            .source("native-web"),
        );
    }

    let csp_has_frame_ancestors = csp
        .as_deref()
        .map(|value| value.to_ascii_lowercase().contains("frame-ancestors"))
        .unwrap_or(false);
    if header_first(headers, "x-frame-options").is_none() && !csp_has_frame_ancestors {
        findings.push(
            NativeFinding::new(
                "web",
                "headers",
                "Sin protección contra clickjacking",
                "LOW",
                "confirmed",
                "No hay X-Frame-Options ni frame-ancestors en la CSP; la página podría incrustarse en un iframe ajeno.",
                "Usa Content-Security-Policy: frame-ancestors 'none' o X-Frame-Options: DENY según el caso.",
            )
            .at_url(main.final_url.clone())
            .control("CORE-CHECK-001")
            .cwe("CWE-1021")
            .source("native-web"),
        );
    }

    if header_first(headers, "referrer-policy").is_none() {
        findings.push(
            NativeFinding::new(
                "web",
                "headers",
                "Falta Referrer-Policy",
                "LOW",
                "confirmed",
                "Sin Referrer-Policy, las URLs con tokens, búsquedas o datos personales pueden filtrarse en Referer hacia terceros.",
                "Configura Referrer-Policy: no-referrer o strict-origin-when-cross-origin.",
            )
            .at_url(main.final_url.clone())
            .control("CORE-CHECK-002")
            .cwe("CWE-200")
            .source("native-web"),
        );
    }

    if header_first(headers, "permissions-policy").is_none() {
        findings.push(
            NativeFinding::new(
                "web",
                "headers",
                "Falta Permissions-Policy",
                "INFO",
                "confirmed",
                "No se restringen explícitamente cámara, micrófono, geolocalización y otras capacidades del navegador.",
                "Añade Permissions-Policy deshabilitando las funciones que la aplicación no utilice.",
            )
            .at_url(main.final_url.clone())
            .control("CORE-CHECK-001")
            .source("native-web"),
        );
    }

    if let Some(powered_by) = header_first(headers, "x-powered-by") {
        let lower = powered_by.to_ascii_lowercase();
        if lower.contains("express") {
            add_stack(&mut stack_evidence, "express", "Express (Node.js)", "high", "cabecera X-Powered-By: Express");
        } else if lower.contains("next.js") {
            add_stack(&mut stack_evidence, "nextjs", "Next.js", "high", "cabecera X-Powered-By: Next.js");
        } else if lower.contains("php") {
            add_stack(&mut stack_evidence, "php", "PHP", "medium", "cabecera X-Powered-By con PHP");
        } else if lower.contains("asp.net") {
            add_stack(&mut stack_evidence, "aspnet", "ASP.NET", "high", "cabecera X-Powered-By: ASP.NET");
        }
        findings.push(
            NativeFinding::new(
                "web",
                "disclosure",
                "Cabecera X-Powered-By expone tecnología",
                "LOW",
                "confirmed",
                format!("La respuesta revela la tecnología del servidor mediante X-Powered-By: {powered_by}."),
                "Desactiva X-Powered-By (por ejemplo app.disable('x-powered-by') en Express o expose_php=Off en PHP).",
            )
            .at_url(main.final_url.clone())
            .evidence(format!("x-powered-by: {}", truncate(&powered_by, 120)))
            .source("native-web"),
        );
    }
    if let Some(server) = header_first(headers, "server") {
        observations.push(format!("Servidor declarado: {server}"));
        let lower = server.to_ascii_lowercase();
        if lower.contains("puma") || lower.contains("passenger") || lower.contains("unicorn") || lower.contains("thin") {
            add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "medium", format!("servidor Rack/Puma detectado: {server}"));
        }
        if server.chars().any(|ch| ch.is_ascii_digit()) {
            findings.push(
                NativeFinding::new(
                    "web",
                    "disclosure",
                    "Cabecera Server expone versión",
                    "LOW",
                    "confirmed",
                    format!("La cabecera Server revela versión/tecnología: {server}."),
                    "Minimiza la información de versión en la cabecera Server y mantenla actualizada.",
                )
                .at_url(main.final_url.clone())
                .evidence(format!("server: {}", truncate(&server, 120)))
                .source("native-web"),
            );
        }
    }
    for header_name in ["x-runtime", "x-request-id", "x-rails"] {
        if header_first(headers, header_name).is_some() {
            observations.push(format!("Cabecera {header_name} presente (posible Rails/Rack)."));
            if header_name == "x-runtime" {
                add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "medium", "cabecera x-runtime");
            }
        }
    }

    // Cookies
    let set_cookies = header_values(headers, "set-cookie");
    if !set_cookies.is_empty() {
        observations.push(format!("Cookies emitidas: {}", set_cookies.len()));
        let mut seen: HashSet<String> = HashSet::new();
        for cookie in &set_cookies {
            let name = cookie_name(cookie);
            let lower = cookie.to_ascii_lowercase();
            if !lower.contains("httponly") && seen.insert(format!("{name}-httponly")) {
                findings.push(
                    NativeFinding::new(
                        "web",
                        "cookies",
                        format!("Cookie '{name}' sin HttpOnly"),
                        "MEDIUM",
                        "confirmed",
                        format!("La cookie '{name}' puede leerse desde JavaScript, lo que facilita el robo de sesión ante un XSS."),
                        "Marca las cookies de sesión como HttpOnly y evita almacenar datos personales en ellas.",
                    )
                    .at_url(main.final_url.clone())
                    .evidence(sanitize_cookie(cookie))
                    .control("CORE-CHECK-002")
                    .cwe("CWE-1004")
                    .source("native-web"),
                );
            }
            if final_https && !lower.contains("secure") && seen.insert(format!("{name}-secure")) {
                findings.push(
                    NativeFinding::new(
                        "web",
                        "cookies",
                        format!("Cookie '{name}' sin Secure"),
                        "MEDIUM",
                        "confirmed",
                        format!("La cookie '{name}' puede enviarse también por HTTP en claro."),
                        "Añade el atributo Secure a todas las cookies cuando el sitio se sirve por HTTPS.",
                    )
                    .at_url(main.final_url.clone())
                    .evidence(sanitize_cookie(cookie))
                    .control("CORE-CHECK-002")
                    .cwe("CWE-614")
                    .source("native-web"),
                );
            }
            if !lower.contains("samesite") && seen.insert(format!("{name}-samesite")) {
                findings.push(
                    NativeFinding::new(
                        "web",
                        "cookies",
                        format!("Cookie '{name}' sin SameSite"),
                        "LOW",
                        "confirmed",
                        format!("La cookie '{name}' no declara SameSite, lo que amplía la superficie de CSRF."),
                        "Declara SameSite=Lax o Strict según el flujo de la aplicación.",
                    )
                    .at_url(main.final_url.clone())
                    .evidence(sanitize_cookie(cookie))
                    .control("CORE-CHECK-001")
                    .cwe("CWE-1275")
                    .source("native-web"),
                );
            }
            if lower.contains("samesite=none") && !lower.contains("secure") && seen.insert(format!("{name}-none")) {
                findings.push(
                    NativeFinding::new(
                        "web",
                        "cookies",
                        format!("Cookie '{name}' con SameSite=None sin Secure"),
                        "MEDIUM",
                        "confirmed",
                        "SameSite=None exige Secure; sin él la cookie puede rechazarse o viajar sin protección.",
                        "Añade Secure o cambia SameSite a Lax/Strict.",
                    )
                    .at_url(main.final_url.clone())
                    .evidence(sanitize_cookie(cookie))
                    .control("CORE-CHECK-002")
                    .cwe("CWE-614")
                    .source("native-web"),
                );
            }
            if lower.contains("laravel_session") {
                add_stack(&mut stack_evidence, "laravel", "Laravel (PHP)", "high", "cookie laravel_session");
            } else if lower.contains("csrftoken") {
                add_stack(&mut stack_evidence, "django", "Django (Python)", "medium", "cookie csrftoken");
            } else if name.starts_with('_') && name.ends_with("_session") {
                add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "medium", "cookie de sesión _*_session");
            } else if lower.contains("asp.net_sessionid") || lower.contains(".aspnetcore") {
                add_stack(&mut stack_evidence, "aspnet", "ASP.NET", "high", "cookie de sesión ASP.NET");
            } else if lower.contains("phpsessid") {
                add_stack(&mut stack_evidence, "php", "PHP", "medium", "cookie PHPSESSID");
            }
        }
    }

    // ------------------------------------------------------------------
    // CORS
    // ------------------------------------------------------------------
    let probe_origin = "https://cors-probe.invalid";
    let mut cors_flagged_high = false;
    if let Ok(cors_response) = fetch(
        &client,
        Method::GET,
        &main.final_url,
        &[("Origin", probe_origin)],
        false,
        0,
        false,
    ) {
        let acao = header_first(&cors_response.headers, "access-control-allow-origin");
        let acac = header_first(&cors_response.headers, "access-control-allow-credentials")
            .map(|value| value.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if let Some(acao_value) = acao {
            let wildcard = acao_value.trim() == "*";
            let reflected = acao_value.trim() == probe_origin;
            if acac && (wildcard || reflected) {
                cors_flagged_high = true;
                findings.push(
                    NativeFinding::new(
                        "web",
                        "cors",
                        "CORS permite cualquier origen con credenciales",
                        "HIGH",
                        "confirmed",
                        if wildcard {
                            "Access-Control-Allow-Origin: * combinado con Access-Control-Allow-Credentials: true permite leer respuestas autenticadas desde cualquier sitio."
                        } else {
                            "El servidor refleja un Origin arbitrario y permite credenciales, exponiendo respuestas autenticadas a sitios de terceros."
                        },
                        "Usa una lista blanca estricta de orígenes, no reflejes el header Origin sin validar y no combines * con credenciales.",
                    )
                    .at_url(main.final_url.clone())
                    .evidence(format!("Access-Control-Allow-Origin: {acao_value}; Allow-Credentials: true (Origin de prueba {probe_origin})"))
                    .control("CORE-CHECK-003")
                    .cwe("CWE-942")
                    .source("native-web"),
                );
            } else if reflected && !acac {
                findings.push(
                    NativeFinding::new(
                        "web",
                        "cors",
                        "CORS refleja orígenes arbitrarios",
                        "LOW",
                        "potential",
                        "El servidor refleja el Origin recibido sin credenciales; revisa si alguna respuesta no pública depende de cookies o IP.",
                        "Valida Origin contra una lista blanca y evita reflejarlo de forma genérica.",
                    )
                    .at_url(main.final_url.clone())
                    .evidence(format!("Access-Control-Allow-Origin: {acao_value} (Origin de prueba {probe_origin})"))
                    .control("CORE-CHECK-003")
                    .cwe("CWE-942")
                    .source("native-web"),
                );
            } else if wildcard && !acac {
                observations.push("CORS público: Access-Control-Allow-Origin: * sin credenciales.".to_string());
            } else {
                observations.push(format!("CORS: Access-Control-Allow-Origin: {acao_value}"));
            }
        } else {
            observations.push("CORS: la respuesta no incluye Access-Control-Allow-Origin para un Origin externo.".to_string());
        }

        if let Ok(preflight) = fetch(
            &client,
            Method::OPTIONS,
            &main.final_url,
            &[
                ("Origin", probe_origin),
                ("Access-Control-Request-Method", "POST"),
                ("Access-Control-Request-Headers", "content-type"),
            ],
            false,
            0,
            false,
        ) {
            let p_acao = header_first(&preflight.headers, "access-control-allow-origin");
            let methods = header_first(&preflight.headers, "access-control-allow-methods").unwrap_or_default();
            if let Some(value) = &p_acao {
                observations.push(format!(
                    "Preflight OPTIONS: HTTP {} · Allow-Origin: {} · Allow-Methods: {}",
                    preflight.status,
                    value,
                    if methods.is_empty() { "(vacío)" } else { methods.as_str() }
                ));
                let p_acac = header_first(&preflight.headers, "access-control-allow-credentials")
                    .map(|v| v.eq_ignore_ascii_case("true"))
                    .unwrap_or(false);
                if !cors_flagged_high && p_acac && (value.trim() == "*" || value.trim() == probe_origin) {
                    findings.push(
                        NativeFinding::new(
                            "web",
                            "cors",
                            "Preflight CORS permisivo con credenciales",
                            "HIGH",
                            "confirmed",
                            "La respuesta OPTIONS autoriza el Origin de prueba con credenciales, permitiendo peticiones autenticadas desde cualquier sitio.",
                            "Restringe Access-Control-Allow-Origin a orígenes confiables y limita métodos/headers permitidos.",
                        )
                        .at_url(main.final_url.clone())
                        .evidence(format!("OPTIONS {} -> Allow-Origin: {}; Allow-Methods: {}; Allow-Credentials: true", preflight.status, value, methods))
                        .control("CORE-CHECK-003")
                        .cwe("CWE-942")
                        .source("native-web"),
                    );
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // CSRF heuristico en formularios HTML
    // ------------------------------------------------------------------
    let forms = extract_post_forms(&main.body);
    if !forms.is_empty() {
        observations.push(format!("Formularios POST en la página principal: {}", forms.len()));
        let mut seen_actions: HashSet<String> = HashSet::new();
        let mut count = 0;
        for form in &forms {
            if form.has_token {
                continue;
            }
            let key = form.action.clone().unwrap_or_default();
            if !seen_actions.insert(key.clone()) || count >= 6 {
                continue;
            }
            count += 1;
            let action_text = if key.is_empty() { "(misma URL)" } else { key.as_str() };
            let login_like = {
                let lower = key.to_ascii_lowercase();
                lower.contains("login") || lower.contains("sign_in") || lower.contains("signin") || lower.contains("session")
            };
            findings.push(
                NativeFinding::new(
                    "web",
                    "csrf",
                    if login_like {
                        "Formulario de login POST sin token CSRF visible"
                    } else {
                        "Formulario POST sin token CSRF visible"
                    },
                    "MEDIUM",
                    "potential",
                    format!(
                        "El formulario POST hacia '{action_text}' no incluye un campo oculto de token CSRF reconocible (authenticity_token, _token, csrfmiddlewaretoken, __RequestVerificationToken). Puede ser un falso positivo si el token se añade por JavaScript."
                    ),
                    "Incluye un token CSRF por sesión en todos los formularios POST y verifícalo en el servidor (protect_from_forgery / middleware CSRF).",
                )
                .at_url(main.final_url.clone())
                .evidence(format!("form method=post action={}", truncate(action_text, 120)))
                .control("CORE-CHECK-003")
                .cwe("CWE-352")
                .source("native-web"),
            );
        }
    }

    // Evidencia de stack desde el HTML principal
    let body_lower = main.body.to_ascii_lowercase();
    if body_lower.contains("csrf-param") && body_lower.contains("authenticity_token") {
        add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "high", "meta csrf-param=authenticity_token");
    }
    if body_lower.contains("csrf-token") && (body_lower.contains("rails-ujs") || body_lower.contains("actioncable") || body_lower.contains("turbo")) {
        add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "high", "meta csrf-token con rails-ujs/turbo/actioncable");
    }
    if body_lower.contains("/wp-content/") || body_lower.contains("/wp-includes/") || body_lower.contains("wp-emoji") {
        add_stack(&mut stack_evidence, "wordpress", "WordPress (PHP)", "high", "recursos /wp-content/ o /wp-includes/");
    }
    if body_lower.contains("__next_data__") || body_lower.contains("/_next/static/") {
        add_stack(&mut stack_evidence, "nextjs", "Next.js", "high", "__NEXT_DATA__ o /_next/static/");
    }
    if body_lower.contains("ng-version") || body_lower.contains("ng-app") {
        add_stack(&mut stack_evidence, "angular", "Angular", "medium", "atributos ng-version/ng-app");
    }
    if body_lower.contains("csrfmiddlewaretoken") {
        add_stack(&mut stack_evidence, "django", "Django (Python)", "high", "input csrfmiddlewaretoken");
    }
    if body_lower.contains("data-turbo") || body_lower.contains("data-turbolinks") {
        add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "medium", "atributos data-turbo/turbolinks");
    }
    if body_lower.contains("__requestverificationtoken") || body_lower.contains("__viewstate") {
        add_stack(&mut stack_evidence, "aspnet", "ASP.NET", "high", "__RequestVerificationToken o __VIEWSTATE");
    }
    if let Some(generator) = extract_meta_generator(&main.body) {
        observations.push(format!("Meta generator: {generator}"));
        if generator.to_ascii_lowercase().contains("wordpress") {
            add_stack(&mut stack_evidence, "wordpress", "WordPress (PHP)", "high", format!("meta generator: {generator}"));
        }
    }

    // ------------------------------------------------------------------
    // Sondas GET seguras (solo mismo origen, sin seguir redirecciones)
    // ------------------------------------------------------------------
    let mut origin_base = final_parsed.clone();
    origin_base.set_path("/");
    origin_base.set_query(None);
    origin_base.set_fragment(None);
    let mut probes_run = 0usize;

    let probe = |path: &str| -> Option<Fetched> {
        let url = origin_base.join(path).ok()?;
        fetch(&probe_client, Method::GET, url.as_str(), &[], false, 0, true).ok()
    };

    // Probe helper closure cannot mutate probes_run; use a small wrapper below.
    macro_rules! do_probe {
        ($path:expr) => {{
            probes_run += 1;
            let result = probe($path);
            std::thread::sleep(Duration::from_millis(PROBE_DELAY_MS));
            result
        }};
    }

    // --- .git/config ---
    if let Some(res) = do_probe!(".git/config") {
        if res.status == 200 && res.body.to_ascii_lowercase().contains("[core]") {
            findings.push(
                NativeFinding::new(
                    "web",
                    "exposure",
                    "Repositorio Git expuesto (.git/config)",
                    "CRITICAL",
                    "confirmed",
                    "El servidor publica .git/config; con ello pueden reconstruirse fuentes, historial y secretos del repositorio.",
                    "Bloquea el acceso a /.git en el servidor web, saca el repositorio del directorio público y rota credenciales si hubo exposición.",
                )
                .at_url(origin_base.join(".git/config").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200 con contenido [core] en /.git/config")
                .control("CORE-CHECK-002")
                .cwe("CWE-538")
                .source("native-web"),
            );
        }
    }

    // --- .env y variantes ---
    for env_path in [".env", ".env.local", ".env.production"] {
        if let Some(res) = do_probe!(env_path) {
            if res.status == 200 {
                let keys = detect_env_keys(&res.body);
                if !keys.is_empty() {
                    findings.push(
                        NativeFinding::new(
                            "web",
                            "exposure",
                            format!("Archivo {env_path} expuesto"),
                            "CRITICAL",
                            "confirmed",
                            format!(
                                "El servidor publica {env_path} con variables sensibles ({}). Los valores fueron redactados.",
                                keys.join(", ")
                            ),
                            "Elimina el archivo del directorio público, bloquea dotfiles en el servidor y rota todas las credenciales expuestas.",
                        )
                        .at_url(origin_base.join(env_path).map(|u| u.to_string()).unwrap_or_default())
                        .evidence(format!("HTTP 200; claves detectadas: {}", keys.join(", ")))
                        .control("CORE-CHECK-002")
                        .cwe("CWE-538")
                        .source("native-web"),
                    );
                }
            }
        }
    }

    // --- config/master.key ---
    if let Some(res) = do_probe!("config/master.key") {
        let trimmed = res.body.trim();
        if res.status == 200 && trimmed.len() >= 32 && trimmed.chars().take(32).all(|ch| ch.is_ascii_hexdigit()) {
            findings.push(
                NativeFinding::new(
                    "web",
                    "exposure",
                    "Rails master key expuesta (config/master.key)",
                    "CRITICAL",
                    "confirmed",
                    "El servidor publica config/master.key. Con esa clave se puede derivar secret_key_base y descifrar credenciales y cookies de Rails.",
                    "Bloquea /config y dotfiles, retira la clave del servidor público y rota secret_key_base, credenciales cifradas y cookies de sesión.",
                )
                .at_url(origin_base.join("config/master.key").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200; contenido de 32+ caracteres hexadecimales (redactado)")
                .control("CORE-CHECK-002")
                .cwe("CWE-321")
                .source("native-web"),
            );
        }
    }

    // --- Rails específicos ---
    if let Some(res) = do_probe!("rails/info/routes") {
        if res.status == 200 && looks_like_rails_routes(&res.body) {
            findings.push(
                NativeFinding::new(
                    "web",
                    "rails",
                    "Rutas Rails expuestas (/rails/info/routes)",
                    "HIGH",
                    "confirmed",
                    "El inspector de rutas de Rails está accesible y revela el mapa completo de endpoints y controladores.",
                    "Desactiva rutas de desarrollo en producción (config.consider_all_requests_local=false) y restringe /rails en el servidor.",
                )
                .at_url(origin_base.join("rails/info/routes").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200 con listado de rutas")
                .control("CORE-CHECK-002")
                .cwe("CWE-200")
                .source("native-web"),
            );
            add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "high", "endpoint /rails/info/routes accesible");
        }
    }
    if let Some(res) = do_probe!("rails/info/properties") {
        if res.status == 200 && looks_like_rails_properties(&res.body) {
            findings.push(
                NativeFinding::new(
                    "web",
                    "rails",
                    "Propiedades de Rails expuestas (/rails/info/properties)",
                    "HIGH",
                    "confirmed",
                    "El servidor muestra versiones de Rails, Ruby y Rack, y posiblemente configuración interna.",
                    "Desactiva consider_all_requests_local y el inspector de rutas/propiedades en producción; restringe /rails/info.",
                )
                .at_url(origin_base.join("rails/info/properties").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200 con propiedades de Rails/Rack")
                .control("CORE-CHECK-002")
                .cwe("CWE-200")
                .source("native-web"),
            );
            add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "high", "endpoint /rails/info/properties accesible");
        }
    }
    if let Some(res) = do_probe!("rails/mailers") {
        let lower = res.body.to_ascii_lowercase();
        if res.status == 200 && (lower.contains("mailers") || lower.contains("mailer")) && lower.contains("preview") {
            findings.push(
                NativeFinding::new(
                    "web",
                    "rails",
                    "Previews de mailers expuestos (/rails/mailers)",
                    "HIGH",
                    "confirmed",
                    "Rails Mailer Previews está accesible; puede filtrar correos, plantillas y datos de ejemplo.",
                    "Desactiva action_mailer.delivery_method/preview en producción y restringe /rails/mailers.",
                )
                .at_url(origin_base.join("rails/mailers").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200 con vistas de mailers")
                .control("CORE-CHECK-002")
                .cwe("CWE-200")
                .source("native-web"),
            );
            add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "high", "endpoint /rails/mailers accesible");
        }
    }
    if let Some(res) = do_probe!("__web_console") {
        let lower = res.body.to_ascii_lowercase();
        if res.status == 200 && (lower.contains("web console") || lower.contains("web-console") || lower.contains("__web_console")) {
            findings.push(
                NativeFinding::new(
                    "web",
                    "rails",
                    "Web Console de Rails accesible (/__web_console)",
                    "HIGH",
                    "confirmed",
                    "La consola web de Rails (web-console) está disponible en el servidor; puede permitir ejecución de código Ruby en el contexto de la app.",
                    "Elimina la gema web-console del grupo de producción y nunca la montes en servidores accesibles.",
                )
                .at_url(origin_base.join("__web_console").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200 con contenido de Web Console")
                .control("CORE-CHECK-002")
                .cwe("CWE-489")
                .source("native-web"),
            );
            add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "high", "endpoint /__web_console accesible");
        }
    }
    if let Some(res) = do_probe!("rails/conductor/action_mailbox/inbound_emails") {
        let lower = res.body.to_ascii_lowercase();
        if res.status == 200 && (lower.contains("action mailbox") || lower.contains("conductor") || lower.contains("inbound")) {
            findings.push(
                NativeFinding::new(
                    "web",
                    "rails",
                    "Rails Conductor / ActionMailbox expuesto",
                    "HIGH",
                    "confirmed",
                    "El panel Rails::Conductor de ActionMailbox está accesible y permite inyectar o procesar correos entrantes.",
                    "Desactiva las rutas de ActionMailbox Conductor en producción o protégelas con autenticación fuerte.",
                )
                .at_url(origin_base.join("rails/conductor/action_mailbox/inbound_emails").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200 con UI de Rails Conductor")
                .control("CORE-CHECK-002")
                .cwe("CWE-200")
                .source("native-web"),
            );
            add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "high", "endpoint Rails Conductor accesible");
        }
    }
    if let Some(res) = do_probe!("sidekiq") {
        let lower = res.body.to_ascii_lowercase();
        if res.status == 200 && lower.contains("sidekiq") {
            if lower.contains("sign in") || lower.contains("login") || lower.contains("password") {
                observations.push("Sidekiq Web responde 200 pero muestra pantalla de login.".to_string());
                add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "medium", "panel /sidekiq presente");
            } else {
                findings.push(
                    NativeFinding::new(
                        "web",
                        "rails",
                        "Panel Sidekiq accesible sin login visible",
                        "HIGH",
                        "confirmed",
                        "La interfaz web de Sidekiq responde sin una pantalla de autenticación aparente; podría exponer colas, argumentos de trabajos y datos personales.",
                        "Protege /sidekiq con autenticación fuerte (Basic Auth/SSO) o restringe el acceso por red/VPN.",
                    )
                    .at_url(origin_base.join("sidekiq").map(|u| u.to_string()).unwrap_or_default())
                    .evidence("HTTP 200 con UI de Sidekiq sin formulario de login")
                    .control("CORE-CHECK-003")
                    .cwe("CWE-306")
                    .source("native-web"),
                );
                add_stack(&mut stack_evidence, "rails", "Rails (Ruby)", "high", "panel /sidekiq accesible sin login");
            }
        }
    }
    if let Some(res) = do_probe!("config/database.yml") {
        let lower = res.body.to_ascii_lowercase();
        if res.status == 200 && lower.contains("adapter:") && (lower.contains("password") || lower.contains("production:")) {
            findings.push(
                NativeFinding::new(
                    "web",
                    "exposure",
                    "Configuración de base de datos Rails expuesta (config/database.yml)",
                    "CRITICAL",
                    "confirmed",
                    "El servidor publica config/database.yml con adaptadores y posibles credenciales de base de datos (valores redactados).",
                    "Bloquea /config en el servidor, retira el archivo del directorio público y rota las credenciales de la base de datos.",
                )
                .at_url(origin_base.join("config/database.yml").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200; contiene adapter y password/production (valores redactados)")
                .control("CORE-CHECK-002")
                .cwe("CWE-538")
                .source("native-web"),
            );
        }
    }
    if let Some(res) = do_probe!("Gemfile") {
        let lower = res.body.to_ascii_lowercase();
        if res.status == 200 && lower.contains("source") && lower.contains("gem ") {
            findings.push(
                NativeFinding::new(
                    "web",
                    "exposure",
                    "Gemfile expuesto",
                    "MEDIUM",
                    "confirmed",
                    "El servidor publica el Gemfile con la lista de dependencias y posibles fuentes o ramas privadas.",
                    "Impide el acceso a /Gemfile y otros archivos de proyecto en el servidor web.",
                )
                .at_url(origin_base.join("Gemfile").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200 con contenido de Gemfile")
                .control("CORE-CHECK-002")
                .cwe("CWE-538")
                .source("native-web"),
            );
        }
    }

    // --- WordPress ---
    if let Some(res) = do_probe!("wp-json/wp/v2/users") {
        if res.status == 200 && looks_like_wp_users(&res.body) {
            findings.push(
                NativeFinding::new(
                    "web",
                    "wordpress",
                    "API REST de WordPress expone usuarios",
                    "MEDIUM",
                    "confirmed",
                    "El endpoint /wp-json/wp/v2/users devuelve una lista de usuarios (slug, nombre, posiblemente id); facilita fuerza bruta y enumeración.",
                    "Restringe el endpoint de usuarios a personal autenticado o instala un plugin que lo desactive; usa nombres de login no predecibles y 2FA.",
                )
                .at_url(origin_base.join("wp-json/wp/v2/users").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200 con JSON de usuarios")
                .control("CORE-CHECK-003")
                .cwe("CWE-200")
                .source("native-web"),
            );
            add_stack(&mut stack_evidence, "wordpress", "WordPress (PHP)", "high", "endpoint /wp-json/wp/v2/users accesible");
        } else if res.status == 200 && res.body.contains("wp/v2") {
            add_stack(&mut stack_evidence, "wordpress", "WordPress (PHP)", "high", "API REST /wp-json presente");
        }
    }
    if let Some(res) = do_probe!("?author=1") {
        let location = header_first(&res.headers, "location").unwrap_or_default();
        if matches!(res.status, 301 | 302 | 303 | 307 | 308) && location.to_ascii_lowercase().contains("/author/") {
            findings.push(
                NativeFinding::new(
                    "web",
                    "wordpress",
                    "Enumeración de usuarios WordPress vía ?author=1",
                    "MEDIUM",
                    "confirmed",
                    format!("La petición ?author=1 redirige a {location}, revelando el nombre de usuario del autor."),
                    "Bloquea la enumeración por ?author y REST; usa nombres de login distintos al nombre visible y 2FA.",
                )
                .at_url(origin_base.join("?author=1").map(|u| u.to_string()).unwrap_or_default())
                .evidence(format!("HTTP {} · Location: {}", res.status, truncate(&location, 140)))
                .control("CORE-CHECK-003")
                .cwe("CWE-200")
                .source("native-web"),
            );
            add_stack(&mut stack_evidence, "wordpress", "WordPress (PHP)", "medium", "redirección ?author=1 a /author/");
        }
    }
    if let Some(res) = do_probe!("xmlrpc.php") {
        if res.status == 405 || res.body.to_ascii_lowercase().contains("xml-rpc server accepts post requests only") {
            findings.push(
                NativeFinding::new(
                    "web",
                    "wordpress",
                    "XML-RPC de WordPress habilitado (xmlrpc.php)",
                    "MEDIUM",
                    "confirmed",
                    "El endpoint XML-RPC responde; si no se usa, amplía la superficie de fuerza bruta (system.multicall) y pingback/SSRF.",
                    "Desactiva XML-RPC en el servidor web si no es necesario y limita intentos de autenticación.",
                )
                .at_url(origin_base.join("xmlrpc.php").map(|u| u.to_string()).unwrap_or_default())
                .evidence(format!("HTTP {} en /xmlrpc.php", res.status))
                .control("CORE-CHECK-003")
                .cwe("CWE-200")
                .source("native-web"),
            );
            add_stack(&mut stack_evidence, "wordpress", "WordPress (PHP)", "medium", "xmlrpc.php activo");
        }
    }
    for backup in ["wp-config.php.bak", "backup.wp-config.php", "wp-config.php~"] {
        if let Some(res) = do_probe!(backup) {
            let lower = res.body.to_ascii_lowercase();
            if res.status == 200 && (lower.contains("db_password") || lower.contains("db_name") || lower.contains("table_prefix")) {
                findings.push(
                    NativeFinding::new(
                        "web",
                        "wordpress",
                        format!("Backup de wp-config.php expuesto ({backup})"),
                        "CRITICAL",
                        "confirmed",
                        format!("El archivo {backup} está accesible y contiene credenciales de base de datos o sales de WordPress (valores redactados)."),
                        "Elimina el backup del servidor web, bloquea archivos *.bak/~ y rota las credenciales de la base de datos y sales.",
                    )
                    .at_url(origin_base.join(backup).map(|u| u.to_string()).unwrap_or_default())
                    .evidence(format!("HTTP 200 en /{backup}; contiene DB_NAME/DB_PASSWORD/table_prefix"))
                    .control("CORE-CHECK-002")
                    .cwe("CWE-538")
                    .source("native-web"),
                );
                add_stack(&mut stack_evidence, "wordpress", "WordPress (PHP)", "high", "backup de wp-config.php accesible");
            }
        }
    }
    if let Some(res) = do_probe!("readme.html") {
        if res.status == 200 && res.body.to_ascii_lowercase().contains("wordpress") {
            findings.push(
                NativeFinding::new(
                    "web",
                    "wordpress",
                    "readme.html de WordPress expuesto",
                    "LOW",
                    "confirmed",
                    "readme.html revela que el sitio usa WordPress y puede incluir la versión.",
                    "Elimina readme.html, license.txt y otros archivos informativos de la raíz.",
                )
                .at_url(origin_base.join("readme.html").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200 con contenido de WordPress")
                .cwe("CWE-200")
                .source("native-web"),
            );
            add_stack(&mut stack_evidence, "wordpress", "WordPress (PHP)", "high", "readme.html de WordPress accesible");
        }
    }

    // --- Spring Boot / exposición genérica ---
    if let Some(res) = do_probe!("actuator/env") {
        if res.status == 200 && res.body.contains("propertySources") {
            findings.push(
                NativeFinding::new(
                    "web",
                    "spring",
                    "Spring Boot Actuator /actuator/env expuesto",
                    "HIGH",
                    "confirmed",
                    "El endpoint Actuator env devuelve propiedades y variables de entorno; podría incluir credenciales y configuración interna.",
                    "Restringe Actuator a red interna, protege con autenticación y expón solo health/info; considera management.server.port separado.",
                )
                .at_url(origin_base.join("actuator/env").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200 con propertySources")
                .control("CORE-CHECK-002")
                .cwe("CWE-200")
                .source("native-web"),
            );
            add_stack(&mut stack_evidence, "spring", "Spring Boot (Java)", "high", "endpoint /actuator/env accesible");
        }
    } else if let Some(res) = do_probe!("actuator/health") {
        if res.status == 200 && res.body.contains("\"status\"") {
            observations.push("Spring Boot Actuator /actuator/health responde 200 (informativo).".to_string());
            add_stack(&mut stack_evidence, "spring", "Spring Boot (Java)", "medium", "endpoint /actuator/health");
        }
    }
    for dump in ["backup.sql", "dump.sql"] {
        if let Some(res) = do_probe!(dump) {
            let lower = res.body.to_ascii_lowercase();
            if res.status == 200 && (lower.contains("insert into") || lower.contains("create table")) {
                findings.push(
                    NativeFinding::new(
                        "web",
                        "exposure",
                        format!("Dump SQL expuesto ({dump})"),
                        "CRITICAL",
                        "confirmed",
                        format!("El servidor publica {dump} con sentencias SQL e información de la base de datos."),
                        "Retira el dump del servidor web, bloquea archivos .sql y rota credenciales y datos expuestos.",
                    )
                    .at_url(origin_base.join(dump).map(|u| u.to_string()).unwrap_or_default())
                    .evidence(format!("HTTP 200 en /{dump}; contiene INSERT INTO/CREATE TABLE"))
                    .control("CORE-CHECK-002")
                    .cwe("CWE-538")
                    .source("native-web"),
                );
            }
        }
    }
    if let Some(res) = do_probe!("server-status") {
        if res.status == 200 && res.body.to_ascii_lowercase().contains("apache server status") {
            findings.push(
                NativeFinding::new(
                    "web",
                    "exposure",
                    "Apache server-status expuesto",
                    "MEDIUM",
                    "confirmed",
                    "El estado del servidor Apache es público y muestra peticiones, clientes y rutas internas.",
                    "Restringe /server-status a localhost o desactívalo en producción.",
                )
                .at_url(origin_base.join("server-status").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200 con Apache Server Status")
                .control("CORE-CHECK-002")
                .cwe("CWE-200")
                .source("native-web"),
            );
        }
    }
    if let Some(res) = do_probe!("phpinfo.php") {
        let lower = res.body.to_ascii_lowercase();
        if res.status == 200 && (lower.contains("phpinfo()") || lower.contains("php version")) && lower.contains("php") {
            findings.push(
                NativeFinding::new(
                    "web",
                    "exposure",
                    "phpinfo() expuesto",
                    "MEDIUM",
                    "confirmed",
                    "phpinfo.php revela versión de PHP, módulos, rutas y configuración del servidor.",
                    "Elimina phpinfo.php y cualquier script de diagnóstico del servidor público.",
                )
                .at_url(origin_base.join("phpinfo.php").map(|u| u.to_string()).unwrap_or_default())
                .evidence("HTTP 200 con salida de phpinfo")
                .control("CORE-CHECK-002")
                .cwe("CWE-200")
                .source("native-web"),
            );
        }
    }

    // robots.txt y security.txt: observaciones utiles
    if let Some(res) = do_probe!("robots.txt") {
        if res.status == 200 && !res.body.trim().is_empty() {
            let disallow: Vec<String> = res
                .body
                .lines()
                .filter_map(|line| {
                    let trimmed = line.trim();
                    let lower = trimmed.to_ascii_lowercase();
                    lower
                        .strip_prefix("disallow:")
                        .map(|rest| rest.trim().to_string())
                        .filter(|value| !value.is_empty())
                })
                .take(6)
                .collect();
            if !disallow.is_empty() {
                observations.push(format!(
                    "robots.txt declara {} ruta(s) Disallow (ej.: {}).",
                    disallow.len(),
                    disallow.join(", ")
                ));
            }
        }
    }
    if let Some(res) = do_probe!(".well-known/security.txt") {
        if res.status == 200 && res.body.to_ascii_lowercase().contains("contact:") {
            observations.push("security.txt presente en /.well-known/security.txt.".to_string());
        }
    }

    observations.push(format!(
        "Sondas GET seguras ejecutadas: {probes_run} (sin seguir redirecciones, mismo origen)."
    ));

    for (id, (name, confidence, evidence)) in stack_evidence {
        stacks.push(StackDetection {
            id: id.to_string(),
            name: name.to_string(),
            confidence: confidence.to_string(),
            evidence,
        });
    }
    // Fusionar posibles duplicados internos (mismo id agregado varias veces).
    let mut merged: Vec<StackDetection> = Vec::new();
    for stack in stacks {
        merge_stacks(&mut merged, vec![stack]);
    }
    stacks = merged;

    Ok(WebOutcome {
        findings,
        observations,
        stacks,
    })
}

fn add_stack(
    map: &mut BTreeMap<&'static str, (&'static str, &'static str, Vec<String>)>,
    id: &'static str,
    name: &'static str,
    confidence: &'static str,
    evidence: impl Into<String>,
) {
    let entry = map.entry(id).or_insert_with(|| (name, confidence, Vec::new()));
    if confidence_rank_local(confidence) > confidence_rank_local(entry.1) {
        entry.1 = confidence;
    }
    let evidence = evidence.into();
    if entry.2.len() < 6 && !entry.2.contains(&evidence) {
        entry.2.push(evidence);
    }
}

fn confidence_rank_local(confidence: &str) -> u8 {
    match confidence {
        "high" => 3,
        "medium" => 2,
        _ => 1,
    }
}

fn same_origin(base: &Url, candidate: &str) -> bool {
    Url::parse(candidate)
        .map(|url| url.origin() == base.origin())
        .unwrap_or(false)
}

fn truncate(value: &str, max: usize) -> String {
    let clean = value.trim().replace(['\r', '\n'], " ");
    if clean.chars().count() <= max {
        clean
    } else {
        let mut output: String = clean.chars().take(max.saturating_sub(1)).collect();
        output.push('…');
        output
    }
}

fn detect_env_keys(body: &str) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim().trim_matches('"').trim_matches('\'');
        if key.is_empty() || value.len() < 4 || value.contains(' ') {
            continue;
        }
        let upper = key.to_ascii_uppercase();
        let sensitive = ["KEY", "SECRET", "PASSWORD", "PASSWD", "TOKEN", "DATABASE_URL", "APP_KEY", "PWD"]
            .iter()
            .any(|marker| upper.contains(marker));
        if sensitive && !keys.contains(&upper) {
            keys.push(upper);
        }
        if keys.len() >= 8 {
            break;
        }
    }
    keys
}

fn looks_like_rails_routes(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    (lower.contains("helper") && lower.contains("path") && (lower.contains("controller#action") || lower.contains("<table") || lower.contains("prefix")))
        || (lower.contains("rails") && lower.contains("routes") && lower.contains("verb"))
}

fn looks_like_rails_properties(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("rails version") || lower.contains("rack version") || lower.contains("ruby version")
}

fn looks_like_wp_users(body: &str) -> bool {
    let trimmed = body.trim();
    if !trimmed.starts_with('[') {
        return false;
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return false;
    };
    let Some(items) = value.as_array() else {
        return false;
    };
    if items.is_empty() {
        return false;
    }
    items
        .iter()
        .any(|item| item.get("slug").is_some() || item.get("name").is_some())
}

struct FormInfo {
    action: Option<String>,
    has_token: bool,
}

fn extract_post_forms(body: &str) -> Vec<FormInfo> {
    let form_re = match Regex::new(r"(?is)<form\b([^>]*)>(.*?)</form>") {
        Ok(regex) => regex,
        Err(_) => return Vec::new(),
    };
    let method_re = Regex::new(r#"(?i)\bmethod\s*=\s*["']?([a-zA-Z]+)"#).ok();
    let action_re = Regex::new(r#"(?i)\baction\s*=\s*["']([^"']*)["']"#).ok();
    let token_re = Regex::new(
        r#"(?i)<input\b[^>]*name\s*=\s*["'](?:authenticity_token|_token|csrf_token|csrfmiddlewaretoken|__RequestVerificationToken|_csrf)["']|name\s*=\s*["'][^"']*csrf[^"']*["']"#,
    )
    .ok();

    let mut forms = Vec::new();
    for captures in form_re.captures_iter(body) {
        let attrs = captures.get(1).map(|m| m.as_str()).unwrap_or("");
        let inner = captures.get(2).map(|m| m.as_str()).unwrap_or("");
        let method = method_re
            .as_ref()
            .and_then(|regex| regex.captures(attrs))
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().to_ascii_lowercase())
            .unwrap_or_else(|| "get".to_string());
        if method != "post" {
            continue;
        }
        let action = action_re
            .as_ref()
            .and_then(|regex| regex.captures(attrs))
            .and_then(|caps| caps.get(1))
            .map(|m| m.as_str().trim().to_string());
        let has_token = token_re
            .as_ref()
            .map(|regex| regex.is_match(inner))
            .unwrap_or(false)
            || inner.to_ascii_lowercase().contains("csrf-token")
            || inner.to_ascii_lowercase().contains("csrfmiddlewaretoken");
        forms.push(FormInfo { action, has_token });
        if forms.len() >= 40 {
            break;
        }
    }
    forms
}

fn extract_meta_generator(body: &str) -> Option<String> {
    let re = Regex::new(r#"(?is)<meta\b[^>]*name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']"#).ok()?;
    re.captures(body)
        .and_then(|caps| caps.get(1))
        .map(|m| m.as_str().trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;
    use std::thread;

    fn spawn_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for stream in listener.incoming().take(120) {
                let Ok(mut stream) = stream else {
                    continue;
                };
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer);
                let request = String::from_utf8_lossy(&buffer);
                let path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body: String = if path.contains(".git/config") {
                    "[core]\n\trepositoryformatversion = 0\n".to_string()
                } else if path.contains(".env") {
                    "APP_KEY=base64:abcdefghijklmnop\nDB_PASSWORD=supersecretpassword\n".to_string()
                } else if path.contains("rails/info/routes") {
                    "<html><body><h1>Routes</h1><table><tr><td>Helper</td><td>HTTP Verb</td><td>Path</td><td>Controller#Action</td></tr></table></body></html>".to_string()
                } else {
                    "<html><body><h1>Demo</h1><form action=\"/login\" method=\"post\"><input name=\"user\"></form></body></html>".to_string()
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: DemoServer/1.0\r\nX-Powered-By: Express\r\nSet-Cookie: sessionid=abc; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        format!("http://{}", addr)
    }

    #[test]
    fn valida_urls() {
        assert!(validate_url("https://example.com/a").is_ok());
        assert!(validate_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_url("example.com").is_err());
        assert!(validate_url("ftp://example.com").is_err());
        assert!(validate_url("https://example.com/a b").is_err());
        assert!(validate_url("https://user:pass@example.com/").is_err());
        assert!(validate_url("https://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_url("http://metadata.google.internal/").is_err());
        assert!(validate_url("http://[fe80::1]/").is_err());
    }

    #[test]
    fn extrae_formularios_post() {
        let html = r#"<form action="/login" method="post"><input name="email"><input type="password" name="password"></form><form action="/ok" method="POST"><input type="hidden" name="authenticity_token" value="x"></form><form action="/search" method="get"></form>"#;
        let forms = extract_post_forms(html);
        assert_eq!(forms.len(), 2);
        assert!(!forms[0].has_token);
        assert!(forms[1].has_token);
    }

    #[test]
    fn evalua_cabeceras_y_sondas_contra_servidor_local() {
        let url = spawn_server();
        let outcome = assess(&url).expect("assess");
        let titles: Vec<&str> = outcome.findings.iter().map(|f| f.title.as_str()).collect();
        assert!(titles.iter().any(|t| t.contains("Content-Security-Policy")), "{:?}", titles);
        assert!(titles.iter().any(|t| t.contains("X-Content-Type-Options")));
        assert!(titles.iter().any(|t| t.contains("Referrer-Policy")));
        assert!(titles.iter().any(|t| t.contains("sin HttpOnly")), "{:?}", titles);
        assert!(titles.iter().any(|t| t.contains("Formulario")), "{:?}", titles);
        assert!(titles.iter().any(|t| t.contains(".git/config")), "{:?}", titles);
        assert!(titles.iter().any(|t| t.contains(".env")), "{:?}", titles);
        assert!(titles.iter().any(|t| t.contains("Rutas Rails")), "{:?}", titles);
        assert!(titles.iter().any(|t| t.contains("X-Powered-By")), "{:?}", titles);
        assert!(outcome.stacks.iter().any(|s| s.id == "express"));
        assert!(outcome.stacks.iter().any(|s| s.id == "rails"));
        assert!(outcome.observations.iter().any(|o| o.contains("Sondas GET seguras")));
        assert!(outcome.findings.iter().all(|f| !f.evidence.as_deref().unwrap_or("").contains("supersecretpassword")));
    }
}
