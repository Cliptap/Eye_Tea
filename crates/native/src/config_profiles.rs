//! Perfiles de configuracion y cripto por stack (F2): Rails, Django, Laravel,
//! Spring y ASP.NET. Revisa archivos de configuracion conocidos y emite
//! hallazgos con evidencia redactada (nunca imprime credenciales).
//!
//! Los duplicados con las reglas regex de F0 se eliminan en `whitebox.rs`
//! comparando archivo + linea + categoria.

use crate::util::{read_text_limited, relative_path, truncate_chars, MAX_TEXT_BYTES};
use crate::NativeFinding;
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub struct ConfigOutcome {
    pub findings: Vec<NativeFinding>,
    pub observations: Vec<String>,
}

struct ConfigFile {
    rel: String,
    content: String,
}

pub fn assess(root: &Path, files: &[PathBuf]) -> ConfigOutcome {
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut inspected: Vec<String> = Vec::new();
    let mut observations: Vec<String> = Vec::new();

    let configs: Vec<ConfigFile> = files
        .iter()
        .filter(|path| is_config_candidate(path))
        .filter_map(|path| {
            let content = read_text_limited(path, MAX_TEXT_BYTES * 2)?;
            Some(ConfigFile {
                rel: relative_path(root, path),
                content,
            })
        })
        .collect();
    inspected.extend(configs.iter().map(|file| file.rel.clone()));

    for file in &configs {
        let rel = &file.rel;
        let lower = rel.to_ascii_lowercase();
        let name = lower.rsplit('/').next().unwrap_or(&lower);

        // ---------------- Rails ----------------
        if rel == "config/environments/production.rb"
            || rel == "config/application.rb"
            || name == "database.yml"
            || (lower.starts_with("config/initializers/") && lower.ends_with(".rb"))
            || (lower.starts_with("config/initializers/") && lower.ends_with("cors.rb"))
        {
            rails_file(rel, &lower, &file.content, &configs, &mut findings);
        }
        // ---------------- Django ----------------
        if name == "settings.py" || lower.contains("/settings/") && lower.ends_with(".py") || lower.ends_with("/settings.py") {
            django_file(rel, &file.content, &mut findings);
        }
        // ---------------- Laravel ----------------
        if name == ".env" || (name.starts_with(".env.") && !lower.ends_with(".example") && !lower.ends_with(".sample")) {
            laravel_env_file(rel, &file.content, &mut findings);
        }
        if lower == "config/cors.php" {
            laravel_cors_file(rel, &file.content, &mut findings);
        }
        if lower == "config/session.php" {
            laravel_session_file(rel, &file.content, &mut findings);
        }
        if lower == "config/app.php" {
            lines_with_findings(rel, &file.content, &mut findings, &|line| {
                if regex(r#"(?i)['"]debug['"]\s*=>\s*true"#).is_match(line) {
                    Some(Style::new(
                        "config", "HIGH", "CWE-489", Some("CORE-CHECK-001"),
                        "Modo debug activo en config/app.php (Laravel)",
                        "La configuracion de Laravel tiene debug=true; en produccion expone stack traces, rutas y variables de entorno.",
                        "Define APP_DEBUG=false en produccion y no actives 'debug' => true en config/app.php.",
                    ))
                } else {
                    None
                }
            });
        }
        // ---------------- Spring ----------------
        if is_spring_config(name) {
            spring_file(rel, &file.content, &mut findings);
        }
        // ---------------- ASP.NET ----------------
        if name == "web.config" {
            aspnet_web_config(rel, &file.content, &mut findings);
        }
        if name.starts_with("appsettings") && name.ends_with(".json") {
            aspnet_appsettings(rel, &file.content, &mut findings);
        }
    }

    // Rails force_ssl: se evalua en conjunto production.rb + application.rb.
    if configs.iter().any(|file| file.rel == "config/environments/production.rb" || file.rel == "config/application.rb") {
        let any_true = configs.iter().any(|file| {
            (file.rel == "config/environments/production.rb" || file.rel == "config/application.rb")
                && regex(r"(?i)force_ssl\s*=\s*true").is_match(&file.content)
        });
        if !any_true {
            let exists_false = configs.iter().any(|file| {
                (file.rel == "config/environments/production.rb" || file.rel == "config/application.rb")
                    && regex(r"(?i)force_ssl\s*=\s*false").is_match(&file.content)
            });
            if !exists_false {
                findings.push(
                    NativeFinding::new(
                        "whitebox",
                        "tls",
                        "force_ssl no está habilitado explícitamente en producción (Rails)",
                        "MEDIUM",
                        "potential",
                        "No se encontro `config.force_ssl = true` en config/environments/production.rb ni en application.rb. Sin eso, Rails no redirige HTTP a HTTPS ni envia HSTS por defecto.",
                        "Agrega `config.force_ssl = true` en production.rb (o config.force_ssl = ENV.fetch('FORCE_SSL', 'true') == 'true') y revisa HSTS.",
                    )
                    .evidence("config/environments/production.rb sin force_ssl = true")
                    .at_file("config/environments/production.rb", None)
                    .control("CORE-CHECK-002")
                    .cwe("CWE-319")
                    .source("config-profile:rails"),
                );
            }
        }
    }

    if !findings.is_empty() {
        observations.push(format!(
            "Perfiles de configuración: {} hallazgo(s) en {} archivo(s) de configuración revisado(s).",
            findings.len(),
            inspected.len()
        ));
    } else if !inspected.is_empty() {
        observations.push(format!(
            "Perfiles de configuración: {} archivo(s) revisado(s) sin hallazgos.",
            inspected.len()
        ));
    }
    ConfigOutcome {
        findings,
        observations,
    }
}

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("regex de configuracion valida")
}

struct Style {
    category: &'static str,
    severity: &'static str,
    cwe: &'static str,
    control: Option<&'static str>,
    title: &'static str,
    detail: &'static str,
    remediation: &'static str,
}

impl Style {
    #[allow(clippy::too_many_arguments)]
    fn new(
        category: &'static str,
        severity: &'static str,
        cwe: &'static str,
        control: Option<&'static str>,
        title: &'static str,
        detail: &'static str,
        remediation: &'static str,
    ) -> Style {
        Style {
            category,
            severity,
            cwe,
            control,
            title,
            detail,
            remediation,
        }
    }
}

fn redact_evidence(line: &str) -> String {
    static PASSWORD_QUOTED: OnceLock<Regex> = OnceLock::new();
    static PASSWORD_KV: OnceLock<Regex> = OnceLock::new();
    static URL_CREDS: OnceLock<Regex> = OnceLock::new();
    let password_quoted = PASSWORD_QUOTED.get_or_init(|| {
        regex(r#"(?i)["']?(password|pwd|secret|token|api[_-]?key)["']?\s*[:=]\s*["'][^"']*["']"#)
    });
    let password_kv = PASSWORD_KV.get_or_init(|| {
        regex(r#"(?i)\b(password|pwd|secret|token|api[_-]?key)\s*=\s*[^;\s"']+"#)
    });
    let url_creds = URL_CREDS.get_or_init(|| regex(r"://([^:/@\s]+):([^@\s]+)@"));
    let mut cleaned = password_quoted
        .replace_all(line, |caps: &regex::Captures| format!("{}=REDACTADO", &caps[1]))
        .to_string();
    cleaned = password_kv
        .replace_all(&cleaned, |caps: &regex::Captures| format!("{}=REDACTADO", &caps[1]))
        .to_string();
    cleaned = url_creds
        .replace_all(&cleaned, |caps: &regex::Captures| format!("://{}:REDACTADO@", &caps[1]))
        .to_string();
    truncate_chars(cleaned.trim(), 180)
}

fn finding_at(rel: &str, line: usize, text: &str, style: &Style, source: &str) -> NativeFinding {
    let mut finding = NativeFinding::new(
        "whitebox",
        style.category,
        style.title,
        style.severity,
        "potential",
        style.detail,
        style.remediation,
    )
    .evidence(redact_evidence(text))
    .at_file(rel.to_string(), Some(line))
    .cwe(style.cwe)
    .source(source);
    if let Some(control) = style.control {
        finding = finding.control(control);
    }
    finding
}

fn lines_with_findings(
    rel: &str,
    content: &str,
    findings: &mut Vec<NativeFinding>,
    matcher: &dyn Fn(&str) -> Option<Style>,
) {
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if let Some(style) = matcher(trimmed) {
            findings.push(finding_at(rel, index + 1, trimmed, &style, "config-profile:generic"));
        }
    }
}

fn is_config_candidate(path: &Path) -> bool {
    let name = path.file_name().and_then(|value| value.to_str()).unwrap_or("").to_ascii_lowercase();
    let lower = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    if lower.contains("/target/") || lower.contains("/node_modules/") || lower.contains("/.git/") {
        return false;
    }
    name == ".env"
        || (name.starts_with(".env.") && !name.ends_with(".example") && !name.ends_with(".sample"))
        || name == "database.yml"
        || name == "settings.py"
        || lower.ends_with("/settings.py")
        || lower.contains("/settings/") && name.ends_with(".py")
        || name == "cors.php"
        || name == "session.php"
        || name == "app.php"
        || name == "application.rb"
        || lower.ends_with("config/environments/production.rb")
        || (lower.contains("/config/initializers/") && name.ends_with(".rb"))
        || is_spring_config(&name)
        || name == "web.config"
        || (name.starts_with("appsettings") && name.ends_with(".json"))
}

fn is_spring_config(name: &str) -> bool {
    (name.starts_with("application") && (name.ends_with(".properties") || name.ends_with(".yml") || name.ends_with(".yaml")))
        || name == "bootstrap.properties"
        || name == "bootstrap.yml"
}

// ---------------------------------------------------------------------------
// Rails
// ---------------------------------------------------------------------------

fn rails_file(rel: &str, lower: &str, content: &str, all_configs: &[ConfigFile], findings: &mut Vec<NativeFinding>) {
    let source = "config-profile:rails";
    if lower.ends_with("database.yml") {
        for (index, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let lower_line = trimmed.to_ascii_lowercase();
            let style = if regex(r#"(?i)^(?:sslmode|ssl_mode)\s*:\s*["']?(?:disable|disabled|allow|prefer|preferred)\b"#).is_match(trimmed) {
                Some(Style::new(
                    "tls", "MEDIUM", "CWE-295", Some("CORE-CHECK-002"),
                    "TLS de base de datos debil o desactivado en config/database.yml",
                    "La configuracion de la base de datos permite conexiones sin cifrado o sin verificar el certificado del servidor.",
                    "Usa sslmode=verify-full con la CA del servidor en produccion; evita disable/allow/prefer.",
                ))
            } else if regex(r#"(?i)^(?:sslmode|ssl_mode)\s*:\s*["']?(?:require|required)\b"#).is_match(trimmed) {
                Some(Style::new(
                    "tls", "LOW", "CWE-295", Some("CORE-CHECK-002"),
                    "TLS de base de datos sin verificacion de CA (sslmode require) en config/database.yml",
                    "sslmode=require cifra la conexion pero no valida el certificado del servidor; sigue expuesto a un MITM con certificado propio.",
                    "Usa sslmode=verify-full con sslrootcert apuntando a la CA confiable.",
                ))
            } else if regex(r"(?i)verify_mode\s*:\s*(?:OpenSSL::SSL::)?VERIFY_NONE").is_match(trimmed) {
                Some(Style::new(
                    "tls", "MEDIUM", "CWE-295", Some("CORE-CHECK-002"),
                    "verify_mode VERIFY_NONE en config/database.yml",
                    "La configuracion desactiva la verificacion del certificado del servidor de base de datos.",
                    "Usa VERIFY_PEER con el almacen de CAs confiables.",
                ))
            } else {
                None
            };
            if let Some(style) = style {
                findings.push(finding_at(rel, index + 1, trimmed, &style, source));
            }
            let _ = lower_line;
        }
        return;
    }

    if lower.contains("config/initializers/") {
        for (index, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if regex(r#"(?i)origins\s+["']\*["']"#).is_match(trimmed) || regex(r#"(?i)origins\s+'\*'"#).is_match(trimmed) {
                let style = Style::new(
                    "cors", "HIGH", "CWE-942", Some("CORE-CHECK-003"),
                    "CORS de Rails con origen comodín (*)",
                    "rack-cors esta configurado con origins '*' (y potencialmente credentials), permitiendo peticiones desde cualquier sitio.",
                    "Restringe origins a la lista de dominios propios y limita methods/headers; evita combinar '*' con credentials.",
                );
                findings.push(finding_at(rel, index + 1, trimmed, &style, source));
            }
            if content.to_ascii_lowercase().contains("content_security_policy")
                && regex(r"(?i)unsafe[_-]?(?:inline|eval)").is_match(trimmed)
            {
                let style = Style::new(
                    "headers", "MEDIUM", "CWE-1021", Some("CORE-CHECK-001"),
                    "Content-Security-Policy con directivas inseguras (unsafe-inline/unsafe-eval)",
                    "La CSP definida en initializers permite unsafe-inline o unsafe-eval, reduciendo la proteccion contra XSS.",
                    "Usa nonces/hashes para scripts inline, elimina unsafe-eval y restringe script-src a orígenes propios.",
                );
                findings.push(finding_at(rel, index + 1, trimmed, &style, source));
            }
        }
        return;
    }

    // production.rb / application.rb
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let style = if regex(r"(?i)force_ssl\s*=\s*false").is_match(trimmed) {
            Some(Style::new(
                "tls", "MEDIUM", "CWE-319", Some("CORE-CHECK-002"),
                "force_ssl desactivado en configuracion de Rails",
                "config.force_ssl = false permite servir la aplicacion por HTTP sin redireccion ni HSTS.",
                "Activa config.force_ssl = true en production.rb.",
            ))
        } else if regex(r"(?i)log_level\s*=\s*:debug").is_match(trimmed) {
            Some(Style::new(
                "config", "LOW", "CWE-532", Some("CORE-CHECK-002"),
                "log_level :debug en producción (Rails)",
                "El nivel debug registra parametros y datos que pueden incluir informacion personal en los logs.",
                "Usa config.log_level = :info o :warn en produccion y filtra parametros sensibles con config.filter_parameters.",
            ))
        } else if regex(r"(?i)session_store[^\n]*secure\s*:\s*false|secure\s*:\s*false[^\n]*session_store").is_match(trimmed) {
            Some(Style::new(
                "cookies", "MEDIUM", "CWE-614", Some("CORE-CHECK-002"),
                "Cookie de sesión con secure: false (Rails)",
                "La cookie de sesion puede viajar por HTTP en claro al desactivar el atributo secure.",
                "Usa secure: true en production.rb/application.rb y sirve todo el sitio por HTTPS.",
            ))
        } else if regex(r"(?i)cookies_same_site_protection\s*=\s*:none").is_match(trimmed) {
            Some(Style::new(
                "cookies", "LOW", "CWE-1275", Some("CORE-CHECK-002"),
                "SameSite=None en cookies de sesión de Rails",
                "Desactivar SameSite amplía la superficie de CSRF en cookies de sesion.",
                "Usa :lax (o :strict segun el flujo) en config.action_dispatch.cookies_same_site_protection.",
            ))
        } else {
            None
        };
        if let Some(style) = style {
            findings.push(finding_at(rel, index + 1, trimmed, &style, source));
        }
    }
    let _ = all_configs;
}

// ---------------------------------------------------------------------------
// Django
// ---------------------------------------------------------------------------

fn django_file(rel: &str, content: &str, findings: &mut Vec<NativeFinding>) {
    let source = "config-profile:django";
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let style = if regex(r"^\s*DEBUG\s*=\s*True\b").is_match(trimmed) {
            Some(Style::new(
                "config", "HIGH", "CWE-489", Some("CORE-CHECK-001"),
                "DEBUG activado en settings.py (Django)",
                "Con DEBUG=True Django muestra paginas de error detalladas, configuracion y consultas SQL; nunca debe usarse en produccion.",
                "Define DEBUG=False en produccion y controla el valor con variables de entorno.",
            ))
        } else if regex(r#"^\s*ALLOWED_HOSTS\s*=\s*\[\s*["']\*["']"#).is_match(trimmed) {
            Some(Style::new(
                "config", "MEDIUM", "CWE-183", Some("CORE-CHECK-001"),
                "ALLOWED_HOSTS comodín (*) en Django",
                "Aceptar cualquier cabecera Host puede facilitar host header injection, envenenamiento de cache y enlaces de reseteo maliciosos.",
                "Declara explicitamente los dominios propios en ALLOWED_HOSTS.",
            ))
        } else if regex(r"^\s*CORS_ALLOW_ALL_ORIGINS\s*=\s*True|^\s*CORS_ORIGIN_ALLOW_ALL\s*=\s*True").is_match(trimmed) {
            Some(Style::new(
                "cors", "HIGH", "CWE-942", Some("CORE-CHECK-003"),
                "CORS abierto a todos los orígenes en Django",
                "django-cors-headers permite cualquier origen; si se combina con credenciales o cookies expone respuestas autenticadas.",
                "Usa CORS_ALLOWED_ORIGINS con la lista de dominios propios y no actives CORS_ALLOW_ALL_ORIGINS en produccion.",
            ))
        } else if regex(r"^\s*SESSION_COOKIE_SECURE\s*=\s*False").is_match(trimmed) {
            Some(Style::new(
                "cookies", "MEDIUM", "CWE-614", Some("CORE-CHECK-002"),
                "SESSION_COOKIE_SECURE desactivado en Django",
                "La cookie de sesion puede viajar por HTTP en claro.",
                "Define SESSION_COOKIE_SECURE = True en produccion y fuerza HTTPS (SECURE_SSL_REDIRECT).",
            ))
        } else if regex(r"^\s*CSRF_COOKIE_SECURE\s*=\s*False").is_match(trimmed) {
            Some(Style::new(
                "cookies", "LOW", "CWE-614", Some("CORE-CHECK-002"),
                "CSRF_COOKIE_SECURE desactivado en Django",
                "La cookie CSRF puede viajar por HTTP en claro.",
                "Define CSRF_COOKIE_SECURE = True en produccion.",
            ))
        } else if regex(r"^\s*SESSION_COOKIE_HTTPONLY\s*=\s*False").is_match(trimmed) {
            Some(Style::new(
                "cookies", "MEDIUM", "CWE-1004", Some("CORE-CHECK-002"),
                "SESSION_COOKIE_HTTPONLY desactivado en Django",
                "La cookie de sesion puede leerse desde JavaScript, facilitando el robo ante XSS.",
                "Manten SESSION_COOKIE_HTTPONLY = True.",
            ))
        } else if regex(r#"^\s*SESSION_COOKIE_SAMESITE\s*=\s*(?:None|["']None["'])"#).is_match(trimmed) {
            Some(Style::new(
                "cookies", "LOW", "CWE-1275", Some("CORE-CHECK-002"),
                "SESSION_COOKIE_SAMESITE=None en Django",
                "SameSite=None amplia la superficie de CSRF salvo que el flujo entre sitios sea imprescindible.",
                "Usa SESSION_COOKIE_SAMESITE = 'Lax' o 'Strict'.",
            ))
        } else if regex(r"^\s*SECURE_SSL_REDIRECT\s*=\s*False").is_match(trimmed) {
            Some(Style::new(
                "tls", "MEDIUM", "CWE-319", Some("CORE-CHECK-002"),
                "SECURE_SSL_REDIRECT desactivado en Django",
                "Django no redirige HTTP a HTTPS; las credenciales podrian viajar sin cifrar.",
                "Define SECURE_SSL_REDIRECT = True y configura SECURE_HSTS_SECONDS en produccion.",
            ))
        } else if regex(r#"^\s*X_FRAME_OPTIONS\s*=\s*(?:None|["']ALLOWALL["'])"#).is_match(trimmed) {
            Some(Style::new(
                "headers", "LOW", "CWE-1021", Some("CORE-CHECK-001"),
                "Protección contra clickjacking desactivada en Django",
                "X_FRAME_OPTIONS en None/ALLOWALL permite incrustar la aplicación en iframes ajenos.",
                "Manten X_FRAME_OPTIONS = 'DENY' (o 'SAMEORIGIN') y usa CSP frame-ancestors.",
            ))
        } else {
            None
        };
        if let Some(style) = style {
            findings.push(finding_at(rel, index + 1, trimmed, &style, source));
        }
    }
}

// ---------------------------------------------------------------------------
// Laravel
// ---------------------------------------------------------------------------

fn laravel_env_file(rel: &str, content: &str, findings: &mut Vec<NativeFinding>) {
    let source = "config-profile:laravel";
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let style = if regex(r"(?i)^APP_DEBUG\s*=\s*true\b").is_match(trimmed) {
            Some(Style::new(
                "config", "HIGH", "CWE-489", Some("CORE-CHECK-001"),
                "APP_DEBUG activo en archivo .env (Laravel)",
                "Con APP_DEBUG=true Laravel expone stack traces, rutas y variables de entorno ante errores.",
                "Define APP_DEBUG=false en produccion; nunca subas el .env con debug activo al repositorio.",
            ))
        } else if regex(r"(?i)^APP_ENV\s*=\s*(?:local|development|testing)\b").is_match(trimmed) {
            Some(Style::new(
                "config", "LOW", "CWE-489", Some("CORE-CHECK-001"),
                "APP_ENV de desarrollo en archivo .env",
                "Un entorno local/development en un .env desplegado suele habilitar debug, herramientas de desarrollo y servicios de prueba.",
                "Usa APP_ENV=production y APP_DEBUG=false en el entorno desplegado.",
            ))
        } else if regex(r"(?i)^SESSION_SECURE_COOKIE\s*=\s*false\b").is_match(trimmed) {
            Some(Style::new(
                "cookies", "MEDIUM", "CWE-614", Some("CORE-CHECK-002"),
                "SESSION_SECURE_COOKIE desactivado en Laravel (.env)",
                "La cookie de sesion de Laravel puede enviarse por HTTP en claro.",
                "Define SESSION_SECURE_COOKIE=true en produccion.",
            ))
        } else if regex(r"(?i)^SESSION_HTTP_ONLY\s*=\s*false\b").is_match(trimmed) {
            Some(Style::new(
                "cookies", "MEDIUM", "CWE-1004", Some("CORE-CHECK-002"),
                "SESSION_HTTP_ONLY desactivado en Laravel (.env)",
                "La cookie de sesion puede leerse desde JavaScript.",
                "Manten SESSION_HTTP_ONLY=true.",
            ))
        } else if regex(r"(?i)^SESSION_SAME_SITE\s*=\s*(?:none|null)\b").is_match(trimmed) {
            Some(Style::new(
                "cookies", "LOW", "CWE-1275", Some("CORE-CHECK-002"),
                "SESSION_SAME_SITE=None en Laravel (.env)",
                "SameSite=None amplia la superficie de CSRF en la cookie de sesion.",
                "Usa SESSION_SAME_SITE=lax (o strict segun el flujo).",
            ))
        } else {
            None
        };
        if let Some(style) = style {
            findings.push(finding_at(rel, index + 1, trimmed, &style, source));
        }
    }
}

fn laravel_cors_file(rel: &str, content: &str, findings: &mut Vec<NativeFinding>) {
    let source = "config-profile:laravel";
    let credentials = regex(r#"(?i)['"]supports_credentials['"]\s*=>\s*true"#).is_match(content);
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if regex(r#"(?i)['"]allowed_origins['"]\s*=>\s*\[\s*['"]\*['"]"#).is_match(trimmed) {
            let style = Style::new(
                "cors",
                if credentials { "HIGH" } else { "MEDIUM" },
                "CWE-942",
                Some("CORE-CHECK-003"),
                "CORS de Laravel con orígenes comodín (*)",
                if credentials {
                    "config/cors.php permite cualquier origen y ademas admite credenciales: un sitio externo puede leer respuestas autenticadas."
                } else {
                    "config/cors.php permite cualquier origen; restringe la lista a dominios propios."
                },
                "Reemplaza '*' por la lista explicita de dominios permitidos y desactiva supports_credentials si no es necesario.",
            );
            findings.push(finding_at(rel, index + 1, trimmed, &style, source));
        }
    }
}

fn laravel_session_file(rel: &str, content: &str, findings: &mut Vec<NativeFinding>) {
    let source = "config-profile:laravel";
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let style = if regex(r#"(?i)['"]secure['"]\s*=>\s*(?:env\([^)]*,\s*false\)|false)"#).is_match(trimmed) {
            Some(Style::new(
                "cookies", "MEDIUM", "CWE-614", Some("CORE-CHECK-002"),
                "Cookie de sesión con secure=false por defecto (Laravel config/session.php)",
                "El valor por defecto permite que la cookie de sesion viaje por HTTP si la variable de entorno no lo sobreescribe.",
                "Usa 'secure' => env('SESSION_SECURE_COOKIE', true) y define SESSION_SECURE_COOKIE=true en produccion.",
            ))
        } else if regex(r#"(?i)['"]http_only['"]\s*=>\s*false"#).is_match(trimmed) {
            Some(Style::new(
                "cookies", "MEDIUM", "CWE-1004", Some("CORE-CHECK-002"),
                "Cookie de sesión sin HttpOnly (Laravel config/session.php)",
                "La cookie de sesion puede leerse desde JavaScript.",
                "Manten 'http_only' => true.",
            ))
        } else if regex(r#"(?i)['"]same_site['"]\s*=>\s*['"]none['"]"#).is_match(trimmed) {
            Some(Style::new(
                "cookies", "LOW", "CWE-1275", Some("CORE-CHECK-002"),
                "Cookie de sesión SameSite=None (Laravel config/session.php)",
                "SameSite=None amplia la superficie de CSRF.",
                "Usa 'same_site' => 'lax' (o 'strict').",
            ))
        } else {
            None
        };
        if let Some(style) = style {
            findings.push(finding_at(rel, index + 1, trimmed, &style, source));
        }
    }
}

// ---------------------------------------------------------------------------
// Spring Boot
// ---------------------------------------------------------------------------

fn spring_file(rel: &str, content: &str, findings: &mut Vec<NativeFinding>) {
    let source = "config-profile:spring";
    let wildcard = regex(r#"(?i)management\.endpoints\.web\.exposure\.include\s*[:=]\s*"?\s*\*"#)
        .is_match(content);
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let style = if regex(r#"(?i)management\.endpoints\.web\.exposure\.include\s*[:=]\s*"?\s*\*"#).is_match(trimmed) {
            Some(Style::new(
                "exposure", "HIGH", "CWE-200", Some("CORE-CHECK-002"),
                "Spring Boot Actuator expone todos los endpoints (include: '*')",
                "Exponer todos los endpoints de Actuator (env, heapdump, beans, mappings, etc.) puede filtrar propiedades, secretos y memoria del proceso.",
                "Expón solo health/info, protege Actuator con autenticacion y usa management.server.port en una interfaz interna.",
            ))
        } else if !wildcard
            && regex(r"(?i)management\.endpoints\.web\.exposure\.include\s*[:=].*(?:\benv\b|\bheapdump\b|\bbeans\b|\bconfigprops\b|\bmappings\b|\bjolokia\b|\bthreaddump\b)")
                .is_match(trimmed)
        {
            Some(Style::new(
                "exposure", "MEDIUM", "CWE-200", Some("CORE-CHECK-002"),
                "Spring Boot Actuator expone endpoints sensibles",
                "La lista de endpoints incluidos contiene env/heapdump/beans/configprops/mappings, que revelan configuracion, propiedades y memoria.",
                "Limita exposure.include a health,info y restringe el acceso por red/autenticacion.",
            ))
        } else if regex(r"(?i)server\.error\.include-stacktrace\s*[:=]\s*(?:always|on_param|on_trace_param)").is_match(trimmed)
            || regex(r"(?i)server\.error\.include-message\s*[:=]\s*always").is_match(trimmed)
        {
            Some(Style::new(
                "config", "LOW", "CWE-209", Some("CORE-CHECK-002"),
                "Spring Boot expone stack traces o mensajes de error detallados",
                "Las respuestas de error pueden revelar clases, rutas y detalles internos utiles para un atacante.",
                "Usa server.error.include-stacktrace=never y include-message=never en produccion.",
            ))
        } else if regex(r"(?i)spring\.datasource\.url\s*[:=].*(?:useSSL=false|sslmode=(?:disable|allow|prefer)|sslmode=require\b)").is_match(trimmed) {
            Some(Style::new(
                "tls", "MEDIUM", "CWE-295", Some("CORE-CHECK-002"),
                "Conexión a base de datos sin TLS verificado (Spring datasource)",
                "La URL JDBC permite conexiones sin cifrado o sin validar el certificado del servidor.",
                "Usa sslmode=verify-full (PostgreSQL) o encrypt=true;trustServerCertificate=false (SQL Server) con la CA confiable.",
            ))
        } else if regex(r"(?i)server\.servlet\.session\.cookie\.secure\s*[:=]\s*false").is_match(trimmed) {
            Some(Style::new(
                "cookies", "MEDIUM", "CWE-614", Some("CORE-CHECK-002"),
                "Cookie de sesión con secure=false (Spring Boot)",
                "La cookie de sesion puede viajar por HTTP en claro.",
                "Define server.servlet.session.cookie.secure=true en produccion.",
            ))
        } else if regex(r"(?i)server\.servlet\.session\.cookie\.http-only\s*[:=]\s*false").is_match(trimmed) {
            Some(Style::new(
                "cookies", "MEDIUM", "CWE-1004", Some("CORE-CHECK-002"),
                "Cookie de sesión sin HttpOnly (Spring Boot)",
                "La cookie de sesion puede leerse desde JavaScript.",
                "Manten server.servlet.session.cookie.http-only=true.",
            ))
        } else if regex(r"(?i)server\.servlet\.session\.cookie\.same-site\s*[:=]\s*none").is_match(trimmed) {
            Some(Style::new(
                "cookies", "LOW", "CWE-1275", Some("CORE-CHECK-002"),
                "Cookie de sesión SameSite=None (Spring Boot)",
                "SameSite=None amplia la superficie de CSRF.",
                "Usa lax o strict segun el flujo.",
            ))
        } else if regex(r"(?i)spring\.h2\.console\.enabled\s*[:=]\s*true").is_match(trimmed) {
            Some(Style::new(
                "config", "MEDIUM", "CWE-489", Some("CORE-CHECK-001"),
                "Consola H2 habilitada en Spring Boot",
                "La consola web de H2 puede permitir acceso a la base de datos si queda expuesta en produccion.",
                "Desactiva spring.h2.console.enabled en produccion y usa un motor de base de datos gestionado.",
            ))
        } else {
            None
        };
        if let Some(style) = style {
            findings.push(finding_at(rel, index + 1, trimmed, &style, source));
        }
    }
}

// ---------------------------------------------------------------------------
// ASP.NET
// ---------------------------------------------------------------------------

fn aspnet_web_config(rel: &str, content: &str, findings: &mut Vec<NativeFinding>) {
    let source = "config-profile:aspnet";
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("<!--") {
            continue;
        }
        let style = if regex(r#"(?i)<customErrors\b[^>]*mode\s*=\s*["']Off["']"#).is_match(trimmed) {
            Some(Style::new(
                "config", "MEDIUM", "CWE-209", Some("CORE-CHECK-002"),
                "customErrors Off expone errores detallados (ASP.NET)",
                "Las paginas de error detalladas revelan stack traces, rutas y versiones del servidor.",
                "Usa <customErrors mode=\"RemoteOnly\" defaultRedirect=\"...\"/> o mode=\"On\" en produccion.",
            ))
        } else if regex(r#"(?i)<compilation\b[^>]*debug\s*=\s*["']true["']"#).is_match(trimmed) {
            Some(Style::new(
                "config", "MEDIUM", "CWE-489", Some("CORE-CHECK-001"),
                "compilation debug=true en web.config",
                "El modo debug incluye simbolos y errores detallados y reduce el rendimiento.",
                "Usa debug=\"false\" en el web.config desplegado.",
            ))
        } else if regex(r#"(?i)<httpCookies\b[^>]*httpOnlyCookies\s*=\s*["']false["']"#).is_match(trimmed) {
            Some(Style::new(
                "cookies", "MEDIUM", "CWE-1004", Some("CORE-CHECK-002"),
                "httpOnlyCookies=false en web.config",
                "Las cookies pueden leerse desde JavaScript.",
                "Define httpOnlyCookies=\"true\" en <httpCookies>.",
            ))
        } else if regex(r#"(?i)<httpCookies\b[^>]*requireSSL\s*=\s*["']false["']"#).is_match(trimmed) {
            Some(Style::new(
                "cookies", "MEDIUM", "CWE-614", Some("CORE-CHECK-002"),
                "requireSSL=false en web.config",
                "Las cookies pueden viajar por HTTP en claro.",
                "Define requireSSL=\"true\" en <httpCookies> y sirve el sitio por HTTPS.",
            ))
        } else if regex(r#"(?i)<trace\b[^>]*enabled\s*=\s*["']true["']"#).is_match(trimmed) {
            Some(Style::new(
                "exposure", "LOW", "CWE-200", Some("CORE-CHECK-002"),
                "Tracing habilitado en web.config",
                "El trazado de ASP.NET puede exponer detalles de solicitudes, rutas y estado interno.",
                "Desactiva <trace enabled=\"false\"> en produccion.",
            ))
        } else {
            None
        };
        if let Some(style) = style {
            findings.push(finding_at(rel, index + 1, trimmed, &style, source));
        }
    }
}

fn aspnet_appsettings(rel: &str, content: &str, findings: &mut Vec<NativeFinding>) {
    let source = "config-profile:aspnet";
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let style = if regex(r#"(?i)"?TrustServerCertificate"?\s*[:=]\s*"?true"#).is_match(trimmed)
            || regex(r#"(?i)"?Encrypt"?\s*[:=]\s*"?false"#).is_match(trimmed)
        {
            Some(Style::new(
                "tls", "MEDIUM", "CWE-295", Some("CORE-CHECK-002"),
                "Cadena de conexión SQL Server sin TLS verificado (appsettings)",
                "TrustServerCertificate=true o Encrypt=false permite cifrado sin validar el certificado del servidor (o sin cifrado).",
                "Usa Encrypt=True;TrustServerCertificate=False con un certificado emitido por una CA confiable.",
            ))
        } else if regex(r#"(?i)[""]?SslMode[""]?\s*[:=]\s*[""]?(?:None|Disable|Prefer|Allow)"#).is_match(trimmed) {
            Some(Style::new(
                "tls", "MEDIUM", "CWE-295", Some("CORE-CHECK-002"),
                "SslMode debil en cadena de conexión (appsettings)",
                "El modo SSL permite conexiones sin cifrado o sin verificar el certificado.",
                "Usa SslMode=VerifyFull (PostgreSQL) o Encrypt=True con validacion de certificado.",
            ))
        } else if regex(r#"(?i)[""]?SslMode[""]?\s*[:=]\s*[""]?Require"#).is_match(trimmed) {
            Some(Style::new(
                "tls", "LOW", "CWE-295", Some("CORE-CHECK-002"),
                "SslMode=Require sin verificación de CA (appsettings)",
                "Require cifra la conexion pero no valida el certificado del servidor.",
                "Usa SslMode=VerifyFull con la CA confiable.",
            ))
        } else if regex(r#"(?i)[""]?DetailedErrors[""]?\s*:\s*true"#).is_match(trimmed) {
            Some(Style::new(
                "config", "LOW", "CWE-209", Some("CORE-CHECK-002"),
                "DetailedErrors activado en appsettings",
                "Los errores detallados pueden revelar rutas internas, versiones y trazas.",
                "Define DetailedErrors=false en produccion.",
            ))
        } else {
            None
        };
        if let Some(style) = style {
            findings.push(finding_at(rel, index + 1, trimmed, &style, source));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_repo(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "harness-native-config-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn scan(dir: &Path) -> Vec<NativeFinding> {
        let files: Vec<PathBuf> = crate::util::walk_repo_files(dir, 1000);
        assess(dir, &files).findings
    }

    fn titles(findings: &[NativeFinding]) -> Vec<String> {
        findings.iter().map(|finding| finding.title.clone()).collect()
    }

    #[test]
    fn rails_detecta_force_ssl_csp_y_database_yml() {
        let dir = temp_repo("config-rails");
        fs::create_dir_all(dir.join("config/environments")).unwrap();
        fs::create_dir_all(dir.join("config/initializers")).unwrap();
        fs::write(
            dir.join("config/environments/production.rb"),
            "Rails.application.configure do\n  config.force_ssl = true\n  config.log_level = :debug\nend\n",
        )
        .unwrap();
        fs::write(
            dir.join("config/initializers/cors.rb"),
            "Rails.application.config.middleware.insert_before 0, Rack::Cors do\n  allow do\n    origins '*'\n  end\nend\n",
        )
        .unwrap();
        fs::write(
            dir.join("config/initializers/content_security_policy.rb"),
            "Rails.application.config.content_security_policy do |policy|\n  policy.script_src :self, :unsafe_inline\nend\n",
        )
        .unwrap();
        fs::write(
            dir.join("config/database.yml"),
            "production:\n  adapter: postgresql\n  sslmode: prefer\n  password: super-secreta\n",
        )
        .unwrap();
        let found = scan(&dir);
        let list = titles(&found);
        assert!(list.iter().any(|title| title.contains("log_level :debug")), "{list:?}");
        assert!(list.iter().any(|title| title.contains("CORS de Rails")), "{list:?}");
        assert!(list.iter().any(|title| title.contains("Content-Security-Policy")), "{list:?}");
        assert!(list.iter().any(|title| title.contains("TLS de base de datos debil")), "{list:?}");
        // No debe haber force_ssl (esta activo) ni filtrar la password.
        assert!(!list.iter().any(|title| title.contains("force_ssl")), "{list:?}");
        for finding in &found {
            let evidence = finding.evidence.as_deref().unwrap_or("");
            assert!(!evidence.contains("super-secreta"), "credencial filtrada: {evidence}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rails_sin_force_ssl_genera_hallazgo() {
        let dir = temp_repo("config-rails-no-ssl");
        fs::create_dir_all(dir.join("config/environments")).unwrap();
        fs::write(
            dir.join("config/environments/production.rb"),
            "Rails.application.configure do\n  config.consider_all_requests_local = false\nend\n",
        )
        .unwrap();
        let found = scan(&dir);
        assert!(titles(&found).iter().any(|title| title.contains("force_ssl no está habilitado")), "{:?}", titles(&found));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn django_detecta_debug_hosts_cors_y_cookies() {
        let dir = temp_repo("config-django");
        fs::create_dir_all(dir.join("config")).unwrap();
        fs::write(
            dir.join("config/settings.py"),
            "DEBUG = True\nALLOWED_HOSTS = ['*']\nCORS_ALLOW_ALL_ORIGINS = True\nSESSION_COOKIE_SECURE = False\nSESSION_COOKIE_HTTPONLY = False\nSESSION_COOKIE_SAMESITE = 'None'\nSECURE_SSL_REDIRECT = False\nX_FRAME_OPTIONS = 'ALLOWALL'\n",
        )
        .unwrap();
        let found = scan(&dir);
        let list = titles(&found);
        for expected in [
            "DEBUG activado",
            "ALLOWED_HOSTS comodín",
            "CORS abierto a todos los orígenes",
            "SESSION_COOKIE_SECURE desactivado",
            "SESSION_COOKIE_HTTPONLY desactivado",
            "SESSION_COOKIE_SAMESITE=None",
            "SECURE_SSL_REDIRECT desactivado",
            "clickjacking",
        ] {
            assert!(list.iter().any(|title| title.contains(expected)), "falta {expected}: {list:?}");
        }
        assert!(found.iter().all(|finding| finding.source.as_deref() == Some("config-profile:django")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn laravel_detecta_env_debug_cors_y_session() {
        let dir = temp_repo("config-laravel");
        fs::create_dir_all(dir.join("config")).unwrap();
        fs::write(
            dir.join(".env"),
            "APP_NAME=Demo\nAPP_ENV=local\nAPP_DEBUG=true\nSESSION_SECURE_COOKIE=false\nSESSION_HTTP_ONLY=false\nSESSION_SAME_SITE=none\nDB_PASSWORD=no-debe-salir\n",
        )
        .unwrap();
        fs::write(
            dir.join("config/cors.php"),
            "<?php\nreturn [\n  'paths' => ['api/*'],\n  'allowed_origins' => ['*'],\n  'supports_credentials' => true,\n];\n",
        )
        .unwrap();
        fs::write(
            dir.join("config/session.php"),
            "<?php\nreturn [\n  'secure' => env('SESSION_SECURE_COOKIE', false),\n  'http_only' => true,\n  'same_site' => 'lax',\n];\n",
        )
        .unwrap();
        let found = scan(&dir);
        let list = titles(&found);
        for expected in [
            "APP_DEBUG activo",
            "APP_ENV de desarrollo",
            "SESSION_SECURE_COOKIE desactivado",
            "SESSION_HTTP_ONLY desactivado",
            "SESSION_SAME_SITE=None",
            "CORS de Laravel con orígenes comodín",
            "secure=false por defecto",
        ] {
            assert!(list.iter().any(|title| title.contains(expected)), "falta {expected}: {list:?}");
        }
        let cors = found.iter().find(|finding| finding.title.contains("CORS de Laravel")).unwrap();
        assert_eq!(cors.severity, "HIGH");
        assert!(found.iter().all(|finding| !finding.evidence.as_deref().unwrap_or("").contains("no-debe-salir")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spring_y_aspnet_detectan_configuraciones_riesgosas() {
        let dir = temp_repo("config-spring-aspnet");
        fs::create_dir_all(dir.join("src/main/resources")).unwrap();
        fs::create_dir_all(dir.join("web")).unwrap();
        fs::write(
            dir.join("src/main/resources/application.properties"),
            "management.endpoints.web.exposure.include=*\nserver.error.include-stacktrace=always\nspring.datasource.url=jdbc:postgresql://db:5432/app?sslmode=disable\nserver.servlet.session.cookie.secure=false\nspring.h2.console.enabled=true\n",
        )
        .unwrap();
        fs::write(
            dir.join("web.config"),
            "<configuration>\n  <system.web>\n    <customErrors mode=\"Off\" />\n    <compilation debug=\"true\" />\n    <httpCookies httpOnlyCookies=\"false\" requireSSL=\"false\" />\n    <trace enabled=\"true\" />\n  </system.web>\n</configuration>\n",
        )
        .unwrap();
        fs::write(
            dir.join("web/appsettings.json"),
            "{\n  \"DetailedErrors\": true,\n  \"ConnectionStrings\": {\n    \"Default\": \"Server=db;Database=app;User Id=sa;Password=Secreta123;Encrypt=False\"\n  }\n}\n",
        )
        .unwrap();
        let found = scan(&dir);
        let list = titles(&found);
        for expected in [
            "Actuator expone todos los endpoints",
            "stack traces",
            "Conexión a base de datos sin TLS",
            "secure=false (Spring Boot)",
            "Consola H2",
            "customErrors Off",
            "compilation debug=true",
            "httpOnlyCookies=false",
            "Tracing habilitado",
            "DetailedErrors",
            "SQL Server sin TLS",
        ] {
            assert!(list.iter().any(|title| title.contains(expected)), "falta {expected}: {list:?}");
        }
        for finding in &found {
            let evidence = finding.evidence.as_deref().unwrap_or("");
            assert!(!evidence.contains("Secreta123"), "credencial filtrada: {evidence}");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
