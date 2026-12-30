//! Detector `sink_exposure`: datos sensibles que llegan a un sumidero
//! (log, respuesta HTTP, etc.) sin un sanitizador visible.
//!
//! Combina:
//! - reglas de linea sobre el sumidero y las categorias de datos de la politica,
//! - taint simple intra-archivo por asignaciones,
//! - contexto de ruta (`admin`) cuando la politica lo exige,
//! - sustitucion de llamadas a sanitizadores para reducir falsos positivos.

use super::common::{
    assignment_targets, build_context, function_parameters, identifier_used, is_scope_boundary,
    logical_lines, make_finding, should_skip_line, strip_static_strings, trim_evidence,
};
use super::{CompiledPolicy, RuleSet};
use crate::contracts::{Finding, Outcome};
use crate::pack::CatalogControl;
use regex::Regex;
use std::collections::HashSet;
use std::sync::OnceLock;

pub fn scan(
    rules: &RuleSet,
    policy: &CatalogControl,
    compiled: &CompiledPolicy,
    file: &str,
    content: &str,
) -> Vec<Finding> {
    let Some(sink_re) = &compiled.sink_re else {
        return Vec::new();
    };

    let admin_context = if is_admin_route(policy) {
        Some(admin_context(content, file))
    } else {
        None
    };

    let categories = &policy.data_categories;
    let message = message_for(policy);
    let mut tainted: HashSet<String> = HashSet::new();
    let mut findings = Vec::new();

    for logical in logical_lines(content) {
        let raw = logical.text.as_str();
        if is_scope_boundary(raw) {
            tainted.clear();
            for param in function_parameters(raw) {
                let clean = rules.strip_sanitizers(&param);
                if rules.matches_categories(&clean, categories) {
                    tainted.insert(param);
                }
            }
        }

        // Taint simple: si el lado derecho contiene un dato sensible sin
        // sanitizar (o una variable ya contaminada), las variables asignadas
        // quedan marcadas. Nombres de variable/campo sensibles (email, token)
        // tambien cuentan como pista, incluso si el origen es opaco.
        if let Some((targets, rhs)) = assignment_targets(raw) {
            let rhs_clean = rules.strip_sanitizers(rhs);
            let rhs_visible = strip_static_strings(&rhs_clean);
            let rhs_sensitive = rules.matches_categories(&rhs_visible, categories)
                || tainted
                    .iter()
                    .any(|name| identifier_used(&rhs_visible, name));
            for target in targets {
                if target.name.len() < 2 {
                    continue;
                }
                let target_clean = rules.strip_sanitizers(&target.name);
                let target_sensitive = rules.matches_categories(&target_clean, categories)
                    || target
                        .field_hint
                        .as_deref()
                        .map(|hint| {
                            let clean = rules.strip_sanitizers(hint);
                            rules.matches_categories(&clean, categories)
                        })
                        .unwrap_or(false);
                if rhs_sensitive || target_sensitive {
                    tainted.insert(target.name);
                } else {
                    tainted.remove(&target.name);
                }
            }
        }

        if !sink_re.is_match(raw) {
            continue;
        }

        if let Some(context) = &admin_context {
            let physical_index = logical.start_line.saturating_sub(1);
            if !context.get(physical_index).copied().unwrap_or(false) {
                continue;
            }
        }

        let sanitized = rules.strip_sanitizers(raw);
        // Solo miramos codigo real (fuera de literales de texto planos):
        // `logger.info("correo enviado")` no expone ningun dato, y
        // `logger.info("email", user.id)` tampoco. Las plantillas con
        // interpolacion (`f"{email}"`), claves de objeto (`"email":`) y
        // accesos por indice (`user["email"]`) se conservan.
        let visible = strip_static_strings(&sanitized);
        let has_literal = rules.matches_categories(&visible, categories);
        let has_tainted = tainted.iter().any(|name| identifier_used(&visible, name));

        if has_literal || has_tainted {
            let line_no = logical.start_line;
            findings.push(make_finding(
                policy,
                file,
                line_no,
                message.clone(),
                &trim_evidence(raw),
                build_context(content, line_no),
                Outcome::ConfirmedViolation,
            ));
        }
    }

    findings
}

fn is_admin_route(policy: &CatalogControl) -> bool {
    policy
        .detection
        .context
        .get("route")
        .and_then(|route| route.as_str())
        .map(|route| route.eq_ignore_ascii_case("admin"))
        .unwrap_or(false)
}

fn message_for(policy: &CatalogControl) -> String {
    match policy.id.as_str() {
        "v2.log_pii" => {
            "Dato personal identificable enviado a un log, consola o salida de depuración."
                .to_string()
        }
        "v2.admin_exposure" => {
            "Respuesta de una ruta de administración expone datos personales sin enmascarar."
                .to_string()
        }
        "v2.credential_response" => {
            "Respuesta que expone credenciales, tokens o hashes de contraseña.".to_string()
        }
        "v2.cache_pii" => {
            "Datos personales o credenciales almacenados en caché sin cifrado visible.".to_string()
        }
        "v2.export_pii" => {
            "Datos personales escritos en un archivo o exportación CSV sin minimización visible."
                .to_string()
        }
        "v2.third_party_pii" => {
            "Datos personales enviados a un tercero mediante una llamada HTTP; revisa el encargo, la base de licitud y la transferencia."
                .to_string()
        }
        _ => policy.title.clone(),
    }
}

/// Marca cada linea que esta dentro de un contexto de administracion:
/// archivos/rutas/clases/funciones cuyo nombre o path contiene `admin`.
fn admin_context(content: &str, file: &str) -> Vec<bool> {
    let file_hint = file.to_ascii_lowercase().contains("admin");
    let mut current = file_hint;
    let mut pending_admin = false;
    let mut admin_class_indent: Option<usize> = None;
    let mut context = Vec::new();

    for raw in content.lines() {
        let without_leading = raw.trim_start();
        let trimmed = without_leading.trim_end();
        let lower = trimmed.to_ascii_lowercase();
        let indent = raw.len() - without_leading.len();

        if should_skip_line(raw) {
            context.push(current);
            continue;
        }

        let inside_admin_class = admin_class_indent
            .map(|class_indent| indent > class_indent)
            .unwrap_or(false);

        if class_re().is_match(raw) {
            if file_hint || pending_admin || lower.contains("admin") {
                admin_class_indent = Some(indent);
                current = true;
            } else {
                admin_class_indent = None;
                current = file_hint;
            }
            pending_admin = false;
        } else if python_def_re().is_match(raw) {
            let is_admin =
                file_hint || pending_admin || inside_admin_class || lower.contains("admin");
            current = is_admin;
            if admin_class_indent.is_some() && !inside_admin_class {
                admin_class_indent = None;
            }
            pending_admin = false;
        } else if trimmed.starts_with('@') {
            if lower.contains("admin") {
                pending_admin = true;
            }
            if mapping_re().is_match(trimmed) {
                current = file_hint || pending_admin || inside_admin_class;
            }
        } else if js_function_re().is_match(raw) || php_function_re().is_match(raw) {
            current = file_hint || lower.contains("admin") || inside_admin_class;
            pending_admin = false;
        } else if route_decl_re().is_match(raw) {
            current = file_hint || lower.contains("admin") || inside_admin_class;
            pending_admin = false;
        }

        context.push(current);
    }

    context
}

fn python_def_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*(?:async\s+)?def\s+\w+").expect("regex def valida"))
}

fn class_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\s*class\s+\w+").expect("regex class valida"))
}

fn js_function_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+[A-Za-z_$][A-Za-z0-9_$]*|^\s*(?:export\s+)?(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)"#,
        )
        .expect("regex funcion js valida")
    })
}

fn php_function_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?\s*[A-Za-z_][A-Za-z0-9_]*\s*\(",
        )
        .expect("regex funcion php valida")
    })
}

fn mapping_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b")
            .expect("regex mapping valida")
    })
}

fn route_decl_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)^\s*(?:export\s+)?(?:async\s+)?(?:function\s+)?(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s*\(|(?:router|app|server|api|bp|blueprint|routes)\s*\.\s*(?:get|post|put|delete|patch|all|use|route)\s*\(|Route::(?:get|post|put|delete|patch|any|match)\s*\(|@\w+\.(?:route|get|post|put|delete|patch)\b|urlpatterns\s*="#,
        )
        .expect("regex rutas valida")
    })
}
