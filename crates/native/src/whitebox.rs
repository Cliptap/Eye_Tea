//! Motor whitebox multi-stack: detecta el stack, extrae rutas (Rails en esta
//! primera version) y aplica reglas de sinks/patrones por lenguaje con foco
//! inicial en Ruby/Rails, sin dejar de cubrir JS/TS, Python, PHP, Java, C# y Go.
//!
//! Las reglas son patrones de deteccion defensiva; los tests no contienen
//! archivos ejecutables ni cargas utiles reales.

use crate::config_profiles;
use crate::correlation;
use crate::routes_ast::{self, RouteBinding};
use crate::sca;
use crate::secrets;
use crate::syntax::{self, collect_scopes, Lang, Scope};
use crate::taint;
use crate::util::{
    extension, file_name, is_comment_line, read_text_limited, relative_path, truncate_chars,
    walk_repo_files, MAX_TEXT_BYTES,
};
use crate::{Hypothesis, NativeFinding, NativeModule, RouteSummary, StackDetection};
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

#[derive(Debug, Clone, Copy)]
pub struct RepoOptions {
    pub whitebox: bool,
    pub secrets: bool,
    pub sca: bool,
}

pub struct RepoOutcome {
    pub findings: Vec<NativeFinding>,
    pub observations: Vec<String>,
    pub stacks: Vec<StackDetection>,
    pub routes: Vec<RouteSummary>,
    pub dependencies: Vec<crate::DependencyInventory>,
    pub modules: Vec<NativeModule>,
    pub hypotheses: Vec<crate::Hypothesis>,
}

const CODE_EXTENSIONS: &[&str] = &[
    "rb", "erb", "haml", "slim", "rake", "js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte",
    "py", "php", "java", "kt", "kts", "cs", "go",
];

pub fn assess_repo(root: &Path, options: &RepoOptions) -> Result<RepoOutcome, String> {
    assess_repo_with_advisories(root, options, &[])
}

pub fn assess_repo_with_advisories(
    root: &Path,
    options: &RepoOptions,
    advisory_import_paths: &[String],
) -> Result<RepoOutcome, String> {
    if !root.is_dir() {
        return Err(format!("La ruta no es una carpeta: {}", root.display()));
    }
    let files = walk_repo_files(root, 20_000);
    let rel_set: HashSet<String> = files
        .iter()
        .map(|path| relative_path(root, path))
        .collect();

    let stacks = detect_stacks(root, &files, &rel_set);
    let mut modules: Vec<NativeModule> = Vec::new();
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let mut routes: Vec<RouteSummary> = Vec::new();
    let mut dependencies: Vec<crate::DependencyInventory> = Vec::new();
    let mut hypotheses: Vec<Hypothesis> = Vec::new();

    if options.whitebox {
        let started = Instant::now();
        let outcome = assess_whitebox(root, &files);
        let count = outcome.findings.len();
        let obs = outcome.observations.len();
        let files_scanned = outcome.files_scanned;
        let ast_files = outcome.ast_files;
        let routes_count = outcome.routes.len();
        let frameworks_count = outcome
            .routes
            .iter()
            .filter_map(|route| route.framework.as_deref())
            .collect::<HashSet<_>>()
            .len();
        let hypotheses_count = outcome.hypotheses.len();
        findings.extend(outcome.findings);
        observations.extend(outcome.observations);
        routes = outcome.routes;
        hypotheses = outcome.hypotheses;
        modules.push(NativeModule {
            id: "whitebox".to_string(),
            title: "Whitebox multi-stack".to_string(),
            status: "ok".to_string(),
            summary: format!(
                "{files_scanned} archivo(s) de código analizados; {routes_count} ruta(s) en {frameworks_count} framework(s); {hypotheses_count} hipótesis ruta→sink; reglas multi-stack + AST tree-sitter ({ast_files} archivo(s))."
            ),
            findings: count,
            observations: obs,
            duration_ms: started.elapsed().as_millis() as u64,
        });
    } else {
        modules.push(skipped("whitebox", "Whitebox multi-stack"));
    }

    if options.secrets {
        let started = Instant::now();
        let outcome = secrets::assess(root);
        let count = outcome.findings.len();
        let obs = outcome.observations.len();
        findings.extend(outcome.findings);
        observations.extend(outcome.observations);
        modules.push(NativeModule {
            id: "secrets".to_string(),
            title: "Secretos e historial Git".to_string(),
            status: "ok".to_string(),
            summary: format!(
                "Escaneo nativo de secretos en árbol de trabajo e historial Git (git2): {count} hallazgo(s)."
            ),
            findings: count,
            observations: obs,
            duration_ms: started.elapsed().as_millis() as u64,
        });
    } else {
        modules.push(skipped("secrets", "Secretos e historial Git"));
    }

    if options.sca {
        let started = Instant::now();
        let outcome = sca::assess_with_imports(root, advisory_import_paths);
        let count = outcome.findings.len();
        let obs = outcome.observations.len();
        let direct = outcome
            .dependencies
            .iter()
            .filter(|dependency| dependency.direct == Some(true))
            .count();
        let transitive = outcome
            .dependencies
            .iter()
            .filter(|dependency| dependency.direct == Some(false))
            .count();
        findings.extend(outcome.findings);
        observations.extend(outcome.observations);
        dependencies = outcome.dependencies;
        modules.push(NativeModule {
            id: "sca".to_string(),
            title: "Dependencias y SCA offline".to_string(),
            status: "ok".to_string(),
            summary: format!(
                "{} dependencia(s) inventariada(s) desde lockfiles ({} directas, {} transitivas); {} hallazgo(s) contra la base local de avisos y cadena de suministro.",
                dependencies.len(),
                direct,
                transitive,
                count
            ),
            findings: count,
            observations: obs,
            duration_ms: started.elapsed().as_millis() as u64,
        });
    } else {
        modules.push(skipped("sca", "Dependencias y SCA offline"));
    }

    Ok(RepoOutcome {
        findings,
        observations,
        stacks,
        routes,
        dependencies,
        modules,
        hypotheses,
    })
}

fn skipped(id: &str, title: &str) -> NativeModule {
    NativeModule {
        id: id.to_string(),
        title: title.to_string(),
        status: "skipped".to_string(),
        summary: "Módulo desactivado para este análisis.".to_string(),
        findings: 0,
        observations: 0,
        duration_ms: 0,
    }
}

// ---------------------------------------------------------------------------
// Deteccion de stack
// ---------------------------------------------------------------------------

pub fn detect_stacks(
    root: &Path,
    files: &[PathBuf],
    rel_set: &HashSet<String>,
) -> Vec<StackDetection> {
    let mut stacks: Vec<StackDetection> = Vec::new();
    let has = |path: &str| rel_set.contains(path);
    let has_dir_prefix = |prefix: &str| rel_set.iter().any(|path| path.starts_with(prefix));
    let read_rel =
        |path: &str| read_text_limited(&root.join(path), MAX_TEXT_BYTES).unwrap_or_default();

    let gemfile = read_rel("Gemfile");
    let package_json = read_rel("package.json");
    let composer = read_rel("composer.json");
    let pom = format!("{}{}", read_rel("pom.xml"), read_rel("build.gradle"));

    let rails_evidence = {
        let mut evidence = Vec::new();
        let gemfile_lower = gemfile.to_ascii_lowercase();
        if gemfile_lower.contains("gem \"rails\"") || gemfile_lower.contains("gem 'rails'") {
            evidence.push("Gemfile declara la gema rails".to_string());
        }
        if has("config/routes.rb") {
            evidence.push("config/routes.rb presente".to_string());
        }
        if has_dir_prefix("app/controllers/") {
            evidence.push("carpeta app/controllers/".to_string());
        }
        if has("config/application.rb") {
            evidence.push("config/application.rb presente".to_string());
        }
        evidence
    };
    let ruby_files = files
        .iter()
        .filter(|path| matches!(extension(path).as_str(), "rb" | "erb" | "rake"))
        .count();

    if !rails_evidence.is_empty() {
        let confidence = if rails_evidence.len() >= 2 || gemfile.to_ascii_lowercase().contains("rails") {
            "high"
        } else {
            "medium"
        };
        stacks.push(StackDetection {
            id: "rails".to_string(),
            name: "Rails (Ruby)".to_string(),
            confidence: confidence.to_string(),
            evidence: rails_evidence,
        });
    } else if ruby_files > 0 {
        stacks.push(StackDetection {
            id: "ruby".to_string(),
            name: "Ruby".to_string(),
            confidence: "medium".to_string(),
            evidence: vec![format!("{ruby_files} archivo(s) Ruby detectados")],
        });
    }

    // Python
    let mut python_evidence: Vec<String> = Vec::new();
    if has("manage.py") && has_dir_prefix("settings.py") {
        python_evidence.push("manage.py y settings.py (Django)".to_string());
    }
    if has("app.py")
        || has("main.py")
        || has("wsgi.py")
        || has("requirements.txt")
        || has("pyproject.toml")
    {
        python_evidence.push("archivos de proyecto Python".to_string());
    }
    for path in files {
        if python_evidence.len() >= 4 {
            break;
        }
        let ext = extension(path);
        if !matches!(ext.as_str(), "py" | "txt" | "toml") {
            continue;
        }
        if let Some(content) = read_text_limited(path, 64_000) {
            let lower = content.to_ascii_lowercase();
            if (lower.contains("flask(") || lower.contains("from flask import"))
                && !python_evidence.iter().any(|e| e.contains("Flask"))
            {
                python_evidence.push("Flask detectado en código/dependencias".to_string());
            }
            if (lower.contains("fastapi(") || lower.contains("from fastapi import"))
                && !python_evidence.iter().any(|e| e.contains("FastAPI"))
            {
                python_evidence.push("FastAPI detectado en código/dependencias".to_string());
            }
            if lower.contains("django") && has("manage.py") && !python_evidence.iter().any(|e| e.contains("Django")) {
                python_evidence.push("Django detectado".to_string());
            }
        }
    }
    if !python_evidence.is_empty() {
        let id = if python_evidence.iter().any(|e| e.contains("Django")) {
            "django"
        } else if python_evidence.iter().any(|e| e.contains("FastAPI")) {
            "fastapi"
        } else if python_evidence.iter().any(|e| e.contains("Flask")) {
            "flask"
        } else {
            "python"
        };
        let name = match id {
            "django" => "Django (Python)",
            "fastapi" => "FastAPI (Python)",
            "flask" => "Flask (Python)",
            _ => "Python",
        };
        stacks.push(StackDetection {
            id: id.to_string(),
            name: name.to_string(),
            confidence: if id == "python" { "medium" } else { "high" }.to_string(),
            evidence: python_evidence,
        });
    }

    // JavaScript / TypeScript
    let mut js_evidence: Vec<String> = Vec::new();
    let mut js_frameworks: Vec<(&'static str, &'static str, String)> = Vec::new();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(&package_json) {
        let mut dep_names: Vec<String> = Vec::new();
        for section in ["dependencies", "devDependencies"] {
            if let Some(map) = value.get(section).and_then(|item| item.as_object()) {
                for (name, version) in map {
                    dep_names.push(format!("{name} {}", version.as_str().unwrap_or("")));
                }
            }
        }
        if !dep_names.is_empty() {
            js_evidence.push("package.json presente".to_string());
        }
        let has_dep = |name: &str| {
            value.get("dependencies").and_then(|item| item.get(name)).is_some()
                || value
                    .get("devDependencies")
                    .and_then(|item| item.get(name))
                    .is_some()
        };
        for (dep, id, label) in [
            ("express", "express", "Express (Node.js)"),
            ("@nestjs/core", "nestjs", "NestJS"),
            ("next", "nextjs", "Next.js"),
            ("react", "react", "React"),
            ("vue", "vue", "Vue"),
        ] {
            if has_dep(dep) {
                js_frameworks.push((id, label, format!("dependencia {dep} en package.json")));
            }
        }
    }
    if has_dir_prefix("src/components/") || has_dir_prefix("components/") {
        if !js_evidence.iter().any(|e| e.contains("frontend")) {
            js_evidence.push("estructura de frontend (components/)".to_string());
        }
    }
    for (id, label, evidence) in js_frameworks {
        let mut ev = vec![evidence];
        if !js_evidence.is_empty() {
            ev.extend(js_evidence.iter().cloned());
        }
        stacks.push(StackDetection {
            id: id.to_string(),
            name: label.to_string(),
            confidence: "high".to_string(),
            evidence: ev,
        });
    }
    if stacks
        .iter()
        .all(|stack| !matches!(stack.id.as_str(), "express" | "nestjs" | "nextjs" | "react" | "vue"))
    {
        let js_count = files
            .iter()
            .filter(|p| matches!(extension(p).as_str(), "js" | "jsx" | "ts" | "tsx" | "vue" | "svelte"))
            .count();
        if js_count > 0 {
            let mut ev = js_evidence;
            ev.push(format!("{js_count} archivo(s) JS/TS/Vue/Svelte"));
            stacks.push(StackDetection {
                id: "javascript".to_string(),
                name: "JavaScript / TypeScript".to_string(),
                confidence: "medium".to_string(),
                evidence: ev,
            });
        }
    }

    // PHP / Laravel / WordPress
    let php_files = files.iter().filter(|p| extension(p) == "php").count();
    let laravel = has("artisan") || composer.to_ascii_lowercase().contains("laravel/framework");
    let wordpress = has("wp-config.php")
        || has_dir_prefix("wp-content/")
        || has_dir_prefix("wp-includes/")
        || files.iter().any(|p| {
            extension(p) == "php"
                && read_text_limited(p, 32_000)
                    .map(|c| c.contains("wp-load.php") || c.contains("wp-content"))
                    .unwrap_or(false)
        });
    if laravel {
        stacks.push(StackDetection {
            id: "laravel".to_string(),
            name: "Laravel (PHP)".to_string(),
            confidence: "high".to_string(),
            evidence: vec![if has("artisan") {
                "artisan presente".to_string()
            } else {
                "composer.json con laravel/framework".to_string()
            }],
        });
    }
    if wordpress {
        stacks.push(StackDetection {
            id: "wordpress".to_string(),
            name: "WordPress (PHP)".to_string(),
            confidence: "high".to_string(),
            evidence: vec!["wp-config.php / wp-content / wp-load.php detectados".to_string()],
        });
    } else if php_files > 0 && !laravel {
        stacks.push(StackDetection {
            id: "php".to_string(),
            name: "PHP".to_string(),
            confidence: "medium".to_string(),
            evidence: vec![format!("{php_files} archivo(s) PHP")],
        });
    }

    // Java / Spring, .NET, Go
    if !pom.trim().is_empty() {
        let lower = pom.to_ascii_lowercase();
        stacks.push(StackDetection {
            id: if lower.contains("spring-boot") { "spring" } else { "java" }.to_string(),
            name: if lower.contains("spring-boot") {
                "Spring Boot (Java)"
            } else {
                "Java"
            }
            .to_string(),
            confidence: "high".to_string(),
            evidence: vec!["pom.xml/build.gradle presente".to_string()],
        });
    }
    if let Some(csproj) = files.iter().find(|p| extension(p) == "csproj") {
        stacks.push(StackDetection {
            id: "aspnet".to_string(),
            name: "ASP.NET (.NET)".to_string(),
            confidence: "high".to_string(),
            evidence: vec![format!("{} presente", file_name(csproj))],
        });
    }
    if has("go.mod") {
        stacks.push(StackDetection {
            id: "go".to_string(),
            name: "Go".to_string(),
            confidence: "high".to_string(),
            evidence: vec!["go.mod presente".to_string()],
        });
    }

    if stacks.is_empty() {
        stacks.push(StackDetection {
            id: "generic".to_string(),
            name: "Aplicación genérica".to_string(),
            confidence: "low".to_string(),
            evidence: vec![
                "Sin firma de framework reconocible; se aplican reglas genéricas por lenguaje y checks HTTP universales."
                    .to_string(),
            ],
        });
    }
    stacks
}

// ---------------------------------------------------------------------------
// Reglas de codigo
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct CodeRule {
    id: &'static str,
    title: &'static str,
    severity: &'static str,
    outcome: &'static str,
    category: &'static str,
    cwe: &'static str,
    control: Option<&'static str>,
    exts: &'static [&'static str],
    pattern: &'static str,
    detail: &'static str,
    remediation: &'static str,
}

struct CompiledRule {
    rule: CodeRule,
    regex: Regex,
}

impl std::ops::Deref for CompiledRule {
    type Target = CodeRule;

    fn deref(&self) -> &Self::Target {
        &self.rule
    }
}

fn compiled_rules() -> &'static [CompiledRule] {
    static RULES: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        RAW_RULES
            .iter()
            .filter_map(|rule| {
                Regex::new(rule.pattern)
                    .ok()
                    .map(|regex| CompiledRule { rule: *rule, regex })
            })
            .collect()
    })
}

const RAW_RULES: &[CodeRule] = &[
    // ---- Ruby / Rails ----
    CodeRule {
        id: "ruby.dynamic_send",
        title: "Llamada dinámica send/public_send con datos de entrada",
        severity: "HIGH",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-94",
        control: Some("CORE-CHECK-001"),
        exts: &["rb", "erb"],
        pattern: r"(?i)\.(?:public_send|send)\s*\(\s*(?:params\b|request\.|cookies\.|session\b|[a-z_]\w*\[)",
        detail: "Se invoca un método elegido dinámicamente con parámetros de la petición; podría permitir ejecución de métodos no previstos.",
        remediation: "Sustituye send dinámico por una lista blanca de métodos permitidos y valida la entrada.",
    },
    CodeRule {
        id: "ruby.constantize",
        title: "Conversión de entrada a constante (constantize)",
        severity: "HIGH",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-470",
        control: Some("CORE-CHECK-001"),
        exts: &["rb", "erb"],
        pattern: r"(?i)\.(?:safe_)?constantize\b",
        detail: "constantize/safe_constantize con texto controlable puede instanciar clases arbitrarias.",
        remediation: "Mapea nombres permitidos a clases concretas con un hash o lista blanca.",
    },
    CodeRule {
        id: "ruby.html_safe",
        title: "Salida HTML marcada como segura con expresión dinámica",
        severity: "MEDIUM",
        outcome: "potential",
        category: "xss",
        cwe: "CWE-79",
        control: Some("CORE-CHECK-002"),
        exts: &["rb", "erb", "haml", "slim"],
        pattern: r#"(?:["')\]\}\w])\s*\.html_safe\b|\braw\s*\(\s*[^"'\s)]"#,
        detail: "html_safe/raw desactiva el escape automático de ERB y puede habilitar XSS almacenado o reflejado.",
        remediation: "Evita html_safe/raw sobre datos de usuario; usa sanitize con lista blanca o escape por defecto.",
    },
    CodeRule {
        id: "ruby.erb_raw",
        title: "Salida ERB sin escape (<%==)",
        severity: "MEDIUM",
        outcome: "potential",
        category: "xss",
        cwe: "CWE-79",
        control: Some("CORE-CHECK-002"),
        exts: &["erb"],
        pattern: r"<%==\s*",
        detail: "La etiqueta <%== imprime sin escape HTML en plantillas ERB.",
        remediation: "Usa <%= %> con escape automático y sanitiza solo lo imprescindible.",
    },
    CodeRule {
        id: "ruby.permit_bang",
        title: "Strong parameters con permit! (mass assignment)",
        severity: "HIGH",
        outcome: "potential",
        category: "mass-assignment",
        cwe: "CWE-915",
        control: Some("CORE-CHECK-003"),
        exts: &["rb"],
        pattern: r"\.permit!\b",
        detail: "permit! autoriza todos los atributos enviados por el cliente, incluidos campos sensibles.",
        remediation: "Declara explícitamente la lista de atributos permitidos por acción.",
    },
    CodeRule {
        id: "ruby.permit_sensitive",
        title: "Atributos sensibles permitidos en strong parameters",
        severity: "HIGH",
        outcome: "potential",
        category: "mass-assignment",
        cwe: "CWE-915",
        control: Some("CORE-CHECK-003"),
        exts: &["rb"],
        pattern: r"\.permit\s*\([^)]*\b(?:role|roles|admin|is_admin|role_id|user_id|tenant_id|account_id|organization_id|company_id|owner_id|permissions?)\b",
        detail: "Se permiten atributos de rol, propietario o tenant desde parámetros del cliente.",
        remediation: "Asigna role/user_id/tenant_id solo en servidor y permite únicamente atributos editables por el usuario.",
    },
    CodeRule {
        id: "ruby.find_params",
        title: "Búsqueda directa con params sin filtro de tenant visible",
        severity: "HIGH",
        outcome: "potential",
        category: "idor",
        cwe: "CWE-639",
        control: Some("CORE-CHECK-003"),
        exts: &["rb"],
        pattern: r"\.find(?:_by(?:_id)?)?\s*\([^)]*\bparams\b",
        detail: "Un find/find_by con params del cliente puede permitir acceso cruzado entre tenants o usuarios (IDOR/BOLA).",
        remediation: "Busca dentro de un scope autorizado (current_tenant.projects.find) y agrega authorize por registro.",
    },
    CodeRule {
        id: "ruby.redirect_dynamic",
        title: "Redirección basada en entrada del cliente (posible open redirect)",
        severity: "MEDIUM",
        outcome: "potential",
        category: "redirect",
        cwe: "CWE-601",
        control: Some("CORE-CHECK-003"),
        exts: &["rb"],
        pattern: r"\bredirect_back\b|\bredirect_to\s+(?:params\b|cookies\b|request\.referer)",
        detail: "redirect_back o redirect_to con parámetros/Referer puede enviar al usuario a dominios externos.",
        remediation: "Usa allow_other_host: false y valida que el destino sea una ruta relativa permitida.",
    },
    CodeRule {
        id: "ruby.unsafe_yaml",
        title: "Carga YAML insegura (YAML.load / unsafe_load)",
        severity: "HIGH",
        outcome: "potential",
        category: "deserialization",
        cwe: "CWE-502",
        control: Some("CORE-CHECK-001"),
        exts: &["rb"],
        pattern: r"\b(?:YAML|Psych)\.(?:load|unsafe_load)\s*\(",
        detail: "YAML.load/unsafe_load puede instanciar objetos arbitrarios si el contenido es controlable.",
        remediation: "Usa YAML.safe_load con permitted_classes mínimas y datos de confianza.",
    },
    CodeRule {
        id: "ruby.marshal_load",
        title: "Deserialización insegura con Marshal",
        severity: "HIGH",
        outcome: "potential",
        category: "deserialization",
        cwe: "CWE-502",
        control: Some("CORE-CHECK-001"),
        exts: &["rb"],
        pattern: r"\bMarshal\.(?:load|restore)\s*\(",
        detail: "Marshal.load/restore de datos no confiables (cookies, caché, parámetros) puede llevar a ejecución remota.",
        remediation: "Evita Marshal para datos externos; usa JSON o formatos firmados y valida el origen.",
    },
    CodeRule {
        id: "ruby.eval",
        title: "Evaluación dinámica de código (eval/instance_eval)",
        severity: "HIGH",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-95",
        control: Some("CORE-CHECK-001"),
        exts: &["rb"],
        pattern: r"\b(?:eval|instance_eval|class_eval|module_eval)\s*\(",
        detail: "eval y variantes ejecutan cadenas como código Ruby.",
        remediation: "Elimina eval; usa APIs seguras o listas blancas de operaciones.",
    },
    CodeRule {
        id: "ruby.erb_inline",
        title: "Renderizado ERB inline (posible SSTI)",
        severity: "HIGH",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-1336",
        control: Some("CORE-CHECK-001"),
        exts: &["rb"],
        pattern: r"\bERB\.new\s*\(|\brender\s+inline:",
        detail: "Construir plantillas ERB dinámicamente o renderizar inline con datos de usuario puede permitir SSTI.",
        remediation: "Usa plantillas fijas en disco y pasa solo variables escapadas al render.",
    },
    CodeRule {
        id: "ruby.command_params",
        title: "Ejecución de comandos con datos de la petición",
        severity: "HIGH",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-78",
        control: Some("CORE-CHECK-001"),
        exts: &["rb"],
        pattern: r#"(?:system|exec|spawn|IO\.popen)\s*\([^)]*\b(?:params|request\.|cookies)|\`[^\`]*#\{(?:params|request\.)|\bopen\s*\(\s*(?:params|request\.)"#,
        detail: "system/exec/spawn/backticks con parámetros o request pueden permitir inyección de comandos.",
        remediation: "Usa APIs sin shell (lista de argumentos, Open3.capture3) y valida la entrada.",
    },
    CodeRule {
        id: "ruby.sql_interpolation",
        title: "Consulta SQL construida con interpolación o parámetros crudos",
        severity: "HIGH",
        outcome: "potential",
        category: "sqli",
        cwe: "CWE-89",
        control: Some("CORE-CHECK-001"),
        exts: &["rb"],
        pattern: r#"\.where\s*\(\s*["'][^)]*#\{|\.find_by_sql\s*\([^)]*(?:params|#\{)|\.execute\s*\([^)]*(?:params|#\{)|\.order\s*\(\s*params|\.pluck\s*\(\s*params"#,
        detail: "Interpolar params en where/find_by_sql/execute/order/pluck puede permitir inyección SQL.",
        remediation: "Usa placeholders: where('col = ?', params[:x]); para orden usa una lista blanca de columnas.",
    },
    CodeRule {
        id: "ruby.ssl_verify_none",
        title: "Verificación TLS desactivada",
        severity: "HIGH",
        outcome: "confirmed",
        category: "tls",
        cwe: "CWE-295",
        control: Some("CORE-CHECK-002"),
        exts: &["rb", "yml", "yaml"],
        pattern: r"VERIFY_NONE|verify_ssl\s*=\s*false|verify_mode\s*[:=]\s*(?:OpenSSL::SSL::)?VERIFY_NONE",
        detail: "La conexión saliente (HTTP, base de datos u otra gema) no verifica el certificado del servidor.",
        remediation: "Usa VERIFY_PEER con el almacén de CAs del sistema; nunca desactives la verificación en producción.",
    },
    CodeRule {
        id: "ruby.crypto_cbc",
        title: "Cifrado simétrico en modo CBC sin autenticación explícita",
        severity: "MEDIUM",
        outcome: "potential",
        category: "crypto",
        cwe: "CWE-327",
        control: Some("CORE-CHECK-001"),
        exts: &["rb"],
        pattern: r"(?i)aes-(?:128|192|256)-cbc",
        detail: "AES-CBC sin MAC/HMAC es vulnerable a manipulación de ciphertext; verifica si el diseño incluye autenticación.",
        remediation: "Prefiere AES-256-GCM o cifra-y-luego-MAC con HMAC-SHA256 y claves separadas.",
    },
    CodeRule {
        id: "ruby.file_params",
        title: "Acceso a archivos con parámetros de la petición (path traversal/LFI)",
        severity: "HIGH",
        outcome: "potential",
        category: "path-traversal",
        cwe: "CWE-22",
        control: Some("CORE-CHECK-001"),
        exts: &["rb"],
        pattern: r#"(?:send_file|File\.(?:open|read|write)|render\s+file:)\s*\([^)]*\bparams\b|\bsend_file\s+params\b"#,
        detail: "La ruta del archivo se deriva de parámetros del cliente; podría leerse o escribirse fuera del directorio permitido.",
        remediation: "Resuelve y valida la ruta dentro de un directorio base, usa identificadores en lugar de rutas y verifica autorización.",
    },
    CodeRule {
        id: "ruby.ssrf",
        title: "Petición saliente con URL controlada por el usuario (posible SSRF)",
        severity: "MEDIUM",
        outcome: "potential",
        category: "ssrf",
        cwe: "CWE-918",
        control: Some("CORE-CHECK-001"),
        exts: &["rb"],
        pattern: r#"(?:Net::HTTP|HTTParty|Faraday)\.\w+\s*\([^)]*\bparams\b|\bURI\.open\s*\([^)]*params"#,
        detail: "Una URL derivada de parámetros puede alcanzar servicios internos o metadatos cloud.",
        remediation: "Valida la URL con lista blanca de dominios/esquemas, bloquea IPs privadas y desactiva redirecciones.",
    },
    CodeRule {
        id: "ruby.csrf_skip",
        title: "Protección CSRF desactivada explícitamente",
        severity: "MEDIUM",
        outcome: "confirmed",
        category: "csrf",
        cwe: "CWE-352",
        control: Some("CORE-CHECK-003"),
        exts: &["rb"],
        pattern: r"skip_before_action\s+:verify_authenticity_token|skip_forgery_protection\b",
        detail: "El controlador omite la verificación de token CSRF; algunas acciones de escritura podrían ser falsificadas.",
        remediation: "Mantén verify_authenticity_token y usa null_session/token por API solo con autenticación robusta.",
    },
    CodeRule {
        id: "config.debug_public",
        title: "Modo debug/diagnóstico habilitado en configuración",
        severity: "HIGH",
        outcome: "confirmed",
        category: "config",
        cwe: "CWE-489",
        control: Some("CORE-CHECK-002"),
        exts: &["rb"],
        pattern: r"consider_all_requests_local\s*=\s*true",
        detail: "consider_all_requests_local = true expone páginas de error detalladas e información interna.",
        remediation: "Usa false en producción y revisa config/environments/production.rb.",
    },
    CodeRule {
        id: "config.db_tls",
        title: "TLS de base de datos desactivado o sin verificación",
        severity: "MEDIUM",
        outcome: "confirmed",
        category: "tls",
        cwe: "CWE-295",
        control: Some("CORE-CHECK-002"),
        exts: &["yml", "yaml", "rb", "env"],
        pattern: r#"(?i)sslmode\s*[:=]\s*["']?(?:disable|allow|prefer)\b|verify_mode\s*[:=]\s*(?:OpenSSL::SSL::)?VERIFY_NONE"#,
        detail: "La configuración de base de datos permite conexiones sin cifrado o sin verificar el certificado.",
        remediation: "Usa sslmode=verify-full con CA válida y verify_mode VERIFY_PEER en producción.",
    },
    // ---- JavaScript / TypeScript ----
    CodeRule {
        id: "js.eval",
        title: "Evaluación dinámica de código en JavaScript (eval/new Function)",
        severity: "HIGH",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-95",
        control: Some("CORE-CHECK-001"),
        exts: &["js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte"],
        pattern: r"\b(?:eval|new\s+Function)\s*\(",
        detail: "eval/new Function ejecutan cadenas como código; con datos de usuario permiten XSS o RCE en Node.",
        remediation: "Elimina eval; usa JSON.parse o lógica explícita y listas blancas.",
    },
    CodeRule {
        id: "js.dom_xss",
        title: "Escritura HTML dinámica en el DOM (posible XSS)",
        severity: "MEDIUM",
        outcome: "potential",
        category: "xss",
        cwe: "CWE-79",
        control: Some("CORE-CHECK-002"),
        exts: &["js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte"],
        pattern: r"dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\(|insertAdjacentHTML\s*\(|v-html\b",
        detail: "Inyectar HTML sin sanitizar permite ejecución de scripts en el navegador (XSS almacenado/DOM).",
        remediation: "Usa textContent o frameworks que escapan por defecto; si necesitas HTML, sanitízalo con DOMPurify.",
    },
    CodeRule {
        id: "js.child_process",
        title: "Ejecución de procesos del sistema desde Node.js",
        severity: "HIGH",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-78",
        control: Some("CORE-CHECK-001"),
        exts: &["js", "jsx", "ts", "tsx", "mjs", "cjs"],
        pattern: r"\b(?:execSync?|spawnSync)\s*\(",
        detail: "child_process.exec/execSync/spawnSync puede permitir inyección de comandos si recibe datos externos.",
        remediation: "Usa execFile/spawn con argumentos separados y valida la entrada contra listas blancas.",
    },
    CodeRule {
        id: "js.postmessage_wildcard",
        title: "postMessage con origen comodín (*)",
        severity: "MEDIUM",
        outcome: "potential",
        category: "client",
        cwe: "CWE-345",
        control: Some("CORE-CHECK-002"),
        exts: &["js", "jsx", "ts", "tsx", "mjs", "cjs", "vue", "svelte"],
        pattern: r#"postMessage\s*\([^,]+,\s*["']\*["']"#,
        detail: "Enviar mensajes con targetOrigin '*' puede filtrar datos a cualquier origen que controle el iframe/ventana.",
        remediation: "Especifica el origen exacto y valida event.origin en el receptor.",
    },
    CodeRule {
        id: "js.redirect_user_input",
        title: "Redirección HTTP con entrada del cliente (posible open redirect)",
        severity: "MEDIUM",
        outcome: "potential",
        category: "redirect",
        cwe: "CWE-601",
        control: Some("CORE-CHECK-003"),
        exts: &["js", "jsx", "ts", "tsx", "mjs", "cjs"],
        pattern: r#"\b(?:res|response)\.redirect\s*\(\s*(?:req\.(?:query|params|body)|request\.(?:query|params|body))"#,
        detail: "res.redirect con datos de la petición permite enviar al usuario a dominios externos.",
        remediation: "Valida la ruta destino contra una lista blanca o usa nombres de ruta internos.",
    },
    // ---- Python ----
    CodeRule {
        id: "py.eval_exec",
        title: "Evaluación dinámica de código Python (eval/exec)",
        severity: "HIGH",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-95",
        control: Some("CORE-CHECK-001"),
        exts: &["py"],
        pattern: r"\b(?:eval|exec)\s*\(",
        detail: "eval/exec ejecutan cadenas como código Python.",
        remediation: "Evita eval/exec con datos externos; usa ast.literal_eval o lógica explícita.",
    },
    CodeRule {
        id: "py.unsafe_deserialization",
        title: "Deserialización insegura (pickle / yaml.load)",
        severity: "HIGH",
        outcome: "potential",
        category: "deserialization",
        cwe: "CWE-502",
        control: Some("CORE-CHECK-001"),
        exts: &["py"],
        pattern: r"\b(?:pickle|dill|cjson)\.loads?\s*\(|(?:yaml|ruamel\.yaml)\.load\s*\(",
        detail: "pickle/YAML.load pueden ejecutar código arbitrario al deserializar datos no confiables.",
        remediation: "Usa JSON o yaml.safe_load; si necesitas pickle, firma y autentica el contenido.",
    },
    CodeRule {
        id: "py.shell_true",
        title: "Subprocess con shell=True",
        severity: "MEDIUM",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-78",
        control: Some("CORE-CHECK-001"),
        exts: &["py"],
        pattern: r"subprocess\.\w+\s*\([^)]*shell\s*=\s*True",
        detail: "shell=True interpreta la cadena mediante el shell del sistema; con entrada externa permite inyección de comandos.",
        remediation: "Usa una lista de argumentos con shell=False y valida la entrada.",
    },
    CodeRule {
        id: "py.os_system",
        title: "Ejecución de comandos con os.system/os.popen",
        severity: "MEDIUM",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-78",
        control: Some("CORE-CHECK-001"),
        exts: &["py"],
        pattern: r"\bos\.(?:system|popen)\s*\(",
        detail: "os.system/os.popen ejecutan comandos en el shell del sistema.",
        remediation: "Usa subprocess.run con lista de argumentos y sin shell.",
    },
    CodeRule {
        id: "py.sql_format",
        title: "Consulta SQL formateada con f-strings o concatenación",
        severity: "HIGH",
        outcome: "potential",
        category: "sqli",
        cwe: "CWE-89",
        control: Some("CORE-CHECK-001"),
        exts: &["py"],
        pattern: r#"\.execute\s*\(\s*f["']|\.execute\s*\([^)]*%\s*\(|\.execute\s*\([^)]*\.format\s*\(|\.execute\s*\([^)]*\+"#,
        detail: "Construir SQL con f-strings/%/format/+ puede permitir inyección SQL.",
        remediation: "Usa parámetros vinculados: cursor.execute('... WHERE id = %s', (value,)).",
    },
    CodeRule {
        id: "py.flask_debug",
        title: "Aplicación con debug activado",
        severity: "HIGH",
        outcome: "confirmed",
        category: "config",
        cwe: "CWE-489",
        control: Some("CORE-CHECK-002"),
        exts: &["py"],
        pattern: r"\.run\s*\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b",
        detail: "El modo debug expone el depurador interactivo y detalles internos (en Flask/Werkzeug puede llevar a RCE).",
        remediation: "Desactiva debug en producción y controla el entorno con variables.",
    },
    CodeRule {
        id: "py.ssrf",
        title: "Petición HTTP saliente con URL no literal (posible SSRF)",
        severity: "MEDIUM",
        outcome: "potential",
        category: "ssrf",
        cwe: "CWE-918",
        control: Some("CORE-CHECK-001"),
        exts: &["py"],
        pattern: r#"requests\.(?:get|post|put|delete|request)\s*\(\s*[^"'\s)]"#,
        detail: "requests.* con una URL variable puede alcanzar servicios internos o metadatos cloud si el usuario controla el destino.",
        remediation: "Valida la URL contra lista blanca de dominios/esquemas y bloquea IPs privadas.",
    },
    // ---- PHP ----
    CodeRule {
        id: "php.eval",
        title: "Evaluación dinámica de código PHP (eval)",
        severity: "HIGH",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-95",
        control: Some("CORE-CHECK-001"),
        exts: &["php"],
        pattern: r"\beval\s*\(",
        detail: "eval ejecuta cadenas como código PHP.",
        remediation: "Elimina eval y usa lógica explícita o callables permitidos.",
    },
    CodeRule {
        id: "php.unserialize",
        title: "Deserialización insegura con unserialize()",
        severity: "HIGH",
        outcome: "potential",
        category: "deserialization",
        cwe: "CWE-502",
        control: Some("CORE-CHECK-001"),
        exts: &["php"],
        pattern: r"\bunserialize\s*\(",
        detail: "unserialize de datos controlables (cookies, parámetros, REST) puede derivar en object injection/RCE.",
        remediation: "Usa JSON y allowed_classes=false si es imprescindible unserialize.",
    },
    CodeRule {
        id: "php.command",
        title: "Ejecución de comandos del sistema en PHP",
        severity: "HIGH",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-78",
        control: Some("CORE-CHECK-001"),
        exts: &["php"],
        pattern: r"\b(?:shell_exec|system|passthru|exec|popen|proc_open)\s*\([^)]*\$",
        detail: "Funciones de ejecución de comandos con variables pueden permitir command injection.",
        remediation: "Evita el shell; usa escapeshellarg y listas blancas, o mejor APIs nativas.",
    },
    CodeRule {
        id: "php.include_input",
        title: "include/require con superglobales (LFI/RFI)",
        severity: "HIGH",
        outcome: "potential",
        category: "path-traversal",
        cwe: "CWE-98",
        control: Some("CORE-CHECK-001"),
        exts: &["php"],
        pattern: r"\b(?:include|require)(?:_once)?\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)",
        detail: "Incluir archivos a partir de superglobales permite inclusión local/remota de archivos.",
        remediation: "Mapea claves a rutas fijas en una lista blanca y valida con realpath.",
    },
    CodeRule {
        id: "php.sql_input",
        title: "Consulta SQL con superglobales o variables sin parametrizar",
        severity: "HIGH",
        outcome: "potential",
        category: "sqli",
        cwe: "CWE-89",
        control: Some("CORE-CHECK-001"),
        exts: &["php"],
        pattern: r"->query\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)|\bmysqli?_query\s*\([^)]*\$",
        detail: "Construir consultas con entrada del cliente puede permitir SQL injection.",
        remediation: "Usa consultas preparadas (PDO/mysqli) con parámetros vinculados.",
    },
    CodeRule {
        id: "php.xss",
        title: "Salida directa de superglobales (XSS)",
        severity: "MEDIUM",
        outcome: "potential",
        category: "xss",
        cwe: "CWE-79",
        control: Some("CORE-CHECK-002"),
        exts: &["php"],
        pattern: r"\b(?:echo|print)\s+\$_(?:GET|POST|REQUEST|COOKIE)",
        detail: "Imprimir superglobales sin escapar permite XSS reflejado.",
        remediation: "Escapa con htmlspecialchars($valor, ENT_QUOTES, 'UTF-8') o usa plantillas con autoescape.",
    },
    // ---- Java / Kotlin ----
    CodeRule {
        id: "java.process",
        title: "Ejecución de procesos con Runtime/ProcessBuilder",
        severity: "MEDIUM",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-78",
        control: Some("CORE-CHECK-001"),
        exts: &["java", "kt", "kts"],
        pattern: r"Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\(",
        detail: "Runtime.exec/ProcessBuilder con datos externos puede permitir command injection.",
        remediation: "Pasa argumentos separados, valida contra lista blanca y evita el shell.",
    },
    CodeRule {
        id: "java.deserialization",
        title: "Deserialización de objetos Java (ObjectInputStream)",
        severity: "MEDIUM",
        outcome: "potential",
        category: "deserialization",
        cwe: "CWE-502",
        control: Some("CORE-CHECK-001"),
        exts: &["java", "kt", "kts"],
        pattern: r"new\s+ObjectInputStream\s*\(|\.readObject\s*\(",
        detail: "ObjectInputStream.readObject sobre datos no confiables puede habilitar gadget chains/RCE.",
        remediation: "Usa JSON/formatos seguros con listas blancas de clases o filtros de deserialización.",
    },
    // ---- C# ----
    CodeRule {
        id: "cs.binary_formatter",
        title: "Deserializador binario inseguro en .NET",
        severity: "HIGH",
        outcome: "potential",
        category: "deserialization",
        cwe: "CWE-502",
        control: Some("CORE-CHECK-001"),
        exts: &["cs"],
        pattern: r"\b(?:BinaryFormatter|LosFormatter|NetDataContractSerializer|SoapFormatter)\b",
        detail: "BinaryFormatter y formatters legados permiten ejecución de código al deserializar datos no confiables.",
        remediation: "Migra a System.Text.Json o contratos seguros con validación de tipos.",
    },
    CodeRule {
        id: "cs.process_start",
        title: "Inicio de procesos del sistema en .NET",
        severity: "MEDIUM",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-78",
        control: Some("CORE-CHECK-001"),
        exts: &["cs"],
        pattern: r"\bProcess\.Start\s*\(",
        detail: "Process.Start con entrada externa puede permitir ejecución de comandos arbitrarios.",
        remediation: "Usa ArgumentList con argumentos validados y evita cmd.exe/powershell.",
    },
    // ---- Go ----
    CodeRule {
        id: "go.exec_command",
        title: "Ejecución de comandos del sistema en Go",
        severity: "MEDIUM",
        outcome: "potential",
        category: "injection",
        cwe: "CWE-78",
        control: Some("CORE-CHECK-001"),
        exts: &["go"],
        pattern: r"exec\.Command\s*\(",
        detail: "exec.Command con argumentos derivados de entrada externa puede permitir command injection.",
        remediation: "Pasa argumentos separados sin shell y valida contra lista blanca.",
    },
    CodeRule {
        id: "go.sql_concat",
        title: "Consulta SQL concatenada en Go",
        severity: "MEDIUM",
        outcome: "potential",
        category: "sqli",
        cwe: "CWE-89",
        control: Some("CORE-CHECK-001"),
        exts: &["go"],
        pattern: r"\.(?:Query|Exec)\s*\([^)]*\+",
        detail: "Concatenar valores en Query/Exec puede permitir SQL injection.",
        remediation: "Usa placeholders ($1, ?) y pasa los valores como parámetros.",
    },
];

pub struct WhiteboxOutcome {
    pub findings: Vec<NativeFinding>,
    pub observations: Vec<String>,
    pub routes: Vec<RouteSummary>,
    pub files_scanned: usize,
    pub ast_files: usize,
    pub hypotheses: Vec<Hypothesis>,
}

const MAX_AST_FILES: usize = 4000;

fn assess_whitebox(root: &Path, files: &[PathBuf]) -> WhiteboxOutcome {
    let rules = compiled_rules();
    let mut findings: Vec<NativeFinding> = Vec::new();
    let mut observations: Vec<String> = Vec::new();
    let mut routes: Vec<RouteSummary> = Vec::new();
    let mut files_scanned = 0usize;
    let mut ast_files = 0usize;
    let mut ast_findings_count = 0usize;
    let mut route_files: HashSet<String> = HashSet::new();
    let mut bindings: Vec<RouteBinding> = Vec::new();
    let mut scopes_by_file: HashMap<String, Vec<Scope>> = HashMap::new();
    let mut framework_counts: BTreeMap<String, usize> = BTreeMap::new();

    for path in files {
        let ext = extension(path);
        let rel = relative_path(root, path);
        if rel == "config/routes.rb" {
            route_files.insert(rel.clone());
        }
        if !CODE_EXTENSIONS.contains(&ext.as_str()) {
            continue;
        }
        let Some(content) = read_text_limited(path, MAX_TEXT_BYTES) else {
            continue;
        };
        files_scanned += 1;

        // 1) Reglas regex historicas (F0). Se registran por (linea, categoria)
        // para que el taint AST no duplique el mismo hallazgo.
        let mut existing_pairs: Vec<(usize, String)> = Vec::new();
        let mut regex_count = 0usize;
        for (line_index, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || is_comment_line(trimmed) {
                continue;
            }
            for compiled in rules {
                if !compiled.exts.contains(&ext.as_str()) {
                    continue;
                }
                if compiled.id == "py.unsafe_deserialization"
                    && line.contains("yaml.load")
                    && line.contains("SafeLoader")
                {
                    continue;
                }
                if !compiled.regex.is_match(line) {
                    continue;
                }
                if findings.len() >= 400 {
                    break;
                }
                let evidence = truncate_chars(trimmed, 180);
                let mut finding = NativeFinding::new(
                    "whitebox",
                    compiled.category,
                    compiled.title,
                    compiled.severity,
                    compiled.outcome,
                    compiled.detail,
                    compiled.remediation,
                )
                .evidence(evidence)
                .at_file(rel.clone(), Some(line_index + 1))
                .cwe(compiled.cwe)
                .source(format!("regla:{}", compiled.id));
                if let Some(control) = compiled.control {
                    finding = finding.control(control);
                }
                findings.push(finding);
                existing_pairs.push((line_index + 1, compiled.category.to_string()));
                regex_count += 1;
            }
        }
        let _ = regex_count;

        // 2) AST tree-sitter: rutas por framework + taint-lite por scope.
        if ast_files < MAX_AST_FILES {
            if let Some(lang) = Lang::from_extension(&ext) {
                if let Some(parsed) = syntax::parse(lang, &content) {
                    ast_files += 1;
                    let scopes = collect_scopes(&parsed);
                    let extracted = routes_ast::extract_routes(&rel, &parsed, &scopes);
                    if !extracted.routes.is_empty() {
                        for route in &extracted.routes {
                            let framework = route.framework.clone().unwrap_or_else(|| "generic".to_string());
                            *framework_counts.entry(framework).or_insert(0) += 1;
                        }
                        routes.extend(extracted.routes);
                        bindings.extend(extracted.bindings);
                    } else if rel == "config/routes.rb" {
                        // Fallback al parser por indentacion si el AST no reconocio rutas.
                        let fallback = parse_rails_routes(&content, &rel);
                        if !fallback.is_empty() {
                            *framework_counts.entry("rails".to_string()).or_insert(0) += fallback.len();
                            routes.extend(fallback);
                        }
                    }
                    let ast_findings = taint::analyze_file(&rel, &parsed, &scopes, &existing_pairs);
                    ast_findings_count += ast_findings.len();
                    findings.extend(ast_findings);
                    scopes_by_file.insert(rel.clone(), scopes);
                }
            }
        }
    }

    // 3) Perfiles de configuracion/cripto por stack (con dedupe vs regex).
    let existing_keys: HashSet<(String, usize, String)> = findings
        .iter()
        .filter_map(|finding| {
            Some((
                finding.file.clone()?,
                finding.line?,
                finding.category.clone(),
            ))
        })
        .collect();
    let config_outcome = config_profiles::assess(root, files);
    let mut config_added = 0usize;
    for finding in config_outcome.findings {
        let key = match (&finding.file, finding.line) {
            (Some(file), Some(line)) => Some((file.clone(), line, finding.category.clone())),
            _ => None,
        };
        if let Some(key) = key {
            if existing_keys.contains(&key) {
                continue;
            }
        }
        config_added += 1;
        findings.push(finding);
    }
    observations.extend(config_outcome.observations);
    if config_added > 0 {
        observations.push(format!(
            "Perfiles de configuración/cripto: {} hallazgo(s) nuevo(s) en Rails/Django/Laravel/Spring/ASP.NET.",
            config_added
        ));
    }

    // 4) Correlacion ruta -> controlador -> vista/sink (hipotesis con clave estable).
    let rel_files: HashSet<String> = files
        .iter()
        .map(|path| relative_path(root, path))
        .collect();
    let hypotheses = correlation::build(&rel_files, &scopes_by_file, &findings, &bindings);

    if files_scanned == 0 {
        observations.push(
            "No se encontraron archivos de código compatibles para el análisis whitebox."
                .to_string(),
        );
    } else {
        observations.push(format!(
            "Whitebox: {files_scanned} archivo(s) de código analizados con {} reglas multi-stack + AST tree-sitter ({ast_files} archivo(s) parseados).",
            rules.len()
        ));
    }
    if ast_files > 0 {
        let frameworks: Vec<String> = framework_counts
            .iter()
            .map(|(framework, count)| format!("{framework}={count}"))
            .collect();
        observations.push(format!(
            "Whitebox AST: {} hallazgo(s) de taint-lite; {} ruta(s) extraídas ({}).",
            ast_findings_count,
            routes.len(),
            if frameworks.is_empty() { "sin frameworks detectados".to_string() } else { frameworks.join(", ") }
        ));
        if !hypotheses.is_empty() {
            observations.push(format!(
                "Correlación ruta→controlador→sink: {} hipótesis generadas (ledger persistible por repositorio).",
                hypotheses.len()
            ));
        }
    }
    if routes.is_empty() && route_files.contains("config/routes.rb") {
        observations.push(
            "config/routes.rb presente pero no se reconocieron rutas en el formato esperado."
                .to_string(),
        );
    }
    if routes.len() > 500 {
        routes.truncate(500);
    }

    WhiteboxOutcome {
        findings,
        observations,
        routes,
        files_scanned,
        ast_files,
        hypotheses,
    }
}

// ---------------------------------------------------------------------------
// Extraccion de rutas Rails
// ---------------------------------------------------------------------------

pub fn parse_rails_routes(content: &str, rel: &str) -> Vec<RouteSummary> {
    static RE_NAMESPACE: OnceLock<Regex> = OnceLock::new();
    static RE_SCOPE: OnceLock<Regex> = OnceLock::new();
    static RE_RESOURCES: OnceLock<Regex> = OnceLock::new();
    static RE_RESOURCE: OnceLock<Regex> = OnceLock::new();
    static RE_VERB: OnceLock<Regex> = OnceLock::new();
    static RE_MATCH: OnceLock<Regex> = OnceLock::new();
    static RE_ROOT: OnceLock<Regex> = OnceLock::new();

    let re_namespace =
        RE_NAMESPACE.get_or_init(|| Regex::new(r"^\s*namespace\s+:([a-zA-Z_][a-zA-Z0-9_]*)").unwrap());
    let re_scope =
        RE_SCOPE.get_or_init(|| Regex::new(r#"^\s*scope\s+\(?\s*["']([^"']+)["']"#).unwrap());
    let re_resources =
        RE_RESOURCES.get_or_init(|| Regex::new(r"^\s*resources\s+:([a-zA-Z_][a-zA-Z0-9_]*)").unwrap());
    let re_resource =
        RE_RESOURCE.get_or_init(|| Regex::new(r"^\s*resource\s+:([a-zA-Z_][a-zA-Z0-9_]*)").unwrap());
    let re_verb = RE_VERB.get_or_init(|| {
        Regex::new(r#"^\s*(get|post|put|patch|delete)\s+["']([^"']+)["']"#).unwrap()
    });
    let re_match =
        RE_MATCH.get_or_init(|| Regex::new(r#"^\s*match\s+["']([^"']+)["']"#).unwrap());
    let re_root =
        RE_ROOT.get_or_init(|| Regex::new(r#"^\s*root\s+(?:to:\s*)?["']([^"']+)["']"#).unwrap());

    let mut routes = Vec::new();
    let mut scope_stack: Vec<(usize, String)> = Vec::new();

    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_comment_line(trimmed) {
            continue;
        }
        let indent = line.len() - line.trim_start().len();

        if trimmed == "end" {
            while let Some((top_indent, _)) = scope_stack.last() {
                if *top_indent >= indent {
                    scope_stack.pop();
                } else {
                    break;
                }
            }
            continue;
        }

        if let Some(captures) = re_namespace.captures(line) {
            scope_stack.push((indent, captures[1].to_string()));
            continue;
        }
        if let Some(captures) = re_scope.captures(line) {
            let value = captures[1].trim_matches('/').to_string();
            if !value.is_empty() {
                scope_stack.push((indent, value));
            }
            continue;
        }
        let prefix = scope_stack
            .iter()
            .map(|(_, part)| part.trim_matches('/'))
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("/");

        let make_path = |raw: &str| -> String {
            let raw = raw.trim();
            if raw.is_empty() || raw == "/" {
                return if prefix.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{prefix}")
                };
            }
            let joined = if prefix.is_empty() {
                raw.trim_start_matches('/').to_string()
            } else {
                format!("{}/{}", prefix, raw.trim_start_matches('/'))
            };
            format!("/{}", joined.trim_matches('/'))
        };

        if let Some(captures) = re_resources.captures(line) {
            routes.push(RouteSummary {
                method: "RESOURCES".to_string(),
                path: make_path(&captures[1]),
                source: Some(rel.to_string()),
                line: Some(index + 1),
                handler: None,
                framework: Some("rails".to_string()),
            });
        } else if let Some(captures) = re_resource.captures(line) {
            routes.push(RouteSummary {
                method: "RESOURCE".to_string(),
                path: make_path(&captures[1]),
                source: Some(rel.to_string()),
                line: Some(index + 1),
                handler: None,
                framework: Some("rails".to_string()),
            });
        } else if let Some(captures) = re_verb.captures(line) {
            routes.push(RouteSummary {
                method: captures[1].to_ascii_uppercase(),
                path: make_path(&captures[2]),
                source: Some(rel.to_string()),
                line: Some(index + 1),
                handler: None,
                framework: Some("rails".to_string()),
            });
        } else if let Some(captures) = re_match.captures(line) {
            routes.push(RouteSummary {
                method: "ANY".to_string(),
                path: make_path(&captures[1]),
                source: Some(rel.to_string()),
                line: Some(index + 1),
                handler: None,
                framework: Some("rails".to_string()),
            });
        } else if let Some(captures) = re_root.captures(line) {
            let to = captures[1].trim();
            let path = if to.contains('#') || to.starts_with('/') {
                "/".to_string()
            } else {
                make_path(to)
            };
            routes.push(RouteSummary {
                method: "GET".to_string(),
                path,
                source: Some(rel.to_string()),
                line: Some(index + 1),
                handler: None,
                framework: Some("rails".to_string()),
            });
        }
    }
    routes
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_repo(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "harness-native-whitebox-{}-{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn matches_rule(rule_id: &str, line: &str) -> bool {
        compiled_rules()
            .iter()
            .find(|rule| rule.id == rule_id)
            .map(|rule| rule.regex.is_match(line))
            .unwrap_or(false)
    }

    #[test]
    fn detecta_stack_rails_y_rutas() {
        let dir = temp_repo("rails");
        fs::create_dir_all(dir.join("config")).unwrap();
        fs::create_dir_all(dir.join("app/controllers")).unwrap();
        fs::write(
            dir.join("Gemfile"),
            "source \"https://rubygems.org\"\ngem \"rails\", \"~> 7.1\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("config/routes.rb"),
            "Rails.application.routes.draw do\n  root \"home#index\"\n  namespace :admin do\n    resources :users\n    get \"reports\", to: \"reports#index\"\n  end\n  resources :projects\n  post \"login\", to: \"sessions#create\"\nend\n",
        )
        .unwrap();
        let outcome = assess_repo(
            &dir,
            &RepoOptions {
                whitebox: true,
                secrets: false,
                sca: false,
            },
        )
        .unwrap();
        assert!(outcome.stacks.iter().any(|s| s.id == "rails" && s.confidence == "high"));
        let paths: Vec<&str> = outcome.routes.iter().map(|r| r.path.as_str()).collect();
        assert!(paths.contains(&"/"), "{:?}", paths);
        assert!(paths.contains(&"/admin/users"), "{:?}", paths);
        assert!(paths.contains(&"/admin/reports"), "{:?}", paths);
        assert!(paths.contains(&"/projects"), "{:?}", paths);
        assert!(paths.contains(&"/login"), "{:?}", paths);
        let users = outcome.routes.iter().find(|r| r.path == "/admin/users").unwrap();
        assert_eq!(users.method, "RESOURCES");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reglas_rails_detectan_sinks() {
        let dir = temp_repo("sinks");
        fs::create_dir_all(dir.join("app/controllers/admin")).unwrap();
        fs::create_dir_all(dir.join("config")).unwrap();
        fs::write(dir.join("Gemfile"), "gem \"rails\"\n").unwrap();
        fs::write(
            dir.join("config/routes.rb"),
            "Rails.application.routes.draw do\n  resources :users\nend\n",
        )
        .unwrap();
        fs::write(
            dir.join("app/controllers/admin/users_controller.rb"),
            "class Admin::UsersController < ApplicationController\n  skip_before_action :verify_authenticity_token\n  def index\n    User.find(params[:id])\n    @html = \"<b>#{params[:name]}</b>\".html_safe\n    redirect_back(fallback_location: root_path)\n    User.where(\"name = '#{params[:q]}'\")\n    YAML.load(params[:data])\n    params.require(:user).permit(:name, :role)\n  end\nend\n",
        )
        .unwrap();
        let outcome = assess_repo(
            &dir,
            &RepoOptions {
                whitebox: true,
                secrets: false,
                sca: false,
            },
        )
        .unwrap();
        let rules: Vec<&str> = outcome
            .findings
            .iter()
            .filter_map(|finding| finding.source.as_deref())
            .collect();
        for expected in [
            "regla:ruby.csrf_skip",
            "regla:ruby.find_params",
            "regla:ruby.html_safe",
            "regla:ruby.redirect_dynamic",
            "regla:ruby.sql_interpolation",
            "regla:ruby.unsafe_yaml",
            "regla:ruby.permit_sensitive",
        ] {
            assert!(rules.contains(&expected), "falta {expected}: {:?}", rules);
        }
        assert!(outcome
            .modules
            .iter()
            .any(|m| m.id == "whitebox" && m.status == "ok"));
        assert!(outcome
            .modules
            .iter()
            .any(|m| m.id == "secrets" && m.status == "skipped"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reglas_genericas_multi_stack() {
        let dir = temp_repo("multi");
        fs::write(
            dir.join("app.js"),
            "el.innerHTML = userInput;\nchild_process.execSync(cmd);\n",
        )
        .unwrap();
        fs::write(dir.join("settings.py"), "DEBUG = True\n").unwrap();

        let outcome = assess_repo(
            &dir,
            &RepoOptions {
                whitebox: true,
                secrets: false,
                sca: false,
            },
        )
        .unwrap();
        let rules: Vec<&str> = outcome
            .findings
            .iter()
            .filter_map(|finding| finding.source.as_deref())
            .collect();
        for expected in [
            "regla:js.dom_xss",
            "regla:js.child_process",
            "regla:py.flask_debug",
        ] {
            assert!(rules.contains(&expected), "falta {expected}: {:?}", rules);
        }

        // Reglas que buscan funciones peligrosas se prueban en memoria, sin
        // escribir archivos con contenido ejecutable en disco.
        let js_eval_line = format!("const x = {}val(userInput);", "e");
        assert!(matches_rule("js.eval", &js_eval_line));
        let py_eval_line = format!("result = {}val(user_input)", "e");
        assert!(matches_rule("py.eval_exec", &py_eval_line));
        let php_eval_line = format!("$x = {}val($input);", "e");
        assert!(matches_rule("php.eval", &php_eval_line));
        let php_sql_line = "->query($_GET['id'])";
        assert!(matches_rule("php.sql_input", php_sql_line));
        let _ = fs::remove_dir_all(&dir);
    }
}
