//! Correlacion ruta -> controlador -> vista/sink (F2).
//!
//! Cruza las rutas extraidas por AST (`routes_ast`) con los scopes reales de
//! cada archivo y los hallazgos whitebox (regex, taint AST y perfiles de
//! configuracion), y produce hipotesis con clave estable para el ledger SQLite.

use crate::routes_ast::RouteBinding;
use crate::syntax::Scope;
use crate::{Hypothesis, NativeFinding};
use std::collections::{HashMap, HashSet};

const EXCLUDED_CATEGORIES: &[&str] = &[
    "config", "tls", "headers", "cookies", "cors", "exposure", "secret",
];

const MAX_HYPOTHESES: usize = 200;

fn resolve_file(hint: &str, rel_files: &HashSet<String>) -> Option<String> {
    let hint = hint.trim().replace('\\', "/");
    if hint.is_empty() {
        return None;
    }
    if rel_files.contains(&hint) {
        return Some(hint);
    }
    let suffix = format!("/{hint}");
    if let Some(found) = rel_files
        .iter()
        .filter(|file| file.ends_with(&suffix))
        .min_by_key(|file| file.len())
    {
        return Some(found.clone());
    }
    let base = hint.rsplit('/').next().unwrap_or(&hint);
    if base.is_empty() {
        return None;
    }
    rel_files
        .iter()
        .filter(|file| file.rsplit('/').next().unwrap_or("") == base)
        .min_by_key(|file| file.len())
        .cloned()
}

fn find_scope_by_action<'a>(scopes: &'a [Scope], action: &str) -> Option<&'a Scope> {
    if action.is_empty() {
        return None;
    }
    scopes
        .iter()
        .find(|scope| scope.name == action && !matches!(scope.kind, "lambda"))
        .or_else(|| scopes.iter().find(|scope| scope.name == action))
}

fn rails_view_file(handler: &str, rel_files: &HashSet<String>) -> Option<String> {
    let (controller, action) = handler.split_once('#')?;
    let controller = controller.trim().trim_start_matches('/');
    let action = action.trim();
    if controller.is_empty() || action.is_empty() {
        return None;
    }
    for extension in ["erb", "haml", "slim", "html.erb"] {
        let candidate = format!("app/views/{controller}/{action}.{extension}");
        if rel_files.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_sink_category(category: &str) -> bool {
    !EXCLUDED_CATEGORIES.contains(&category)
}

struct Candidate {
    file: String,
    line: Option<usize>,
    title: String,
    severity: String,
    category: String,
    source: Option<String>,
    evidence: Option<String>,
    view: Option<String>,
}

pub fn build(
    rel_files: &HashSet<String>,
    scopes_by_file: &HashMap<String, Vec<Scope>>,
    findings: &[NativeFinding],
    bindings: &[RouteBinding],
) -> Vec<Hypothesis> {
    let mut hypotheses: Vec<Hypothesis> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for binding in bindings {
        if binding.path.is_empty() {
            continue;
        }
        let mut start = binding.start_line;
        let mut end = binding.end_line;
        let mut target_file: Option<String> = None;

        if start > 0 {
            let hint = if binding.handler_file.trim().is_empty() {
                binding.route_file.as_str()
            } else {
                binding.handler_file.as_str()
            };
            if let Some(found) = resolve_file(hint, rel_files).or_else(|| resolve_file(&binding.route_file, rel_files)) {
                target_file = Some(found);
            }
        } else {
            let hint = if binding.handler_file.trim().is_empty() {
                binding.route_file.as_str()
            } else {
                binding.handler_file.as_str()
            };
            let Some(found) = resolve_file(hint, rel_files).or_else(|| resolve_file(&binding.route_file, rel_files)) else {
                continue;
            };
            let resolved = scopes_by_file
                .get(&found)
                .and_then(|scopes| find_scope_by_action(scopes, &binding.action))
                .map(|scope| (scope.start_line, scope.end_line));
            let Some((scope_start, scope_end)) = resolved else {
                continue;
            };
            start = scope_start;
            end = scope_end;
            target_file = Some(found);
        }
        let Some(target_file) = target_file else { continue };
        if end < start {
            continue;
        }

        let view_file = if binding.framework == "rails" {
            rails_view_file(&binding.handler, rel_files)
        } else {
            None
        };

        let mut candidates: Vec<Candidate> = Vec::new();
        for finding in findings {
            let Some(file) = finding.file.as_deref() else { continue };
            if file != target_file {
                continue;
            }
            let Some(line) = finding.line else { continue };
            if line < start || line > end {
                continue;
            }
            if !is_sink_category(&finding.category) {
                continue;
            }
            candidates.push(Candidate {
                file: file.to_string(),
                line: Some(line),
                title: finding.title.clone(),
                severity: finding.severity.clone(),
                category: finding.category.clone(),
                source: finding.source.clone(),
                evidence: finding.evidence.clone(),
                view: None,
            });
        }
        if let Some(view) = &view_file {
            for finding in findings {
                if finding.file.as_deref() != Some(view.as_str()) {
                    continue;
                }
                if !is_sink_category(&finding.category) {
                    continue;
                }
                candidates.push(Candidate {
                    file: view.clone(),
                    line: finding.line,
                    title: finding.title.clone(),
                    severity: finding.severity.clone(),
                    category: finding.category.clone(),
                    source: finding.source.clone(),
                    evidence: finding.evidence.clone(),
                    view: Some(view.clone()),
                });
            }
        }

        let route_text = format!("{} {}", binding.method, binding.path);
        for candidate in candidates.into_iter().take(12) {
            let key_input = format!(
                "{}|{}|{}|{}|{}",
                route_text,
                binding.handler,
                candidate.file,
                candidate.line.unwrap_or(0),
                candidate.title
            );
            let key = format!("h-{:016x}", crate::util::stable_hash(&key_input));
            if !seen.insert(key.clone()) {
                continue;
            }
            hypotheses.push(Hypothesis {
                key,
                id: String::new(),
                route: route_text.clone(),
                method: binding.method.clone(),
                path: binding.path.clone(),
                framework: binding.framework.clone(),
                handler: binding.handler.clone(),
                file: candidate.file,
                line: candidate.line,
                title: candidate.title,
                severity: candidate.severity,
                category: candidate.category,
                source: candidate.source,
                view: candidate.view,
                evidence: candidate.evidence,
            });
        }
    }

    hypotheses.sort_by(|a, b| {
        crate::severity_rank(&b.severity)
            .cmp(&crate::severity_rank(&a.severity))
            .then(a.route.cmp(&b.route))
            .then(a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line))
            .then(a.title.cmp(&b.title))
    });
    hypotheses.truncate(MAX_HYPOTHESES);
    for (index, hypothesis) in hypotheses.iter_mut().enumerate() {
        hypothesis.id = format!("HYP-{:04}", index + 1);
    }
    hypotheses
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax::{collect_scopes, parse};
    use crate::syntax::Lang;

    fn finding(file: &str, line: usize, title: &str, severity: &str, category: &str) -> NativeFinding {
        NativeFinding::new("whitebox", category, title, severity, "potential", "detalle", "remedio")
            .at_file(file.to_string(), Some(line))
            .source("regla:test")
    }

    #[test]
    fn correlaciona_rails_ruta_controlador_y_vista() {
        let controller_rel = "app/controllers/users_controller.rb";
        let controller = r#"class UsersController
  def show
    @user = User.find(params[:id])
  end
  def index
    @users = User.all
  end
end
"#;
        let parsed = parse(Lang::Ruby, controller).unwrap();
        let scopes = collect_scopes(&parsed);
        let mut scopes_by_file: HashMap<String, Vec<Scope>> = HashMap::new();
        scopes_by_file.insert(controller_rel.to_string(), scopes);
        let mut rel_files: HashSet<String> = HashSet::new();
        rel_files.insert(controller_rel.to_string());
        rel_files.insert("app/views/users/show.html.erb".to_string());
        rel_files.insert("config/routes.rb".to_string());

        let findings = vec![
            finding(controller_rel, 3, "Búsqueda directa con params", "HIGH", "idor"),
            finding("app/views/users/show.html.erb", 4, "Salida ERB sin escape", "MEDIUM", "xss"),
            finding(controller_rel, 6, "No es sink de método show", "HIGH", "sqli"),
            finding("app/views/users/show.html.erb", 1, "Config fuera de categoría", "LOW", "config"),
        ];
        let bindings = vec![
            RouteBinding {
                route_file: "config/routes.rb".to_string(),
                method: "GET".to_string(),
                path: "/users/:id".to_string(),
                framework: "rails".to_string(),
                handler: "users#show".to_string(),
                handler_file: controller_rel.to_string(),
                action: "show".to_string(),
                start_line: 0,
                end_line: 0,
            },
            RouteBinding {
                route_file: "config/routes.rb".to_string(),
                method: "RESOURCES".to_string(),
                path: "/users".to_string(),
                framework: "rails".to_string(),
                handler: "users#missing".to_string(),
                handler_file: controller_rel.to_string(),
                action: "missing".to_string(),
                start_line: 0,
                end_line: 0,
            },
        ];
        let hypotheses = build(&rel_files, &scopes_by_file, &findings, &bindings);
        assert_eq!(hypotheses.len(), 2, "{:?}", hypotheses.iter().map(|h| (h.route.clone(), h.title.clone())).collect::<Vec<_>>());
        let first = &hypotheses[0];
        assert!(first.id.starts_with("HYP-"));
        assert!(first.key.starts_with("h-"));
        assert_eq!(first.route, "GET /users/:id");
        assert_eq!(first.handler, "users#show");
        assert_eq!(first.framework, "rails");
        assert!(first.file == controller_rel || first.file.contains("views/users/show"));
        let view_hyp = hypotheses
            .iter()
            .find(|hypothesis| hypothesis.file == "app/views/users/show.html.erb")
            .expect("hipotesis de vista");
        assert_eq!(view_hyp.view.as_deref(), Some("app/views/users/show.html.erb"));
        assert_eq!(view_hyp.line, Some(4));
        assert_eq!(view_hyp.category, "xss");
        // El hallazgo de la linea 6 pertenece a index (fuera del scope show) y no se correlaciona.
        assert!(!hypotheses.iter().any(|hypothesis| hypothesis.title.contains("No es sink")));
        // Clave estable entre ejecuciones.
        let again = build(&rel_files, &scopes_by_file, &findings, &bindings);
        let keys_first: Vec<&str> = hypotheses.iter().map(|h| h.key.as_str()).collect();
        let keys_again: Vec<&str> = again.iter().map(|h| h.key.as_str()).collect();
        assert_eq!(keys_first, keys_again);
    }

    #[test]
    fn correlaciona_bindings_inline_y_resuelve_por_nombre_de_archivo() {
        let mut rel_files: HashSet<String> = HashSet::new();
        rel_files.insert("src/handlers.js".to_string());
        rel_files.insert("src/routes.js".to_string());
        let parsed = parse(
            Lang::JavaScript,
            "function getUser(req, res) {\n  res.redirect(req.query.next);\n}\n",
        )
        .unwrap();
        let mut scopes_by_file: HashMap<String, Vec<Scope>> = HashMap::new();
        scopes_by_file.insert("src/handlers.js".to_string(), collect_scopes(&parsed));
        let findings = vec![finding("src/handlers.js", 2, "res.redirect tainted", "MEDIUM", "redirect")];
        let bindings = vec![
            RouteBinding {
                route_file: "src/routes.js".to_string(),
                method: "GET".to_string(),
                path: "/go".to_string(),
                framework: "express".to_string(),
                handler: "getUser".to_string(),
                handler_file: "src/handlers.js".to_string(),
                action: "getUser".to_string(),
                start_line: 0,
                end_line: 0,
            },
            RouteBinding {
                route_file: "src/routes.js".to_string(),
                method: "POST".to_string(),
                path: "/inline".to_string(),
                framework: "express".to_string(),
                handler: "inline@10".to_string(),
                handler_file: "src/routes.js".to_string(),
                action: String::new(),
                start_line: 10,
                end_line: 14,
            },
            RouteBinding {
                route_file: "src/routes.js".to_string(),
                method: "POST".to_string(),
                path: "/unresolved".to_string(),
                framework: "express".to_string(),
                handler: "missing".to_string(),
                handler_file: "src/nowhere.js".to_string(),
                action: "missing".to_string(),
                start_line: 0,
                end_line: 0,
            },
        ];
        let hypotheses = build(&rel_files, &scopes_by_file, &findings, &bindings);
        assert_eq!(hypotheses.len(), 1);
        assert_eq!(hypotheses[0].route, "GET /go");
        assert_eq!(hypotheses[0].line, Some(2));
    }
}
