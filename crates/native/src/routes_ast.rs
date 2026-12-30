//! Extractores de rutas por framework sobre AST (tree-sitter) para F2:
//! Rails, Express/Fastify, NestJS, Next.js (API routes), Django, Flask/FastAPI,
//! Laravel, Spring, ASP.NET (atributos y minimal APIs) y Go (gin/echo/chi/net-http).
//!
//! Cada ruta extraida incluye un `RouteBinding` aproximado que apunta al archivo
//! y metodo/accion del handler; la correlacion ruta -> controlador -> sink se
//! resuelve despues con los scopes reales del repositorio.

use crate::syntax::{self, field, named_children, node_text, Lang, Parsed, Scope};
use crate::RouteSummary;
use regex::Regex;
use std::collections::HashSet;
use tree_sitter::Node;

#[derive(Debug, Clone)]
pub struct RouteBinding {
    /// Archivo donde se declaro la ruta (util cuando el handler es inline).
    pub route_file: String,
    pub method: String,
    pub path: String,
    pub framework: String,
    pub handler: String,
    /// Archivo sugerido del handler (puede requerir resolucion por nombre).
    pub handler_file: String,
    /// Nombre del metodo/funcion a resolver en `handler_file` ("" si es inline).
    pub action: String,
    /// Rango conocido del handler (0 = resolver por `action`).
    pub start_line: usize,
    pub end_line: usize,
}

pub struct RouteExtraction {
    pub routes: Vec<RouteSummary>,
    pub bindings: Vec<RouteBinding>,
}

impl RouteExtraction {
    pub fn empty() -> Self {
        Self {
            routes: Vec::new(),
            bindings: Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        rel: &str,
        method: &str,
        path: &str,
        line: usize,
        framework: &str,
        handler: Option<&str>,
        binding: Option<RouteBinding>,
    ) {
        let path = normalize_route(path);
        self.routes.push(RouteSummary {
            method: method.to_string(),
            path: path.clone(),
            source: Some(rel.to_string()),
            line: Some(line),
            handler: handler.map(str::to_string),
            framework: Some(framework.to_string()),
        });
        if let Some(mut binding) = binding {
            binding.method = method.to_string();
            binding.path = path;
            binding.framework = framework.to_string();
            self.bindings.push(binding);
        }
    }
}

fn make_binding(
    route_file: &str,
    handler: &str,
    handler_file: &str,
    action: &str,
    start_line: usize,
    end_line: usize,
) -> RouteBinding {
    RouteBinding {
        route_file: route_file.to_string(),
        method: String::new(),
        path: String::new(),
        framework: String::new(),
        handler: handler.to_string(),
        handler_file: handler_file.to_string(),
        action: action.to_string(),
        start_line,
        end_line,
    }
}

// ---------------------------------------------------------------------------
// Utilidades de rutas y busqueda de scopes
// ---------------------------------------------------------------------------

pub fn normalize_route(raw: &str) -> String {
    let mut text = raw.trim().split('?').next().unwrap_or("").trim().to_string();
    if text.is_empty() {
        return "/".to_string();
    }
    if let Ok(regex) = Regex::new(r"<(?:(?:int|str|slug|uuid|path):)?([A-Za-z_][A-Za-z0-9_]*)>") {
        text = regex.replace_all(&text, ":$1").to_string();
    }
    if let Ok(regex) = Regex::new(r"\[\.\.\.([A-Za-z_][A-Za-z0-9_]*)\]") {
        text = regex.replace_all(&text, "*$1").to_string();
    }
    if let Ok(regex) = Regex::new(r"\[([A-Za-z_][A-Za-z0-9_]*)\]") {
        text = regex.replace_all(&text, ":$1").to_string();
    }
    let parts: Vec<&str> = text.split('/').filter(|part| !part.trim().is_empty()).collect();
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

pub fn join_route(prefix: &str, tail: &str) -> String {
    let prefix = prefix.trim();
    let tail = tail.trim();
    if tail.starts_with('/') && prefix.is_empty() {
        return normalize_route(tail);
    }
    let combined = format!(
        "{}/{}",
        prefix.trim_end_matches('/'),
        tail.trim_start_matches('/')
    );
    normalize_route(&combined)
}

fn find_scope<'a>(scopes: &'a [Scope], name: &str) -> Option<&'a Scope> {
    let clean = name.trim();
    if clean.is_empty() {
        return None;
    }
    scopes.iter().find(|scope| {
        scope.name == clean
            && !scope.name.starts_with("anon@")
            && !scope.name.starts_with("lambda@")
            && !scope.name.starts_with("closure@")
            && !scope.name.starts_with("func@")
    })
}

fn find_scope_prefer_start(scopes: &[Scope], name: &str, near_line: usize) -> Option<Scope> {
    let mut candidates: Vec<&Scope> = scopes
        .iter()
        .filter(|scope| scope.name == name && scope.end_line >= near_line)
        .collect();
    candidates.sort_by_key(|scope| scope.start_line.abs_diff(near_line));
    candidates.first().map(|scope| (*scope).clone())
}

fn inline_or_scope_binding(
    rel: &str,
    scopes: &[Scope],
    action: &str,
    handler: &str,
    line: usize,
    inline_range: Option<(usize, usize)>,
) -> RouteBinding {
    if let Some((start, end)) = inline_range {
        return make_binding(rel, handler, rel, "", start, end);
    }
    if let Some(scope) = find_scope_prefer_start(scopes, action, line).or_else(|| find_scope(scopes, action).cloned()) {
        make_binding(rel, handler, rel, action, scope.start_line, scope.end_line)
    } else {
        make_binding(rel, handler, rel, action, 0, 0)
    }
}

// ---------------------------------------------------------------------------
// Punto de entrada
// ---------------------------------------------------------------------------

pub fn extract_routes(rel: &str, parsed: &Parsed, scopes: &[Scope]) -> RouteExtraction {
    let mut out = RouteExtraction::empty();
    let file_name = rel.rsplit('/').next().unwrap_or(rel);
    match parsed.lang {
        Lang::Ruby => {
            if file_name == "routes.rb" || parsed.source.contains("routes.draw") {
                extract_rails(rel, parsed, &mut out);
            }
        }
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => {
            extract_js(rel, parsed, scopes, &mut out);
        }
        Lang::Python => {
            extract_python(rel, parsed, scopes, &mut out);
        }
        Lang::Php => {
            extract_php(rel, parsed, scopes, &mut out);
        }
        Lang::Java => {
            extract_java(rel, parsed, &mut out);
        }
        Lang::CSharp => {
            extract_csharp(rel, parsed, scopes, &mut out);
        }
        Lang::Go => {
            extract_go(rel, parsed, scopes, &mut out);
        }
    }
    // Deduplicar rutas identicas (mismo metodo+path+handler) manteniendo orden.
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut routes = Vec::new();
    for route in out.routes {
        let key = (
            route.method.clone(),
            route.path.clone(),
            route.handler.clone().unwrap_or_default(),
        );
        if seen.insert(key) {
            routes.push(route);
        }
    }
    out.routes = routes;
    out
}

// ---------------------------------------------------------------------------
// Rails (config/routes.rb)
// ---------------------------------------------------------------------------

struct ResourceCtx {
    base: String,
    singular: String,
}

fn singularize(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with("ies") && name.len() > 3 {
        format!("{}y", &name[..name.len() - 3])
    } else if lower.ends_with("ss") || lower.ends_with("us") || name.len() <= 2 {
        name.to_string()
    } else if let Some(stripped) = name.strip_suffix('s') {
        stripped.to_string()
    } else {
        name.to_string()
    }
}

fn rails_statements(block: Node<'_>) -> Vec<Node<'_>> {
    let body = field(block, "body").or_else(|| syntax::child_of_kinds(block, &["body_statement"]));
    match body {
        Some(body) => named_children(body),
        None => Vec::new(),
    }
}

fn extract_rails(rel: &str, parsed: &Parsed, out: &mut RouteExtraction) {
    let source = &parsed.source;
    let root = parsed.root();
    let mut draw_block = None;
    for call in syntax::descendants(root, "call") {
        let method = field(call, "method").map(|n| node_text(n, source)).unwrap_or("");
        if method == "draw" {
            if let Some(block) = field(call, "block") {
                draw_block = Some(block);
                break;
            }
        }
    }
    let Some(block) = draw_block.or_else(|| syntax::descendants(root, "do_block").into_iter().next()) else {
        return;
    };
    let statements = rails_statements(block);
    walk_rails(&statements, "", None, rel, source, out);
}

fn walk_rails(
    statements: &[Node<'_>],
    prefix: &str,
    resource: Option<&ResourceCtx>,
    rel: &str,
    source: &str,
    out: &mut RouteExtraction,
) {
    for stmt in statements {
        if stmt.kind() != "call" {
            continue;
        }
        let method = field(*stmt, "method").map(|n| node_text(n, source)).unwrap_or("");
        let args = field(*stmt, "arguments");
        let args_text = args.map(|n| node_text(n, source)).unwrap_or("");
        let block = field(*stmt, "block");
        let line = syntax::start_line(*stmt);
        match method {
            "namespace" => {
                let Some(name) = args.and_then(|node| rails_first_name(node, source)) else { continue };
                if let Some(block) = block {
                    let next = join_route(prefix, &name);
                    walk_rails(&rails_statements(block), &next, None, rel, source, out);
                }
            }
            "scope" => {
                let path = rails_scope_path(args_text);
                let next = if path.is_empty() { prefix.to_string() } else { join_route(prefix, &path) };
                if let Some(block) = block {
                    walk_rails(&rails_statements(block), &next, resource, rel, source, out);
                }
            }
            "resources" | "resource" => {
                let Some(name) = args.and_then(|node| rails_first_name(node, source)) else { continue };
                let singular = singularize(&name);
                let parent_prefix = match resource {
                    Some(parent) => join_route(&parent.base, &format!(":{}_id", parent.singular)),
                    None => prefix.to_string(),
                };
                let base = join_route(&parent_prefix, &name);
                let route_method = if method == "resources" { "RESOURCES" } else { "RESOURCE" };
                out.add(rel, route_method, &base, line, "rails", None, None);
                if let Some(block) = block {
                    let ctx = ResourceCtx {
                        base: base.clone(),
                        singular,
                    };
                    walk_rails(&rails_statements(block), &base, Some(&ctx), rel, source, out);
                }
            }
            "member" | "collection" => {
                if let (Some(block), Some(ctx)) = (block, resource) {
                    let next = if method == "member" {
                        join_route(&ctx.base, ":id")
                    } else {
                        ctx.base.clone()
                    };
                    walk_rails(&rails_statements(block), &next, Some(ctx), rel, source, out);
                }
            }
            "get" | "post" | "put" | "patch" | "delete" => {
                let Some(raw_path) = args.and_then(|node| rails_first_path(node, source)) else { continue };
                let handler = rails_handler(args_text);
                let on = ruby_option(args_text, "on");
                let route_prefix = match on.as_deref() {
                    Some("member") => resource
                        .map(|ctx| join_route(&ctx.base, ":id"))
                        .unwrap_or_else(|| prefix.to_string()),
                    Some("collection") => resource
                        .map(|ctx| ctx.base.clone())
                        .unwrap_or_else(|| prefix.to_string()),
                    _ => prefix.to_string(),
                };
                let full = join_route(&route_prefix, raw_path.trim_start_matches('/'));
                emit_rails_route(out, rel, &method.to_ascii_uppercase(), &full, line, handler.as_deref());
            }
            "match" => {
                let Some(raw_path) = args.and_then(|node| rails_first_path(node, source)) else { continue };
                let handler = rails_handler(args_text);
                let full = join_route(prefix, raw_path.trim_start_matches('/'));
                let methods = ruby_via_methods(args_text);
                if methods.is_empty() {
                    emit_rails_route(out, rel, "ANY", &full, line, handler.as_deref());
                } else {
                    for method in methods {
                        let method = if method == "ALL" { "ANY".to_string() } else { method };
                        emit_rails_route(out, rel, &method, &full, line, handler.as_deref());
                    }
                }
            }
            "root" => {
                let handler = args
                    .and_then(|node| rails_first_name(node, source))
                    .filter(|value| value.contains('#'))
                    .or_else(|| rails_handler(args_text));
                let path = if prefix.is_empty() { "/".to_string() } else { join_route(prefix, "/") };
                emit_rails_route(out, rel, "GET", &path, line, handler.as_deref());
            }
            _ => {}
        }
    }
}

fn emit_rails_route(
    out: &mut RouteExtraction,
    rel: &str,
    method: &str,
    path: &str,
    line: usize,
    handler: Option<&str>,
) {
    let binding = handler.and_then(|value| {
        let (controller, action) = value.split_once('#')?;
        let controller_path = controller.trim().trim_start_matches('/');
        if controller_path.is_empty() || action.trim().is_empty() {
            return None;
        }
        let handler_file = format!("app/controllers/{controller_path}_controller.rb");
        Some(make_binding(rel, value, &handler_file, action.trim(), 0, 0))
    });
    out.add(rel, method, path, line, "rails", handler, binding);
}

fn rails_first_name(args: Node<'_>, source: &str) -> Option<String> {
    for child in named_children(args) {
        match child.kind() {
            "string" => return Some(unquote_ruby(node_text(child, source))),
            "simple_symbol" | "symbol" => {
                return Some(node_text(child, source).trim().trim_start_matches(':').to_string())
            }
            "pair" | "hash" => continue,
            _ => {}
        }
    }
    None
}

fn rails_first_path(args: Node<'_>, source: &str) -> Option<String> {
    for child in named_children(args) {
        match child.kind() {
            "string" => return Some(unquote_ruby(node_text(child, source))),
            "simple_symbol" | "symbol" => {
                return Some(node_text(child, source).trim().trim_start_matches(':').to_string())
            }
            _ => continue,
        }
    }
    None
}

fn unquote_ruby(raw: &str) -> String {
    crate::syntax::unquote_ruby_literal(raw)
}

fn ruby_option(args_text: &str, key: &str) -> Option<String> {
    let pattern = format!(r#"\b{}\s*:\s*(?::([A-Za-z_][A-Za-z0-9_]*)|["']([^"']+)["'])"#, regex::escape(key));
    let regex = Regex::new(&pattern).ok()?;
    let captures = regex.captures(args_text)?;
    captures
        .get(1)
        .or_else(|| captures.get(2))
        .map(|m| m.as_str().trim().to_string())
}

fn rails_handler(args_text: &str) -> Option<String> {
    if let Some(value) = ruby_option(args_text, "to") {
        if value.contains('#') || value.contains('/') {
            return Some(value);
        }
    }
    if let Ok(regex) = Regex::new(r#"["']([A-Za-z0-9_/]+#[A-Za-z0-9_]+)["']"#) {
        if let Some(captures) = regex.captures(args_text) {
            return captures.get(1).map(|m| m.as_str().to_string());
        }
    }
    None
}

fn rails_scope_path(args_text: &str) -> String {
    if let Ok(regex) = Regex::new(r#"\bpath\s*:\s*["']([^"']+)["']"#) {
        if let Some(captures) = regex.captures(args_text) {
            if let Some(value) = captures.get(1) {
                return value.as_str().to_string();
            }
        }
    }
    if let Ok(regex) = Regex::new(r#"^\s*\(?\s*["']([^"']+)["']"#) {
        if let Some(captures) = regex.captures(args_text) {
            if let Some(value) = captures.get(1) {
                return value.as_str().to_string();
            }
        }
    }
    String::new()
}

fn ruby_via_methods(args_text: &str) -> Vec<String> {
    let mut methods = Vec::new();
    if let Ok(regex) = Regex::new(r#"via\s*:\s*\[([^\]]*)\]"#) {
        if let Some(captures) = regex.captures(args_text) {
            let inner = captures.get(1).map(|m| m.as_str()).unwrap_or("");
            for part in inner.split(',') {
                let method = part.trim().trim_start_matches(':').trim_matches(|c| c == '"' || c == '\'').to_ascii_uppercase();
                if !method.is_empty() {
                    methods.push(method);
                }
            }
        }
    }
    if methods.is_empty() {
        if let Some(method) = ruby_option(args_text, "via") {
            methods.push(method.to_ascii_uppercase());
        }
    }
    methods
}

// ---------------------------------------------------------------------------
// Python (Django urls.py, Flask, FastAPI)
// ---------------------------------------------------------------------------

fn py_string_literal(node: Node<'_>, source: &str) -> Option<String> {
    let raw = node_text(node, source).trim();
    if raw.starts_with(['f', 'F']) {
        return None;
    }
    let trimmed = raw.trim_start_matches(|ch| matches!(ch, 'r' | 'R' | 'u' | 'U' | 'b' | 'B'));
    if !trimmed.starts_with(['"', '\'']) {
        return None;
    }
    Some(syntax::unquote_literal(trimmed))
}

fn extract_python(rel: &str, parsed: &Parsed, _scopes: &[Scope], out: &mut RouteExtraction) {
    let source = &parsed.source;
    let root = parsed.root();
    let file_name = rel.rsplit('/').next().unwrap_or(rel);

    // Django: urls.py con path()/re_path()/url()
    if file_name == "urls.py" || source.contains("urlpatterns") {
        for call in syntax::descendants(root, "call") {
            let Some(function) = field(call, "function") else { continue };
            let function_text = node_text(function, source).trim();
            let fname = function_text.rsplit('.').next().unwrap_or(function_text);
            if !matches!(fname, "path" | "re_path" | "url") {
                continue;
            }
            let Some(arguments) = field(call, "arguments") else { continue };
            let args = named_children(arguments);
            if args.len() < 2 {
                continue;
            }
            let Some(raw_path) = py_string_literal(args[0], source) else { continue };
            let handler_node = args[1];
            let handler_text = node_text(handler_node, source).trim();
            if handler_text.contains("include(") {
                continue;
            }
            let (handler, module, action) = if handler_node.kind() == "attribute" {
                let obj = field(handler_node, "object")
                    .map(|node| node_text(node, source).trim().to_string())
                    .unwrap_or_default();
                let attr = field(handler_node, "attribute")
                    .map(|node| node_text(node, source).trim().to_string())
                    .unwrap_or_default();
                if attr.is_empty() {
                    continue;
                }
                (format!("{obj}.{attr}"), Some(obj), attr)
            } else if handler_node.kind() == "identifier" {
                (handler_text.to_string(), None, handler_text.to_string())
            } else {
                continue;
            };
            let dir = rel.rsplit_once('/').map(|(dir, _)| dir.to_string()).unwrap_or_default();
            let handler_file = match module {
                Some(module) if !module.is_empty() => {
                    if dir.is_empty() {
                        format!("{module}.py")
                    } else {
                        format!("{dir}/{module}.py")
                    }
                }
                _ => rel.to_string(),
            };
            let binding = make_binding(rel, &handler, &handler_file, &action, 0, 0);
            out.add(rel, "ANY", &raw_path, syntax::start_line(call), "django", Some(&handler), Some(binding));
        }
    }

    // Flask / FastAPI: decoradores sobre funciones.
    let file_lower = source.to_ascii_lowercase();
    let fastapi_file = file_lower.contains("fastapi") || file_lower.contains("apirouter");
    for decorated in syntax::descendants(root, "decorated_definition") {
        let decorators: Vec<Node> = named_children(decorated)
            .into_iter()
            .filter(|child| child.kind() == "decorator")
            .collect();
        let Some(definition) = field(decorated, "definition").or_else(|| syntax::child_of_kinds(decorated, &["function_definition"])) else {
            continue;
        };
        if definition.kind() != "function_definition" {
            continue;
        }
        let handler = field(definition, "name")
            .map(|node| node_text(node, source).trim().to_string())
            .unwrap_or_default();
        for decorator in decorators {
            let Some(call) = syntax::descendants(decorator, "call").into_iter().next() else { continue };
            let Some(function) = field(call, "function") else { continue };
            let function_text = node_text(function, source).trim();
            let Some((_, attr)) = function_text.rsplit_once('.') else { continue };
            let attr_lower = attr.to_ascii_lowercase();
            let verb = match attr_lower.as_str() {
                "get" => Some("GET"),
                "post" => Some("POST"),
                "put" => Some("PUT"),
                "patch" => Some("PATCH"),
                "delete" => Some("DELETE"),
                "head" => Some("HEAD"),
                "options" => Some("OPTIONS"),
                "route" | "api_route" => None,
                _ => continue,
            };
            let Some(arguments) = field(call, "arguments") else { continue };
            let args = named_children(arguments);
            let Some(raw_path) = args.first().and_then(|node| py_string_literal(*node, source)) else { continue };
            let arguments_text = node_text(arguments, source);
            let mut methods: Vec<String> = Vec::new();
            if let Ok(regex) = Regex::new(r"methods\s*=\s*[\[\(]([^\]\)]*)[\]\)]") {
                if let Some(captures) = regex.captures(&arguments_text) {
                    if let Ok(string_regex) = Regex::new(r#"["']([A-Za-z]+)["']"#) {
                        let inner = captures.get(1).map(|m| m.as_str()).unwrap_or("");
                        for item in string_regex.captures_iter(inner) {
                            methods.push(item[1].to_ascii_uppercase());
                        }
                    }
                }
            }
            if methods.is_empty() {
                methods.push(verb.unwrap_or("GET").to_string());
            }
            let framework = if fastapi_file { "fastapi" } else { "flask" };
            let binding = make_binding(
                rel,
                &handler,
                rel,
                &handler,
                syntax::start_line(decorated),
                syntax::end_line(decorated),
            );
            for method in methods {
                out.add(rel, &method, &raw_path, syntax::start_line(decorator), framework, Some(&handler), Some(binding.clone()));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// JavaScript / TypeScript (Next.js, NestJS, Express/Fastify)
// ---------------------------------------------------------------------------

fn js_string_literal(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "string" | "template_string" => {
            let raw = node_text(node, source).trim();
            if raw.contains("${") {
                return None;
            }
            Some(syntax::unquote_literal(raw))
        }
        "string_fragment" => Some(node_text(node, source).trim().to_string()),
        _ => None,
    }
}

fn decorators_before(node: Node<'_>) -> Vec<Node<'_>> {
    let mut list = Vec::new();
    let mut previous = node.prev_named_sibling();
    while let Some(prev) = previous {
        if prev.kind() == "decorator" {
            list.push(prev);
            previous = prev.prev_named_sibling();
        } else {
            break;
        }
    }
    for child in named_children(node) {
        if child.kind() == "decorator" {
            list.push(child);
        }
    }
    list.reverse();
    list
}

fn decorator_info(decorator: Node<'_>, source: &str) -> Option<(String, Option<String>)> {
    let call = syntax::descendants(decorator, "call_expression").into_iter().next()?;
    let function = field(call, "function")?;
    let name = match function.kind() {
        "identifier" => node_text(function, source).trim().to_string(),
        "member_expression" => field(function, "property")
            .map(|prop| node_text(prop, source).trim().to_string())
            .unwrap_or_default(),
        _ => node_text(function, source).trim().to_string(),
    };
    if name.is_empty() {
        return None;
    }
    let argument = field(call, "arguments")
        .and_then(|arguments| named_children(arguments).into_iter().next())
        .and_then(|arg| js_string_literal(arg, source));
    Some((name, argument))
}

fn find_decorator<'a>(decorators: &[Node<'a>], wanted: &str, source: &str) -> Option<Option<String>> {
    for decorator in decorators {
        if let Some((name, arg)) = decorator_info(*decorator, source) {
            if name == wanted {
                return Some(arg);
            }
        }
    }
    None
}

fn http_method(value: &str) -> Option<&'static str> {
    match value.to_ascii_uppercase().as_str() {
        "GET" => Some("GET"),
        "POST" => Some("POST"),
        "PUT" => Some("PUT"),
        "PATCH" => Some("PATCH"),
        "DELETE" => Some("DELETE"),
        "HEAD" => Some("HEAD"),
        "OPTIONS" => Some("OPTIONS"),
        _ => None,
    }
}

fn next_api_route(rel: &str) -> Option<String> {
    let normalized = rel.replace('\\', "/");
    let regex = Regex::new(r"(?:^|/)(?:pages/api/(.+)\.(?:js|jsx|ts|tsx)|app/api/(.+)/route\.(?:js|jsx|ts|tsx))$").ok()?;
    let captures = regex.captures(&normalized)?;
    let captured = captures.get(1).or_else(|| captures.get(2))?.as_str();
    let trimmed = captured.trim_end_matches("/index").trim_matches('/');
    if trimmed.is_empty() {
        return Some("/api".to_string());
    }
    Some(normalize_route(&format!("/api/{trimmed}")))
}

fn extract_js(rel: &str, parsed: &Parsed, scopes: &[Scope], out: &mut RouteExtraction) {
    let source = &parsed.source;
    let root = parsed.root();

    // Next.js API routes por archivo.
    if let Some(api_path) = next_api_route(rel) {
        let mut added = false;
        for scope in scopes {
            if http_method(&scope.name).is_some() && !scope.name.starts_with("anon@") {
                let binding = make_binding(rel, &scope.name, rel, &scope.name, scope.start_line, scope.end_line);
                out.add(rel, &scope.name.to_ascii_uppercase(), &api_path, scope.start_line, "nextjs", Some(&scope.name), Some(binding));
                added = true;
            }
        }
        if !added {
            let binding = make_binding(rel, "handler", rel, "handler", 1, parsed.line_count());
            out.add(rel, "ANY", &api_path, 1, "nextjs", Some("handler"), Some(binding));
        }
    }

    // NestJS: @Controller + @Get/@Post/... en metodos.
    for class_node in syntax::descendants(root, "class_declaration") {
        let class_decorators = decorators_before(class_node);
        let controller_prefix = find_decorator(&class_decorators, "Controller", source);
        let Some(controller_prefix) = controller_prefix else { continue };
        let prefix = controller_prefix.unwrap_or_default();
        let Some(body) = field(class_node, "body") else { continue };
        let mut pending: Vec<Node> = Vec::new();
        for child in named_children(body) {
            if child.kind() == "decorator" {
                pending.push(child);
                continue;
            }
            if child.kind() == "method_definition" {
                let method_decorators = std::mem::take(&mut pending);
                let method_name = field(child, "name")
                    .map(|name| node_text(name, source).trim().to_string())
                    .unwrap_or_else(|| format!("anon@{}", syntax::start_line(child)));
                for decorator in method_decorators {
                    let Some((name, arg)) = decorator_info(decorator, source) else { continue };
                    let method = match name.as_str() {
                        "Get" => "GET",
                        "Post" => "POST",
                        "Put" => "PUT",
                        "Patch" => "PATCH",
                        "Delete" => "DELETE",
                        "Options" => "OPTIONS",
                        "Head" => "HEAD",
                        "All" => "ANY",
                        _ => continue,
                    };
                    let full = join_route(&prefix, &arg.unwrap_or_default());
                    let binding = make_binding(rel, &method_name, rel, &method_name, syntax::start_line(child), syntax::end_line(child));
                    out.add(rel, method, &full, syntax::start_line(decorator), "nestjs", Some(&method_name), Some(binding));
                }
                continue;
            }
            pending.clear();
        }
    }

    // Express / Fastify: app.get('/x', handler), router.post(...), etc.
    let excluded_objects = ["axios", "http", "https", "request", "superagent", "client", "got", "ky", "fetch", "jquery"];
    for call in syntax::descendants(root, "call_expression") {
        let Some(function) = field(call, "function") else { continue };
        if function.kind() != "member_expression" {
            continue;
        }
        let Some(object) = field(function, "object") else { continue };
        let Some(property) = field(function, "property") else { continue };
        let object_text = node_text(object, source).trim().to_ascii_lowercase();
        let property_text = node_text(property, source).trim().to_ascii_lowercase();
        if object_text.is_empty() || object_text.contains(' ') || object_text.contains('(') {
            continue;
        }
        if excluded_objects
            .iter()
            .any(|bad| object_text == *bad || object_text.ends_with(&format!(".{bad}")))
        {
            continue;
        }
        let object_suffix_ok = object_text == "app"
            || object_text == "router"
            || object_text == "server"
            || object_text == "api"
            || object_text == "fastify"
            || object_text.ends_with("router")
            || object_text.ends_with(".router")
            || object_text.ends_with(".app")
            || object_text.ends_with("app")
            || object_text.ends_with("server")
            || object_text.ends_with(".api")
            || object_text.ends_with("*router");
        if !object_suffix_ok {
            continue;
        }
        let method = match property_text.as_str() {
            "get" => "GET",
            "post" => "POST",
            "put" => "PUT",
            "patch" => "PATCH",
            "delete" => "DELETE",
            "options" => "OPTIONS",
            "head" => "HEAD",
            "all" => "ANY",
            _ => continue,
        };
        let Some(arguments) = field(call, "arguments") else { continue };
        let args = named_children(arguments);
        if args.len() < 2 {
            continue;
        }
        let Some(raw_path) = js_string_literal(args[0], source) else { continue };
        if !(raw_path.starts_with('/') || raw_path.starts_with('*')) {
            continue;
        }
        let handler_node = args[1];
        let line = syntax::start_line(call);
        let (handler, binding) = match handler_node.kind() {
            "arrow_function" | "function_expression" | "function" | "generator_function" => {
                let name = format!("inline@{}", syntax::start_line(handler_node));
                let binding = make_binding(rel, &name, rel, "", syntax::start_line(handler_node), syntax::end_line(handler_node));
                (name, Some(binding))
            }
            "identifier" => {
                let name = node_text(handler_node, source).trim().to_string();
                let binding = inline_or_scope_binding(rel, scopes, &name, &name, line, None);
                (name, Some(binding))
            }
            "member_expression" => {
                let action = field(handler_node, "property")
                    .map(|prop| node_text(prop, source).trim().to_string())
                    .unwrap_or_default();
                let name = node_text(handler_node, source).trim().to_string();
                let binding = if action.is_empty() {
                    None
                } else if let Some(scope) = find_scope_prefer_start(scopes, &action, line).or_else(|| find_scope(scopes, &action).cloned()) {
                    Some(make_binding(rel, &name, rel, &action, scope.start_line, scope.end_line))
                } else {
                    None
                };
                (name, binding)
            }
            _ => continue,
        };
        out.add(rel, method, &raw_path, line, "express", Some(&handler), binding);
    }
}

// ---------------------------------------------------------------------------
// PHP (Laravel)
// ---------------------------------------------------------------------------

fn php_first_string(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() == "string" {
        return Some(syntax::unquote_literal(node_text(node, source)));
    }
    let string_node = syntax::first_descendant(node, "string")?;
    Some(syntax::unquote_literal(node_text(string_node, source)))
}

fn php_controller_file(class_text: &str) -> String {
    let clean = class_text.trim().trim_start_matches('\\');
    if let Some((_, rest)) = clean.split_once("Controllers\\") {
        format!("app/Http/Controllers/{}.php", rest.replace('\\', "/"))
    } else {
        let last = clean.rsplit('\\').next().unwrap_or(clean);
        format!("app/Http/Controllers/{last}.php")
    }
}

fn php_handler(node: Node<'_>, rel: &str, source: &str) -> (String, Option<RouteBinding>) {
    match node.kind() {
        "array_creation_expression" | "array_creation" => {
            let mut class_full = String::new();
            let mut action = String::new();
            for element in named_children(node) {
                let inner = named_children(element).into_iter().next().unwrap_or(element);
                let text = node_text(inner, source).trim();
                if text.contains("::class") {
                    class_full = text.trim_end_matches("::class").trim().to_string();
                } else if inner.kind() == "string" {
                    action = syntax::unquote_literal(text);
                }
            }
            if class_full.is_empty() {
                return (node_text(node, source).trim().to_string(), None);
            }
            let class_name = class_full.rsplit('\\').next().unwrap_or(&class_full).to_string();
            let handler = format!("{class_name}@{action}");
            let binding = if action.is_empty() {
                None
            } else {
                Some(make_binding(
                    rel,
                    &handler,
                    &php_controller_file(&class_full),
                    &action,
                    0,
                    0,
                ))
            };
            (handler, binding)
        }
        "string" => {
            let value = syntax::unquote_literal(node_text(node, source));
            if let Some((class_full, action)) = value.split_once('@') {
                let handler = format!("{}@{action}", class_full.rsplit('\\').next().unwrap_or(class_full));
                let binding = make_binding(
                    rel,
                    &handler,
                    &php_controller_file(class_full),
                    action,
                    0,
                    0,
                );
                return (handler, Some(binding));
            }
            (value, None)
        }
        "anonymous_function" | "arrow_function" => {
            let name = format!("closure@{}", syntax::start_line(node));
            let binding = make_binding(
                rel,
                &name,
                rel,
                "",
                syntax::start_line(node),
                syntax::end_line(node),
            );
            (name, Some(binding))
        }
        "class_constant_access_expression" => {
            let text = node_text(node, source).trim();
            if let Some((class_part, _)) = text.split_once("::class") {
                let class_name = class_part.trim().rsplit('\\').next().unwrap_or(class_part).to_string();
                let handler = format!("{class_name}@__invoke");
                let binding = make_binding(
                    rel,
                    &handler,
                    &php_controller_file(class_part),
                    "__invoke",
                    0,
                    0,
                );
                return (handler, Some(binding));
            }
            (text.to_string(), None)
        }
        _ => (node_text(node, source).trim().to_string(), None),
    }
}

fn extract_php(rel: &str, parsed: &Parsed, _scopes: &[Scope], out: &mut RouteExtraction) {
    let source = &parsed.source;
    for call in syntax::descendants(parsed.root(), "scoped_call_expression") {
        let Some(scope) = field(call, "scope") else { continue };
        let scope_text = node_text(scope, source).trim();
        if !scope_text.ends_with("Route") {
            continue;
        }
        let Some(name_node) = field(call, "name") else { continue };
        let method_name = node_text(name_node, source).trim().to_ascii_lowercase();
        let Some(arguments) = field(call, "arguments") else { continue };
        let exprs: Vec<Node> = named_children(arguments)
            .into_iter()
            .map(|argument| named_children(argument).into_iter().next().unwrap_or(argument))
            .collect();
        let line = syntax::start_line(call);
        match method_name.as_str() {
            "get" | "post" | "put" | "patch" | "delete" | "options" | "any" => {
                if exprs.len() < 2 {
                    continue;
                }
                let Some(raw_path) = php_first_string(exprs[0], source) else { continue };
                let method = if method_name == "any" {
                    "ANY".to_string()
                } else {
                    method_name.to_ascii_uppercase()
                };
                let (handler, binding) = php_handler(exprs[1], rel, source);
                out.add(rel, &method, &raw_path, line, "laravel", Some(&handler), binding);
            }
            "match" => {
                if exprs.len() < 3 {
                    continue;
                }
                let Some(raw_path) = php_first_string(exprs[1], source) else { continue };
                let (handler, binding) = php_handler(exprs[2], rel, source);
                let methods: Vec<String> = syntax::descendants(exprs[0], "string")
                    .into_iter()
                    .map(|node| syntax::unquote_literal(node_text(node, source)).to_ascii_uppercase())
                    .filter(|value| !value.is_empty())
                    .collect();
                let methods = if methods.is_empty() { vec!["ANY".to_string()] } else { methods };
                for method in methods {
                    out.add(rel, &method, &raw_path, line, "laravel", Some(&handler), binding.clone());
                }
            }
            "resource" | "apiresource" => {
                if exprs.is_empty() {
                    continue;
                }
                let Some(raw_path) = php_first_string(exprs[0], source) else { continue };
                let route_method = if method_name == "apiresource" { "API_RESOURCE" } else { "RESOURCES" };
                let handler = exprs.get(1).map(|node| {
                    let text = node_text(*node, source).trim();
                    text.trim_end_matches("::class").rsplit('\\').next().unwrap_or(text).to_string()
                });
                // Los recursos generan varias rutas; se expone el prefijo como RESOURCES.
                out.add(rel, route_method, &raw_path, line, "laravel", handler.as_deref(), None);
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Java / Spring
// ---------------------------------------------------------------------------

fn modifiers_annotations<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    for child in named_children(node) {
        if child.kind() == "modifiers" {
            out.extend(syntax::descendants(child, "annotation"));
            out.extend(syntax::descendants(child, "marker_annotation"));
        }
    }
    out
}

fn java_annotation_name(node: Node<'_>, source: &str) -> String {
    field(node, "name")
        .map(|name| node_text(name, source).trim().to_string())
        .or_else(|| {
            syntax::first_descendant_any(node, &["identifier"])
                .map(|ident| node_text(ident, source).trim().to_string())
        })
        .unwrap_or_default()
}

fn java_annotation_strings(node: Node<'_>, source: &str) -> Vec<String> {
    syntax::descendants(node, "string_literal")
        .into_iter()
        .map(|literal| syntax::unquote_literal(node_text(literal, source)))
        .collect()
}

fn extract_java(rel: &str, parsed: &Parsed, out: &mut RouteExtraction) {
    let source = &parsed.source;
    for class_node in syntax::descendants(parsed.root(), "class_declaration") {
        let class_annotations = modifiers_annotations(class_node);
        let mut class_prefixes: Vec<String> = Vec::new();
        for annotation in &class_annotations {
            if java_annotation_name(*annotation, source) == "RequestMapping" {
                class_prefixes.extend(java_annotation_strings(*annotation, source));
            }
        }
        if class_prefixes.is_empty() {
            class_prefixes.push(String::new());
        }
        let Some(body) = field(class_node, "body") else { continue };
        for method_node in named_children(body) {
            if method_node.kind() != "method_declaration" {
                continue;
            }
            let method_name = field(method_node, "name")
                .map(|name| node_text(name, source).trim().to_string())
                .unwrap_or_default();
            if method_name.is_empty() {
                continue;
            }
            let annotations = modifiers_annotations(method_node);
            for annotation in &annotations {
                let name = java_annotation_name(*annotation, source);
                let verbs: Vec<String> = match name.as_str() {
                    "GetMapping" => vec!["GET".to_string()],
                    "PostMapping" => vec!["POST".to_string()],
                    "PutMapping" => vec!["PUT".to_string()],
                    "PatchMapping" => vec!["PATCH".to_string()],
                    "DeleteMapping" => vec!["DELETE".to_string()],
                    "RequestMapping" => {
                        let raw = node_text(*annotation, source);
                        let mut found = Vec::new();
                        if let Ok(regex) = Regex::new(r"RequestMethod\.([A-Z]+)") {
                            for captures in regex.captures_iter(raw) {
                                found.push(captures[1].to_string());
                            }
                        }
                        if found.is_empty() {
                            found.push("ANY".to_string());
                        }
                        found
                    }
                    _ => continue,
                };
                let paths = java_annotation_strings(*annotation, source);
                let paths = if paths.is_empty() {
                    vec![String::new()]
                } else {
                    paths
                };
                for prefix in &class_prefixes {
                    for path in &paths {
                        let full = join_route(prefix, path);
                        let binding = make_binding(
                            rel,
                            &method_name,
                            rel,
                            &method_name,
                            syntax::start_line(method_node),
                            syntax::end_line(method_node),
                        );
                        for verb in &verbs {
                            out.add(rel, verb, &full, syntax::start_line(*annotation), "spring", Some(&method_name), Some(binding.clone()));
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// C# / ASP.NET
// ---------------------------------------------------------------------------

fn csharp_attributes<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    for child in named_children(node) {
        if child.kind() == "attribute_list" {
            out.extend(syntax::descendants(child, "attribute"));
        }
    }
    out
}

fn csharp_attribute_name(attribute: Node<'_>, source: &str) -> String {
    field(attribute, "name")
        .map(|name| node_text(name, source).trim().trim_end_matches("Attribute").to_string())
        .unwrap_or_default()
}

fn csharp_attribute_strings(attribute: Node<'_>, source: &str) -> Vec<String> {
    syntax::descendants(attribute, "string_literal")
        .into_iter()
        .map(|literal| syntax::unquote_literal(node_text(literal, source)))
        .collect()
}

fn apply_route_tokens(template: &str, controller: &str, action: &str) -> String {
    let mut text = template.to_string();
    for (token, value) in [
        ("[controller]", controller),
        ("[Controller]", controller),
        ("[CONTROLLER]", controller),
        ("[action]", action),
        ("[Action]", action),
        ("[ACTION]", action),
    ] {
        text = text.replace(token, value);
    }
    text
}

fn extract_csharp(rel: &str, parsed: &Parsed, scopes: &[Scope], out: &mut RouteExtraction) {
    let source = &parsed.source;

    for class_node in syntax::descendants(parsed.root(), "class_declaration") {
        let class_name = field(class_node, "name")
            .map(|name| node_text(name, source).trim().to_string())
            .unwrap_or_default();
        if class_name.is_empty() {
            continue;
        }
        let controller_token = class_name.trim_end_matches("Controller").to_string();
        let controller_token = if controller_token.is_empty() {
            class_name.clone()
        } else {
            controller_token
        };
        let class_attributes = csharp_attributes(class_node);
        let mut class_templates: Vec<String> = Vec::new();
        for attribute in &class_attributes {
            if csharp_attribute_name(*attribute, source) == "Route" {
                if let Some(template) = csharp_attribute_strings(*attribute, source).into_iter().next() {
                    class_templates.push(template);
                }
            }
        }
        if class_templates.is_empty() {
            class_templates.push(String::new());
        }
        let Some(body) = field(class_node, "body") else { continue };
        for method_node in named_children(body) {
            if method_node.kind() != "method_declaration" {
                continue;
            }
            let method_name = field(method_node, "name")
                .map(|name| node_text(name, source).trim().to_string())
                .unwrap_or_default();
            if method_name.is_empty() {
                continue;
            }
            let attributes = csharp_attributes(method_node);
            let mut verbs: Vec<(String, Option<String>)> = Vec::new();
            let mut method_route_templates: Vec<String> = Vec::new();
            for attribute in &attributes {
                let name = csharp_attribute_name(*attribute, source);
                let template = csharp_attribute_strings(*attribute, source).into_iter().next();
                let verb = match name.as_str() {
                    "HttpGet" => Some("GET"),
                    "HttpPost" => Some("POST"),
                    "HttpPut" => Some("PUT"),
                    "HttpPatch" => Some("PATCH"),
                    "HttpDelete" => Some("DELETE"),
                    "HttpHead" => Some("HEAD"),
                    "HttpOptions" => Some("OPTIONS"),
                    _ => None,
                };
                if let Some(verb) = verb {
                    verbs.push((verb.to_string(), template));
                } else if name == "Route" {
                    if let Some(template) = template {
                        method_route_templates.push(template);
                    }
                }
            }
            if verbs.is_empty() && method_route_templates.is_empty() {
                continue;
            }
            let mut pairs: Vec<(String, String)> = Vec::new();
            if verbs.is_empty() {
                for template in &method_route_templates {
                    pairs.push(("ANY".to_string(), template.clone()));
                }
            } else {
                for (verb, template) in &verbs {
                    match template {
                        Some(template) => pairs.push((verb.clone(), template.clone())),
                        None => {
                            if method_route_templates.is_empty() {
                                pairs.push((verb.clone(), String::new()));
                            } else {
                                for template in &method_route_templates {
                                    pairs.push((verb.clone(), template.clone()));
                                }
                            }
                        }
                    }
                }
            }
            let mut full_pairs: Vec<(String, String)> = Vec::new();
            for class_template in &class_templates {
                let class_path = apply_route_tokens(class_template, &controller_token, &method_name);
                for (verb, template) in &pairs {
                    let method_path = apply_route_tokens(template, &controller_token, &method_name);
                    full_pairs.push((verb.clone(), join_route(&class_path, &method_path)));
                }
            }
            for (verb, full) in full_pairs {
                let binding = make_binding(
                    rel,
                    &method_name,
                    rel,
                    &method_name,
                    syntax::start_line(method_node),
                    syntax::end_line(method_node),
                );
                out.add(rel, &verb, &full, syntax::start_line(method_node), "aspnet", Some(&method_name), Some(binding.clone()));
            }
        }
    }

    // Minimal APIs: app.MapGet("/x", handler)
    for invocation in syntax::descendants(parsed.root(), "invocation_expression") {
        let Some(function) = field(invocation, "function") else { continue };
        if function.kind() != "member_access_expression" {
            continue;
        }
        let Some(name_node) = field(function, "name") else { continue };
        let name = node_text(name_node, source).trim();
        let method = match name {
            "MapGet" => "GET",
            "MapPost" => "POST",
            "MapPut" => "PUT",
            "MapPatch" => "PATCH",
            "MapDelete" => "DELETE",
            _ => continue,
        };
        let Some(arguments) = field(invocation, "arguments") else { continue };
        let args: Vec<Node> = named_children(arguments)
            .into_iter()
            .map(|argument| named_children(argument).into_iter().next().unwrap_or(argument))
            .collect();
        if args.len() < 2 {
            continue;
        }
        let Some(raw_path) = args[0]
            .kind()
            .eq("string_literal")
            .then(|| syntax::unquote_literal(node_text(args[0], source)))
        else {
            continue;
        };
        let handler_node = args[1];
        let line = syntax::start_line(invocation);
        let (handler, binding) = match handler_node.kind() {
            "lambda_expression" => {
                let handler_name = format!("lambda@{}", syntax::start_line(handler_node));
                let binding = make_binding(rel, &handler_name, rel, "", syntax::start_line(handler_node), syntax::end_line(handler_node));
                (handler_name, Some(binding))
            }
            "identifier" => {
                let handler_name = node_text(handler_node, source).trim().to_string();
                let binding = inline_or_scope_binding(rel, scopes, &handler_name, &handler_name, line, None);
                (handler_name, Some(binding))
            }
            _ => continue,
        };
        out.add(rel, method, &raw_path, line, "aspnet", Some(&handler), binding);
    }
}

// ---------------------------------------------------------------------------
// Go (gin/echo/chi/fiber/net-http)
// ---------------------------------------------------------------------------

fn go_string_literal(node: Node<'_>, source: &str) -> Option<String> {
    match node.kind() {
        "interpreted_string_literal" | "raw_string_literal" => {
            Some(syntax::unquote_literal(node_text(node, source)))
        }
        _ => None,
    }
}

fn extract_go(rel: &str, parsed: &Parsed, scopes: &[Scope], out: &mut RouteExtraction) {
    let source = &parsed.source;
    const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
    for call in syntax::descendants(parsed.root(), "call_expression") {
        let Some(function) = field(call, "function") else { continue };
        if function.kind() != "selector_expression" {
            continue;
        }
        let Some(field_node) = field(function, "field") else { continue };
        let Some(operand_node) = field(function, "operand") else { continue };
        let field_name = node_text(field_node, source).trim();
        let operand = node_text(operand_node, source).trim().to_ascii_lowercase();
        let base_method: &str = if METHODS.contains(&field_name.to_ascii_uppercase().as_str()) {
            match field_name {
                "GET" | "Get" => "GET",
                "POST" | "Post" => "POST",
                "PUT" | "Put" => "PUT",
                "PATCH" | "Patch" => "PATCH",
                "DELETE" | "Delete" => "DELETE",
                "HEAD" | "Head" => "HEAD",
                "OPTIONS" | "Options" => "OPTIONS",
                _ => continue,
            }
        } else if matches!(field_name, "Any" | "Handle" | "HandleFunc") {
            "ANY"
        } else {
            continue;
        };
        // Excluir llamadas cliente tipo http.Get(url) / client.Post(...)
        if matches!(operand.as_str(), "http" | "client" | "httpclient" | "defaultclient")
            && !matches!(field_name, "HandleFunc" | "Handle" | "Any")
        {
            continue;
        }
        let Some(arguments) = field(call, "arguments") else { continue };
        let args = named_children(arguments);
        if args.len() < 2 {
            continue;
        }
        let Some(pattern) = go_string_literal(args[0], source) else { continue };
        let mut method = base_method.to_string();
        let mut raw_path = pattern.trim().to_string();
        if let Some((maybe_method, rest)) = raw_path.split_once(' ') {
            let upper = maybe_method.to_ascii_uppercase();
            if METHODS.contains(&upper.as_str()) && !rest.trim().is_empty() {
                method = upper;
                raw_path = rest.trim().to_string();
            }
        }
        let handler_node = args[1];
        let line = syntax::start_line(call);
        let (handler, binding) = match handler_node.kind() {
            "func_literal" => {
                let handler_name = format!("func@{}", syntax::start_line(handler_node));
                let binding = make_binding(rel, &handler_name, rel, "", syntax::start_line(handler_node), syntax::end_line(handler_node));
                (handler_name, Some(binding))
            }
            "identifier" => {
                let handler_name = node_text(handler_node, source).trim().to_string();
                let binding = inline_or_scope_binding(rel, scopes, &handler_name, &handler_name, line, None);
                (handler_name, Some(binding))
            }
            "selector_expression" => {
                let handler_name = node_text(handler_node, source).trim().to_string();
                let action = field(handler_node, "field")
                    .map(|field_node| node_text(field_node, source).trim().to_string())
                    .unwrap_or_default();
                let binding = if action.is_empty() {
                    None
                } else if let Some(scope) = find_scope(scopes, &action).cloned() {
                    Some(make_binding(rel, &handler_name, rel, &action, scope.start_line, scope.end_line))
                } else {
                    None
                };
                (handler_name, binding)
            }
            _ => continue,
        };
        out.add(rel, &method, &raw_path, line, "go", Some(&handler), binding);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax::{collect_scopes, parse};

    fn extract(rel: &str, lang: Lang, source: &str) -> RouteExtraction {
        let parsed = parse(lang, source).expect("parse");
        assert!(!parsed.has_error(), "parse error: {}", parsed.root().to_sexp());
        let scopes = collect_scopes(&parsed);
        extract_routes(rel, &parsed, &scopes)
    }

    #[test]
    fn rails_ast_extrae_rutas_anidadas_y_handlers() {
        let source = r#"Rails.application.routes.draw do
  root "home#index"
  namespace :admin do
    resources :users
    get "reports", to: "reports#index"
  end
  scope "/api" do
    resources :projects do
      member do
        post "archive"
      end
      collection do
        get "search"
      end
    end
  end
  post "login", to: "sessions#create"
  match "legacy", to: "legacy#index", via: :all
end
"#;
        let out = extract("config/routes.rb", Lang::Ruby, source);
        let find = |method: &str, path: &str| {
            out.routes
                .iter()
                .find(|route| route.method == method && route.path == path)
                .unwrap_or_else(|| panic!("falta {method} {path}: {:?}", out.routes.iter().map(|r| format!("{} {}", r.method, r.path)).collect::<Vec<_>>()))
        };
        let root = find("GET", "/");
        assert_eq!(root.handler.as_deref(), Some("home#index"));
        assert_eq!(root.framework.as_deref(), Some("rails"));
        find("RESOURCES", "/admin/users");
        let reports = find("GET", "/admin/reports");
        assert_eq!(reports.handler.as_deref(), Some("reports#index"));
        find("RESOURCES", "/api/projects");
        find("POST", "/api/projects/:id/archive");
        find("GET", "/api/projects/search");
        let login = find("POST", "/login");
        assert_eq!(login.handler.as_deref(), Some("sessions#create"));
        find("ANY", "/legacy");
        let binding = out.bindings.iter().find(|b| b.path == "/admin/reports").expect("binding reports");
        assert_eq!(binding.handler, "reports#index");
        assert_eq!(binding.handler_file, "app/controllers/reports_controller.rb");
        assert_eq!(binding.action, "index");
        assert_eq!(binding.framework, "rails");
        // Recursos anidados reales
        let nested = extract(
            "config/routes.rb",
            Lang::Ruby,
            "Rails.application.routes.draw do\n  resources :projects do\n    resources :tasks\n  end\nend\n",
        );
        assert!(nested.routes.iter().any(|r| r.path == "/projects/:project_id/tasks"), "{:?}", nested.routes.iter().map(|r| r.path.clone()).collect::<Vec<_>>());
    }

    #[test]
    fn python_detecta_flask_fastapi_y_django() {
        let flask = r#"from flask import Flask, request
app = Flask(__name__)

@app.route("/login", methods=["POST"])
def login():
    return "ok"

@app.get("/items/<int:item_id>")
def get_item(item_id):
    return item_id
"#;
        let out = extract("app.py", Lang::Python, flask);
        let login = out.routes.iter().find(|r| r.path == "/login").expect("login");
        assert_eq!(login.method, "POST");
        assert_eq!(login.handler.as_deref(), Some("login"));
        assert_eq!(login.framework.as_deref(), Some("flask"));
        let item = out.routes.iter().find(|r| r.path == "/items/:item_id").expect("item");
        assert_eq!(item.method, "GET");
        let binding = out.bindings.iter().find(|b| b.action == "login").expect("binding login");
        assert_eq!(binding.handler_file, "app.py");
        assert!(binding.start_line >= 4 && binding.end_line >= binding.start_line);

        let fastapi = r#"from fastapi import FastAPI, APIRouter
router = APIRouter()

@router.post("/orders/{order_id}")
async def create_order(order_id: int):
    return order_id
"#;
        let out = extract("api.py", Lang::Python, fastapi);
        let order = out.routes.iter().find(|r| r.path == "/orders/{order_id}").expect("order");
        assert_eq!(order.method, "POST");
        assert_eq!(order.framework.as_deref(), Some("fastapi"));

        let django = r#"from django.urls import path
from . import views
urlpatterns = [
    path("users/<int:pk>/", views.detail, name="detail"),
    path("about/", views.AboutView.as_view(), name="about"),
    path("api/", include("api.urls")),
]
"#;
        let out = extract("app/urls.py", Lang::Python, django);
        assert_eq!(out.routes.len(), 1, "solo la vista directa: {:?}", out.routes.iter().map(|r| r.path.clone()).collect::<Vec<_>>());
        let detail = &out.routes[0];
        assert_eq!(detail.path, "/users/:pk");
        assert_eq!(detail.method, "ANY");
        assert_eq!(detail.handler.as_deref(), Some("views.detail"));
        assert_eq!(detail.framework.as_deref(), Some("django"));
        let binding = &out.bindings[0];
        assert_eq!(binding.handler_file, "app/views.py");
        assert_eq!(binding.action, "detail");
    }

    #[test]
    fn javascript_detecta_express_nest_y_next() {
        let express = r#"const express = require('express');
const app = express();
app.get('/users/:id', getUser);
router.post('/login', (req, res) => {
  res.send('ok');
});
app.use('/static', express.static('public'));
function getUser(req, res) { res.json({}); }
"#;
        let out = extract("src/server.js", Lang::JavaScript, express);
        let users = out.routes.iter().find(|r| r.path == "/users/:id").expect("users");
        assert_eq!(users.method, "GET");
        assert_eq!(users.handler.as_deref(), Some("getUser"));
        assert_eq!(users.framework.as_deref(), Some("express"));
        let binding = out.bindings.iter().find(|b| b.path == "/users/:id").expect("binding users");
        assert_eq!(binding.action, "getUser");
        assert!(binding.start_line > 0);
        let login = out.routes.iter().find(|r| r.path == "/login").expect("login");
        assert_eq!(login.method, "POST");
        assert_eq!(out.routes.len(), 2, "no debe capturar app.use: {:?}", out.routes.iter().map(|r| r.path.clone()).collect::<Vec<_>>());

        let nest = r#"@Controller('users')
export class UsersController {
  @Get(':id')
  findOne(@Param('id') id: string) { return id; }
  @Post()
  create(@Body() dto: any) { return dto; }
}
"#;
        let out = extract("src/users.controller.ts", Lang::TypeScript, nest);
        let get = out.routes.iter().find(|r| r.path == "/users/:id").expect("nest get");
        assert_eq!(get.method, "GET");
        assert_eq!(get.handler.as_deref(), Some("findOne"));
        assert_eq!(get.framework.as_deref(), Some("nestjs"));
        let post = out.routes.iter().find(|r| r.path == "/users").expect("nest post");
        assert_eq!(post.method, "POST");
        let binding = out.bindings.iter().find(|b| b.action == "findOne").expect("binding findOne");
        assert_eq!(binding.handler_file, "src/users.controller.ts");
        assert!(binding.start_line >= 3);

        let next = r#"export async function GET(request: Request) { return Response.json({}); }
export async function POST(request: Request) { return Response.json({}); }
"#;
        let out = extract("app/api/users/[id]/route.ts", Lang::TypeScript, next);
        let get = out.routes.iter().find(|r| r.method == "GET").expect("next GET");
        assert_eq!(get.path, "/api/users/:id");
        assert_eq!(get.framework.as_deref(), Some("nextjs"));
        assert!(out.routes.iter().any(|r| r.method == "POST" && r.path == "/api/users/:id"));
    }

    #[test]
    fn php_laravel_extrae_controladores_y_closures() {
        let source = r#"<?php
use Illuminate\Support\Facades\Route;
Route::get('/users/{id}', [UserController::class, 'show']);
Route::post('/login', 'AuthController@login');
Route::resource('photos', PhotoController::class);
Route::get('/health', function () { return 'ok'; });
Route::match(['get', 'post'], '/search', [SearchController::class, 'index']);
"#;
        let out = extract("routes/web.php", Lang::Php, source);
        let show = out.routes.iter().find(|r| r.path == "/users/{id}").expect("show");
        assert_eq!(show.method, "GET");
        assert_eq!(show.handler.as_deref(), Some("UserController@show"));
        assert_eq!(show.framework.as_deref(), Some("laravel"));
        let binding = out.bindings.iter().find(|b| b.action == "show").expect("binding show");
        assert_eq!(binding.handler_file, "app/Http/Controllers/UserController.php");
        let login = out.routes.iter().find(|r| r.path == "/login").expect("login");
        assert_eq!(login.handler.as_deref(), Some("AuthController@login"));
        assert!(out.routes.iter().any(|r| r.method == "RESOURCES" && r.path == "/photos"));
        let closure = out.bindings.iter().find(|b| b.action.is_empty()).expect("closure");
        assert!(closure.handler.starts_with("closure@"));

        let controller = r#"<?php
namespace App\Http\Controllers;
class UserController extends Controller {
    public function show($id) { return $id; }
}
"#;
        let out = extract("app/Http/Controllers/UserController.php", Lang::Php, controller);
        assert!(out.routes.is_empty(), "un controlador no declara rutas");
    }

    #[test]
    fn java_y_csharp_extraen_anotaciones_y_minimal_apis() {
        let java = r#"@RestController
@RequestMapping("/api/users")
public class UserController {
  @GetMapping("/{id}")
  public User get(@PathVariable("id") Long id) { return null; }
  @PostMapping
  public User create(@RequestBody User u) { return null; }
  @RequestMapping(value = "/search", method = RequestMethod.GET)
  public User search() { return null; }
}
"#;
        let out = extract("src/main/java/UserController.java", Lang::Java, java);
        let get = out.routes.iter().find(|r| r.path == "/api/users/{id}").expect("get");
        assert_eq!(get.method, "GET");
        assert_eq!(get.handler.as_deref(), Some("get"));
        assert_eq!(get.framework.as_deref(), Some("spring"));
        let create = out.routes.iter().find(|r| r.path == "/api/users").expect("create");
        assert_eq!(create.method, "POST");
        let search = out.routes.iter().find(|r| r.path == "/api/users/search").expect("search");
        assert_eq!(search.method, "GET");
        let binding = out.bindings.iter().find(|b| b.action == "get").expect("binding get");
        assert!(binding.start_line >= 3 && binding.end_line >= binding.start_line);

        let csharp = r#"[ApiController]
[Route("api/[controller]")]
public class UsersController : ControllerBase {
    [HttpGet("{id}")]
    public IActionResult Get(int id) { return Ok(); }
    [HttpPost]
    public IActionResult Create([FromBody] User user) { return Ok(); }
}
class Program {
  static void Main() {
    var app = builder.Build();
    app.MapGet("/ping", (HttpRequest request) => "pong");
  }
}
"#;
        let out = extract("Controllers/UsersController.cs", Lang::CSharp, csharp);
        let get = out.routes.iter().find(|r| r.path == "/api/Users/{id}").expect("cs get");
        assert_eq!(get.method, "GET");
        assert_eq!(get.handler.as_deref(), Some("Get"));
        assert_eq!(get.framework.as_deref(), Some("aspnet"));
        let create = out.routes.iter().find(|r| r.path == "/api/Users").expect("cs create");
        assert_eq!(create.method, "POST");
        let ping = out.routes.iter().find(|r| r.path == "/ping").expect("minimal ping");
        assert_eq!(ping.method, "GET");
        assert!(ping.handler.as_deref().unwrap_or("").starts_with("lambda@"));
    }

    #[test]
    fn go_extrae_gin_chi_y_net_http() {
        let source = r#"package main
func main() {
    r := gin.Default()
    r.GET("/users/:id", getUser)
    r.POST("/login", func(c *gin.Context) { c.JSON(200, nil) })
    http.HandleFunc("POST /items/{id}", createItem)
    http.Get("https://example.invalid/health")
}
func getUser(c *gin.Context) {
    id := c.Param("id")
    _ = id
}
func createItem(w http.ResponseWriter, r *http.Request) {}
"#;
        let out = extract("main.go", Lang::Go, source);
        let users = out.routes.iter().find(|r| r.path == "/users/:id").expect("users");
        assert_eq!(users.method, "GET");
        assert_eq!(users.handler.as_deref(), Some("getUser"));
        assert_eq!(users.framework.as_deref(), Some("go"));
        let binding = out.bindings.iter().find(|b| b.action == "getUser").expect("binding getUser");
        assert!(binding.start_line >= 8);
        assert!(out.routes.iter().any(|r| r.method == "POST" && r.path == "/login"));
        assert!(out.routes.iter().any(|r| r.method == "POST" && r.path == "/items/{id}"));
        assert!(!out.routes.iter().any(|r| r.path.contains("example.invalid")), "no debe capturar http.Get cliente: {:?}", out.routes.iter().map(|r| r.path.clone()).collect::<Vec<_>>());
    }
}
