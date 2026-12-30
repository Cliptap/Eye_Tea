//! Capa de sintaxis con tree-sitter para el whitebox F2.
//!
//! Expone un registro de lenguajes (Ruby, JS/TS/TSX, Python, PHP, Java, C# y
//! Go) con parsing tolerante a errores y extracción de "scopes" (funciones,
//! métodos, lambdas y closures) con su rango de líneas y parámetros. Las
//! gramáticas viven en crates con licencia MIT/Apache-2.0 (ver `NOTICE.md`).

use tree_sitter::{Language, Node, Parser, Tree};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    Ruby,
    JavaScript,
    TypeScript,
    Tsx,
    Python,
    Php,
    Java,
    CSharp,
    Go,
}

impl Lang {
    pub fn from_extension(ext: &str) -> Option<Lang> {
        match ext.trim_start_matches('.').to_ascii_lowercase().as_str() {
            "rb" | "rake" => Some(Lang::Ruby),
            "js" | "jsx" | "mjs" | "cjs" => Some(Lang::JavaScript),
            "ts" | "mts" | "cts" => Some(Lang::TypeScript),
            "tsx" => Some(Lang::Tsx),
            "py" => Some(Lang::Python),
            "php" => Some(Lang::Php),
            "java" => Some(Lang::Java),
            "cs" => Some(Lang::CSharp),
            "go" => Some(Lang::Go),
            _ => None,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Lang::Ruby => "ruby",
            Lang::JavaScript => "javascript",
            Lang::TypeScript => "typescript",
            Lang::Tsx => "tsx",
            Lang::Python => "python",
            Lang::Php => "php",
            Lang::Java => "java",
            Lang::CSharp => "csharp",
            Lang::Go => "go",
        }
    }

    pub fn language(self) -> Language {
        match self {
            Lang::Ruby => tree_sitter_ruby::LANGUAGE.into(),
            Lang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Lang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Lang::Python => tree_sitter_python::LANGUAGE.into(),
            Lang::Php => tree_sitter_php::LANGUAGE_PHP.into(),
            Lang::Java => tree_sitter_java::LANGUAGE.into(),
            Lang::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
            Lang::Go => tree_sitter_go::LANGUAGE.into(),
        }
    }
}

pub struct Parsed {
    pub lang: Lang,
    pub tree: Tree,
    pub source: String,
}

impl Parsed {
    pub fn root(&self) -> Node<'_> {
        self.tree.root_node()
    }

    pub fn has_error(&self) -> bool {
        self.tree.root_node().has_error()
    }

    pub fn line_count(&self) -> usize {
        self.source.lines().count().max(1)
    }
}

pub fn parse(lang: Lang, source: &str) -> Option<Parsed> {
    let mut parser = Parser::new();
    parser.set_language(&lang.language()).ok()?;
    let tree = parser.parse(source, None)?;
    Some(Parsed {
        lang,
        tree,
        source: source.to_string(),
    })
}

pub fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    let start = node.start_byte().min(source.len());
    let end = node.end_byte().min(source.len());
    if start > end {
        return "";
    }
    &source[start..end]
}

pub fn start_line(node: Node<'_>) -> usize {
    node.start_position().row + 1
}

pub fn end_line(node: Node<'_>) -> usize {
    node.end_position().row + 1
}

pub fn field<'a>(node: Node<'a>, name: &str) -> Option<Node<'a>> {
    node.child_by_field_name(name)
}

pub fn named_children<'a>(node: Node<'a>) -> Vec<Node<'a>> {
    let mut cursor = node.walk();
    let children: Vec<Node<'a>> = node.named_children(&mut cursor).collect();
    children
}

pub fn child_of_kinds<'a>(node: Node<'a>, kinds: &[&str]) -> Option<Node<'a>> {
    named_children(node)
        .into_iter()
        .find(|child| kinds.contains(&child.kind()))
}

pub fn descendants<'a>(node: Node<'a>, kind: &str) -> Vec<Node<'a>> {
    let mut found = Vec::new();
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        let mut cursor = current.walk();
        let children: Vec<Node<'a>> = current.named_children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
        if current.kind() == kind && current.id() != node.id() {
            found.push(current);
        }
    }
    found
}

pub fn first_descendant<'a>(node: Node<'a>, kind: &str) -> Option<Node<'a>> {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.kind() == kind && current.id() != node.id() {
            return Some(current);
        }
        let mut cursor = current.walk();
        let children: Vec<Node<'a>> = current.named_children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    None
}

/// Primer descendiente cuyo kind esté en la lista (sin contar el propio nodo).
pub fn first_descendant_any<'a>(node: Node<'a>, kinds: &[&str]) -> Option<Node<'a>> {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.id() != node.id() && kinds.contains(&current.kind()) {
            return Some(current);
        }
        let mut cursor = current.walk();
        let children: Vec<Node<'a>> = current.named_children(&mut cursor).collect();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    None
}

/// Contenido de un literal de texto simple (quita comillas simples, dobles,
/// backticks o `%q()` básicos). No interpreta interpolaciones.
pub fn unquote_literal(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 {
        let bytes = trimmed.as_bytes();
        let first = bytes[0];
        let last = bytes[trimmed.len() - 1];
        if (first == b'"' && last == b'"')
            || (first == b'\'' && last == b'\'')
            || (first == b'`' && last == b'`')
        {
            let inner = &trimmed[1..trimmed.len() - 1];
            return inner
                .replace("\\\"", "\"")
                .replace("\\'", "'")
                .replace("\\n", "\n");
        }
    }
    trimmed.to_string()
}

/// Quita prefijos de plantilla de Ruby (`%q(...)`, `%w[...]`) si aparecen.
pub fn unquote_ruby_literal(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("%q(").or_else(|| trimmed.strip_prefix("%Q(")) {
        if let Some(inner) = rest.strip_suffix(')') {
            return inner.to_string();
        }
    }
    if let Some(rest) = trimmed.strip_prefix("%w[").or_else(|| trimmed.strip_prefix("%W[")) {
        if let Some(inner) = rest.strip_suffix(']') {
            return inner.to_string();
        }
    }
    if let Some(rest) = trimmed.strip_prefix("%i[").or_else(|| trimmed.strip_prefix("%I[")) {
        if let Some(inner) = rest.strip_suffix(']') {
            return inner.to_string();
        }
    }
    unquote_literal(trimmed)
}

// ---------------------------------------------------------------------------
// Scopes (funciones / metodos / lambdas)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct Scope {
    pub name: String,
    pub kind: &'static str,
    pub start_line: usize,
    pub end_line: usize,
    pub params: Vec<String>,
    /// Parámetros que llegan desde la petición según anotaciones del framework
    /// (Java `@RequestParam`, C# `[FromQuery]`, etc.).
    pub tainted_params: Vec<String>,
}

impl Scope {
    pub fn contains_line(&self, line: usize) -> bool {
        line >= self.start_line && line <= self.end_line
    }
}

pub fn collect_scopes(parsed: &Parsed) -> Vec<Scope> {
    let mut scopes = Vec::new();
    walk_scopes(parsed.root(), parsed, &mut scopes);
    scopes.sort_by(|a, b| {
        a.start_line
            .cmp(&b.start_line)
            .then_with(|| b.end_line.cmp(&a.end_line))
    });
    scopes
}

fn walk_scopes(node: Node<'_>, parsed: &Parsed, scopes: &mut Vec<Scope>) {
    if let Some(scope) = scope_from_node(node, parsed) {
        scopes.push(scope);
    }
    let mut cursor = node.walk();
    let children: Vec<Node<'_>> = node.named_children(&mut cursor).collect();
    for child in children {
        walk_scopes(child, parsed, scopes);
    }
}

fn scope_from_node(node: Node<'_>, parsed: &Parsed) -> Option<Scope> {
    let source = &parsed.source;
    let kind = node.kind();
    let supported = match parsed.lang {
        Lang::Ruby => matches!(kind, "method" | "singleton_method"),
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => matches!(
            kind,
            "function_declaration"
                | "function_expression"
                | "generator_function_declaration"
                | "arrow_function"
                | "method_definition"
        ),
        Lang::Python => kind == "function_definition",
        Lang::Php => matches!(
            kind,
            "function_definition" | "method_declaration" | "anonymous_function" | "arrow_function"
        ),
        Lang::Java => matches!(kind, "method_declaration" | "constructor_declaration" | "lambda_expression"),
        Lang::CSharp => matches!(
            kind,
            "method_declaration"
                | "constructor_declaration"
                | "local_function_statement"
                | "lambda_expression"
        ),
        Lang::Go => matches!(kind, "function_declaration" | "method_declaration" | "func_literal"),
    };
    if !supported {
        return None;
    }
    let kind_label: &'static str = match kind {
        "method" | "singleton_method" | "method_declaration" | "method_definition" => "method",
        "function_declaration" | "function_definition" | "function_expression" | "generator_function_declaration" => {
            "function"
        }
        "arrow_function" | "lambda_expression" | "anonymous_function" | "func_literal" => "lambda",
        "local_function_statement" => "local_function",
        _ => "function",
    };
    let start = start_line(node);
    let name = scope_name(node, parsed).unwrap_or_else(|| format!("anon@{start}"));
    let params_node = field(node, "parameters").or_else(|| {
        child_of_kinds(
            node,
            &["parameters", "formal_parameters", "parameter_list", "method_parameters"],
        )
    });
    let (params, tainted_params) = extract_params(params_node, parsed);
    let _ = source;
    Some(Scope {
        name,
        kind: kind_label,
        start_line: start,
        end_line: end_line(node),
        params,
        tainted_params,
    })
}

fn scope_name(node: Node<'_>, parsed: &Parsed) -> Option<String> {
    let source = &parsed.source;
    if let Some(name_node) = field(node, "name") {
        let text = node_text(name_node, source).trim();
        if !text.is_empty() {
            return Some(text.to_string());
        }
    }
    match parsed.lang {
        Lang::Ruby => {
            if let Some(name_node) = child_of_kinds(node, &["identifier", "constant"]) {
                return Some(node_text(name_node, source).trim().to_string());
            }
        }
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => {
            if let Some(parent) = node.parent() {
                match parent.kind() {
                    "variable_declarator" => {
                        if let Some(name_node) = field(parent, "name") {
                            return Some(node_text(name_node, source).trim().to_string());
                        }
                    }
                    "pair" => {
                        if let Some(key) = field(parent, "key") {
                            return Some(node_text(key, source).trim().to_string());
                        }
                    }
                    "assignment_expression" => {
                        if let Some(left) = field(parent, "left") {
                            return Some(node_text(left, source).trim().to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        Lang::Php => {
            if let Some(parent) = node.parent() {
                if parent.kind() == "assignment_expression" {
                    if let Some(left) = field(parent, "left") {
                        return Some(node_text(left, source).trim().to_string());
                    }
                }
            }
        }
        _ => {}
    }
    None
}

fn extract_params(params_node: Option<Node<'_>>, parsed: &Parsed) -> (Vec<String>, Vec<String>) {
    let Some(container) = params_node else {
        return (Vec::new(), Vec::new());
    };
    let source = &parsed.source;
    let mut params: Vec<String> = Vec::new();
    let mut tainted: Vec<String> = Vec::new();
    for child in named_children(container) {
        let (mut names, annotated) = match parsed.lang {
            Lang::Ruby => ruby_param(child, source),
            Lang::JavaScript | Lang::TypeScript | Lang::Tsx => js_param(child, source),
            Lang::Python => python_param(child, source),
            Lang::Php => php_param(child, source),
            Lang::Java => java_param(child, source),
            Lang::CSharp => csharp_param(child, source),
            Lang::Go => go_param(child, source),
        };
        for name in names.drain(..) {
            let clean = name.trim().trim_start_matches('$').to_string();
            if clean.is_empty()
                || matches!(clean.as_str(), "self" | "this" | "cls" | "super")
                || params.contains(&clean)
            {
                continue;
            }
            if annotated {
                tainted.push(clean.clone());
            }
            params.push(clean);
        }
    }
    (params, tainted)
}

fn base_name(value: &str) -> String {
    let text = value.trim().trim_start_matches('$');
    let text = text.trim_start_matches('*').trim_start_matches('&');
    let cleaned: String = text
        .chars()
        .take_while(|ch| ch.is_alphanumeric() || *ch == '_')
        .collect();
    cleaned
}

fn ruby_param(node: Node<'_>, source: &str) -> (Vec<String>, bool) {
    if node.kind() == "identifier" {
        return (vec![node_text(node, source).trim().to_string()], false);
    }
    if let Some(name_node) = field(node, "name") {
        return (vec![base_name(node_text(name_node, source))], false);
    }
    if let Some(ident) = first_descendant(node, "identifier") {
        return (vec![base_name(node_text(ident, source))], false);
    }
    (Vec::new(), false)
}

fn js_param(node: Node<'_>, source: &str) -> (Vec<String>, bool) {
    match node.kind() {
        "identifier" => (vec![node_text(node, source).trim().to_string()], false),
        "rest_pattern" => {
            let names = descendants(node, "identifier")
                .into_iter()
                .map(|ident| node_text(ident, source).trim().to_string())
                .collect();
            (names, false)
        }
        "assignment_pattern" => {
            if let Some(left) = field(node, "left") {
                return js_param(left, source);
            }
            (Vec::new(), false)
        }
        "required_parameter" | "optional_parameter" => {
            if let Some(pattern) = field(node, "pattern") {
                return js_param(pattern, source);
            }
            (Vec::new(), false)
        }
        "object_pattern" | "array_pattern" => {
            let names = descendants(node, "identifier")
                .into_iter()
                .map(|ident| node_text(ident, source).trim().to_string())
                .collect();
            (names, false)
        }
        _ => {
            if let Some(ident) = first_descendant(node, "identifier") {
                (vec![node_text(ident, source).trim().to_string()], false)
            } else {
                (Vec::new(), false)
            }
        }
    }
}

fn python_param(node: Node<'_>, source: &str) -> (Vec<String>, bool) {
    match node.kind() {
        "identifier" => (vec![node_text(node, source).trim().to_string()], false),
        "typed_parameter" | "default_parameter" | "typed_default_parameter" => {
            if let Some(name_node) = field(node, "name") {
                return (vec![base_name(node_text(name_node, source))], false);
            }
            if let Some(first) = named_children(node).into_iter().find(|child| child.kind() == "identifier") {
                return (vec![node_text(first, source).trim().to_string()], false);
            }
            (Vec::new(), false)
        }
        "list_splat_pattern" | "dictionary_splat_pattern" => {
            if let Some(ident) = first_descendant(node, "identifier") {
                return (vec![node_text(ident, source).trim().to_string()], false);
            }
            (Vec::new(), false)
        }
        _ => {
            if let Some(ident) = first_descendant(node, "identifier") {
                (vec![node_text(ident, source).trim().to_string()], false)
            } else {
                (Vec::new(), false)
            }
        }
    }
}

fn php_param(node: Node<'_>, source: &str) -> (Vec<String>, bool) {
    let text = node_text(node, source);
    if let Some(variable) = first_descendant(node, "variable_name") {
        return (vec![base_name(node_text(variable, source))], false);
    }
    if node.kind() == "variable_name" {
        return (vec![base_name(text)], false);
    }
    (Vec::new(), false)
}

fn java_param(node: Node<'_>, source: &str) -> (Vec<String>, bool) {
    let text = node_text(node, source);
    let annotated = ["@RequestParam", "@PathVariable", "@RequestBody", "@RequestHeader", "@CookieValue"]
        .iter()
        .any(|marker| text.contains(marker));
    if let Some(name_node) = field(node, "name") {
        return (vec![base_name(node_text(name_node, source))], annotated);
    }
    if let Some(ident) = first_descendant(node, "identifier") {
        return (vec![base_name(node_text(ident, source))], annotated);
    }
    (Vec::new(), annotated)
}

fn csharp_param(node: Node<'_>, source: &str) -> (Vec<String>, bool) {
    let text = node_text(node, source);
    let lower = text.to_ascii_lowercase();
    let annotated = ["[fromquery]", "[frombody]", "[fromroute]", "[fromform]", "[fromheader]"]
        .iter()
        .any(|marker| lower.contains(marker));
    if let Some(name_node) = field(node, "name") {
        return (vec![base_name(node_text(name_node, source))], annotated);
    }
    (Vec::new(), annotated)
}

fn go_param(node: Node<'_>, source: &str) -> (Vec<String>, bool) {
    let mut names: Vec<String> = Vec::new();
    if let Some(name_node) = field(node, "name") {
        names.push(base_name(node_text(name_node, source)));
        return (names, false);
    }
    for child in named_children(node) {
        if child.kind() == "identifier" {
            names.push(node_text(child, source).trim().to_string());
        } else if child.kind() != "type_identifier" {
            // parámetros agrupados `a, b string` pueden venir como identifiers directos
            if child.kind() == "variadic_parameter_declaration" || child.kind() == "type_identifier" {
                continue;
            }
        }
    }
    if names.is_empty() {
        if let Some(ident) = named_children(node).into_iter().find(|child| child.kind() == "identifier") {
            names.push(node_text(ident, source).trim().to_string());
        }
    }
    (names, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsea_los_ocho_lenguajes_y_extrae_scopes() {
        let samples: &[(Lang, &str, &str)] = &[
            (
                Lang::Ruby,
                "class UsersController\n  def show\n    x = params[:id]\n  end\nend\n",
                "show",
            ),
            (
                Lang::JavaScript,
                "function getUser(req, res) {\n  const q = req.query.q;\n}\nconst h = (req, res) => req.query.a;\n",
                "getUser",
            ),
            (
                Lang::TypeScript,
                "export function handler(req: Request, id: string) { return id; }\n",
                "handler",
            ),
            (
                Lang::Python,
                "def login(request, user_id):\n    q = request.args.get('q')\n    return q\n",
                "login",
            ),
            (
                Lang::Php,
                "<?php\nclass UserController {\n  public function show($id) { return $id; }\n}\n",
                "show",
            ),
            (
                Lang::Java,
                "class UsersController {\n  public User get(@PathVariable(\"id\") Long id) { return null; }\n}\n",
                "get",
            ),
            (
                Lang::CSharp,
                "public class UsersController {\n  public IActionResult Get([FromQuery] int id) { return Ok(); }\n}\n",
                "Get",
            ),
            (
                Lang::Go,
                "package main\nfunc getUser(c *gin.Context) {\n  id := c.Param(\"id\")\n  _ = id\n}\n",
                "getUser",
            ),
        ];
        for (lang, source, expected_scope) in samples {
            let parsed = parse(*lang, source).expect("parse");
            assert!(!parsed.has_error(), "error de parseo en {:?}: {}", lang, parsed.root().to_sexp());
            let scopes = collect_scopes(&parsed);
            assert!(
                scopes.iter().any(|scope| scope.name == *expected_scope),
                "falta scope {expected_scope} en {:?}: {:?}",
                lang,
                scopes.iter().map(|s| s.name.clone()).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn parametros_anotados_se_marcan_como_tainted() {
        let java = parse(
            Lang::Java,
            "class C { void f(@RequestParam(\"q\") String q, @RequestHeader(\"h\") String h, int safe) {} }",
        )
        .unwrap();
        let scopes = collect_scopes(&java);
        let params = &scopes[0];
        assert!(params.params.contains(&"q".to_string()));
        assert!(params.params.contains(&"safe".to_string()));
        assert_eq!(params.tainted_params, vec!["q".to_string(), "h".to_string()]);

        let csharp = parse(
            Lang::CSharp,
            "class C { void F([FromQuery] string q, [FromRoute] int id, string safe) {} }",
        )
        .unwrap();
        let scopes = collect_scopes(&csharp);
        assert_eq!(scopes[0].tainted_params, vec!["q".to_string(), "id".to_string()]);
        assert!(scopes[0].params.contains(&"safe".to_string()));
    }

    #[test]
    fn literales_y_utilidades_de_arbol() {
        assert_eq!(unquote_literal("\"/users/:id\""), "/users/:id");
        assert_eq!(unquote_literal("'/login'"), "/login");
        assert_eq!(unquote_ruby_literal(":index"), ":index");
        assert_eq!(unquote_literal("`/api/x`"), "/api/x");
        let parsed = parse(Lang::JavaScript, "app.get('/x', handler);").unwrap();
        let calls = descendants(parsed.root(), "call_expression");
        assert_eq!(calls.len(), 1);
        assert_eq!(start_line(calls[0]), 1);
    }
}
