//! Pruebas de integracion F2: whitebox multi-stack con AST (rutas por
//! framework, taint-lite por scope, perfiles de configuracion y correlacion
//! ruta -> controlador -> vista/sink) sobre repositorios sinteticos locales.

use crate::whitebox::{assess_repo, RepoOptions};
use crate::{Hypothesis, NativeFinding};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

fn temp_repo(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "harness-native-f2-{}-{}",
        name,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(dir: &Path, rel: &str, content: &str) {
    let target = dir.join(rel);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(target, content).unwrap();
}

fn options() -> RepoOptions {
    RepoOptions {
        whitebox: true,
        secrets: false,
        sca: false,
    }
}

fn sources(findings: &[NativeFinding]) -> Vec<String> {
    findings
        .iter()
        .filter_map(|finding| finding.source.clone())
        .collect()
}

fn has_source(findings: &[NativeFinding], source: &str) -> bool {
    findings.iter().any(|finding| finding.source.as_deref() == Some(source))
}

fn hypothesis_for<'a>(hypotheses: &'a [Hypothesis], route: &str, title_contains: &str) -> Option<&'a Hypothesis> {
    hypotheses
        .iter()
        .find(|hypothesis| hypothesis.route == route && hypothesis.title.contains(title_contains))
}

#[test]
fn f2_rails_correlaciona_ruta_controlador_sink_y_vista() {
    let dir = temp_repo("rails");
    write(&dir, "Gemfile", "source \"https://rubygems.org\"\ngem \"rails\", \"~> 7.1\"\n");
    write(&dir, "config/routes.rb", "Rails.application.routes.draw do\n  get \"users/:id\", to: \"users#show\"\n  get \"search\", to: \"users#search\"\nend\n");
    write(
        &dir,
        "app/controllers/users_controller.rb",
        "class UsersController < ApplicationController\n  def show\n    id = params[:id]\n    @user = User.find(id)\n    @notes = \"hola\"\n  end\n\n  def search\n    q = params[:q]\n    User.where(\"name = '#{q}'\")\n  end\nend\n",
    );
    write(
        &dir,
        "app/views/users/show.html.erb",
        "<h1><%= @user.name %></h1>\n<div><%== @user.bio %></div>\n",
    );
    write(
        &dir,
        "config/environments/production.rb",
        "Rails.application.configure do\n  config.consider_all_requests_local = false\n  config.log_level = :info\nend\n",
    );
    write(
        &dir,
        "config/database.yml",
        "production:\n  adapter: postgresql\n  sslmode: prefer\n  password: super-secreta\n",
    );

    let outcome = assess_repo(&dir, &options()).expect("assess_repo");
    let stacks: Vec<&str> = outcome.stacks.iter().map(|stack| stack.id.as_str()).collect();
    assert!(stacks.contains(&"rails"), "stacks: {stacks:?}");

    let routes: Vec<String> = outcome
        .routes
        .iter()
        .map(|route| format!("{} {} {}", route.method, route.path, route.handler.clone().unwrap_or_default()))
        .collect();
    assert!(routes.iter().any(|route| route.starts_with("GET /users/:id users#show")), "{routes:?}");
    assert!(routes.iter().any(|route| route.starts_with("GET /search users#search")), "{routes:?}");
    assert!(outcome.routes.iter().all(|route| route.framework.as_deref() == Some("rails")));

    let source_list = sources(&outcome.findings);
    // Regla regex existente
    assert!(has_source(&outcome.findings, "regla:ruby.sql_interpolation"), "{source_list:?}");
    // Taint-lite AST: `id = params[:id]; User.find(id)` no lo detectaba la regex por linea.
    assert!(has_source(&outcome.findings, "ast:ruby.find_params"), "{source_list:?}");
    let ast_find = outcome
        .findings
        .iter()
        .find(|finding| finding.source.as_deref() == Some("ast:ruby.find_params"))
        .unwrap();
    assert_eq!(ast_find.line, Some(4));
    assert_eq!(ast_find.category, "idor");
    assert_eq!(ast_find.cwe.as_deref(), Some("CWE-639"));
    // Dedupe: la linea del where ya la reporta la regex; no debe duplicarse en la misma categoria.
    let sql_findings: Vec<&NativeFinding> = outcome
        .findings
        .iter()
        .filter(|finding| finding.file.as_deref() == Some("app/controllers/users_controller.rb") && finding.line == Some(10) && finding.category == "sqli")
        .collect();
    assert_eq!(sql_findings.len(), 1, "duplicado regex+AST en linea 10: {:?}", sql_findings.iter().map(|f| f.source.clone()).collect::<Vec<_>>());
    assert_eq!(sql_findings[0].source.as_deref(), Some("regla:ruby.sql_interpolation"));
    // Vista ERB
    assert!(has_source(&outcome.findings, "regla:ruby.erb_raw"), "{source_list:?}");
    // Perfil de configuracion: force_ssl ausente y database.yml deduplicado con la regex.
    assert!(has_source(&outcome.findings, "config-profile:rails"), "{source_list:?}");
    assert!(outcome.findings.iter().any(|finding| finding.title.contains("force_ssl no está habilitado")));
    let sslmode_tls: Vec<&NativeFinding> = outcome
        .findings
        .iter()
        .filter(|finding| finding.file.as_deref() == Some("config/database.yml") && finding.line == Some(3) && finding.category == "tls")
        .collect();
    assert_eq!(sslmode_tls.len(), 1, "sslmode debe reportarse una sola vez");
    for finding in &outcome.findings {
        assert!(!finding.evidence.as_deref().unwrap_or("").contains("super-secreta"));
    }

    // Correlacion ruta -> controlador -> sink / vista
    assert!(outcome.hypotheses.len() >= 3, "hipotesis: {:?}", outcome.hypotheses.iter().map(|h| (h.route.clone(), h.title.clone())).collect::<Vec<_>>());
    for hypothesis in &outcome.hypotheses {
        assert!(hypothesis.key.starts_with("h-"));
        assert!(hypothesis.id.starts_with("HYP-"));
        assert_eq!(hypothesis.framework, "rails");
    }
    let idor_hyp = hypothesis_for(&outcome.hypotheses, "GET /users/:id", "params").or_else(|| {
        outcome.hypotheses.iter().find(|hypothesis| hypothesis.route == "GET /users/:id" && hypothesis.line == Some(4))
    }).expect("hipotesis IDOR en /users/:id");
    assert_eq!(idor_hyp.handler, "users#show");
    assert!(idor_hyp.file.ends_with("app/controllers/users_controller.rb"));
    let view_hyp = hypothesis_for(&outcome.hypotheses, "GET /users/:id", "ERB")
        .expect("hipotesis de vista");
    assert_eq!(view_hyp.view.as_deref(), Some("app/views/users/show.html.erb"));
    assert_eq!(view_hyp.file, "app/views/users/show.html.erb");
    let search_hyp = hypothesis_for(&outcome.hypotheses, "GET /search", "SQL")
        .expect("hipotesis SQL en /search");
    assert_eq!(search_hyp.handler, "users#search");
    assert_eq!(search_hyp.source.as_deref(), Some("regla:ruby.sql_interpolation"));

    // Observaciones del modulo
    assert!(outcome.observations.iter().any(|line| line.contains("Whitebox AST:")), "{:?}", outcome.observations);
    assert!(outcome.observations.iter().any(|line| line.contains("Correlación ruta→controlador→sink")));
    let module = outcome.modules.iter().find(|module| module.id == "whitebox").unwrap();
    assert!(module.summary.contains("hipótesis ruta→sink"), "{}", module.summary);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn f2_multistack_rutas_taint_y_configs() {
    let dir = temp_repo("multistack");

    // Express (JS)
    write(&dir, "package.json", "{\"name\":\"demo\",\"dependencies\":{\"express\":\"4.18.2\"}}\n");
    write(
        &dir,
        "src/server.js",
        "const express = require('express');\nconst app = express();\napp.get('/search', search);\nfunction search(req, res) {\n  const q = req.query.q;\n  db.query(\"SELECT * FROM items WHERE name = '\" + q + \"'\");\n  res.redirect(req.query.next);\n}\n",
    );

    // Flask (Python) + Django urls/views
    write(&dir, "requirements.txt", "Flask==3.0.0\nDjango==5.0.0\n");
    write(
        &dir,
        "app.py",
        "from flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/lookup')\ndef lookup():\n    q = request.args.get('q')\n    sql = f\"SELECT * FROM items WHERE name = '{q}'\"\n    cursor.execute(sql)\n    return q\n",
    );
    write(
        &dir,
        "urls.py",
        "from django.urls import path\nfrom . import views\nurlpatterns = [\n    path('hello/<name>/', views.hello),\n]\n",
    );
    write(
        &dir,
        "views.py",
        "from django.shortcuts import render\nfrom flask import render_template_string\n\ndef hello(request, name):\n    q = request.GET.get('q')\n    return render_template_string(q)\n",
    );

    // Laravel (PHP)
    write(&dir, "composer.json", "{\"require\":{\"laravel/framework\":\"^11.0\"}}\n");
    write(&dir, "routes/web.php", "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/items/{id}', [ItemController::class, 'show']);\n");
    write(
        &dir,
        "app/Http/Controllers/ItemController.php",
        "<?php\nnamespace App\\Http\\Controllers;\nclass ItemController extends Controller {\n    public function show($id) {\n        $x = $_GET['x'];\n        $pdo->query(\"SELECT * FROM t WHERE id = \" . $x);\n    }\n}\n",
    );

    // Spring (Java)
    write(&dir, "pom.xml", "<project><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></project>\n");
    write(
        &dir,
        "src/main/java/UserController.java",
        "import org.springframework.web.bind.annotation.*;\n@RestController\n@RequestMapping(\"/api/users\")\npublic class UserController {\n  @GetMapping(\"/{id}\")\n  public User get(@RequestParam(\"q\") String q) {\n    statement.executeQuery(\"SELECT * FROM users WHERE name = '\" + q + \"'\");\n    return null;\n  }\n}\n",
    );

    // ASP.NET (C#)
    write(&dir, "Demo.csproj", "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>\n");
    write(
        &dir,
        "Controllers/OrdersController.cs",
        "[ApiController]\n[Route(\"api/[controller]\")]\npublic class OrdersController : ControllerBase {\n    [HttpGet(\"{id}\")]\n    public IActionResult Get(int id, [FromQuery] string q) {\n        var cmd = new SqlCommand(\"SELECT * FROM orders WHERE name = '\" + q + \"'\");\n        return Ok();\n    }\n}\n",
    );
    write(&dir, "appsettings.json", "{\n  \"DetailedErrors\": true\n}\n");

    // Go (gin)
    write(&dir, "go.mod", "module demo\n\ngo 1.22\n");
    write(
        &dir,
        "main.go",
        "package main\nfunc main() {\n    r := gin.Default()\n    r.GET(\"/users/:id\", getUser)\n}\nfunc getUser(c *gin.Context) {\n    q := c.Query(\"q\")\n    db.Query(\"SELECT * FROM users WHERE name = '\" + q + \"'\")\n}\n",
    );

    let outcome = assess_repo(&dir, &options()).expect("assess_repo");
    let frameworks: HashSet<String> = outcome
        .routes
        .iter()
        .filter_map(|route| route.framework.clone())
        .collect();
    for expected in ["express", "flask", "django", "laravel", "spring", "aspnet", "go"] {
        assert!(frameworks.contains(expected), "falta framework {expected}: {frameworks:?}");
    }
    let route_lines: Vec<String> = outcome
        .routes
        .iter()
        .map(|route| format!("{} {} [{}]", route.method, route.path, route.framework.clone().unwrap_or_default()))
        .collect();
    assert!(route_lines.iter().any(|line| line == "GET /search [express]"), "{route_lines:?}");
    assert!(route_lines.iter().any(|line| line == "GET /lookup [flask]"), "{route_lines:?}");
    assert!(route_lines.iter().any(|line| line == "ANY /hello/:name [django]"), "{route_lines:?}");
    assert!(route_lines.iter().any(|line| line == "GET /items/{id} [laravel]"), "{route_lines:?}");
    assert!(route_lines.iter().any(|line| line == "GET /api/users/{id} [spring]"), "{route_lines:?}");
    assert!(route_lines.iter().any(|line| line == "GET /api/Orders/{id} [aspnet]"), "{route_lines:?}");
    assert!(route_lines.iter().any(|line| line == "GET /users/:id [go]"), "{route_lines:?}");

    let source_list = sources(&outcome.findings);
    for expected in [
        "ast:js.sql_injection",
        "ast:py.sql_format",
        "ast:py.ssti",
        "ast:php.sql_input",
        "ast:java.sql_injection",
        "ast:cs.sql_injection",
        "regla:go.sql_concat",
        "config-profile:aspnet",
    ] {
        assert!(has_source(&outcome.findings, expected), "falta {expected}: {source_list:?}");
    }
    assert!(outcome.findings.iter().any(|finding| finding.title.contains("DetailedErrors")));

    // Correlacion en todos los frameworks con handler resuelto
    let correlated_frameworks: HashSet<String> = outcome
        .hypotheses
        .iter()
        .map(|hypothesis| hypothesis.framework.clone())
        .collect();
    for expected in ["express", "laravel", "spring", "aspnet", "go", "django"] {
        assert!(
            correlated_frameworks.contains(expected),
            "sin hipotesis para {expected}: {:?}",
            outcome.hypotheses.iter().map(|h| (h.framework.clone(), h.route.clone(), h.handler.clone(), h.title.clone())).collect::<Vec<_>>()
        );
    }
    let express_hyp = outcome
        .hypotheses
        .iter()
        .find(|hypothesis| hypothesis.framework == "express" && hypothesis.title.contains("SQL"))
        .expect("hipotesis SQL express");
    assert_eq!(express_hyp.route, "GET /search");
    assert_eq!(express_hyp.handler, "search");
    assert!(express_hyp.file.ends_with("src/server.js"));
    let go_hyp = outcome
        .hypotheses
        .iter()
        .find(|hypothesis| hypothesis.framework == "go" && hypothesis.title.contains("SQL"))
        .expect("hipotesis SQL go");
    assert_eq!(go_hyp.route, "GET /users/:id");
    assert_eq!(go_hyp.handler, "getUser");
    assert_eq!(go_hyp.file, "main.go");
    let django_hyp = outcome
        .hypotheses
        .iter()
        .find(|hypothesis| hypothesis.framework == "django")
        .expect("hipotesis django");
    assert_eq!(django_hyp.route, "ANY /hello/:name");
    assert_eq!(django_hyp.handler, "views.hello");
    assert_eq!(django_hyp.file, "views.py");
    assert_eq!(django_hyp.line, Some(6));

    assert!(outcome.observations.iter().any(|line| line.contains("Whitebox AST:")));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn f2_no_duplica_hallazgos_regex_en_el_mismo_punto() {
    let dir = temp_repo("dedupe");
    write(&dir, "requirements.txt", "Flask==3.0.0\n");
    write(
        &dir,
        "app.py",
        "from flask import Flask, request\napp = Flask(__name__)\n\n@app.route('/search')\ndef search():\n    q = request.args.get('q')\n    eval(q)\n    os.system(\"ls \" + q)\n",
    );
    let outcome = assess_repo(&dir, &options()).expect("assess_repo");
    // eval(q) con variable tainted no lo detecta la regex py.eval_exec? la regex marca cualquier eval( => regla:py.eval_exec.
    // Aqui la regex SI coincide en la misma linea/categoria, por lo que AST debe omitirse.
    let line7: Vec<&NativeFinding> = outcome
        .findings
        .iter()
        .filter(|finding| finding.file.as_deref() == Some("app.py") && finding.line == Some(7) && finding.category == "injection")
        .collect();
    assert_eq!(line7.len(), 1, "{:?}", line7.iter().map(|f| f.source.clone()).collect::<Vec<_>>());
    assert_eq!(line7[0].source.as_deref(), Some("regla:py.eval_exec"));
    // os.system("ls " + q): la regex py.os_system exige os.system( con cualquier arg? el patron es os\.(?:system|popen)\s*\( => coincide.
    let line8: Vec<&NativeFinding> = outcome
        .findings
        .iter()
        .filter(|finding| finding.file.as_deref() == Some("app.py") && finding.line == Some(8) && finding.category == "injection")
        .collect();
    assert_eq!(line8.len(), 1, "{:?}", line8.iter().map(|f| f.source.clone()).collect::<Vec<_>>());
    let _ = fs::remove_dir_all(&dir);
}
