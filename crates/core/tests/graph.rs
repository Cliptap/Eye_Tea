use harness_core::contracts::Severity;
use harness_core::graph::{build_repo_graph, classify_layer, GraphFinding};
use std::fs;
use tempfile::tempdir;

fn write(dir: &tempfile::TempDir, relative: &str, content: &str) {
    let path = dir.path().join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, content).expect("escribir fixture");
}

fn graph_fixture() -> tempfile::TempDir {
    let dir = tempdir().expect("tempdir");
    write(
        &dir,
        "web/src/api.js",
        "import { maskEmail } from \"./utils/users.js\";\nimport React from \"react\";\nconst x = require(\"../../shared/constants\");\nexport async function getProfile(req, res) {\n  console.log(req.user.email);\n}\n",
    );
    write(
        &dir,
        "web/src/utils/users.js",
        "import { formatName } from \"@/lib/format\";\nexport function maskEmail(email) { return email; }\n",
    );
    write(&dir, "web/src/lib/format.js", "export function formatName(name) { return name; }\n");
    write(&dir, "shared/constants.js", "export const ROLES = [];\n");
    write(
        &dir,
        "backend/app.py",
        "from helpers import retention_cutoff\nfrom . import models\nimport services.audit\n\ndef handler(user):\n    logger.info(user.email)\n",
    );
    write(&dir, "backend/helpers.py", "from .formatting import fmt\n\ndef retention_cutoff(days):\n    return days\n");
    write(&dir, "backend/formatting.py", "def fmt(value):\n    return str(value)\n");
    write(&dir, "backend/models.py", "class Customer:\n    pass\n");
    write(&dir, "backend/services/audit.py", "def audit():\n    return None\n");
    write(&dir, "db/migrations/003_cleanup.sql", "DELETE FROM invoices;\n");
    write(&dir, "backend/tests/test_app.py", "def test_ok():\n    assert True\n");
    write(&dir, "ruby/app/services/a.rb", "require_relative \"./b\"\nclass A; end\n");
    write(&dir, "ruby/app/services/b.rb", "class B; end\n");
    write(&dir, "README.md", "# no analizable\n");
    dir
}

#[test]
fn construye_nodos_capas_y_aristas_de_imports() {
    let dir = graph_fixture();
    let graph = build_repo_graph(dir.path()).expect("grafo");
    assert_eq!(graph.nodes.len(), 13);
    assert_eq!(graph.total_files, 13);
    assert!(!graph.truncated);
    assert_eq!(graph.edges.len(), 8, "aristas: {:#?}", graph.edges);

    let layer = |id: &str| {
        graph
            .nodes
            .iter()
            .find(|node| node.id == id)
            .unwrap_or_else(|| panic!("nodo {id}"))
            .layer
            .as_str()
    };
    assert_eq!(layer("web/src/api.js"), "frontend");
    assert_eq!(layer("web/src/utils/users.js"), "frontend");
    assert_eq!(layer("backend/app.py"), "backend");
    assert_eq!(layer("db/migrations/003_cleanup.sql"), "data");
    assert_eq!(layer("backend/tests/test_app.py"), "tests");
    assert_eq!(layer("shared/constants.js"), "shared");

    let has_edge = |source: &str, target: &str| {
        graph
            .edges
            .iter()
            .any(|edge| edge.source == source && edge.target == target)
    };
    assert!(has_edge("web/src/api.js", "web/src/utils/users.js"));
    assert!(has_edge("web/src/utils/users.js", "web/src/lib/format.js"));
    assert!(has_edge("web/src/api.js", "shared/constants.js"));
    assert!(has_edge("backend/app.py", "backend/helpers.py"));
    assert!(has_edge("backend/app.py", "backend/models.py"));
    assert!(has_edge("backend/app.py", "backend/services/audit.py"));
    assert!(has_edge("backend/helpers.py", "backend/formatting.py"));
    assert!(has_edge("ruby/app/services/a.rb", "ruby/app/services/b.rb"));

    let api = graph.nodes.iter().find(|n| n.id == "web/src/api.js").unwrap();
    assert_eq!(api.imports, 2);
    assert!(api.lines >= 4);
    let users = graph.nodes.iter().find(|n| n.id == "web/src/utils/users.js").unwrap();
    assert_eq!(users.imported_by, 1);
    assert_eq!(users.imports, 1);
}

#[test]
fn anota_hallazgos_y_alcance_de_flujo_por_imports() {
    let dir = graph_fixture();
    let mut graph = build_repo_graph(dir.path()).expect("grafo");
    graph.annotate_findings(&[
        GraphFinding {
            file: "backend/app.py".to_string(),
            control_id: "CORE-CHECK-002".to_string(),
            policy_id: "v2.log_pii".to_string(),
            severity: Severity::Critical,
        },
        GraphFinding {
            file: "web/src/api.js".to_string(),
            control_id: "CORE-CHECK-003".to_string(),
            policy_id: "v2.admin_exposure".to_string(),
            severity: Severity::High,
        },
        GraphFinding {
            file: "backend/app.py".to_string(),
            control_id: "CORE-CHECK-002".to_string(),
            policy_id: "v2.api_key".to_string(),
            severity: Severity::Critical,
        },
    ]);

    let node = |id: &str| graph.nodes.iter().find(|node| node.id == id).unwrap();
    assert_eq!(node("backend/app.py").findings, 2);
    assert_eq!(node("backend/app.py").max_severity, Some(Severity::Critical));
    assert_eq!(node("backend/app.py").flow_depth, Some(0));
    assert_eq!(node("backend/app.py").controls, vec!["CORE-CHECK-002"]);
    assert_eq!(node("web/src/api.js").flow_depth, Some(0));
    assert_eq!(node("web/src/api.js").max_severity, Some(Severity::High));

    // Vecinos directos (1 salto) heredan el alcance del flujo.
    assert_eq!(node("backend/helpers.py").flow_depth, Some(1));
    assert_eq!(node("backend/models.py").flow_depth, Some(1));
    assert_eq!(node("web/src/utils/users.js").flow_depth, Some(1));
    assert_eq!(node("web/src/lib/format.js").flow_depth, Some(2));
    assert_eq!(node("backend/formatting.py").flow_depth, Some(2));
    assert!(node("web/src/utils/users.js").flow_controls.contains(&"CORE-CHECK-003".to_string()));
    assert!(node("backend/formatting.py").flow_controls.contains(&"CORE-CHECK-002".to_string()));
    assert_eq!(node("backend/helpers.py").findings, 0);

    // Nodos sin relación con un hallazgo quedan fuera del flujo.
    assert_eq!(node("db/migrations/003_cleanup.sql").flow_depth, None);
    assert_eq!(node("ruby/app/services/b.rb").flow_depth, None);
    assert_eq!(node("backend/tests/test_app.py").flow_depth, None);

    let edge = |source: &str, target: &str| {
        graph
            .edges
            .iter()
            .find(|edge| edge.source == source && edge.target == target)
            .unwrap()
    };
    assert!(edge("backend/app.py", "backend/helpers.py").flow);
    assert!(edge("backend/helpers.py", "backend/formatting.py").flow);
    assert!(edge("web/src/api.js", "web/src/utils/users.js").flow);
    // Un archivo importado directamente por un archivo con hallazgos también
    // entra en el alcance del flujo (profundidad 1).
    assert!(edge("web/src/api.js", "shared/constants.js").flow);
    assert!(!edge("ruby/app/services/a.rb", "ruby/app/services/b.rb").flow);

    // Las capas resumen archivos primarios y hallazgos.
    let backend = graph.layers.iter().find(|layer| layer.layer == "backend").unwrap();
    assert_eq!(backend.files, 7);
    assert_eq!(backend.primary_files, 1);
    assert_eq!(backend.findings, 2);
    let frontend = graph.layers.iter().find(|layer| layer.layer == "frontend").unwrap();
    assert_eq!((frontend.files, frontend.primary_files, frontend.findings), (3, 1, 1));
}

#[test]
fn sin_hallazgos_el_grafo_no_tiene_flujo() {
    let dir = graph_fixture();
    let mut graph = build_repo_graph(dir.path()).expect("grafo");
    graph.annotate_findings(&[]);
    assert!(graph.nodes.iter().all(|node| node.flow_depth.is_none() && node.findings == 0));
    assert!(graph.edges.iter().all(|edge| !edge.flow));
}

#[test]
fn clasificacion_de_capas_es_coherente() {
    assert_eq!(classify_layer("web/src/components/App.vue", "vue"), "frontend");
    assert_eq!(classify_layer("server/routes.ts", "ts"), "backend");
    assert_eq!(classify_layer("src/app.ts", "ts"), "shared");
    assert_eq!(classify_layer("migrations/001.sql", "sql"), "data");
    assert_eq!(classify_layer("tests/unit/api.spec.ts", "ts"), "tests");
}
