//! Pruebas de integracion locales de F1 contra el fixture HTTP con roles y
//! tenants (sin objetivos externos). Cada prueba corre en modo vulnerable y
//! endurecido para comprobar deteccion y ausencia de falsos positivos.

use crate::advanced::{
    assess, AdvancedConfig, FlowConfig, FlowStepConfig, MassAssignmentConfig, RaceConfig,
};
use crate::engine::{
    self, NativeEngine, OwnedRequest, SendError, SessionInput, SessionProfile,
};
use crate::fixtures::FixtureServer;
use serde_json::json;
use std::sync::Mutex;

/// Serializa las pruebas porque la cancelacion usa una bandera global.
static SERIAL: Mutex<()> = Mutex::new(());

fn guard() -> std::sync::MutexGuard<'static, ()> {
    let guard = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    engine::reset_cancel();
    guard
}

fn session(label: &str, role: &str, cookie: &str) -> SessionInput {
    SessionInput {
        label: label.to_string(),
        role: role.to_string(),
        raw: format!("Cookie: sessionid={cookie}"),
    }
}

fn viewer_a() -> SessionInput {
    session("A", "viewer", "sess_viewer_a")
}

fn admin_b() -> SessionInput {
    session("B", "admin", "sess_admin")
}

fn base_config() -> AdvancedConfig {
    AdvancedConfig {
        max_requests: 160,
        delay_ms: 0,
        rate_limit_requests: 5,
        ..AdvancedConfig::default()
    }
}

fn findings_with_source<'a>(
    outcome: &'a crate::advanced::AdvancedOutcome,
    source: &str,
) -> Vec<&'a crate::NativeFinding> {
    outcome
        .findings
        .iter()
        .filter(|finding| finding.source.as_deref() == Some(source))
        .collect()
}

#[test]
fn matriz_detecta_bfla_en_vulnerable_y_no_en_endurecido() {
    let _guard = guard();
    for hardened in [false, true] {
        let server = FixtureServer::start(hardened);
        let config = AdvancedConfig {
            session_a: Some(viewer_a()),
            session_b: Some(admin_b()),
            endpoints: vec!["GET /admin/users".to_string(), "GET /api/projects/1".to_string()],
            check_matrix: true,
            check_idor: false,
            check_csrf: false,
            check_redirect: false,
            check_methods: false,
            check_rate_limit: false,
            ..base_config()
        };
        let outcome = assess(server.base_url(), &config).expect("assess");
        assert_eq!(outcome.matrix.len(), 4, "filas matriz hardened={hardened}");
        let a_admin = outcome
            .matrix
            .iter()
            .find(|row| row.session == "A" && row.path == "/admin/users")
            .expect("fila A /admin/users");
        let b_admin = outcome
            .matrix
            .iter()
            .find(|row| row.session == "B" && row.path == "/admin/users")
            .expect("fila B /admin/users");
        assert_eq!(b_admin.status, Some(200));
        assert_eq!(b_admin.role, "admin");
        assert_eq!(a_admin.role, "viewer");

        let bfla = findings_with_source(&outcome, "native-advanced/matrix");
        if hardened {
            assert_eq!(a_admin.status, Some(403));
            assert_eq!(a_admin.status_class, "denied");
            assert!(bfla.is_empty(), "no deberia haber BFLA: {:?}", outcome.findings);
            assert!(
                outcome
                    .observations
                    .iter()
                    .any(|line| line.contains("Diferencial A/B en GET /admin/users")),
                "observaciones: {:?}",
                outcome.observations
            );
        } else {
            assert_eq!(a_admin.status, Some(200));
            assert_eq!(bfla.len(), 1, "hallazgos: {:?}", outcome.findings);
            let finding = bfla[0];
            assert_eq!(finding.module, "authz");
            assert_eq!(finding.severity, "HIGH");
            assert_eq!(finding.outcome, "potential");
            assert_eq!(finding.cwe.as_deref(), Some("CWE-285"));
            assert_eq!(finding.control_id.as_deref(), Some("CORE-CHECK-003"));
            assert!(finding.evidence.as_deref().unwrap_or("").contains("/admin/users"));
            assert!(a_admin
                .note
                .as_deref()
                .unwrap_or("")
                .contains("rol no privilegiado"));
        }
        // El registro de solicitudes evidencia las peticiones reales.
        assert!(outcome.request_log.iter().all(|entry| entry.url.starts_with(server.base_url())));
        assert!(outcome.request_log.iter().any(|entry| entry.check == "matrix" && entry.status == Some(200)));
        // La cosecha CSRF de sesiones ocurrio en el modo endurecido.
        if hardened {
            assert!(outcome.request_log.iter().any(|entry| entry.check == "session"));
        }
    }
}

#[test]
fn idor_numerico_no_numerico_uuid_y_placeholder() {
    let _guard = guard();
    // Numerico + variante no numerica (1x).
    for hardened in [false, true] {
        let server = FixtureServer::start(hardened);
        let config = AdvancedConfig {
            session_a: Some(viewer_a()),
            endpoints: vec!["GET /api/projects/1".to_string()],
            check_matrix: false,
            check_idor: true,
            check_csrf: false,
            check_redirect: false,
            check_methods: false,
            check_rate_limit: false,
            ..base_config()
        };
        let outcome = assess(server.base_url(), &config).expect("assess");
        let idor = findings_with_source(&outcome, "native-advanced/idor");
        if hardened {
            assert!(idor.is_empty(), "IDOR inesperado en endurecido: {:?}", outcome.findings);
            assert!(outcome.observations.iter().any(|line| line.contains("IDOR/BOLA: 1 endpoint(s)")));
        } else {
            assert_eq!(idor.len(), 2, "hallazgos: {:?}", outcome.findings);
            assert!(idor.iter().any(|finding| finding.category == "idor" && finding.title.contains("IDOR/BOLA")));
            assert!(idor
                .iter()
                .any(|finding| finding.category == "idor-type-confusion"
                    && finding.title.contains("ID no numérico aceptado como el mismo recurso")));
            for finding in &idor {
                assert_eq!(finding.severity, "HIGH");
                assert_eq!(finding.outcome, "potential");
                assert_eq!(finding.cwe.as_deref(), Some("CWE-639"));
                let evidence = finding.evidence.as_deref().unwrap_or("");
                assert!(evidence.contains("huella"), "evidencia: {evidence}");
                // La evidencia nunca incluye el cuerpo de la respuesta.
                assert!(!evidence.contains("Proyecto Beta"));
                assert!(!evidence.contains("tenant_b"));
            }
        }
    }

    // UUID + placeholder en /api/items/...
    for hardened in [false, true] {
        let server = FixtureServer::start(hardened);
        let config = AdvancedConfig {
            session_a: Some(viewer_a()),
            endpoints: vec![
                "GET /api/items/550e8400-e29b-41d4-a716-446655440000".to_string(),
                "GET /api/items/:id".to_string(),
            ],
            check_matrix: false,
            check_idor: true,
            check_csrf: false,
            check_redirect: false,
            check_methods: false,
            check_rate_limit: false,
            ..base_config()
        };
        let outcome = assess(server.base_url(), &config).expect("assess");
        let idor = findings_with_source(&outcome, "native-advanced/idor");
        if hardened {
            assert!(idor.is_empty(), "IDOR inesperado: {:?}", outcome.findings);
        } else {
            assert!(
                idor.iter().any(|finding| finding.title.contains("UUID vecino")),
                "falta UUID: {:?}",
                outcome.findings
            );
            assert!(
                idor.iter().any(|finding| finding.title.contains("IDs consecutivos")),
                "falta placeholder: {:?}",
                outcome.findings
            );
        }
    }
}

#[test]
fn mass_assignment_detecta_reflejo_y_ejecuta_rollback() {
    let _guard = guard();
    for hardened in [false, true] {
        let server = FixtureServer::start(hardened);
        let mut base_fields = serde_json::Map::new();
        base_fields.insert("name".to_string(), json!("Demo"));
        let mut sensitive = serde_json::Map::new();
        sensitive.insert("role".to_string(), json!("admin"));
        sensitive.insert("tenant_id".to_string(), json!("tenant_b"));
        let config = AdvancedConfig {
            session_a: Some(viewer_a()),
            check_matrix: false,
            check_idor: false,
            check_csrf: false,
            check_redirect: false,
            check_methods: false,
            check_rate_limit: false,
            mass_assignment: Some(MassAssignmentConfig {
                method: "PATCH".to_string(),
                path: "/api/profile".to_string(),
                session: Some("A".to_string()),
                content_type: "json".to_string(),
                base_fields,
                sensitive_fields: sensitive,
                restore_fields: None,
                verify_path: Some("/api/profile".to_string()),
                verify_method: Some("GET".to_string()),
                verify_content_type: Some("json".to_string()),
            }),
            ..base_config()
        };
        let outcome = assess(server.base_url(), &config).expect("assess");
        // Verifica el estado real del fixture tras el rollback.
        let mut profile = SessionProfile::default();
        profile.cookies.insert("sessionid".to_string(), "sess_viewer_a".to_string());
        let mut probe = NativeEngine::new(server.base_url(), 5, 0).expect("engine");
        let response = probe
            .send("test", OwnedRequest::new("GET", "/api/profile").with_session(Some(&profile)))
            .expect("GET perfil");
        let stored: serde_json::Value = serde_json::from_str(&response.body).expect("json perfil");
        assert_eq!(stored["role"], "viewer", "rollback no restauro el rol");
        assert_eq!(stored["tenant_id"], "tenant_a", "rollback no restauro el tenant");

        let mass = findings_with_source(&outcome, "native-advanced/mass-assignment");
        if hardened {
            assert!(mass.is_empty(), "mass assignment inesperado: {:?}", outcome.findings);
            assert!(outcome
                .observations
                .iter()
                .any(|line| line.contains("no se observó reflexión")));
            assert!(outcome
                .observations
                .iter()
                .any(|line| line.contains("rollback de 2 campo(s)")));
        } else {
            assert_eq!(
                mass.len(),
                1,
                "hallazgos: {:?}; observaciones: {:?}; log: {:?}",
                outcome.findings,
                outcome.observations,
                outcome
                    .request_log
                    .iter()
                    .map(|entry| format!("{} {} -> {:?}", entry.method, entry.url, entry.status))
                    .collect::<Vec<_>>()
            );
            let finding = mass[0];
            assert_eq!(finding.severity, "HIGH");
            assert_eq!(finding.outcome, "potential");
            assert_eq!(finding.cwe.as_deref(), Some("CWE-915"));
            let evidence = finding.evidence.as_deref().unwrap_or("");
            assert!(evidence.contains("role=admin"), "evidencia: {evidence}");
            assert!(evidence.contains("tenant_id=tenant_b"), "evidencia: {evidence}");
            assert!(outcome
                .observations
                .iter()
                .any(|line| line.contains("rollback de 2 campo(s) ejecutado")));
        }
    }
}

#[test]
fn csrf_activo_detecta_formulario_sin_token_y_respeta_formulario_con_token() {
    let _guard = guard();
    for hardened in [false, true] {
        let server = FixtureServer::start(hardened);
        let config = AdvancedConfig {
            check_matrix: false,
            check_idor: false,
            check_csrf: true,
            check_redirect: false,
            check_methods: false,
            check_rate_limit: false,
            ..base_config()
        };
        let outcome = assess(server.base_url(), &config).expect("assess");
        let csrf = findings_with_source(&outcome, "native-advanced/csrf");
        if hardened {
            assert!(csrf.is_empty(), "CSRF inesperado: {:?}", outcome.findings);
            assert!(
                outcome
                    .observations
                    .iter()
                    .any(|line| line.contains("formulario(s) con token visible")),
                "observaciones: {:?}",
                outcome.observations
            );
        } else {
            assert_eq!(csrf.len(), 1, "hallazgos: {:?}", outcome.findings);
            let finding = csrf[0];
            assert_eq!(finding.severity, "HIGH"); // /login es accion sensible
            assert_eq!(finding.outcome, "potential");
            assert_eq!(finding.cwe.as_deref(), Some("CWE-352"));
            assert!(finding.title.contains("/login"));
            let evidence = finding.evidence.as_deref().unwrap_or("");
            assert!(evidence.contains("POST"));
            assert!(evidence.contains("HTTP 200"));
            assert!(outcome
                .observations
                .iter()
                .any(|line| line.contains("1 formulario(s) POST sin token probados")));
        }
        // El formulario POST solo se envia con valores de prueba, nunca credenciales reales.
        assert!(!outcome.request_log.iter().any(|entry| entry.method == "POST" && !entry.check.starts_with("csrf")));
    }
}

#[test]
fn open_redirect_por_parametro_y_referer() {
    let _guard = guard();
    for hardened in [false, true] {
        let server = FixtureServer::start(hardened);
        let config = AdvancedConfig {
            check_matrix: false,
            check_idor: false,
            check_csrf: false,
            check_redirect: true,
            check_methods: false,
            check_rate_limit: false,
            redirect_paths: vec!["/login".to_string(), "/after-login".to_string()],
            ..base_config()
        };
        let outcome = assess(server.base_url(), &config).expect("assess");
        let redirects = findings_with_source(&outcome, "native-advanced/redirect");
        if hardened {
            assert!(redirects.is_empty(), "redirect inesperado: {:?}", outcome.findings);
        } else {
            let by_param = redirects
                .iter()
                .find(|finding| finding.title.contains("'next'"))
                .expect("hallazgo parametro next");
            assert_eq!(by_param.severity, "HIGH");
            assert_eq!(by_param.cwe.as_deref(), Some("CWE-601"));
            assert!(by_param.evidence.as_deref().unwrap_or("").contains("Location:"));
            let by_referer = redirects
                .iter()
                .find(|finding| finding.title.contains("Referer"))
                .expect("hallazgo referer");
            assert_eq!(by_referer.severity, "MEDIUM");
            assert!(by_referer.title.contains("open redirect"));
        }
        assert!(outcome.observations.iter().any(|line| line.contains("Open redirect: 2 ruta(s)")));
    }
}

#[test]
fn metodos_trace_y_preflight_cors() {
    let _guard = guard();
    for hardened in [false, true] {
        let server = FixtureServer::start(hardened);
        let config = AdvancedConfig {
            check_matrix: false,
            check_idor: false,
            check_csrf: false,
            check_redirect: false,
            check_methods: true,
            check_rate_limit: false,
            ..base_config()
        };
        let outcome = assess(server.base_url(), &config).expect("assess");
        let methods = findings_with_source(&outcome, "native-advanced/methods");
        let cors = findings_with_source(&outcome, "native-advanced/cors");
        if hardened {
            assert!(methods.is_empty(), "metodos inesperados: {:?}", outcome.findings);
            assert!(cors.is_empty(), "cors inesperado: {:?}", outcome.findings);
            assert!(outcome.observations.iter().any(|line| line.contains("TRACE / rechazado con HTTP 405")));
            assert!(outcome.observations.iter().any(|line| line.contains("Allow: GET, POST, OPTIONS")));
        } else {
            assert_eq!(methods.len(), 2, "metodos: {:?}; obs: {:?}; log: {:?}", outcome.findings, outcome.observations, outcome.request_log.iter().map(|entry| format!("{} {:?} {:?}", entry.method, entry.status, entry.error)).collect::<Vec<_>>());
            assert!(methods.iter().any(|finding| finding.title.contains("TRACE habilitado")));
            assert!(methods.iter().any(|finding| finding.title.contains("OPTIONS anuncia")));
            assert_eq!(cors.len(), 1, "cors: {:?}", outcome.findings);
            let cors_finding = cors[0];
            assert_eq!(cors_finding.severity, "MEDIUM"); // sin credenciales
            assert_eq!(cors_finding.outcome, "potential");
            assert!(cors_finding.title.contains("métodos de escritura"));
            assert!(outcome
                .observations
                .iter()
                .any(|line| line.contains("Allow: GET, POST, OPTIONS, TRACE")));
        }
    }
}

#[test]
fn rate_limit_429_bypass_xff_y_ausencia_de_limite() {
    let _guard = guard();
    for hardened in [false, true] {
        let server = FixtureServer::start(hardened);
        let config = AdvancedConfig {
            check_matrix: false,
            check_idor: false,
            check_csrf: false,
            check_redirect: false,
            check_methods: false,
            check_rate_limit: true,
            rate_limit_requests: 5,
            rate_limit_path: Some("/api/limited?token=secreto-e2e".to_string()),
            xff_bypass: true,
            ..base_config()
        };
        let outcome = assess(server.base_url(), &config).expect("assess");
        let rate = findings_with_source(&outcome, "native-advanced/rate-limit");
        assert!(outcome
            .observations
            .iter()
            .any(|line| line.contains("HTTP 429 observado tras 3 de 5 peticiones")));
        // Ningun mensaje, evidencia ni registro debe incluir valores sensibles de la query.
        assert!(outcome.observations.iter().all(|line| !line.contains("secreto-e2e")));
        assert!(outcome.observations.iter().any(|line| line.contains("token=REDACTADO")));
        assert!(outcome
            .findings
            .iter()
            .all(|finding| !finding.evidence.as_deref().unwrap_or("").contains("secreto-e2e")));
        assert!(outcome
            .request_log
            .iter()
            .all(|entry| !entry.url.contains("secreto-e2e") && entry.url.contains("token=REDACTADO")));
        if hardened {
            assert!(rate.is_empty(), "rate limit inesperado: {:?}", outcome.findings);
            assert!(outcome
                .observations
                .iter()
                .any(|line| line.contains("sin evidencia de bypass")));
        } else {
            assert!(rate
                .iter()
                .any(|finding| finding.title.contains("X-Forwarded-For") && finding.severity == "MEDIUM"));
            assert!(rate
                .iter()
                .any(|finding| finding.title.contains("sin Retry-After") && finding.severity == "LOW"));
        }
    }

    // Ruta sin limitacion: se reporta como INFO, no como vulnerabilidad confirmada.
    let server = FixtureServer::start(true);
    let config = AdvancedConfig {
        check_matrix: false,
        check_idor: false,
        check_csrf: false,
        check_redirect: false,
        check_methods: false,
        check_rate_limit: true,
        rate_limit_requests: 4,
        rate_limit_path: Some("/".to_string()),
        xff_bypass: false,
        ..base_config()
    };
    let outcome = assess(server.base_url(), &config).expect("assess");
    let rate = findings_with_source(&outcome, "native-advanced/rate-limit");
    assert_eq!(rate.len(), 1);
    assert_eq!(rate[0].severity, "INFO");
    assert_eq!(rate[0].outcome, "potential");
    assert!(rate[0].title.contains("tras 4 peticiones"));
}

#[test]
fn carrera_controlada_detecta_doble_exito_en_vulnerable() {
    let _guard = guard();
    for hardened in [false, true] {
        let server = FixtureServer::start(hardened);
        let config = AdvancedConfig {
            session_a: Some(viewer_a()),
            check_matrix: false,
            check_idor: false,
            check_csrf: false,
            check_redirect: false,
            check_methods: false,
            check_rate_limit: false,
            races: vec![RaceConfig {
                method: "POST".to_string(),
                path: "/api/coupons/redeem".to_string(),
                session: Some("A".to_string()),
                content_type: "json".to_string(),
                body: json!({"code": "DEMO"}),
                count: 4,
            }],
            ..base_config()
        };
        let outcome = assess(server.base_url(), &config).expect("assess");
        let races = findings_with_source(&outcome, "native-advanced/race");
        if hardened {
            assert!(races.is_empty(), "carrera inesperada: {:?}", outcome.findings);
            assert!(outcome
                .observations
                .iter()
                .any(|line| line.contains("sin evidencia de carrera")));
        } else {
            assert_eq!(
                races.len(),
                1,
                "carreras: {:?}; observaciones: {:?}; log: {:?}",
                outcome.findings,
                outcome.observations,
                outcome
                    .request_log
                    .iter()
                    .map(|entry| format!("{} {} -> {:?}", entry.method, entry.url, entry.status))
                    .collect::<Vec<_>>()
            );
            let finding = races[0];
            assert_eq!(finding.severity, "HIGH");
            assert_eq!(finding.outcome, "potential");
            assert_eq!(finding.cwe.as_deref(), Some("CWE-362"));
            assert!(finding.evidence.as_deref().unwrap_or("").contains("concurrentes"));
            assert!(finding.title.contains("condición de carrera"));
        }
        assert!(outcome
            .observations
            .iter()
            .any(|line| line.contains("limpia los datos de prueba") || line.contains("verifica el estado")));
    }
}

#[test]
fn flujo_reset_y_replay_de_token() {
    let _guard = guard();
    for hardened in [false, true] {
        let server = FixtureServer::start(hardened);
        let config = AdvancedConfig {
            session_a: Some(viewer_a()),
            check_matrix: false,
            check_idor: false,
            check_csrf: false,
            check_redirect: false,
            check_methods: false,
            check_rate_limit: false,
            flows: vec![FlowConfig {
                name: "reset".to_string(),
                steps: vec![
                    FlowStepConfig {
                        method: "POST".to_string(),
                        path: "/api/password/forgot".to_string(),
                        session: Some("A".to_string()),
                        content_type: "json".to_string(),
                        body: json!({"email": "demo@example.invalid"}),
                        headers: Default::default(),
                        include_csrf: true,
                        extract_regex: Some("\"token\"\\s*:\\s*\"([^\"]+)\"".to_string()),
                        save_as: Some("token".to_string()),
                    },
                    FlowStepConfig {
                        method: "POST".to_string(),
                        path: "/api/password/reset".to_string(),
                        session: Some("A".to_string()),
                        content_type: "json".to_string(),
                        body: json!({"token": "{{token}}", "password": "NuevaClave-2026!"}),
                        headers: Default::default(),
                        include_csrf: true,
                        extract_regex: None,
                        save_as: None,
                    },
                ],
                replay_last: true,
            }],
            ..base_config()
        };
        let outcome = assess(server.base_url(), &config).expect("assess");
        let reuse = findings_with_source(&outcome, "native-advanced/flow");
        assert!(outcome
            .observations
            .iter()
            .any(|line| line.contains("Flujo 'reset': 2 de 2 paso(s) ejecutado(s) (HTTP 200 → 200)")));
        if hardened {
            assert!(reuse.is_empty(), "replay inesperado: {:?}", outcome.findings);
            assert!(outcome
                .observations
                .iter()
                .any(|line| line.contains("replay del último paso → HTTP 410")));
        } else {
            assert_eq!(reuse.len(), 1, "replay: {:?}", outcome.findings);
            let finding = reuse[0];
            assert_eq!(finding.severity, "HIGH"); // /api/password/reset es de un solo uso
            assert_eq!(finding.outcome, "potential");
            assert_eq!(finding.cwe.as_deref(), Some("CWE-294"));
            let evidence = finding.evidence.as_deref().unwrap_or("");
            assert!(evidence.contains("primera ejecución HTTP 200"));
            assert!(evidence.contains("replay HTTP 200"));
        }
    }
}

#[test]
fn presupuesto_agotado_y_cancelacion_cooperativa() {
    let _guard = guard();
    let server = FixtureServer::start(true);
    let config = AdvancedConfig {
        session_a: Some(viewer_a()),
        endpoints: vec!["GET /admin/users".to_string(), "GET /api/projects/1".to_string()],
        check_matrix: true,
        check_idor: false,
        check_csrf: false,
        check_redirect: false,
        check_methods: false,
        check_rate_limit: false,
        max_requests: 2,
        delay_ms: 0,
        ..AdvancedConfig::default()
    };
    let outcome = assess(server.base_url(), &config).expect("assess");
    assert_eq!(outcome.request_log.len(), 2);
    assert_eq!(outcome.matrix.len(), 1);
    assert!(outcome
        .observations
        .iter()
        .any(|line| line.contains("detenido: presupuesto de 2 solicitudes agotado")));

    // Cancelacion: el motor se detiene antes de la primera solicitud.
    engine::request_cancel();
    let cancelled = assess(server.base_url(), &config).expect("assess cancelado");
    engine::reset_cancel();
    assert!(cancelled.findings.is_empty());
    assert!(cancelled.request_log.is_empty());
    assert!(cancelled
        .observations
        .iter()
        .any(|line| line.contains("detenido: cancelado por el usuario")));
}

#[test]
fn territorio_fuera_de_alcance_es_rechazado() {
    let _guard = guard();
    let mut engine = NativeEngine::new("http://127.0.0.1:9", 5, 0).expect("engine");
    let resolved = engine.resolve("/api/projects/1");
    assert!(resolved.is_ok());
    let error = engine
        .send("test", OwnedRequest::new("GET", "https://otro-origen.invalid/robo"))
        .expect_err("debe rechazar otro origen");
    assert!(matches!(error, SendError::Scope(_)), "error: {error:?}");
    assert!(engine.take_log().is_empty(), "no debe registrar ni enviar la solicitud rechazada");
}

#[test]
fn importacion_de_sesion_json_y_cabeceras() {
    let _guard = guard();
    let raw = r#"{"label":"B","role":"admin","cookies":{"sessionid":"sess_admin"},"headers":{"X-Tenant":"tenant_a"},"csrfToken":"tok-1"}"#;
    let input = SessionInput {
        label: String::new(),
        role: String::new(),
        raw: raw.to_string(),
    };
    let profile = SessionProfile::from_input(&input);
    assert_eq!(profile.label, "B");
    assert_eq!(profile.role, "admin");
    assert_eq!(profile.cookies.get("sessionid").map(String::as_str), Some("sess_admin"));
    assert_eq!(profile.headers.get("X-Tenant").map(String::as_str), Some("tenant_a"));
    assert_eq!(profile.csrf_token.as_deref(), Some("tok-1"));

    let pasted = SessionProfile::from_input(&SessionInput {
        label: "A".to_string(),
        role: "viewer".to_string(),
        raw: "Cookie: sessionid=sess_viewer_a; theme=dark\nAuthorization: Bearer demo.jwt.token\nX-Custom: 1".to_string(),
    });
    assert_eq!(pasted.cookies.len(), 2);
    assert_eq!(pasted.headers.get("Authorization").map(String::as_str), Some("Bearer demo.jwt.token"));
    assert_eq!(pasted.headers.get("X-Custom").map(String::as_str), Some("1"));
}
