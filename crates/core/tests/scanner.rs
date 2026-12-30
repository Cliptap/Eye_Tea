use harness_core::contracts::Outcome;
use harness_core::info::pack_info;
use harness_core::pack;
use harness_core::scanner::{scan_repo, scan_repo_with_progress, CANCELLED};
use std::fs;
use std::path::Path;
use tempfile::tempdir;

#[test]
fn pack_embebido_solo_tiene_controles_core() {
    let pack = pack::load_pack().expect("pack embebido valido");
    assert_eq!(pack.controls.len(), 13);
    assert!(pack.controls.iter().all(|c| c.id.starts_with("CORE-CHECK-")));
    assert!(pack.controls.iter().all(|c| !c.id.starts_with("HEALTH-")));
    assert!(pack.controls.iter().all(|c| !c.id.starts_with("ECOM-")));
    assert!(pack.controls.iter().all(|c| !c.id.starts_with("CL-DATAPROT-")));
}

#[test]
fn catalogo_mapea_logging_a_core_002() {
    let catalog = pack::load_catalog().expect("catalogo embebido valido");
    let log = catalog
        .controls
        .iter()
        .find(|c| c.id == "v2.log_pii")
        .expect("v2.log_pii presente");
    assert_eq!(log.pack_control.as_deref(), Some("CORE-CHECK-002"));
}

#[test]
fn detecta_pii_en_log_python() {
    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join("app.py"),
        "logger.info(\"email=\" + user.email)\n",
    )
    .expect("escribir fixture");

    let report = scan_repo(dir.path()).expect("scan");
    assert_eq!(report.files_scanned, 1);
    assert_eq!(report.findings.len(), 1);

    let finding = &report.findings[0];
    assert_eq!(finding.control_id, "CORE-CHECK-002");
    assert_eq!(finding.policy_id, "v2.log_pii");
    assert_eq!(finding.file, "app.py");
    assert_eq!(finding.line, 1);
}

#[test]
fn detecta_taint_simple_entre_variables() {
    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join("app.py"),
        "dato = user.rut\nlogger.info(dato)\n",
    )
    .expect("escribir fixture");

    let report = scan_repo(dir.path()).expect("scan");
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].line, 2);
    assert_eq!(report.findings[0].control_id, "CORE-CHECK-002");
}

#[test]
fn no_reporta_log_limpio() {
    let dir = tempdir().expect("tempdir");
    fs::write(dir.path().join("app.py"), "logger.info(\"inicio\")\n").expect("escribir fixture");

    let report = scan_repo(dir.path()).expect("scan");
    assert!(report.findings.is_empty());
}

#[test]
fn detecta_secreto_hardcodeado() {
    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join("config.py"),
        "API_KEY = \"supersecret12345\"\n",
    )
    .expect("escribir fixture");

    let report = scan_repo(dir.path()).expect("scan");
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].policy_id, "v2.api_key");
}

#[test]
fn detecta_javascript_y_ruby() {
    let dir = tempdir().expect("tempdir");
    fs::write(
        dir.path().join("app.js"),
        "const email = user.email;\nconsole.log(email);\n",
    )
    .expect("escribir js");
    fs::write(
        dir.path().join("app.rb"),
        "Rails.logger.info \"rut=#{user.rut}\"\n",
    )
    .expect("escribir rb");

    let report = scan_repo(dir.path()).expect("scan");
    assert_eq!(report.files_scanned, 2);
    assert_eq!(report.findings.len(), 2);
    assert!(report.findings.iter().any(|f| f.file == "app.js" && f.line == 2));
    assert!(report.findings.iter().any(|f| f.file == "app.rb" && f.line == 1));
}

#[test]
fn ignora_directorios_vendidos() {
    let dir = tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("node_modules")).expect("mkdir");
    fs::write(
        dir.path().join("node_modules").join("lib.js"),
        "console.log(user.email);\n",
    )
    .expect("escribir fixture");

    let report = scan_repo(dir.path()).expect("scan");
    assert_eq!(report.files_scanned, 0);
    assert!(report.findings.is_empty());
}

fn write_file(dir: &tempfile::TempDir, relative: &str, content: &str) {
    let path = dir.path().join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, content).expect("escribir fixture");
}

#[test]
fn log_pii_usa_severidad_del_control_y_contexto() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "app.py",
        "def login(user):\n    dato = user.email\n    logger.info(\"login %s\", dato)\n    return True\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    assert_eq!(report.findings.len(), 1);
    let finding = &report.findings[0];
    assert_eq!(finding.severity.as_str(), "CRITICAL");
    assert_eq!(finding.line, 3);
    assert!(finding.context.iter().any(|line| line.focus && line.line == 3));
    assert!(finding.context.iter().any(|line| line.line == 1));
    assert!(finding.remediation.as_deref().unwrap().contains("log"));
    // No debe marcar la asignacion ni el return.
    assert_eq!(report.controls.iter().find(|c| c.id == "CORE-CHECK-002").unwrap().findings, 1);
}

#[test]
fn no_marca_mensajes_estaticos_ni_valores_enmascarados() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "clean.py",
        "def audit(user, mask_email):\n    logger.info(\"correo enviado\")\n    masked = mask_email(user.email)\n    logger.info(\"contacto\", masked)\n    masked_email = mask_email(user.email)\n    logger.info(\"destino\", masked_email)\n    logger.info(\"email=%s\", user.id)\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    assert!(report.findings.is_empty(), "hallazgos inesperados: {:?}", report.findings);
}

#[test]
fn detecta_plantillas_taint_y_sanitizadores_en_logs() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "app.py",
        "def handler(user):\n    correo = user.email\n    logger.info(f\"contacto: {correo}\")\n    logger.info(\"seguro: %s\", hash_email(correo))\n    return correo\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].line, 3);
    assert_eq!(report.findings[0].policy_id, "v2.log_pii");
}

#[test]
fn admin_exposure_solo_en_contexto_administrativo() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "views.py",
        "@app.get(\"/admin/users\")\ndef admin_users():\n    return jsonify({\"email\": user.email})\n\n@app.get(\"/public/profile\")\ndef public_profile():\n    return jsonify({\"email\": user.email})\n\nclass AdminPanel:\n    def show(self):\n        return {\"rut\": self.rut}\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    let admin: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.policy_id == "v2.admin_exposure")
        .collect();
    assert_eq!(admin.len(), 2, "hallazgos: {:?}", report.findings);
    assert!(admin.iter().all(|f| f.control_id == "CORE-CHECK-003"));
    assert!(admin.iter().any(|f| f.line == 3));
    assert!(admin.iter().any(|f| f.line == 11));
    assert!(!admin.iter().any(|f| f.line == 7));
}

#[test]
fn admin_exposure_en_javascript_y_ruby() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "web/admin.js",
        "export async function adminListUsers(req, res) {\n  const users = await db.user.findMany();\n  return res.json({ users: users.map((u) => ({ email: u.email })) });\n}\n",
    );
    write_file(
        &dir,
        "ruby/admin/users_controller.rb",
        "class Admin::UsersController\n  def index\n    render json: @users.map { |u| { email: u.email } }\n  end\nend\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    let admin: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.policy_id == "v2.admin_exposure")
        .collect();
    assert_eq!(admin.len(), 2, "hallazgos: {:?}", report.findings);
    assert!(admin.iter().any(|f| f.file == "web/admin.js" && f.line == 3));
    assert!(admin
        .iter()
        .any(|f| f.file == "ruby/admin/users_controller.rb" && f.line == 3));
}

#[test]
fn credential_response_detecta_password_hash_en_respuesta() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "api.py",
        "def get_user(user):\n    return {\"id\": user.id, \"password_hash\": user.password_hash}\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    assert_eq!(report.findings.len(), 1);
    let finding = &report.findings[0];
    assert_eq!(finding.policy_id, "v2.credential_response");
    assert_eq!(finding.control_id, "CORE-CHECK-002");
    assert_eq!(finding.outcome, Outcome::ConfirmedViolation);
}

#[test]
fn reset_token_expuesto_en_redireccion_y_log() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "auth.py",
        "def forgot():\n    token = secrets.token_hex(16)\n    return redirect(f\"/reset?token={token}\")\n\ndef log_it(token):\n    logger.info(\"token=%s\", token)\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    let tokens: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.policy_id == "v2.reset_token")
        .collect();
    assert_eq!(tokens.len(), 2, "hallazgos: {:?}", report.findings);
    assert!(tokens.iter().any(|f| f.line == 3));
    assert!(tokens.iter().any(|f| f.line == 6));
    // La politica generica de credenciales en respuesta no debe duplicar la linea 3.
    assert!(!report
        .findings
        .iter()
        .any(|f| f.policy_id == "v2.credential_response" && f.line == 3));
}

#[test]
fn api_key_hardcodeada_y_expuesta_sin_placeholders() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "config.py",
        "API_KEY = \"demo-key-value-2026\"\nDB_PASSWORD = \"changeme_please_123\"\nSECRET = os.environ[\"SECRET\"]\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    let keys: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.policy_id == "v2.api_key")
        .collect();
    assert_eq!(keys.len(), 1, "hallazgos: {:?}", report.findings);
    assert_eq!(keys[0].line, 1);
    assert_eq!(keys[0].outcome, Outcome::ConfirmedViolation);
}

#[test]
fn retention_detecta_borrado_fisico_pero_no_rutas_http() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "app.py",
        "@app.delete(\"/api/customers/<int:id>\")\ndef erase_customer(customer_id):\n    Customer.query.filter_by(id=customer_id).delete()\n    return {\"ok\": True}\n\ndef cleanup_orders():\n    Order.objects.filter(created_at__lt=cutoff).delete()\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    let customer: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.policy_id == "v2.customer_hard_delete")
        .collect();
    let billing: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.policy_id == "v2.billing_retention")
        .collect();
    assert_eq!(customer.len(), 1, "hallazgos: {:?}", report.findings);
    assert_eq!(customer[0].line, 3);
    assert_eq!(customer[0].control_id, "CORE-CHECK-006");
    assert_eq!(customer[0].outcome, Outcome::PotentialRisk);
    assert_eq!(billing.len(), 1, "hallazgos: {:?}", report.findings);
    assert_eq!(billing[0].control_id, "CORE-CHECK-013");
    assert!(customer[0].message.contains("730"));
}

#[test]
fn retention_soporta_sql_y_cadenas_multilinea() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "migrations/003.sql",
        "-- limpieza\nDELETE FROM invoices WHERE created_at < NOW() - INTERVAL '90 days';\n",
    );
    write_file(
        &dir,
        "services/billing.js",
        "async function purge() {\n  await prisma.invoice\n    .deleteMany({ where: { paid: true } });\n}\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    let billing: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.policy_id == "v2.billing_retention")
        .collect();
    assert_eq!(billing.len(), 2, "hallazgos: {:?}", report.findings);
    assert!(billing.iter().any(|f| f.file == "migrations/003.sql" && f.line == 2));
    assert!(billing.iter().any(|f| f.file == "services/billing.js" && f.line == 3));
}

#[test]
fn senales_de_indicadores_separadas_de_hallazgos() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "web/Consent.vue",
        "const consent = ref(false);\nconst privacy_policy = \"/privacidad\";\nconst policy_version = \"1.0\";\nconst role = \"admin\";\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    assert!(report.findings.is_empty());
    assert!(!report.signals.is_empty());
    assert!(report.signals.iter().any(|s| s.indicator == "consent" && s.control_id == "CORE-CHECK-005"));
    assert!(report.signals.iter().any(|s| s.indicator == "privacy_policy" && s.control_id == "CORE-CHECK-007"));
    assert!(report.signals.iter().any(|s| s.indicator == "role" && s.control_id == "CORE-CHECK-003"));
    let control_005 = report.controls.iter().find(|c| c.id == "CORE-CHECK-005").unwrap();
    assert_eq!(control_005.mode, "indicator");
    assert!(control_005.signals > 0);
}

#[test]
fn progreso_y_cancelacion() {
    let dir = tempdir().expect("tempdir");
    write_file(&dir, "a.py", "print(user.email)\n");
    write_file(&dir, "b.js", "console.log(user.email);\n");

    let mut seen = Vec::new();
    let report = scan_repo_with_progress(dir.path(), |progress| {
        seen.push(progress.current_file.clone());
        true
    })
    .expect("scan");
    assert_eq!(report.files_scanned, 2);
    assert_eq!(seen.len(), 2);
    assert!(report.duration_ms < 60_000);

    let error = scan_repo_with_progress(dir.path(), |_| false).expect_err("debe cancelar");
    assert_eq!(error, CANCELLED);
}

#[test]
fn patron_de_demo_produce_hallazgos_esperados_sin_falsos_positivos() {
    let demo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/demo-app");
    let report = scan_repo(&demo).expect("scan demo");
    assert_eq!(report.files_scanned, 11);
    assert!(report.files_skipped == 0);
    assert!(!report.languages.is_empty());
    assert_eq!(report.signals.len(), 16);
    // La ruta del reporte debe ser legible (sin prefijo verbatim de Windows).
    assert!(!report.root.starts_with(r"\\?\"));
    assert!(report.root.ends_with("demo-app"));

    let policy_count = |policy: &str| {
        report
            .findings
            .iter()
            .filter(|finding| finding.policy_id == policy)
            .count()
    };
    assert_eq!(policy_count("v2.log_pii"), 4, "hallazgos: {:#?}", report.findings);
    assert_eq!(policy_count("v2.admin_exposure"), 3);
    assert_eq!(policy_count("v2.reset_token"), 2);
    assert_eq!(policy_count("v2.api_key"), 2);
    assert_eq!(policy_count("v2.credential_response"), 0);
    assert_eq!(policy_count("v2.customer_hard_delete"), 1);
    assert_eq!(policy_count("v2.billing_retention"), 2);
    assert_eq!(policy_count("v2.cache_pii"), 1, "hallazgos: {:#?}", report.findings);
    assert_eq!(policy_count("v2.export_pii"), 1, "hallazgos: {:#?}", report.findings);
    assert_eq!(policy_count("v2.third_party_pii"), 1, "hallazgos: {:#?}", report.findings);
    assert_eq!(report.findings.len(), 17);
    // La severidad se normaliza con la del control: dos políticas nuevas
    // mapeadas a CORE-CHECK-002 (crítico) suben a crítico.
    let critical = report.findings.iter().filter(|f| f.severity.as_str() == "CRITICAL").count();
    let high = report.findings.iter().filter(|f| f.severity.as_str() == "HIGH").count();
    assert_eq!((critical, high), (10, 7));

    // El archivo de control negativo no debe tener hallazgos.
    assert!(!report.findings.iter().any(|f| f.file == "backend/clean.py"));
    assert!(report.signals.iter().any(|s| s.control_id == "CORE-CHECK-005"));
    assert!(report.signals.iter().any(|s| s.control_id == "CORE-CHECK-012"));
    assert!(report.controls.iter().all(|c| !c.mode.is_empty()));
}

#[test]
fn redacta_secretos_en_evidencia_y_contexto() {
    let dir = tempdir().expect("tempdir");
    let api_key = ["sk", "_live_", "1234567890abcdef"].concat();
    let password = ["Super", "Secreta123"].concat();
    let db_password = ["Db", "Secreta456"].concat();
    let content = format!(
        "api_key = \"{api_key}\"\npassword = \"{password}\"\nprint(\"config\", api_key)\nDB_PASSWORD = \"{db_password}\"\nCONFIG = {{\"api_key\": \"{api_key}\"}}\n"
    );
    write_file(&dir, "secrets.py", &content);
    let report = scan_repo(dir.path()).expect("scan");
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.policy_id == "v2.api_key"),
        "debe detectar la API key hardcodeada"
    );
    let serialized = serde_json::to_string(&report.findings).expect("serializar");
    assert!(!serialized.contains(&api_key), "la API key apareció en el reporte");
    assert!(!serialized.contains(&password), "la contraseña apareció en el reporte");
    assert!(!serialized.contains(&db_password), "DB_PASSWORD apareció en el reporte");
    assert!(serialized.contains("***"), "debe mostrar redacción: {serialized}");
    assert!(
        report
            .findings
            .iter()
            .filter(|finding| finding.policy_id == "v2.api_key")
            .count()
            >= 3,
        "debe detectar api_key directa, DB_PASSWORD y JSON: {:?}",
        report.findings
    );
    let print_finding = report
        .findings
        .iter()
        .find(|finding| finding.policy_id == "v2.log_pii")
        .expect("log con api_key");
    assert!(
        print_finding
            .context
            .iter()
            .all(|line| !line.text.contains(&api_key) && !line.text.contains(&password)),
        "el contexto debe estar redactado: {:?}",
        print_finding.context
    );
}

#[test]
fn detecta_llamadas_y_asignaciones_multilinea() {
    let dir = tempdir().expect("tempdir");
    let app = "def handler(user):\n    logger.info(\n        \"contacto: %s\",\n        user.email,\n    )\n    requests.post(\n        \"https://crm.example.com\",\n        json={\"email\": user.email},\n        timeout=5,\n    )\n    with open(\"out.csv\", \"w\") as f:\n        writer = csv.writer(f)\n        writer.writerow(\n            [user.email, user.rut]\n        )\n    contacto = (\n        user.email\n    )\n    logger.debug(\"destino\", contacto)\n";
    write_file(&dir, "app.py", app);
    write_file(
        &dir,
        "web.js",
        "app.get(\"/profile\", (req, res) => {\n  const payload = {\n    email: req.user.email\n  };\n  console.log(payload);\n});\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.file == "web.js" && finding.policy_id == "v2.log_pii" && finding.line == 5),
        "callback y objeto multilinea: {:?}",
        report.findings
    );
    let line_for = |policy: &str, line: usize| {
        report
            .findings
            .iter()
            .any(|finding| finding.policy_id == policy && finding.line == line)
    };
    assert!(line_for("v2.log_pii", 2), "log multilinea: {:?}", report.findings);
    assert!(
        line_for("v2.third_party_pii", 6),
        "HTTP multilinea: {:?}",
        report.findings
    );
    assert!(
        line_for("v2.export_pii", 13),
        "writerow multilinea: {:?}",
        report.findings
    );
    assert!(
        line_for("v2.log_pii", 19),
        "taint en asignacion multilinea: {:?}",
        report.findings
    );
}

#[test]
fn detecta_destructuring_y_claves_json_o_subindices() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "admin.js",
        "function adminProfile(req) {\n  const { email, phone: celular } = req.body;\n  console.log(\"perfil\", email, celular);\n  return res.json({ \"email\": req.user[\"email\"] });\n}\n",
    );
    write_file(
        &dir,
        "admin.py",
        "def admin_users(user):\n    return jsonify({\"email\": user[\"email\"]})\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.file == "admin.js" && finding.policy_id == "v2.log_pii" && finding.line == 3),
        "destructuring JS: {:?}",
        report.findings
    );
    let admin_js = report
        .findings
        .iter()
        .filter(|finding| finding.file == "admin.js" && finding.policy_id == "v2.admin_exposure")
        .count();
    assert!(admin_js >= 1, "clave JSON en admin.js: {:?}", report.findings);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.file == "admin.py" && finding.policy_id == "v2.admin_exposure" && finding.line == 2),
        "subindice y clave en admin.py: {:?}",
        report.findings
    );
}

#[test]
fn reduce_falsos_positivos_entre_scopes_y_mensajes_estaticos() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "scopes.py",
        "def first(user):\n    dato = user.email\n    return dato\n\ndef second():\n    logger.info(\"valor\", dato)\n    logger.info(\"token=valor-estatico\")\n    return redirect(\"/reset?token=constante\")\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    assert!(
        !report.findings.iter().any(|finding| finding.policy_id == "v2.log_pii"),
        "no debe heredar taint entre funciones ni mensajes estáticos: {:?}",
        report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.policy_id == "v2.reset_token"),
        "un token estático en un mensaje no es un token de reseteo expuesto: {:?}",
        report.findings
    );
}

#[test]
fn retention_sql_multilinea_y_coincidencia_por_identificador() {
    let dir = tempdir().expect("tempdir");
    write_file(
        &dir,
        "migrations/004.sql",
        "-- limpieza multilinea\nDELETE FROM\n  invoices\nWHERE created_at < NOW() - INTERVAL '30 days';\n",
    );
    write_file(
        &dir,
        "border.js",
        "function clean() {\n  border.delete();\n  reorder.delete();\n}\n",
    );
    let report = scan_repo(dir.path()).expect("scan");
    let billing: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.policy_id == "v2.billing_retention")
        .collect();
    assert_eq!(billing.len(), 1, "hallazgos: {:?}", report.findings);
    assert_eq!(billing[0].file, "migrations/004.sql");
    assert_eq!(billing[0].line, 2);
    assert!(
        !report
            .findings
            .iter()
            .any(|finding| finding.file == "border.js"),
        "border/reorder no son la tabla orders: {:?}",
        report.findings
    );
}

#[test]
fn detecta_php_logs_respuestas_admin_y_secreto() {
    let dir = tempdir().expect("tempdir");
    let demo_key = ["demo", "_php_key_", "2026_value"].concat();
    let php_source = format!(
        "<?php\nfunction profile($user) {{\n    error_log(\"contacto: \" . $user->email);\n    $api_key = \"{demo_key}\";\n    return response()->json([\"email\" => $user->email]);\n}}\nfunction admin_users($user) {{\n    return response()->json([\"email\" => $user->email]);\n}}\n"
    );
    write_file(&dir, "app.php", &php_source);
    let report = scan_repo(dir.path()).expect("scan");
    assert_eq!(report.files_scanned, 1);
    assert!(
        report.languages.iter().any(|language| language.language == "PHP"),
        "debe contar PHP: {:?}",
        report.languages
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.policy_id == "v2.log_pii" && finding.file == "app.php" && finding.line == 3),
        "log PHP: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.policy_id == "v2.api_key" && finding.file == "app.php" && finding.line == 4),
        "secreto PHP: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.policy_id == "v2.admin_exposure" && finding.file == "app.php" && finding.line == 8),
        "respuesta admin PHP: {:?}",
        report.findings
    );
    let serialized = serde_json::to_string(&report.findings).expect("serializar");
    assert!(!serialized.contains(&demo_key));
}

#[test]
fn info_del_pack_expone_controles_fuentes_y_politicas() {
    let info = pack_info().expect("pack info");
    assert_eq!(info.controls.len(), 13);
    assert_eq!(info.policies.len(), 10);
    assert_eq!(info.jurisdiction, "Chile");
    assert!(!info.enforcement_date.is_empty());
    assert!(!info.sanctions.gravisima.is_empty());

    let control = info
        .controls
        .iter()
        .find(|c| c.id == "CORE-CHECK-002")
        .expect("control 002");
    assert_eq!(control.mode, "automatic");
    assert!(!control.legal_sources.is_empty());
    assert!(control.legal_sources[0].url.as_deref().unwrap_or("").starts_with("http"));
    assert!(!control.mitigations.is_empty());

    let manual = info.controls.iter().find(|c| c.id == "CORE-CHECK-008").unwrap();
    assert_eq!(manual.mode, "documentary");
    let indicator = info.controls.iter().find(|c| c.id == "CORE-CHECK-005").unwrap();
    assert_eq!(indicator.mode, "indicator");
    let gap = info.controls.iter().find(|c| c.id == "CORE-CHECK-001").unwrap();
    assert_eq!(gap.mode, "no_detector");
    assert!(gap.gap_reason.is_some());

    // Controles con una politica automatica mapeada en el catalogo se presentan
    // como automaticos aunque su bloque `detection` del pack sea un indicador.
    for id in [
        "CORE-CHECK-002",
        "CORE-CHECK-003",
        "CORE-CHECK-006",
        "CORE-CHECK-010",
        "CORE-CHECK-013",
    ] {
        let control = info.controls.iter().find(|c| c.id == id).unwrap();
        assert_eq!(control.mode, "automatic", "control {id}");
    }
    let modes: Vec<&str> = info.controls.iter().map(|c| c.mode.as_str()).collect();
    assert_eq!(modes.iter().filter(|m| **m == "automatic").count(), 5);
    assert_eq!(modes.iter().filter(|m| **m == "indicator").count(), 4);
}
