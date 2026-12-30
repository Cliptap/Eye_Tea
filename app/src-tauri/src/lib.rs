mod pentest;
mod store;
mod xss;

use harness_core::contracts::ScanReport;
use harness_core::graph::{build_repo_graph, GraphFinding, RepoGraph};
use harness_core::info::{pack_info, PackInfo};
use harness_core::scanner::{scan_repo_with_progress, CANCELLED};
use harness_native::{
    append_module, browser, run_assessment, NativeAssessment, NativeModule, NativeOptions,
};
use pentest::PentestPack;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use store::{ControlItem, PentestState, ScanSummary, StoredScan};
use tauri::{Emitter, Manager};

const PENTEST_GENERAL_SCOPE: &str = "general";
const ADVISORIES_IMPORTED_FILE: &str = "advisories.imported.json";
const MAX_ADVISORY_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_EXPORT_BYTES: usize = 25 * 1024 * 1024;
const MAX_EXPORT_PATH_CHARS: usize = 4096;

fn validate_export_target(path: &str, contents: &str) -> Result<PathBuf, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("La ruta de destino está vacía.".to_string());
    }
    if trimmed.chars().count() > MAX_EXPORT_PATH_CHARS {
        return Err("La ruta de destino es demasiado larga.".to_string());
    }
    if trimmed.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return Err("La ruta de destino contiene caracteres no permitidos.".to_string());
    }
    if contents.len() > MAX_EXPORT_BYTES {
        return Err(format!(
            "El contenido a exportar supera el límite de {} MB.",
            MAX_EXPORT_BYTES / (1024 * 1024)
        ));
    }
    Ok(PathBuf::from(trimmed))
}

fn validate_open_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("URL de enlace inválida.".to_string());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("La URL de enlace contiene caracteres no permitidos.".to_string());
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| "URL de enlace inválida.".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("Solo se permiten enlaces http(s).".to_string());
    }
    if parsed.host_str().map(|host| host.is_empty()).unwrap_or(true) {
        return Err("La URL de enlace no tiene host.".to_string());
    }
    Ok(trimmed.to_string())
}

fn pentest_scope(repo: Option<String>) -> String {
    repo.map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| PENTEST_GENERAL_SCOPE.to_string())
}

struct ScanCancel(Arc<AtomicBool>);

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanRun {
    scan_id: i64,
    persisted: bool,
    warning: Option<String>,
    report: ScanReport,
}

fn open_db(app: &tauri::AppHandle) -> Result<rusqlite::Connection, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("No se pudo obtener el directorio de datos: {e}"))?;
    store::open_db_at(&dir)
}

fn clean_optional(value: Option<String>) -> Option<String> {
    value.and_then(|raw| {
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    })
}

#[tauri::command]
async fn run_scan(app: tauri::AppHandle, path: String) -> Result<ScanRun, String> {
    let cancel = app.state::<ScanCancel>().0.clone();
    cancel.store(false, Ordering::SeqCst);

    let progress_app = app.clone();
    let root = PathBuf::from(path);
    let scan_result = tauri::async_runtime::spawn_blocking(move || {
        let mut last_emit: Option<Instant> = None;
        scan_repo_with_progress(&root, |progress| {
            if cancel.load(Ordering::Relaxed) {
                return false;
            }
            let now = Instant::now();
            let should_emit = last_emit
                .map(|last| now.duration_since(last) >= Duration::from_millis(60))
                .unwrap_or(true);
            if should_emit {
                last_emit = Some(now);
                let _ = progress_app.emit("scan-progress", progress);
            }
            true
        })
    })
    .await
    .map_err(|error| format!("Falló la tarea de escaneo: {error}"))?;

    let report = match scan_result {
        Ok(report) => report,
        Err(error) if error == CANCELLED => return Err(CANCELLED.to_string()),
        Err(error) => return Err(error),
    };

    let (scan_id, persisted, warning) = match open_db(&app).and_then(|conn| store::save_scan(&conn, &report)) {
        Ok(id) => (id, true, None),
        Err(error) => (
            0,
            false,
            Some(format!(
                "El escaneo terminó, pero no se pudo guardar en el historial: {error}"
            )),
        ),
    };

    Ok(ScanRun {
        scan_id,
        persisted,
        warning,
        report,
    })
}

#[tauri::command]
fn cancel_scan(app: tauri::AppHandle) -> Result<(), String> {
    app.state::<ScanCancel>().0.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
fn get_pack_info() -> Result<PackInfo, String> {
    pack_info()
}

#[tauri::command]
fn list_controls(app: tauri::AppHandle, repo: String) -> Result<Vec<ControlItem>, String> {
    let info = pack_info()?;
    let conn = open_db(&app)?;
    let states = store::load_control_states(&conn, &repo)?;

    Ok(info
        .controls
        .into_iter()
        .map(|control| {
            let state = states.get(&control.id);
            ControlItem {
                status: state
                    .map(|item| item.status.clone())
                    .unwrap_or_else(|| "pending".to_string()),
                note: state.and_then(|item| item.note.clone()),
                evidence_path: state.and_then(|item| item.evidence_path.clone()),
                updated_at: state.map(|item| item.updated_at),
                info: control,
            }
        })
        .collect())
}

#[tauri::command]
fn save_control_status(
    app: tauri::AppHandle,
    repo: String,
    control: String,
    status: String,
    note: Option<String>,
    evidence: Option<String>,
) -> Result<i64, String> {
    if repo.trim().is_empty() {
        return Err("El repositorio no puede estar vacío.".to_string());
    }
    let info = pack_info()?;
    if !info.controls.iter().any(|item| item.id == control) {
        return Err(format!("Control desconocido: {control}"));
    }

    let conn = open_db(&app)?;
    let note = clean_optional(note);
    let evidence = clean_optional(evidence);
    store::save_control_state(
        &conn,
        &repo,
        &control,
        &status,
        note.as_deref(),
        evidence.as_deref(),
    )
}

#[tauri::command]
fn list_history(app: tauri::AppHandle, repo: Option<String>) -> Result<Vec<ScanSummary>, String> {
    let conn = open_db(&app)?;
    let repo = repo.and_then(|value| {
        let trimmed = value.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    });
    store::list_scans(&conn, repo.as_deref())
}

#[tauri::command]
fn get_scan(app: tauri::AppHandle, id: i64) -> Result<StoredScan, String> {
    let conn = open_db(&app)?;
    store::get_scan(&conn, id)?.ok_or_else(|| format!("No se encontró el escaneo #{id}."))
}

#[tauri::command]
fn delete_scan(app: tauri::AppHandle, id: i64) -> Result<bool, String> {
    let conn = open_db(&app)?;
    store::delete_scan(&conn, id)
}

#[tauri::command]
fn clear_history(app: tauri::AppHandle, repo: Option<String>) -> Result<usize, String> {
    let conn = open_db(&app)?;
    store::clear_scans(&conn, repo.as_deref())
}

#[tauri::command]
fn write_text_file(path: String, contents: String) -> Result<(), String> {
    let target = validate_export_target(&path, &contents)?;
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("No se pudo crear la carpeta de destino: {e}"))?;
        }
    }
    std::fs::write(&target, contents.as_bytes())
        .map_err(|e| format!("No se pudo escribir el archivo: {e}"))
}

#[tauri::command]
fn open_path(path: String) -> Result<(), String> {
    let target = PathBuf::from(&path);
    if !target.exists() {
        return Err(format!("La ruta ya no existe: {path}"));
    }
    spawn_target(&target, false)
}

#[tauri::command]
fn reveal_path(path: String) -> Result<(), String> {
    let target = PathBuf::from(&path);
    if !target.exists() {
        return Err(format!("La ruta ya no existe: {path}"));
    }
    let canonical = target.canonicalize().unwrap_or(target);
    spawn_target(&canonical, true)
}

#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    let trimmed = validate_open_url(&url)?;
    #[cfg(target_os = "windows")]
    {
        Command::new("explorer")
            .arg(&trimmed)
            .spawn()
            .map(|_| ())
            .map_err(|error| format!("No se pudo abrir el enlace: {error}"))
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(trimmed)
            .spawn()
            .map(|_| ())
            .map_err(|error| format!("No se pudo abrir el enlace: {error}"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Command::new("xdg-open")
            .arg(trimmed)
            .spawn()
            .map(|_| ())
            .map_err(|error| format!("No se pudo abrir el enlace: {error}"))
    }
}

fn spawn_target(target: &Path, reveal: bool) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        let mut command = Command::new("explorer");
        if reveal {
            let canonical = target
                .canonicalize()
                .unwrap_or_else(|_| target.to_path_buf());
            command.arg(format!("/select,{}", canonical.display()));
        } else {
            command.arg(target);
        }
        command
            .spawn()
            .map(|_| ())
            .map_err(|error| format!("No se pudo abrir el explorador: {error}"))
    }

    #[cfg(target_os = "macos")]
    {
        let mut command = Command::new("open");
        if reveal {
            command.arg("-R");
        }
        command.arg(target);
        command
            .spawn()
            .map(|_| ())
            .map_err(|error| format!("No se pudo abrir el archivo: {error}"))
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let target = if reveal {
            target.parent().unwrap_or(target)
        } else {
            target
        };
        Command::new("xdg-open")
            .arg(target)
            .spawn()
            .map(|_| ())
            .map_err(|error| format!("No se pudo abrir el archivo: {error}"))
    }
}

/// Ajusta la ventana inicial para que quepa en pantallas pequenas (por ejemplo
/// 1366x768) sin quedar detras de la barra de tareas.
fn fit_window_to_monitor(window: &tauri::WebviewWindow) {
    let Ok(Some(monitor)) = window.current_monitor() else {
        return;
    };
    let scale = monitor.scale_factor();
    if scale <= 0.0 {
        return;
    }
    let logical_width = monitor.size().width as f64 / scale;
    let logical_height = monitor.size().height as f64 / scale;
    if logical_height >= 900.0 && logical_width >= 1360.0 {
        return;
    }
    let width = (logical_width - 48.0).clamp(1024.0, 1320.0);
    let height = (logical_height - 92.0).clamp(620.0, 860.0);
    let _ = window.set_size(tauri::LogicalSize::new(width, height));
    let _ = window.center();
}

#[tauri::command]
async fn get_repo_graph(root: String, findings: Vec<GraphFinding>) -> Result<RepoGraph, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut graph = build_repo_graph(Path::new(&root))?;
        graph.annotate_findings(&findings);
        Ok(graph)
    })
    .await
    .map_err(|error| format!("Falló el análisis del grafo: {error}"))?
}

#[tauri::command]
fn get_pentest_pack() -> Result<PentestPack, String> {
    pentest::load_pack()
}

#[tauri::command]
async fn run_native_scan(
    app: tauri::AppHandle,
    target: Option<String>,
    repo: Option<String>,
    mut options: NativeOptions,
    authorized: bool,
) -> Result<NativeAssessment, String> {
    if let Ok(dir) = app.path().app_data_dir() {
        let imported = dir.join(ADVISORIES_IMPORTED_FILE);
        if imported.is_file() {
            options
                .advisory_import_paths
                .push(imported.to_string_lossy().to_string());
        }
    }
    let browser_enabled = options.browser;
    let browser_options = options.browser_options.clone().unwrap_or_default();
    let target_for_browser = target.clone();
    let options_for_store = store::sanitize_native_options(options.clone());
    let mut assessment = tauri::async_runtime::spawn_blocking(move || {
        harness_native::engine::reset_cancel();
        run_assessment(
            target.as_deref(),
            repo.as_deref(),
            &options,
            authorized,
        )
    })
    .await
    .map_err(|error| format!("Falló la ejecución del análisis nativo: {error}"))??;

    if browser_enabled {
        let app_for_browser = app.clone();
        let (module, findings, observations) = tauri::async_runtime::spawn_blocking(move || {
            xss::assess_browser(
                &app_for_browser,
                target_for_browser.as_deref(),
                &browser_options,
            )
        })
        .await
        .map_err(|error| format!("Falló la verificación en navegador: {error}"))?;
        assessment.duration_ms = assessment.duration_ms.saturating_add(module.duration_ms);
        append_module(&mut assessment, module, findings, observations);
    } else {
        append_module(
            &mut assessment,
            NativeModule {
                id: browser::MODULE_ID.to_string(),
                title: browser::MODULE_TITLE.to_string(),
                status: "skipped".to_string(),
                summary: "Módulo desactivado para este análisis.".to_string(),
                findings: 0,
                observations: 0,
                duration_ms: 0,
            },
            Vec::new(),
            Vec::new(),
        );
    }
    // Historial F8: guarda el assessment para diff/retest. Un fallo de
    // persistencia no invalida el resultado ya calculado.
    if let Ok(conn) = open_db(&app) {
        if let Err(error) = store::save_native_assessment(&conn, &assessment, &options_for_store) {
            eprintln!("No se pudo guardar el assessment nativo en el historial: {error}");
        }
    }
    Ok(assessment)
}

fn imported_advisories_path(app: &tauri::AppHandle) -> Result<PathBuf, String> {
    let dir = app
        .path()
        .app_data_dir()
        .map_err(|error| format!("No se pudo obtener el directorio de datos: {error}"))?;
    std::fs::create_dir_all(&dir)
        .map_err(|error| format!("No se pudo crear el directorio de datos: {error}"))?;
    Ok(dir.join(ADVISORIES_IMPORTED_FILE))
}

fn validate_and_store_advisories(
    app: &tauri::AppHandle,
    content: &str,
) -> Result<harness_native::sca::AdvisoryImportSummary, String> {
    let summary = harness_native::sca::parse_advisory_json(content, ADVISORIES_IMPORTED_FILE)?;
    let path = imported_advisories_path(app)?;
    std::fs::write(&path, content)
        .map_err(|error| format!("No se pudo guardar la base de avisos importada: {error}"))?;
    Ok(summary)
}

#[tauri::command]
fn get_advisories_status(
    app: tauri::AppHandle,
) -> Result<harness_native::sca::AdvisoryStatus, String> {
    let path = imported_advisories_path(&app)?;
    Ok(harness_native::sca::advisory_status(Some(&path)))
}

/// Importa manualmente una base de avisos JSON (esquema propio o formato OSV).
#[tauri::command]
fn import_advisories_file(
    app: tauri::AppHandle,
    path: String,
) -> Result<harness_native::sca::AdvisoryImportSummary, String> {
    let metadata = std::fs::metadata(&path)
        .map_err(|error| format!("No se pudo leer el archivo de avisos: {error}"))?;
    if !metadata.is_file() {
        return Err("La ruta seleccionada no es un archivo.".to_string());
    }
    if metadata.len() > MAX_ADVISORY_FILE_BYTES {
        return Err(format!(
            "El archivo de avisos supera el límite de {} MB.",
            MAX_ADVISORY_FILE_BYTES / (1024 * 1024)
        ));
    }
    let content = std::fs::read_to_string(&path)
        .map_err(|error| format!("No se pudo leer el archivo de avisos como UTF-8: {error}"))?;
    validate_and_store_advisories(&app, &content)
}

/// Descarga una base de avisos desde una URL HTTPS (o loopback) solo cuando
/// el usuario lo solicita explícitamente.
#[tauri::command]
async fn update_advisories_from_url(
    app: tauri::AppHandle,
    url: String,
) -> Result<harness_native::sca::AdvisoryImportSummary, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let content = harness_native::sca::fetch_advisories_text(&url)?;
        validate_and_store_advisories(&app, &content)
    })
    .await
    .map_err(|error| format!("Falló la actualización de avisos: {error}"))?
}

#[tauri::command]
fn clear_imported_advisories(app: tauri::AppHandle) -> Result<(), String> {
    let path = imported_advisories_path(&app)?;
    if path.is_file() {
        std::fs::remove_file(&path)
            .map_err(|error| format!("No se pudo eliminar la base de avisos importada: {error}"))?;
    }
    Ok(())
}

#[tauri::command]
fn cancel_native_scan() -> Result<(), String> {
    harness_native::engine::request_cancel();
    Ok(())
}

#[tauri::command]
fn list_native_assessments(
    app: tauri::AppHandle,
    repo: Option<String>,
) -> Result<Vec<store::NativeAssessmentSummary>, String> {
    let conn = open_db(&app)?;
    let repo = clean_optional(repo);
    store::list_native_assessments(&conn, repo.as_deref())
}

#[tauri::command]
fn get_native_assessment(
    app: tauri::AppHandle,
    id: i64,
) -> Result<store::StoredNativeAssessment, String> {
    let conn = open_db(&app)?;
    store::get_native_assessment(&conn, id)?
        .ok_or_else(|| format!("No se encontró el assessment nativo #{id}."))
}

#[tauri::command]
fn delete_native_assessment(app: tauri::AppHandle, id: i64) -> Result<bool, String> {
    let conn = open_db(&app)?;
    store::delete_native_assessment(&conn, id)
}

#[tauri::command]
fn clear_native_assessments(app: tauri::AppHandle, repo: Option<String>) -> Result<usize, String> {
    let conn = open_db(&app)?;
    let repo = clean_optional(repo);
    store::clear_native_assessments(&conn, repo.as_deref())
}

/// Lee un archivo de texto pequeño elegido por el usuario (p. ej. sesión JSON).
#[tauri::command]
fn read_text_file(path: String) -> Result<String, String> {
    let metadata = std::fs::metadata(&path)
        .map_err(|error| format!("No se pudo leer el archivo: {error}"))?;
    if !metadata.is_file() {
        return Err("La ruta seleccionada no es un archivo.".to_string());
    }
    if metadata.len() > 128 * 1024 {
        return Err("El archivo supera el límite de 128 KB para importar sesiones.".to_string());
    }
    std::fs::read_to_string(&path)
        .map_err(|error| format!("No se pudo leer el archivo como texto UTF-8: {error}"))
}

#[tauri::command]
fn get_pentest_states(
    app: tauri::AppHandle,
    repo: Option<String>,
) -> Result<Vec<PentestState>, String> {
    let conn = open_db(&app)?;
    store::load_pentest_states(&conn, &pentest_scope(repo))
}

#[tauri::command]
fn save_pentest_state(
    app: tauri::AppHandle,
    repo: Option<String>,
    item: String,
    status: String,
    note: Option<String>,
) -> Result<i64, String> {
    let pack = pentest::load_pack()?;
    let known = pack
        .phases
        .iter()
        .flat_map(|phase| phase.items.iter())
        .any(|entry| entry.id == item);
    if !known {
        return Err(format!("Ítem de checklist desconocido: {item}"));
    }
    let conn = open_db(&app)?;
    let note = clean_optional(note);
    store::save_pentest_state(
        &conn,
        &pentest_scope(repo),
        &item,
        &status,
        note.as_deref(),
    )
}

#[tauri::command]
fn list_hypotheses(
    app: tauri::AppHandle,
    repo: Option<String>,
) -> Result<Vec<store::HypothesisState>, String> {
    let conn = open_db(&app)?;
    store::load_hypotheses(&conn, &pentest_scope(repo))
}

#[tauri::command]
fn save_hypothesis_state(
    app: tauri::AppHandle,
    repo: Option<String>,
    key: String,
    status: String,
    note: Option<String>,
) -> Result<i64, String> {
    let conn = open_db(&app)?;
    let note = clean_optional(note);
    store::save_hypothesis_state(&conn, &pentest_scope(repo), &key, &status, note.as_deref())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(ScanCancel(Arc::new(AtomicBool::new(false))))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            if let Some(window) = app.get_webview_window("main") {
                fit_window_to_monitor(&window);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            run_scan,
            cancel_scan,
            get_pack_info,
            list_controls,
            save_control_status,
            list_history,
            get_scan,
            delete_scan,
            clear_history,
            write_text_file,
            open_path,
            reveal_path,
            open_url,
            get_repo_graph,
            get_pentest_pack,
            run_native_scan,
            cancel_native_scan,
            list_native_assessments,
            get_native_assessment,
            delete_native_assessment,
            clear_native_assessments,
            read_text_file,
            get_pentest_states,
            save_pentest_state,
            list_hypotheses,
            save_hypothesis_state,
            get_advisories_status,
            import_advisories_file,
            update_advisories_from_url,
            clear_imported_advisories
        ])
        .run(tauri::generate_context!())
        .expect("error al iniciar la aplicacion Tauri");
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn valida_exportacion_de_reportes_y_urls_externas() {
        assert!(validate_export_target("C:/reportes/out.json", "{}").is_ok());
        assert!(validate_export_target("   ", "{}").is_err());
        assert!(validate_export_target("C:/reportes/out\u{0000}.json", "{}").is_err());
        let large = "a".repeat(MAX_EXPORT_BYTES + 1);
        let error = validate_export_target("C:/reportes/out.json", &large).unwrap_err();
        assert!(error.contains("MB"), "{error}");
        let long_path = format!("C:/{}.json", "a".repeat(MAX_EXPORT_PATH_CHARS));
        assert!(validate_export_target(&long_path, "{}").is_err());

        assert_eq!(
            validate_open_url(" https://www.bcn.cl/leychile/navegar?idNorma=1209272 ").unwrap(),
            "https://www.bcn.cl/leychile/navegar?idNorma=1209272"
        );
        assert!(validate_open_url("http://127.0.0.1:8080/").is_ok());
        assert!(validate_open_url("file:///C:/Windows/System32/calc.exe").is_err());
        assert!(validate_open_url("javascript:alert(1)").is_err());
        assert!(validate_open_url("https://example.com/a b").is_err());
        assert!(validate_open_url("https://").is_err());
        assert!(validate_open_url("").is_err());
    }
}
