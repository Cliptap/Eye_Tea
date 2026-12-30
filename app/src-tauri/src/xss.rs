//! Verificacion XSS en ventana WebView aislada (F5).
//!
//! La ventana usa un label propio fuera de la capacidad `main` (sin permisos
//! de la app), perfil WebView2 temporal e incognito, navegacion restringida al
//! origen autorizado, sin ventanas emergentes ni descargas. El contenido
//! remoto no puede invocar comandos Tauri (Tauri bloquea IPC desde origenes
//! remotos sin capability `remote`). El perfil se elimina al terminar.

use harness_native::browser::{self, BrowserXssOptions, BrowserXssOutcome, BrowserProbeObservation};
use harness_native::engine;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;
use tauri::webview::{Cookie, NewWindowResponse, PageLoadEvent, WebviewWindowBuilder};
use tauri::WebviewUrl;
use url::Url;

static XSS_RUNNING: AtomicBool = AtomicBool::new(false);

struct RunningGuard;

impl Drop for RunningGuard {
    fn drop(&mut self) {
        XSS_RUNNING.store(false, Ordering::SeqCst);
    }
}

fn same_origin(url: &Url, origin: &str) -> bool {
    url.origin().ascii_serialization() == origin
}

fn drain_load_events(receiver: &mpsc::Receiver<String>) {
    while receiver.try_recv().is_ok() {}
}

pub fn run_browser_xss(
    app: &tauri::AppHandle,
    target: &str,
    options: &BrowserXssOptions,
) -> Result<BrowserXssOutcome, String> {
    if XSS_RUNNING.swap(true, Ordering::SeqCst) {
        return Err("Ya hay una verificación en navegador en curso; espera a que termine.".to_string());
    }
    let _guard = RunningGuard;
    let plan = browser::prepare(target, options)?;
    let origin = plan.origin.clone();
    let label = format!("xss-probe-{}", plan.nonce);
    let data_dir = std::env::temp_dir().join(format!("harness-xss-{}-{}", std::process::id(), plan.nonce));
    let _ = fs::remove_dir_all(&data_dir);
    fs::create_dir_all(&data_dir)
        .map_err(|error| format!("No se pudo crear el perfil temporal del navegador: {error}"))?;

    let (load_tx, load_rx) = mpsc::channel::<String>();
    let load_tx = Arc::new(Mutex::new(load_tx));
    let load_sender = load_tx.clone();
    let nav_origin = origin.clone();
    let blank = Url::parse("about:blank").map_err(|error| format!("URL inicial inválida: {error}"))?;

    let window_result = WebviewWindowBuilder::new(app, &label, WebviewUrl::External(blank))
        .title("Compliance Harness · Verificación XSS aislada")
        .inner_size(960.0, 660.0)
        .center()
        .incognito(true)
        .data_directory(data_dir.clone())
        .initialization_script(browser::init_script())
        .on_navigation(move |url| url.as_str() == "about:blank" || same_origin(url, &nav_origin))
        .on_new_window(|_url, _features| NewWindowResponse::Deny)
        .on_download(|_webview, _event| false)
        .on_page_load(move |_window, payload| {
            if payload.event() == PageLoadEvent::Finished {
                if let Ok(sender) = load_sender.lock() {
                    let _ = sender.send(payload.url().to_string());
                }
            }
        })
        .build();

    let window = match window_result {
        Ok(window) => window,
        Err(error) => {
            let _ = fs::remove_dir_all(&data_dir);
            return Err(format!("No se pudo abrir la ventana aislada de verificación: {error}"));
        }
    };

    // Espera breve a que asiente la carga inicial about:blank y luego drena
    // cualquier evento para no confundirlo con la primera sonda.
    let _ = load_rx.recv_timeout(Duration::from_millis(1200));
    drain_load_events(&load_rx);

    if !plan.cookies.is_empty() {
        let target_url = Url::parse(&plan.target)
            .map_err(|error| format!("URL objetivo inválida para cookies: {error}"))?;
        let host = target_url.host_str().unwrap_or("").to_string();
        let secure = target_url.scheme() == "https";
        for (name, value) in &plan.cookies {
            let cookie = Cookie::build((name.as_str(), value.as_str()))
                .domain(host.clone())
                .path("/")
                .secure(secure)
                .same_site(tauri::webview::cookie::SameSite::Lax)
                .build();
            if let Err(error) = window.set_cookie(cookie) {
                let _ = window.close();
                let _ = fs::remove_dir_all(&data_dir);
                return Err(format!("No se pudo aplicar la cookie de sesión en la ventana aislada: {error}"));
            }
        }
        std::thread::sleep(Duration::from_millis(120));
        drain_load_events(&load_rx);
    }

    let mut results: Vec<BrowserProbeObservation> = Vec::with_capacity(plan.probes.len());
    let mut cancelled = false;
    for probe in &plan.probes {
        if engine::cancel_requested() {
            cancelled = true;
            break;
        }
        let mut observation = BrowserProbeObservation {
            id: probe.id.clone(),
            ..Default::default()
        };
        let parsed_url = match Url::parse(&probe.url) {
            Ok(url) => url,
            Err(error) => {
                observation.error = Some(format!("URL de sonda inválida: {error}"));
                results.push(observation);
                continue;
            }
        };
        if !same_origin(&parsed_url, &origin) {
            observation.error = Some("La sonda apunta fuera del origen autorizado.".to_string());
            results.push(observation);
            continue;
        }
        drain_load_events(&load_rx);
        if let Err(error) = window.navigate(parsed_url) {
            observation.error = Some(format!("No se pudo navegar a la sonda: {error}"));
            results.push(observation);
            continue;
        }
        let loaded = match load_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(_) => true,
            Err(_) => false,
        };
        if !loaded {
            observation.error = Some("tiempo de espera de carga (10 s)".to_string());
            results.push(observation);
            continue;
        }
        // Deja que se disparen onerror/onload y listeners de carga.
        std::thread::sleep(Duration::from_millis(220));
        let (eval_tx, eval_rx) = mpsc::channel::<String>();
        let script = browser::snapshot_script();
        if let Err(error) = window.eval_with_callback(script, move |value| {
            let _ = eval_tx.send(value);
        }) {
            observation.loaded = true;
            observation.error = Some(format!("No se pudo evaluar la sonda: {error}"));
            results.push(observation);
            continue;
        }
        let raw = eval_rx.recv_timeout(Duration::from_secs(5)).unwrap_or_default();
        results.push(browser::parse_browser_snapshot(&probe.id, true, &raw));
    }

    let cleanup = if cancelled {
        None
    } else {
        browser::cleanup_stored(&plan)
    };
    let mut outcome = browser::finalize(&plan, &results, cleanup.as_ref());
    if cancelled {
        outcome.observations.push(
            "Verificación en navegador detenida por cancelación del usuario; se conservaron los resultados parciales."
                .to_string(),
        );
        outcome.summary.push_str(" Detenida por cancelación.");
    }

    // Cierre de la ventana y eliminación del perfil temporal aislado.
    let _ = window.close();
    drop(window);
    let mut profile_removed = false;
    for _ in 0..15 {
        if fs::remove_dir_all(&data_dir).is_ok() || !data_dir.exists() {
            profile_removed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(180));
    }
    if profile_removed {
        outcome.observations.push(
            "Ventana aislada cerrada: perfil WebView2 temporal eliminado.".to_string(),
        );
    } else {
        outcome.observations.push(
            "La ventana aislada se cerró, pero el perfil temporal no se pudo eliminar por completo; revísalo en la carpeta temporal del sistema.".to_string(),
        );
    }
    Ok(outcome)
}

/// Construye el modulo `browser` para el reporte nativo a partir del resultado.
pub fn module_from_outcome(outcome: &BrowserXssOutcome, duration_ms: u64) -> harness_native::NativeModule {
    harness_native::NativeModule {
        id: "browser".to_string(),
        title: browser::MODULE_TITLE.to_string(),
        status: "ok".to_string(),
        summary: outcome.summary.clone(),
        findings: outcome.findings.len(),
        observations: outcome.observations.len(),
        duration_ms,
    }
}

/// Ejecuta la verificacion y devuelve (modulo, hallazgos, observaciones con
/// prefijo [browser]) o un modulo `error` si fallo la ventana/objetivo.
pub fn assess_browser(
    app: &tauri::AppHandle,
    target: Option<&str>,
    options: &BrowserXssOptions,
) -> (harness_native::NativeModule, Vec<harness_native::NativeFinding>, Vec<String>) {
    let Some(target) = target.map(str::trim).filter(|value| !value.is_empty()) else {
        return (
            harness_native::NativeModule {
                id: "browser".to_string(),
                title: browser::MODULE_TITLE.to_string(),
                status: "skipped".to_string(),
                summary: "Requiere una URL objetivo http(s).".to_string(),
                findings: 0,
                observations: 0,
                duration_ms: 0,
            },
            Vec::new(),
            Vec::new(),
        );
    };
    let started = std::time::Instant::now();
    match run_browser_xss(app, target, options) {
        Ok(outcome) => {
            let duration = started.elapsed().as_millis() as u64;
            let module = module_from_outcome(&outcome, duration);
            let observations = outcome
                .observations
                .iter()
                .map(|line| format!("[browser] {line}"))
                .collect();
            (module, outcome.findings, observations)
        }
        Err(error) => {
            let duration = started.elapsed().as_millis() as u64;
            let message = format!("No se pudo completar la verificación en navegador: {error}");
            (
                harness_native::NativeModule {
                    id: "browser".to_string(),
                    title: browser::MODULE_TITLE.to_string(),
                    status: "error".to_string(),
                    summary: message.clone(),
                    findings: 0,
                    observations: 1,
                    duration_ms: duration,
                },
                Vec::new(),
                vec![format!("[browser] {message}")],
            )
        }
    }
}


