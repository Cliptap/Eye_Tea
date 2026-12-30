//! Persistencia local en SQLite: historial de escaneos y checklist por control.

use harness_core::contracts::{ScanReport, Severity};
use harness_core::info::ControlInfo;
use harness_native::{NativeAssessment, NativeModule, NativeOptions};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS control_status (
  repo_path TEXT NOT NULL,
  control_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  note TEXT,
  evidence_path TEXT,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (repo_path, control_id)
);

CREATE TABLE IF NOT EXISTS scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  repo_path TEXT NOT NULL,
  scanned_at INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  files_scanned INTEGER NOT NULL DEFAULT 0,
  findings_count INTEGER NOT NULL DEFAULT 0,
  critical_count INTEGER NOT NULL DEFAULT 0,
  high_count INTEGER NOT NULL DEFAULT 0,
  medium_count INTEGER NOT NULL DEFAULT 0,
  low_count INTEGER NOT NULL DEFAULT 0,
  info_count INTEGER NOT NULL DEFAULT 0,
  controls_affected INTEGER NOT NULL DEFAULT 0,
  pack_id TEXT NOT NULL,
  pack_version TEXT NOT NULL,
  report_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scans_repo_scanned
  ON scans(repo_path, scanned_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_scans_scanned
  ON scans(scanned_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS pentest_checklist (
  repo_key TEXT NOT NULL,
  item_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  note TEXT,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (repo_key, item_id)
);

CREATE TABLE IF NOT EXISTS hypotheses (
  repo_key TEXT NOT NULL,
  hypothesis_key TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  note TEXT,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (repo_key, hypothesis_key)
);

CREATE TABLE IF NOT EXISTS native_assessments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at INTEGER NOT NULL,
  target TEXT,
  repo TEXT,
  duration_ms INTEGER NOT NULL DEFAULT 0,
  findings_count INTEGER NOT NULL DEFAULT 0,
  critical_count INTEGER NOT NULL DEFAULT 0,
  high_count INTEGER NOT NULL DEFAULT 0,
  medium_count INTEGER NOT NULL DEFAULT 0,
  low_count INTEGER NOT NULL DEFAULT 0,
  info_count INTEGER NOT NULL DEFAULT 0,
  modules_json TEXT NOT NULL,
  options_json TEXT NOT NULL,
  assessment_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_native_assessments_created
  ON native_assessments(created_at DESC, id DESC);
";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PentestState {
    pub item_id: String,
    pub status: String,
    pub note: Option<String>,
    pub updated_at: i64,
}

/// Estado del ledger de hipotesis ruta -> controlador -> sink (F2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HypothesisState {
    pub hypothesis_key: String,
    pub status: String,
    pub note: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlState {
    pub status: String,
    pub note: Option<String>,
    pub evidence_path: Option<String>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlItem {
    #[serde(flatten)]
    pub info: ControlInfo,
    pub status: String,
    pub note: Option<String>,
    pub evidence_path: Option<String>,
    pub updated_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    pub id: i64,
    pub repo_path: String,
    pub scanned_at: i64,
    pub duration_ms: u64,
    pub files_scanned: usize,
    pub findings_count: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
    pub controls_affected: usize,
    pub pack_id: String,
    pub pack_version: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredScan {
    pub summary: ScanSummary,
    pub report: ScanReport,
}

/// Resumen de un assessment nativo guardado en SQLite (F8).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeAssessmentSummary {
    pub id: i64,
    pub created_at: i64,
    pub target: Option<String>,
    pub repo: Option<String>,
    pub duration_ms: u64,
    pub findings_count: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
    pub modules: Vec<NativeModule>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredNativeAssessment {
    pub summary: NativeAssessmentSummary,
    /// Opciones saneadas para un retest dirigido (sin sesiones, tokens ni cuerpos).
    pub options: NativeOptions,
    pub assessment: NativeAssessment,
}

pub fn init_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(SCHEMA).map_err(db_err)
}

pub fn open_db_at(dir: &Path) -> Result<Connection, String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("No se pudo crear el directorio de datos: {e}"))?;
    let conn = Connection::open(dir.join("compliance-harness.db")).map_err(db_err)?;
    init_schema(&conn)?;
    Ok(conn)
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

pub fn save_scan(conn: &Connection, report: &ScanReport) -> Result<i64, String> {
    let mut critical = 0usize;
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;
    let mut info = 0usize;
    for finding in &report.findings {
        match finding.severity {
            Severity::Critical => critical += 1,
            Severity::High => high += 1,
            Severity::Medium => medium += 1,
            Severity::Low => low += 1,
            Severity::Info => info += 1,
        }
    }
    let controls_affected = report
        .controls
        .iter()
        .filter(|control| control.findings > 0)
        .count();
    let scanned_at = if report.generated_at > 0 {
        report.generated_at
    } else {
        now_unix()
    };
    let report_json = serde_json::to_string(report)
        .map_err(|e| format!("No se pudo serializar el reporte: {e}"))?;

    conn.execute(
        "INSERT INTO scans (
           repo_path, scanned_at, duration_ms, files_scanned, findings_count,
           critical_count, high_count, medium_count, low_count, info_count,
           controls_affected, pack_id, pack_version, report_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            report.root,
            scanned_at,
            report.duration_ms as i64,
            report.files_scanned as i64,
            report.findings.len() as i64,
            critical as i64,
            high as i64,
            medium as i64,
            low as i64,
            info as i64,
            controls_affected as i64,
            report.pack_id,
            report.pack_version,
            report_json
        ],
    )
    .map_err(db_err)?;

    Ok(conn.last_insert_rowid())
}

const SUMMARY_COLUMNS: &str = "id, repo_path, scanned_at, duration_ms, files_scanned, findings_count, critical_count, high_count, medium_count, low_count, info_count, controls_affected, pack_id, pack_version";

fn row_to_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScanSummary> {
    Ok(ScanSummary {
        id: row.get(0)?,
        repo_path: row.get(1)?,
        scanned_at: row.get(2)?,
        duration_ms: row.get::<_, i64>(3)?.max(0) as u64,
        files_scanned: row.get::<_, i64>(4)?.max(0) as usize,
        findings_count: row.get::<_, i64>(5)?.max(0) as usize,
        critical_count: row.get::<_, i64>(6)?.max(0) as usize,
        high_count: row.get::<_, i64>(7)?.max(0) as usize,
        medium_count: row.get::<_, i64>(8)?.max(0) as usize,
        low_count: row.get::<_, i64>(9)?.max(0) as usize,
        info_count: row.get::<_, i64>(10)?.max(0) as usize,
        controls_affected: row.get::<_, i64>(11)?.max(0) as usize,
        pack_id: row.get(12)?,
        pack_version: row.get(13)?,
    })
}

pub fn list_scans(conn: &Connection, repo: Option<&str>) -> Result<Vec<ScanSummary>, String> {
    let mut summaries = Vec::new();
    match repo {
        Some(repo) => {
            let sql = format!(
                "SELECT {SUMMARY_COLUMNS} FROM scans WHERE repo_path = ?1 ORDER BY scanned_at DESC, id DESC"
            );
            let mut stmt = conn.prepare(&sql).map_err(db_err)?;
            let rows = stmt
                .query_map([repo], row_to_summary)
                .map_err(db_err)?;
            for row in rows {
                summaries.push(row.map_err(db_err)?);
            }
        }
        None => {
            let sql = format!(
                "SELECT {SUMMARY_COLUMNS} FROM scans ORDER BY scanned_at DESC, id DESC"
            );
            let mut stmt = conn.prepare(&sql).map_err(db_err)?;
            let rows = stmt.query_map([], row_to_summary).map_err(db_err)?;
            for row in rows {
                summaries.push(row.map_err(db_err)?);
            }
        }
    }
    Ok(summaries)
}

pub fn get_scan(conn: &Connection, id: i64) -> Result<Option<StoredScan>, String> {
    let sql = format!("SELECT {SUMMARY_COLUMNS}, report_json FROM scans WHERE id = ?1");
    let mut stmt = conn.prepare(&sql).map_err(db_err)?;
    let found = stmt
        .query_row([id], |row| {
            let summary = row_to_summary(row)?;
            let report_json: String = row.get(14)?;
            Ok((summary, report_json))
        })
        .optional()
        .map_err(db_err)?;

    match found {
        Some((summary, report_json)) => {
            let report: ScanReport = serde_json::from_str(&report_json)
                .map_err(|e| format!("El reporte guardado está corrupto: {e}"))?;
            Ok(Some(StoredScan { summary, report }))
        }
        None => Ok(None),
    }
}

pub fn delete_scan(conn: &Connection, id: i64) -> Result<bool, String> {
    let changed = conn
        .execute("DELETE FROM scans WHERE id = ?1", [id])
        .map_err(db_err)?;
    Ok(changed > 0)
}

pub fn clear_scans(conn: &Connection, repo: Option<&str>) -> Result<usize, String> {
    let changed = match repo {
        Some(repo) => conn
            .execute("DELETE FROM scans WHERE repo_path = ?1", [repo])
            .map_err(db_err)?,
        None => conn
            .execute("DELETE FROM scans", [])
            .map_err(db_err)?,
    };
    Ok(changed)
}

pub fn load_control_states(
    conn: &Connection,
    repo: &str,
) -> Result<HashMap<String, ControlState>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT control_id, status, note, evidence_path, updated_at
             FROM control_status WHERE repo_path = ?1",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map([repo], |row| {
            Ok((
                row.get::<_, String>(0)?,
                ControlState {
                    status: row.get(1)?,
                    note: row.get(2)?,
                    evidence_path: row.get(3)?,
                    updated_at: row.get(4)?,
                },
            ))
        })
        .map_err(db_err)?;

    let mut states = HashMap::new();
    for row in rows {
        let (control_id, state) = row.map_err(db_err)?;
        states.insert(control_id, state);
    }
    Ok(states)
}

pub fn save_control_state(
    conn: &Connection,
    repo: &str,
    control: &str,
    status: &str,
    note: Option<&str>,
    evidence: Option<&str>,
) -> Result<i64, String> {
    if !matches!(status, "pending" | "ready" | "not_applicable") {
        return Err(format!("Estado inválido: {status}"));
    }
    let now = now_unix();
    conn.execute(
        "INSERT INTO control_status (repo_path, control_id, status, note, evidence_path, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(repo_path, control_id) DO UPDATE SET
           status = excluded.status,
           note = excluded.note,
           evidence_path = excluded.evidence_path,
           updated_at = excluded.updated_at",
        params![repo, control, status, note, evidence, now],
    )
    .map_err(db_err)?;
    Ok(now)
}

pub fn load_pentest_states(conn: &Connection, repo_key: &str) -> Result<Vec<PentestState>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT item_id, status, note, updated_at
             FROM pentest_checklist WHERE repo_key = ?1 ORDER BY item_id",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map([repo_key], |row| {
            Ok(PentestState {
                item_id: row.get(0)?,
                status: row.get(1)?,
                note: row.get(2)?,
                updated_at: row.get(3)?,
            })
        })
        .map_err(db_err)?;
    let mut states = Vec::new();
    for row in rows {
        states.push(row.map_err(db_err)?);
    }
    Ok(states)
}

pub fn save_pentest_state(
    conn: &Connection,
    repo_key: &str,
    item_id: &str,
    status: &str,
    note: Option<&str>,
) -> Result<i64, String> {
    if !matches!(status, "pending" | "done" | "na" | "issue") {
        return Err(format!("Estado de checklist inválido: {status}"));
    }
    let now = now_unix();
    conn.execute(
        "INSERT INTO pentest_checklist (repo_key, item_id, status, note, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(repo_key, item_id) DO UPDATE SET
           status = excluded.status,
           note = excluded.note,
           updated_at = excluded.updated_at",
        params![repo_key, item_id, status, note, now],
    )
    .map_err(db_err)?;
    Ok(now)
}

pub fn load_hypotheses(conn: &Connection, repo_key: &str) -> Result<Vec<HypothesisState>, String> {
    let mut stmt = conn
        .prepare(
            "SELECT hypothesis_key, status, note, updated_at
             FROM hypotheses WHERE repo_key = ?1 ORDER BY hypothesis_key",
        )
        .map_err(db_err)?;
    let rows = stmt
        .query_map([repo_key], |row| {
            Ok(HypothesisState {
                hypothesis_key: row.get(0)?,
                status: row.get(1)?,
                note: row.get(2)?,
                updated_at: row.get(3)?,
            })
        })
        .map_err(db_err)?;
    let mut states = Vec::new();
    for row in rows {
        states.push(row.map_err(db_err)?);
    }
    Ok(states)
}

pub fn save_hypothesis_state(
    conn: &Connection,
    repo_key: &str,
    hypothesis_key: &str,
    status: &str,
    note: Option<&str>,
) -> Result<i64, String> {
    if !matches!(status, "open" | "confirmed" | "dismissed" | "fixed") {
        return Err(format!("Estado de hipótesis inválido: {status}"));
    }
    let now = now_unix();
    conn.execute(
        "INSERT INTO hypotheses (repo_key, hypothesis_key, status, note, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(repo_key, hypothesis_key) DO UPDATE SET
           status = excluded.status,
           note = excluded.note,
           updated_at = excluded.updated_at",
        params![repo_key, hypothesis_key, status, note, now],
    )
    .map_err(db_err)?;
    Ok(now)
}

/// Elimina de las opciones cualquier material sensible antes de persistirlas:
/// sesiones/cookies, cabeceras y cuerpos de flujos, carreras y mass assignment;
/// sesion del navegador y campos del XSS almacenado; rutas locales de avisos.
pub fn sanitize_native_options(mut options: NativeOptions) -> NativeOptions {
    if let Some(advanced) = options.advanced.as_mut() {
        advanced.session_a = None;
        advanced.session_b = None;
        advanced.mass_assignment = None;
        advanced.races.clear();
        advanced.flows.clear();
    }
    if let Some(browser) = options.browser_options.as_mut() {
        browser.session_text.clear();
        if let Some(stored) = browser.stored.as_mut() {
            stored.fields.clear();
            stored.cleanup_url = None;
        }
    }
    options.advisory_import_paths.clear();
    options
}

const NATIVE_SUMMARY_COLUMNS: &str = "id, created_at, target, repo, duration_ms, findings_count, critical_count, high_count, medium_count, low_count, info_count, modules_json";

fn row_to_native_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<NativeAssessmentSummary> {
    let modules_json: String = row.get(11)?;
    let modules: Vec<NativeModule> = serde_json::from_str(&modules_json).unwrap_or_default();
    Ok(NativeAssessmentSummary {
        id: row.get(0)?,
        created_at: row.get(1)?,
        target: row.get(2)?,
        repo: row.get(3)?,
        duration_ms: row.get::<_, i64>(4)?.max(0) as u64,
        findings_count: row.get::<_, i64>(5)?.max(0) as usize,
        critical_count: row.get::<_, i64>(6)?.max(0) as usize,
        high_count: row.get::<_, i64>(7)?.max(0) as usize,
        medium_count: row.get::<_, i64>(8)?.max(0) as usize,
        low_count: row.get::<_, i64>(9)?.max(0) as usize,
        info_count: row.get::<_, i64>(10)?.max(0) as usize,
        modules,
    })
}

pub fn save_native_assessment(
    conn: &Connection,
    assessment: &NativeAssessment,
    options: &NativeOptions,
) -> Result<i64, String> {
    let mut critical = 0usize;
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;
    let mut info = 0usize;
    for finding in &assessment.findings {
        match finding.severity.to_ascii_uppercase().as_str() {
            "CRITICAL" => critical += 1,
            "HIGH" => high += 1,
            "MEDIUM" => medium += 1,
            "LOW" => low += 1,
            _ => info += 1,
        }
    }
    let created_at = if assessment.generated_at > 0 {
        assessment.generated_at
    } else {
        now_unix()
    };
    let modules_json = serde_json::to_string(&assessment.modules)
        .map_err(|error| format!("No se pudieron serializar los módulos: {error}"))?;
    let sanitized = sanitize_native_options(options.clone());
    let options_json = serde_json::to_string(&sanitized)
        .map_err(|error| format!("No se pudieron serializar las opciones: {error}"))?;
    let assessment_json = serde_json::to_string(assessment)
        .map_err(|error| format!("No se pudo serializar el assessment: {error}"))?;
    conn.execute(
        "INSERT INTO native_assessments (
           created_at, target, repo, duration_ms, findings_count, critical_count,
           high_count, medium_count, low_count, info_count, modules_json,
           options_json, assessment_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            created_at,
            assessment.target,
            assessment.repo,
            assessment.duration_ms as i64,
            assessment.findings.len() as i64,
            critical as i64,
            high as i64,
            medium as i64,
            low as i64,
            info as i64,
            modules_json,
            options_json,
            assessment_json
        ],
    )
    .map_err(db_err)?;
    Ok(conn.last_insert_rowid())
}

pub fn list_native_assessments(
    conn: &Connection,
    repo: Option<&str>,
) -> Result<Vec<NativeAssessmentSummary>, String> {
    let mut summaries = Vec::new();
    match repo {
        Some(repo) => {
            let sql = format!(
                "SELECT {NATIVE_SUMMARY_COLUMNS} FROM native_assessments WHERE repo = ?1 ORDER BY created_at DESC, id DESC"
            );
            let mut stmt = conn.prepare(&sql).map_err(db_err)?;
            let rows = stmt
                .query_map([repo], row_to_native_summary)
                .map_err(db_err)?;
            for row in rows {
                summaries.push(row.map_err(db_err)?);
            }
        }
        None => {
            let sql = format!(
                "SELECT {NATIVE_SUMMARY_COLUMNS} FROM native_assessments ORDER BY created_at DESC, id DESC"
            );
            let mut stmt = conn.prepare(&sql).map_err(db_err)?;
            let rows = stmt.query_map([], row_to_native_summary).map_err(db_err)?;
            for row in rows {
                summaries.push(row.map_err(db_err)?);
            }
        }
    }
    Ok(summaries)
}

pub fn get_native_assessment(
    conn: &Connection,
    id: i64,
) -> Result<Option<StoredNativeAssessment>, String> {
    let sql = format!(
        "SELECT {NATIVE_SUMMARY_COLUMNS}, options_json, assessment_json FROM native_assessments WHERE id = ?1"
    );
    let mut stmt = conn.prepare(&sql).map_err(db_err)?;
    let found = stmt
        .query_row([id], |row| {
            let summary = row_to_native_summary(row)?;
            let options_json: String = row.get(12)?;
            let assessment_json: String = row.get(13)?;
            Ok((summary, options_json, assessment_json))
        })
        .optional()
        .map_err(db_err)?;
    match found {
        Some((summary, options_json, assessment_json)) => {
            let options: NativeOptions = serde_json::from_str(&options_json).unwrap_or_default();
            let assessment: NativeAssessment = serde_json::from_str(&assessment_json)
                .map_err(|error| format!("El assessment guardado está corrupto: {error}"))?;
            Ok(Some(StoredNativeAssessment {
                summary,
                options,
                assessment,
            }))
        }
        None => Ok(None),
    }
}

pub fn delete_native_assessment(conn: &Connection, id: i64) -> Result<bool, String> {
    let changed = conn
        .execute("DELETE FROM native_assessments WHERE id = ?1", [id])
        .map_err(db_err)?;
    Ok(changed > 0)
}

pub fn clear_native_assessments(conn: &Connection, repo: Option<&str>) -> Result<usize, String> {
    let changed = match repo {
        Some(repo) => conn
            .execute("DELETE FROM native_assessments WHERE repo = ?1", [repo])
            .map_err(db_err)?,
        None => conn
            .execute("DELETE FROM native_assessments", [])
            .map_err(db_err)?,
    };
    Ok(changed)
}

fn db_err(error: rusqlite::Error) -> String {
    format!("Error en la base local: {error}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_core::contracts::{
        ContextLine, ControlSummary, Finding, LanguageCount, Outcome, ScanReport,
    };
    use harness_native::advanced::{AdvancedConfig, FlowConfig, FlowStepConfig};
    use harness_native::browser::BrowserXssOptions;
    use harness_native::{NativeAssessment, NativeFinding, NativeModule, NativeOptions};

    fn memory_db() -> Connection {
        let conn = Connection::open_in_memory().expect("in memory");
        init_schema(&conn).expect("schema");
        conn
    }

    fn sample_report() -> ScanReport {
        ScanReport {
            root: "C:/repo/demo".to_string(),
            pack_id: "cl-ley-21719".to_string(),
            pack_version: "2.0.0".to_string(),
            files_scanned: 2,
            findings: vec![
                Finding {
                    id: "FND-0001".to_string(),
                    control_id: "CORE-CHECK-002".to_string(),
                    policy_id: "v2.log_pii".to_string(),
                    severity: Severity::Critical,
                    outcome: Outcome::ConfirmedViolation,
                    file: "app.py".to_string(),
                    line: 3,
                    message: "PII en log".to_string(),
                    evidence: Some("logger.info(email)".to_string()),
                    remediation: Some("Enmascarar".to_string()),
                    context: vec![ContextLine {
                        line: 3,
                        text: "logger.info(email)".to_string(),
                        focus: true,
                    }],
                },
                Finding {
                    id: "FND-0002".to_string(),
                    control_id: "CORE-CHECK-003".to_string(),
                    policy_id: "v2.admin_exposure".to_string(),
                    severity: Severity::High,
                    outcome: Outcome::ConfirmedViolation,
                    file: "views.py".to_string(),
                    line: 10,
                    message: "Respuesta admin".to_string(),
                    evidence: Some("return jsonify(email)".to_string()),
                    remediation: None,
                    context: vec![],
                },
            ],
            controls: vec![
                ControlSummary {
                    id: "CORE-CHECK-002".to_string(),
                    title: "Logs".to_string(),
                    severity: Severity::Critical,
                    findings: 1,
                    mode: "automatic".to_string(),
                    validation_mode: "static_analysis".to_string(),
                    affected_files: 1,
                    signals: 0,
                },
                ControlSummary {
                    id: "CORE-CHECK-003".to_string(),
                    title: "Derechos".to_string(),
                    severity: Severity::High,
                    findings: 1,
                    mode: "no_detector".to_string(),
                    validation_mode: "integration_test".to_string(),
                    affected_files: 1,
                    signals: 0,
                },
            ],
            generated_at: 1_700_000_000,
            duration_ms: 12,
            bytes_scanned: 1234,
            files_skipped: 0,
            signals: vec![],
            languages: vec![LanguageCount {
                language: "Python".to_string(),
                files: 2,
            }],
        }
    }

    #[test]
    fn guarda_lista_obtiene_y_borra_escaneos() {
        let conn = memory_db();
        let report = sample_report();
        let first = save_scan(&conn, &report).expect("guardar");
        let mut second_report = report.clone();
        second_report.generated_at = 1_700_000_100;
        second_report.findings.truncate(1);
        second_report.controls[1].findings = 0;
        let second = save_scan(&conn, &second_report).expect("guardar 2");

        let all = list_scans(&conn, None).expect("listar");
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, second);
        assert_eq!(all[0].findings_count, 1);
        assert_eq!(all[0].critical_count, 1);
        assert_eq!(all[0].high_count, 0);
        assert_eq!(all[0].controls_affected, 1);
        assert_eq!(all[1].id, first);
        assert_eq!(all[1].findings_count, 2);
        assert_eq!(all[1].high_count, 1);

        let by_repo = list_scans(&conn, Some("C:/repo/demo")).expect("listar repo");
        assert_eq!(by_repo.len(), 2);
        let empty = list_scans(&conn, Some("C:/otro")).expect("listar otro");
        assert!(empty.is_empty());

        let stored = get_scan(&conn, first).expect("obtener").expect("existe");
        assert_eq!(stored.report.findings.len(), 2);
        assert_eq!(stored.report.findings[0].context[0].text, "logger.info(email)");
        assert_eq!(stored.report.signals.len(), 0);
        assert!(get_scan(&conn, 999).expect("obtener").is_none());

        assert!(delete_scan(&conn, first).expect("borrar"));
        assert!(!delete_scan(&conn, first).expect("borrar de nuevo"));
        assert_eq!(list_scans(&conn, None).expect("listar").len(), 1);

        assert_eq!(clear_scans(&conn, None).expect("limpiar"), 1);
        assert!(list_scans(&conn, None).expect("listar").is_empty());
    }

    #[test]
    fn guarda_y_actualiza_estado_de_controles_por_repositorio() {
        let conn = memory_db();
        let updated = save_control_state(
            &conn,
            "C:/repo/demo",
            "CORE-CHECK-008",
            "ready",
            Some("Procedimiento publicado"),
            None,
        )
        .expect("guardar estado");
        assert!(updated > 0);

        let states = load_control_states(&conn, "C:/repo/demo").expect("cargar");
        let state = states.get("CORE-CHECK-008").expect("existe");
        assert_eq!(state.status, "ready");
        assert_eq!(state.note.as_deref(), Some("Procedimiento publicado"));
        assert!(state.evidence_path.is_none());

        save_control_state(
            &conn,
            "C:/repo/demo",
            "CORE-CHECK-008",
            "not_applicable",
            None,
            Some("C:/evidencia/dpa.pdf"),
        )
        .expect("actualizar");
        let states = load_control_states(&conn, "C:/repo/demo").expect("cargar");
        let state = states.get("CORE-CHECK-008").expect("existe");
        assert_eq!(state.status, "not_applicable");
        assert!(state.note.is_none());
        assert_eq!(state.evidence_path.as_deref(), Some("C:/evidencia/dpa.pdf"));

        // Otro repositorio no ve los estados del primero.
        assert!(load_control_states(&conn, "C:/repo/otro")
            .expect("cargar")
            .is_empty());

        assert!(save_control_state(
            &conn,
            "C:/repo/demo",
            "CORE-CHECK-008",
            "inventado",
            None,
            None
        )
        .is_err());
    }

    #[test]
    fn guarda_y_actualiza_checklist_de_pentesting_por_repositorio() {
        let conn = memory_db();
        save_pentest_state(&conn, "C:/repo/demo", "PT-01", "done", Some("Autorización firmada")).expect("guardar");
        save_pentest_state(&conn, "C:/repo/demo", "PT-22", "issue", Some("SQLi en /login")).expect("guardar 2");
        let states = load_pentest_states(&conn, "C:/repo/demo").expect("cargar");
        assert_eq!(states.len(), 2);
        assert_eq!(states[0].item_id, "PT-01");
        assert_eq!(states[0].status, "done");
        assert_eq!(states[0].note.as_deref(), Some("Autorización firmada"));
        assert_eq!(states[1].status, "issue");

        save_pentest_state(&conn, "C:/repo/demo", "PT-01", "na", None).expect("actualizar");
        let states = load_pentest_states(&conn, "C:/repo/demo").expect("cargar");
        assert_eq!(states[0].status, "na");
        assert!(states[0].note.is_none());
        assert!(load_pentest_states(&conn, "C:/otro").expect("cargar").is_empty());
        assert!(save_pentest_state(&conn, "C:/repo/demo", "PT-01", "invalido", None).is_err());
    }

    #[test]
    fn guarda_y_actualiza_ledger_de_hipotesis_por_repositorio() {
        let conn = memory_db();
        save_hypothesis_state(&conn, "C:/repo/demo", "h-aaa", "confirmed", Some("SQLi reproducible en /search"))
            .expect("guardar");
        save_hypothesis_state(&conn, "C:/repo/demo", "h-bbb", "dismissed", None).expect("guardar 2");
        let states = load_hypotheses(&conn, "C:/repo/demo").expect("cargar");
        assert_eq!(states.len(), 2);
        assert_eq!(states[0].hypothesis_key, "h-aaa");
        assert_eq!(states[0].status, "confirmed");
        assert_eq!(states[0].note.as_deref(), Some("SQLi reproducible en /search"));
        assert_eq!(states[1].status, "dismissed");

        save_hypothesis_state(&conn, "C:/repo/demo", "h-aaa", "fixed", Some("Corregido en commit 1a2b3c")).expect("actualizar");
        let states = load_hypotheses(&conn, "C:/repo/demo").expect("cargar");
        assert_eq!(states[0].status, "fixed");
        assert_eq!(states[0].note.as_deref(), Some("Corregido en commit 1a2b3c"));
        assert!(load_hypotheses(&conn, "C:/otro").expect("cargar").is_empty());
        assert!(save_hypothesis_state(&conn, "C:/repo/demo", "h-aaa", "invalido", None).is_err());
        assert!(save_hypothesis_state(&conn, "C:/otro", "h-ccc", "open", None).is_ok());
        assert_eq!(load_hypotheses(&conn, "C:/repo/demo").expect("cargar").len(), 2);
    }

    fn sample_native_assessment() -> NativeAssessment {
        let mut finding = NativeFinding::new(
            "network",
            "container",
            "Imagen EOL",
            "MEDIUM",
            "confirmed",
            "detalle",
            "remedio",
        );
        finding.id = "NAT-0001".to_string();
        finding.file = Some("Dockerfile".to_string());
        finding.line = Some(1);
        NativeAssessment {
            generated_at: 1_700_000_500,
            duration_ms: 120,
            target: Some("https://demo.example.com".to_string()),
            repo: Some("C:/repo/demo".to_string()),
            stacks: vec![],
            modules: vec![NativeModule {
                id: "network".to_string(),
                title: "Red, TLS y contenedores".to_string(),
                status: "ok".to_string(),
                summary: "resumen".to_string(),
                findings: 1,
                observations: 1,
                duration_ms: 120,
            }],
            findings: vec![finding],
            observations: vec!["[network] observación".to_string()],
            routes: vec![],
            dependencies: vec![],
            matrix: vec![],
            request_log: vec![],
            hypotheses: vec![],
            git_diff: None,
        }
    }

    #[test]
    fn guarda_historial_de_assessments_nativos_y_sanea_opciones() {
        let conn = memory_db();
        let mut options = NativeOptions::default();
        options.network = true;
        options.authz = true;
        let mut advanced = AdvancedConfig::default();
        advanced.endpoints = vec!["GET /api/items/1".to_string()];
        advanced.session_a = Some(harness_native::engine::SessionInput {
            label: "A".to_string(),
            role: "viewer".to_string(),
            raw: "Cookie: sessionid=SecretoNoPersistir".to_string(),
        });
        advanced.flows = vec![FlowConfig {
            name: "reset".to_string(),
            steps: vec![FlowStepConfig {
                method: "POST".to_string(),
                path: "/reset".to_string(),
                body: serde_json::json!({"password": "ClaveNoPersistir"}),
                headers: std::collections::BTreeMap::from([(
                    "Authorization".to_string(),
                    "Bearer token-no-persistir".to_string(),
                )]),
                ..Default::default()
            }],
            replay_last: true,
        }];
        options.advanced = Some(advanced);
        options.browser = true;
        options.browser_options = Some(BrowserXssOptions {
            session_text: "Cookie: sessionid=BrowserSecreto".to_string(),
            ..Default::default()
        });

        let assessment = sample_native_assessment();
        let first = save_native_assessment(&conn, &assessment, &options).expect("guardar");
        let mut second_assessment = assessment.clone();
        second_assessment.generated_at += 60;
        second_assessment.findings.clear();
        second_assessment.modules[0].findings = 0;
        let second = save_native_assessment(&conn, &second_assessment, &options).expect("guardar 2");

        let all = list_native_assessments(&conn, None).expect("listar");
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, second);
        assert_eq!(all[0].findings_count, 0);
        assert_eq!(all[0].modules[0].id, "network");
        assert_eq!(all[1].id, first);
        assert_eq!(all[1].findings_count, 1);
        assert_eq!(all[1].medium_count, 1);
        assert_eq!(all[1].critical_count, 0);
        assert_eq!(all[1].target.as_deref(), Some("https://demo.example.com"));
        assert_eq!(list_native_assessments(&conn, Some("C:/repo/demo")).expect("repo").len(), 2);
        assert!(list_native_assessments(&conn, Some("C:/otro")).expect("otro").is_empty());

        let stored = get_native_assessment(&conn, first).expect("obtener").expect("existe");
        assert_eq!(stored.summary.id, first);
        assert_eq!(stored.assessment.findings.len(), 1);
        assert_eq!(stored.assessment.findings[0].stack, None);
        assert!(stored.options.network);
        assert!(stored.options.authz);
        assert_eq!(
            stored.options.advanced.as_ref().unwrap().endpoints,
            vec!["GET /api/items/1".to_string()]
        );
        // Nada sensible debe quedar persistido en las opciones guardadas.
        let serialized = serde_json::to_string(&stored.options).unwrap();
        for secret in [
            "SecretoNoPersistir",
            "ClaveNoPersistir",
            "token-no-persistir",
            "BrowserSecreto",
            "password",
        ] {
            assert!(!serialized.contains(secret), "se persistió {secret}: {serialized}");
        }
        assert!(stored.options.advanced.as_ref().unwrap().session_a.is_none());
        assert!(stored.options.advanced.as_ref().unwrap().flows.is_empty());
        assert!(stored
            .options
            .browser_options
            .as_ref()
            .unwrap()
            .session_text
            .is_empty());
        assert!(get_native_assessment(&conn, 999).expect("obtener").is_none());

        assert!(delete_native_assessment(&conn, first).expect("borrar"));
        assert!(!delete_native_assessment(&conn, first).expect("borrar de nuevo"));
        assert_eq!(list_native_assessments(&conn, None).expect("listar").len(), 1);
        assert_eq!(clear_native_assessments(&conn, None).expect("limpiar"), 1);
        assert!(list_native_assessments(&conn, None).expect("listar").is_empty());
    }

    #[test]
    fn persiste_y_recupera_en_archivo_temporal() {
        let dir = std::env::temp_dir().join(format!(
            "compliance-harness-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let conn = open_db_at(&dir).expect("abrir db");
            save_scan(&conn, &sample_report()).expect("guardar");
        }
        {
            let conn = open_db_at(&dir).expect("reabrir db");
            let scans = list_scans(&conn, None).expect("listar");
            assert_eq!(scans.len(), 1);
            assert_eq!(scans[0].repo_path, "C:/repo/demo");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
