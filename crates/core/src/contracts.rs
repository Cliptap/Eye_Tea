use serde::{Deserialize, Serialize};

/// Severidad normativa. El orden importa: `Critical` es la mas alta y se usa
/// para normalizar la severidad de un hallazgo con la de su control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Severity::Critical => 5,
            Severity::High => 4,
            Severity::Medium => 3,
            Severity::Low => 2,
            Severity::Info => 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    ConfirmedViolation,
    PotentialRisk,
    NotApplicable,
    InsufficientEvidence,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::ConfirmedViolation => "confirmed_violation",
            Outcome::PotentialRisk => "potential_risk",
            Outcome::NotApplicable => "not_applicable",
            Outcome::InsufficientEvidence => "insufficient_evidence",
        }
    }
}

/// Linea de codigo que acompana a un hallazgo para dar contexto en la UI y en
/// los reportes exportados.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextLine {
    pub line: usize,
    pub text: String,
    pub focus: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub control_id: String,
    pub policy_id: String,
    pub severity: Severity,
    pub outcome: Outcome,
    pub file: String,
    pub line: usize,
    pub message: String,
    pub evidence: Option<String>,
    pub remediation: Option<String>,
    /// Lineas cercanas (antes y despues) a la linea del hallazgo.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<ContextLine>,
}

/// Senal de un indicador de codigo. No es una infraccion: es una pista que
/// requiere revision humana y que ayuda a priorizar el checklist.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signal {
    pub control_id: String,
    pub indicator: String,
    pub file: String,
    pub line: usize,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlSummary {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub findings: usize,
    /// `automatic`, `indicator`, `documentary`, `manual` o `no_detector`.
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub validation_mode: String,
    #[serde(default)]
    pub affected_files: usize,
    #[serde(default)]
    pub signals: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanguageCount {
    pub language: String,
    pub files: usize,
}

/// Progreso de un escaneo en curso. El callback devuelve `false` para cancelar.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgress {
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub findings: usize,
    pub current_file: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub root: String,
    pub pack_id: String,
    pub pack_version: String,
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
    pub controls: Vec<ControlSummary>,
    /// Marca de tiempo Unix (segundos) en que termino el escaneo.
    #[serde(default)]
    pub generated_at: i64,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub bytes_scanned: u64,
    #[serde(default)]
    pub files_skipped: usize,
    #[serde(default)]
    pub signals: Vec<Signal>,
    #[serde(default)]
    pub languages: Vec<LanguageCount>,
}
