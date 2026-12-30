//! DTOs de informacion normativa que consume la UI (y el modo demo).
//!
//! Todo sale de los packs embebidos: la app no necesita leer archivos de disco
//! para mostrar el catalogo de controles, fuentes legales o politicas.

use crate::pack::{self, Catalog, Pack, PackControl};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackInfo {
    pub pack_id: String,
    pub version: String,
    pub jurisdiction: String,
    pub enforcement_date: String,
    pub sanctions: SanctionsInfo,
    pub validation_method: String,
    pub legal_review: String,
    pub classification_note: String,
    pub laws: Vec<LawInfo>,
    pub controls: Vec<ControlInfo>,
    pub policies: Vec<PolicyInfo>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SanctionsInfo {
    pub terminology: String,
    pub leve: String,
    pub grave: String,
    pub gravisima: String,
    pub note: String,
    pub legal_review: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LawInfo {
    pub id: String,
    pub name: String,
    pub short: String,
    pub url: String,
    pub source_type: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LegalSourceInfo {
    pub law: String,
    pub law_name: String,
    pub article: String,
    pub citation: String,
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ControlInfo {
    pub id: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub requirement_type: String,
    pub validation_mode: String,
    pub mode: String,
    pub detection_type: String,
    pub implemented: bool,
    pub indicators: Vec<String>,
    pub gap_reason: Option<String>,
    pub legal_sources: Vec<LegalSourceInfo>,
    pub mitigations: Vec<String>,
    pub evidence_kind: String,
    pub evidence_note: String,
    pub applicability_when: String,
    pub validation_note: String,
    pub legal_review: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FrameworkInfo {
    pub framework: String,
    pub reference: String,
    pub title: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyInfo {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub pack_control: Option<String>,
    pub policy: String,
    pub sinks: Vec<String>,
    pub remediation: Option<String>,
    pub implemented: bool,
    pub data_categories: Vec<String>,
    pub frameworks: Vec<FrameworkInfo>,
}

pub fn pack_info() -> Result<PackInfo, String> {
    let pack = pack::load_pack().map_err(|e| format!("Pack embebido invalido: {e}"))?;
    let catalog = pack::load_catalog().map_err(|e| format!("Catalogo embebido invalido: {e}"))?;
    Ok(build_pack_info(&pack, &catalog))
}

pub fn build_pack_info(pack: &Pack, catalog: &Catalog) -> PackInfo {
    let laws: Vec<LawInfo> = pack
        .laws
        .iter()
        .map(|(id, law)| LawInfo {
            id: id.clone(),
            name: law.name.clone(),
            short: law.short.clone(),
            url: law.url.clone(),
            source_type: law.source_type.clone(),
        })
        .collect();

    let controls = pack
        .controls
        .iter()
        .map(|control| build_control(control, pack, catalog))
        .collect();

    let policies = catalog
        .controls
        .iter()
        .map(|policy| PolicyInfo {
            id: policy.id.clone(),
            title: policy.title.clone(),
            severity: policy.severity.as_str().to_string(),
            pack_control: policy.pack_control.clone(),
            policy: policy.detection.policy.clone(),
            sinks: policy.detection.sinks.clone(),
            remediation: policy.remediation.clone(),
            implemented: policy.implemented,
            data_categories: policy.data_categories.clone(),
            frameworks: policy
                .frameworks
                .iter()
                .map(|item| FrameworkInfo {
                    framework: item.framework.clone(),
                    reference: item.reference.clone(),
                    title: item.title.clone(),
                })
                .collect(),
        })
        .collect();

    PackInfo {
        pack_id: pack.pack_id.clone(),
        version: pack.version.clone(),
        jurisdiction: pack.jurisdiction.clone(),
        enforcement_date: pack.enforcement_date.clone(),
        sanctions: SanctionsInfo {
            terminology: value_str(&pack.sanctions, "terminology"),
            leve: value_str(&pack.sanctions, "leve"),
            grave: value_str(&pack.sanctions, "grave"),
            gravisima: value_str(&pack.sanctions, "gravisima"),
            note: value_str(&pack.sanctions, "note"),
            legal_review: value_str(&pack.sanctions, "legal_review"),
        },
        validation_method: pack.validation_method.clone(),
        legal_review: pack.legal_review.clone(),
        classification_note: pack.classification_note.clone(),
        laws,
        controls,
        policies,
    }
}

fn build_control(control: &PackControl, pack: &Pack, catalog: &Catalog) -> ControlInfo {
    let legal_sources = control
        .sources
        .iter()
        .map(|source| LegalSourceInfo {
            law: source.law.clone(),
            law_name: pack
                .laws
                .get(&source.law)
                .map(|law| law.short.clone())
                .unwrap_or_else(|| source.law.clone()),
            article: source.article.clone(),
            citation: source.citation.clone(),
            url: control.source_url(source, &pack.laws),
        })
        .collect();

    ControlInfo {
        id: control.id.clone(),
        title: control.title.clone(),
        description: control.description.clone(),
        severity: control.severity.as_str().to_string(),
        requirement_type: control.requirement_type.clone(),
        validation_mode: control.validation_mode.clone(),
        mode: control.effective_mode(catalog).to_string(),
        detection_type: control.detection_type().to_string(),
        implemented: control.implemented(),
        indicators: control.indicators(),
        gap_reason: control.gap_reason(),
        legal_sources,
        mitigations: control.mitigations(),
        evidence_kind: control.evidence_kind(),
        evidence_note: control.evidence_note(),
        applicability_when: control.applicability_when(),
        validation_note: control.validation_note.clone(),
        legal_review: control.legal_review.clone(),
    }
}

fn value_str(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(|item| item.as_str())
        .unwrap_or("")
        .to_string()
}
