//! Packs embebidos en el binario.
//!
//! Los JSON viven en `packs/` en la raíz del proyecto y se incluyen en tiempo de
//! compilación con `include_str!`. Cambiarlos exige recompilar/actualizar la app.

use crate::contracts::Severity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const PACK_JSON: &str = include_str!("../../../packs/ley-21719.core.json");
const CATALOG_JSON: &str = include_str!("../../../packs/catalog.v2.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pack {
    pub pack_id: String,
    pub version: String,
    #[serde(default)]
    pub jurisdiction: String,
    #[serde(default)]
    pub enforcement_date: String,
    #[serde(default)]
    pub sanctions: serde_json::Value,
    #[serde(default)]
    pub validation_method: String,
    #[serde(default)]
    pub legal_review: String,
    #[serde(default)]
    pub classification_note: String,
    #[serde(default)]
    pub laws: BTreeMap<String, Law>,
    pub controls: Vec<PackControl>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Law {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub short: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub source_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackControl {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub severity: Severity,
    #[serde(default)]
    pub requirement_type: String,
    #[serde(default)]
    pub validation_mode: String,
    #[serde(default)]
    pub detection: serde_json::Value,
    #[serde(default)]
    pub remediation: serde_json::Value,
    #[serde(default)]
    pub evidence: serde_json::Value,
    #[serde(default)]
    pub sources: Vec<ControlSource>,
    #[serde(default)]
    pub applicability: serde_json::Value,
    #[serde(default)]
    pub validation_note: String,
    #[serde(default)]
    pub legal_review: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlSource {
    #[serde(default)]
    pub law: String,
    #[serde(default)]
    pub article: String,
    #[serde(default)]
    pub citation: String,
    #[serde(default)]
    pub source_check: Option<SourceCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceCheck {
    #[serde(default)]
    pub url: Option<String>,
}

impl PackControl {
    pub fn detection_type(&self) -> &str {
        self.detection
            .get("type")
            .and_then(|value| value.as_str())
            .unwrap_or("unknown")
    }

    pub fn implemented(&self) -> bool {
        self.detection
            .get("implemented")
            .and_then(|value| value.as_bool())
            .unwrap_or(false)
    }

    pub fn indicators(&self) -> Vec<String> {
        self.detection
            .get("indicators")
            .and_then(|value| value.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn gap_reason(&self) -> Option<String> {
        self.detection
            .get("gap_reason")
            .and_then(|value| value.as_str())
            .map(str::to_string)
    }

    /// Modo del control segun su propia definicion en el pack:
    /// automatico, indicador, documental, manual o sin detector.
    pub fn mode(&self) -> &'static str {
        if self.validation_mode == "document_review" {
            "documentary"
        } else if self.validation_mode == "manual_assessment" {
            "manual"
        } else if !self.implemented() {
            "no_detector"
        } else if self.detection_type() == "indicator" {
            "indicator"
        } else {
            "automatic"
        }
    }

    /// Modo efectivo considerando el catalogo de politicas: si alguna politica
    /// implementada referencia este control, el control tiene deteccion
    /// automatica aunque su bloque `detection` del pack sea un indicador.
    pub fn effective_mode(&self, catalog: &Catalog) -> &'static str {
        if self.validation_mode == "document_review" {
            return "documentary";
        }
        if self.validation_mode == "manual_assessment" {
            return "manual";
        }
        let has_auto_policy = catalog.controls.iter().any(|policy| {
            policy.implemented && policy.pack_control.as_deref() == Some(self.id.as_str())
        });
        if has_auto_policy {
            return "automatic";
        }
        self.mode()
    }

    pub fn mitigations(&self) -> Vec<String> {
        self.remediation
            .get("mitigations")
            .and_then(|value| value.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn evidence_kind(&self) -> String {
        self.evidence
            .get("kind")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string()
    }

    pub fn evidence_note(&self) -> String {
        self.evidence
            .get("note")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string()
    }

    pub fn applicability_when(&self) -> String {
        self.applicability
            .get("when")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string()
    }

    pub fn source_url(&self, source: &ControlSource, laws: &BTreeMap<String, Law>) -> Option<String> {
        source
            .source_check
            .as_ref()
            .and_then(|check| check.url.clone())
            .or_else(|| laws.get(&source.law).map(|law| law.url.clone()))
            .filter(|url| !url.is_empty())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Catalog {
    pub pack_id: String,
    pub version: serde_json::Value,
    #[serde(default)]
    pub sinks: BTreeMap<String, SinkGroup>,
    #[serde(default)]
    pub sanitizers: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub data_categories: BTreeMap<String, DataCategory>,
    pub controls: Vec<CatalogControl>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SinkGroup {
    #[serde(default)]
    pub patterns: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DataCategory {
    #[serde(default)]
    pub sensitivity: String,
    #[serde(default)]
    pub synonyms: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CatalogControl {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    #[serde(default)]
    pub implemented: bool,
    #[serde(default)]
    pub pack_control: Option<String>,
    pub detection: CatalogDetection,
    #[serde(default)]
    pub data_categories: Vec<String>,
    #[serde(default)]
    pub remediation: Option<String>,
    #[serde(default)]
    pub frameworks: Vec<FrameworkRef>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FrameworkRef {
    #[serde(default)]
    pub framework: String,
    #[serde(rename = "ref", default)]
    pub reference: String,
    #[serde(default)]
    pub title: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CatalogDetection {
    pub policy: String,
    #[serde(default)]
    pub sinks: Vec<String>,
    #[serde(default)]
    pub context: serde_json::Value,
    #[serde(default)]
    pub params: serde_json::Value,
}

impl Catalog {
    pub fn policy(&self, id: &str) -> Option<&CatalogControl> {
        self.controls.iter().find(|control| control.id == id)
    }

    /// Todos los nombre de funcion/patron considerados sanitizadores.
    pub fn sanitizer_keywords(&self) -> Vec<String> {
        let mut keywords: Vec<String> = self
            .sanitizers
            .values()
            .flatten()
            .map(|keyword| keyword.to_lowercase())
            .filter(|keyword| keyword.len() >= 4)
            .collect();
        keywords.sort();
        keywords.dedup();
        keywords
    }
}

pub fn load_pack() -> Result<Pack, serde_json::Error> {
    serde_json::from_str(PACK_JSON)
}

pub fn load_catalog() -> Result<Catalog, serde_json::Error> {
    serde_json::from_str(CATALOG_JSON)
}
