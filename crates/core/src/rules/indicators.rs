//! Indicadores de codigo: palabras clave que sugiere revisar un control.
//!
//! No son hallazgos ni pruebas de cumplimiento. Se entregan como senales con
//! archivo/linea para que el revisor humano las use al completar el checklist.

use super::common::is_comment_line;
use crate::contracts::Signal;
use crate::pack::Pack;
use regex::Regex;
use std::collections::HashMap;

struct IndicatorSpec {
    control_id: String,
    indicator: String,
    regex: Regex,
}

pub struct IndicatorScanner {
    specs: Vec<IndicatorSpec>,
}

impl IndicatorScanner {
    pub fn new(pack: &Pack) -> Self {
        let mut specs = Vec::new();
        for control in &pack.controls {
            if control.detection_type() != "indicator" {
                continue;
            }
            for indicator in control.indicators() {
                let trimmed = indicator.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let pattern = format!(r"(?i)\b{}(?:s|es)?\b", regex::escape(trimmed));
                if let Ok(regex) = Regex::new(&pattern) {
                    specs.push(IndicatorSpec {
                        control_id: control.id.clone(),
                        indicator: trimmed.to_string(),
                        regex,
                    });
                }
            }
        }
        Self { specs }
    }

    /// Devuelve hasta 2 senales por indicador y archivo.
    pub fn scan_file(&self, file: &str, content: &str) -> Vec<Signal> {
        let mut signals = Vec::new();
        let mut hits: HashMap<usize, usize> = HashMap::new();

        for (line_index, raw) in content.lines().enumerate() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || is_comment_line(trimmed) {
                continue;
            }
            for (spec_index, spec) in self.specs.iter().enumerate() {
                let count = hits.entry(spec_index).or_insert(0);
                if *count >= 2 || !spec.regex.is_match(raw) {
                    continue;
                }
                *count += 1;
                signals.push(Signal {
                    control_id: spec.control_id.clone(),
                    indicator: spec.indicator.clone(),
                    file: file.to_string(),
                    line: line_index + 1,
                    evidence: trimmed.chars().take(200).collect(),
                });
            }
        }

        signals
    }
}
