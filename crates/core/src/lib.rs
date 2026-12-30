//! Núcleo del detector normativo.
//!
//! Contiene:
//! - contratos de datos (`contracts`),
//! - carga de packs embebidos (`pack`) y su DTO informativo (`info`),
//! - reglas de detección guiadas por catálogo (`rules`),
//! - recorrido de repositorio con progreso y cancelación (`scanner`).

pub mod contracts;
pub mod graph;
pub mod info;
pub mod pack;
pub mod rules;
pub mod scanner;
