use harness_core::graph::{build_repo_graph, GraphFinding};
use harness_core::info::pack_info;
use harness_core::pack;
use harness_core::scanner::scan_repo;
use std::path::PathBuf;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut root: Option<String> = None;
    let mut text = false;
    let mut show_pack = false;
    let mut show_pack_info = false;
    let mut show_graph = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--text" => text = true,
            "--pack" => show_pack = true,
            "--pack-info" => show_pack_info = true,
            "--graph" => show_graph = true,
            "--help" | "-h" => {
                usage();
                return;
            }
            value if value.starts_with('-') => {
                eprintln!("Opcion desconocida: {value}");
                usage();
                std::process::exit(2);
            }
            value => {
                if root.is_none() {
                    root = Some(value.to_string());
                } else {
                    eprintln!("Sobra un argumento: {value}");
                    usage();
                    std::process::exit(2);
                }
            }
        }
    }

    if show_pack || show_pack_info {
        let result = if show_pack {
            pack::load_pack()
                .map_err(|e| e.to_string())
                .and_then(|value| serde_json::to_string_pretty(&value).map_err(|e| e.to_string()))
        } else {
            pack_info().and_then(|value| {
                serde_json::to_string_pretty(&value).map_err(|e| e.to_string())
            })
        };
        match result {
            Ok(json) => println!("{json}"),
            Err(error) => {
                eprintln!("Error: {error}");
                std::process::exit(1);
            }
        }
        return;
    }

    let Some(root) = root else {
        usage();
        std::process::exit(2);
    };

    if show_graph {
        let path = PathBuf::from(&root);
        match scan_repo(&path).and_then(|report| {
            let mut graph = build_repo_graph(&path)?;
            let findings: Vec<GraphFinding> = report
                .findings
                .iter()
                .map(|finding| GraphFinding {
                    file: finding.file.clone(),
                    control_id: finding.control_id.clone(),
                    policy_id: finding.policy_id.clone(),
                    severity: finding.severity,
                })
                .collect();
            graph.annotate_findings(&findings);
            Ok(graph)
        }) {
            Ok(graph) => match serde_json::to_string_pretty(&graph) {
                Ok(json) => println!("{json}"),
                Err(error) => {
                    eprintln!("No se pudo serializar el grafo: {error}");
                    std::process::exit(1);
                }
            },
            Err(error) => {
                eprintln!("Error: {error}");
                std::process::exit(1);
            }
        }
        return;
    }

    match scan_repo(&PathBuf::from(&root)) {
        Ok(report) => {
            if text {
                println!("Archivos escaneados: {}", report.files_scanned);
                println!("Hallazgos: {}", report.findings.len());
                println!("Senales de codigo: {}", report.signals.len());
                for finding in &report.findings {
                    println!(
                        "{} | {} | {} | {}:{} | {}",
                        finding.control_id,
                        finding.severity.as_str(),
                        finding.outcome.as_str(),
                        finding.file,
                        finding.line,
                        finding.message
                    );
                }
            } else {
                match serde_json::to_string_pretty(&report) {
                    Ok(json) => println!("{json}"),
                    Err(error) => {
                        eprintln!("No se pudo serializar el reporte: {error}");
                        std::process::exit(1);
                    }
                }
            }
        }
        Err(error) => {
            eprintln!("Error: {error}");
            std::process::exit(1);
        }
    }
}

fn usage() {
    eprintln!("Uso: harness-scan <ruta-del-repo> [--text]");
    eprintln!("     harness-scan <ruta> --graph  Imprime el grafo de arquitectura anotado con hallazgos.");
    eprintln!("     harness-scan --pack       Imprime el pack normativo embebido en JSON.");
    eprintln!("     harness-scan --pack-info  Imprime el catalogo de controles para la UI en JSON.");
    eprintln!("  Sin --text imprime el reporte completo en JSON.");
}
