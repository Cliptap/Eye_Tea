use harness_native::advanced::AdvancedConfig;
use harness_native::network::NetworkOptions;
use harness_native::{run_assessment, sarif, summary_text, NativeOptions};
use std::process::ExitCode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Json,
    Sarif,
    Text,
}

fn usage() {
    eprintln!("Uso: native-scan [--repo <carpeta>] [--target <url>] [--authorized] [opciones]");
    eprintln!();
    eprintln!("Alcance y autorizacion:");
    eprintln!("  --authorized       Confirma autorizacion escrita para analizar el objetivo/repositorio (obligatorio).");
    eprintln!("  --repo PATH        Repositorio local para whitebox, secretos/Git, SCA, contenedores y diff Git.");
    eprintln!("  --target URL       Objetivo http(s) para el motor web, WordPress y red.");
    eprintln!("  --no-web | --no-whitebox | --no-secrets | --no-sca | --no-wordpress | --no-network");
    eprintln!("                     Desactiva un modulo (los modulos web/whitebox/secrets/sca/wordpress estan activos por defecto).");
    eprintln!();
    eprintln!("Modulos opcionales:");
    eprintln!("  --advanced FILE    Activa sesiones/autorizacion (F1) con configuracion JSON (sesiones A/B, endpoints,");
    eprintln!("                     checks, massAssignment, races, flows).");
    eprintln!("  --advisories FILE  Agrega una base de avisos SCA (JSON propio u OSV) para esta ejecucion.");
    eprintln!("  --network          Activa el escaneo TCP/TLS y auditoria de contenedores (F7) con perfil por defecto.");
    eprintln!("  --git-diff         Activa diff Git (F9) HEAD~1..HEAD (o HEAD contra arbol vacio si es el primer commit).");
    eprintln!("  --git-base REF     Referencia base del diff Git (rama, tag, commit, HEAD~2...); implica --git-diff.");
    eprintln!("  --git-head REF     Referencia head del diff Git (por defecto HEAD); implica --git-diff.");
    eprintln!();
    eprintln!("Salida y CI:");
    eprintln!("  --format FORMAT    json (por defecto), sarif (SARIF 2.1.0) o text.");
    eprintln!("  --text             Alias de --format text.");
    eprintln!("  --output FILE      Escribe la salida en FILE (UTF-8) en lugar de stdout.");
    eprintln!("  --fail-on LEVEL    Devuelve codigo 3 si hay hallazgos de severidad >= LEVEL:");
    eprintln!("                     critical, high, medium, low, info o never (por defecto never).");
    eprintln!("  --version          Muestra la version de native-scan.");
    eprintln!("  --help, -h         Muestra esta ayuda.");
    eprintln!();
    eprintln!("Codigos de salida: 0 OK, 1 error de ejecucion/escritura, 2 uso invalido, 3 umbral --fail-on superado.");
}

fn severity_value(value: &str) -> Option<u8> {
    match value.trim().to_ascii_lowercase().as_str() {
        "critical" | "critica" | "crítica" => Some(5),
        "high" | "alta" => Some(4),
        "medium" | "media" => Some(3),
        "low" | "baja" => Some(2),
        "info" | "informativa" => Some(1),
        "never" | "nunca" => Some(0),
        _ => None,
    }
}

fn finding_severity_value(severity: &str) -> u8 {
    match severity.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => 5,
        "HIGH" => 4,
        "MEDIUM" => 3,
        "LOW" => 2,
        _ => 1,
    }
}

fn parse_ports(raw: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for part in raw.split(|ch| ch == ',' || ch == ' ') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let port: u16 = trimmed
            .parse()
            .map_err(|_| format!("Puerto invalido en --network-ports: {trimmed}"))?;
        if port == 0 {
            return Err("Los puertos deben estar entre 1 y 65535.".to_string());
        }
        ports.push(port);
    }
    Ok(ports)
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let mut repo: Option<String> = None;
    let mut target: Option<String> = None;
    let mut authorized = false;
    let mut format = OutputFormat::Json;
    let mut output_file: Option<String> = None;
    let mut fail_on = 0u8;
    let mut options = NativeOptions::default();
    let mut network = NetworkOptions::default();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--repo" => repo = args.next(),
            "--target" => target = args.next(),
            "--authorized" => authorized = true,
            "--text" => format = OutputFormat::Text,
            "--format" => {
                let Some(value) = args.next() else {
                    eprintln!("Falta el valor de --format (json, sarif o text).");
                    return ExitCode::from(2);
                };
                format = match value.to_ascii_lowercase().as_str() {
                    "json" => OutputFormat::Json,
                    "sarif" => OutputFormat::Sarif,
                    "text" => OutputFormat::Text,
                    _ => {
                        eprintln!("Formato desconocido: {value}. Usa json, sarif o text.");
                        return ExitCode::from(2);
                    }
                };
            }
            "--output" => {
                let Some(path) = args.next() else {
                    eprintln!("Falta la ruta de --output.");
                    return ExitCode::from(2);
                };
                output_file = Some(path);
            }
            "--fail-on" => {
                let Some(value) = args.next() else {
                    eprintln!("Falta el nivel de --fail-on.");
                    return ExitCode::from(2);
                };
                match severity_value(&value) {
                    Some(rank) => fail_on = rank,
                    None => {
                        eprintln!("Nivel invalido para --fail-on: {value}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--version" => {
                println!("native-scan {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--advanced" => {
                let Some(path) = args.next() else {
                    eprintln!("Falta la ruta del archivo JSON para --advanced");
                    return ExitCode::from(2);
                };
                let content = match std::fs::read_to_string(&path) {
                    Ok(content) => content,
                    Err(error) => {
                        eprintln!("No se pudo leer {path}: {error}");
                        return ExitCode::from(2);
                    }
                };
                match serde_json::from_str::<AdvancedConfig>(&content) {
                    Ok(config) => {
                        options.authz = true;
                        options.advanced = Some(config);
                    }
                    Err(error) => {
                        eprintln!("Configuracion avanzada invalida en {path}: {error}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--advisories" => {
                let Some(path) = args.next() else {
                    eprintln!("Falta la ruta del archivo JSON para --advisories");
                    return ExitCode::from(2);
                };
                options.advisory_import_paths.push(path);
            }
            "--network" => {
                options.network = true;
            }
            "--network-host" => {
                let Some(host) = args.next() else {
                    eprintln!("Falta el host para --network-host");
                    return ExitCode::from(2);
                };
                options.network = true;
                network.host = Some(host);
            }
            "--network-ports" => {
                let Some(raw) = args.next() else {
                    eprintln!("Falta la lista de puertos para --network-ports");
                    return ExitCode::from(2);
                };
                match parse_ports(&raw) {
                    Ok(ports) => {
                        options.network = true;
                        network.ports = ports;
                    }
                    Err(error) => {
                        eprintln!("{error}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--network-timeout-ms" => {
                let Some(raw) = args.next() else {
                    eprintln!("Falta el timeout para --network-timeout-ms");
                    return ExitCode::from(2);
                };
                match raw.parse::<u64>() {
                    Ok(value) if (200..=3000).contains(&value) => {
                        options.network = true;
                        network.timeout_ms = Some(value);
                    }
                    _ => {
                        eprintln!("Timeout invalido para --network-timeout-ms (200-3000 ms).");
                        return ExitCode::from(2);
                    }
                }
            }
            "--git-diff" => {
                options.git_diff = true;
            }
            "--git-base" => {
                let Some(value) = args.next() else {
                    eprintln!("Falta la referencia para --git-base");
                    return ExitCode::from(2);
                };
                options.git_diff = true;
                let mut git_options = options.git_options.clone().unwrap_or_default();
                git_options.base = Some(value);
                options.git_options = Some(git_options);
            }
            "--git-head" => {
                let Some(value) = args.next() else {
                    eprintln!("Falta la referencia para --git-head");
                    return ExitCode::from(2);
                };
                options.git_diff = true;
                let mut git_options = options.git_options.clone().unwrap_or_default();
                git_options.head = Some(value);
                options.git_options = Some(git_options);
            }
            "--no-web" => options.web = false,
            "--no-whitebox" => options.whitebox = false,
            "--no-secrets" => options.secrets = false,
            "--no-sca" => options.sca = false,
            "--no-wordpress" => options.wordpress = false,
            "--no-network" => options.network = false,
            "--help" | "-h" => {
                usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Opcion desconocida: {other}");
                usage();
                return ExitCode::from(2);
            }
        }
    }

    if options.network {
        options.network_options = Some(network);
    }

    match run_assessment(target.as_deref(), repo.as_deref(), &options, authorized) {
        Ok(assessment) => {
            let rendered = match format {
                OutputFormat::Text => format!("{}\n", summary_text(&assessment)),
                OutputFormat::Sarif => match sarif::to_sarif_string(&assessment) {
                    Ok(text) => text,
                    Err(error) => {
                        eprintln!("{error}");
                        return ExitCode::FAILURE;
                    }
                },
                OutputFormat::Json => match serde_json::to_string_pretty(&assessment) {
                    Ok(text) => format!("{text}\n"),
                    Err(error) => {
                        eprintln!("No se pudo serializar el reporte: {error}");
                        return ExitCode::FAILURE;
                    }
                },
            };
            if let Some(path) = output_file {
                if let Err(error) = std::fs::write(&path, rendered.as_bytes()) {
                    eprintln!("No se pudo escribir {path}: {error}");
                    return ExitCode::FAILURE;
                }
                eprintln!("Reporte escrito en {path}");
            } else {
                print!("{rendered}");
            }
            if fail_on > 0
                && assessment
                    .findings
                    .iter()
                    .any(|finding| finding_severity_value(&finding.severity) >= fail_on)
            {
                return ExitCode::from(3);
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}
