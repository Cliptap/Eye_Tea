//! Prueba de rendimiento F10 (ignorada por defecto para no alargar CI normal).
//!
//! Genera un repositorio temporal con 10.000 archivos de texto, 100 archivos
//! Python y un `package-lock.json` grande (2.500 dependencias), ejecuta el
//! assessment nativo completo de código/secretos/SCA y verifica topes y tiempo.
//!
//! Ejecutar manualmente:
//!   cargo test --test perf_large_repo -- --ignored --nocapture

use harness_native::{run_assessment, NativeOptions};
use std::fs;
use std::path::Path;
use std::time::Instant;

fn write_file(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("crear carpeta");
    }
    fs::write(path, content).expect("escribir archivo");
}

#[test]
#[ignore = "perf F10: genera 10k archivos + lockfile grande y mide tiempo/topes"]
fn perf_repo_10k_archivos_y_lockfile_grande() {
    let root = std::env::temp_dir().join(format!("harness-perf-{}-{}", std::process::id(), 1010));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("crear repo temporal");

    // 100 x 100 = 10.000 archivos de texto pequeños (sin secretos).
    for bucket in 0..100 {
        let dir = root.join(format!("docs/mod_{bucket:03}"));
        fs::create_dir_all(&dir).expect("crear bucket");
        for item in 0..100 {
            fs::write(
                dir.join(format!("nota_{item:03}.txt")),
                format!("Documento {bucket}-{item}: contenido de prueba sin datos personales ni credenciales.\n"),
            )
            .expect("escribir doc");
        }
    }

    // 100 archivos Python pequeños para ejercitar el parser AST/whitebox.
    for item in 0..100 {
        write_file(
            &root,
            &format!("src/module_{item:03}.py"),
            "def sumar(a, b):\n    return a + b\n\n\ndef procesar(items):\n    total = 0\n    for item in items:\n        total += sumar(item, 1)\n    return total\n",
        );
    }

    // package-lock.json grande: 2.500 paquetes (el tope es 2.000 dependencias)
    // más una dependencia vulnerable conocida para verificar el cruce de avisos.
    let mut packages = String::from("{\n  \"name\": \"perf-app\",\n  \"version\": \"1.0.0\",\n  \"lockfileVersion\": 3,\n  \"packages\": {\n    \"\": {\"name\": \"perf-app\", \"version\": \"1.0.0\", \"dependencies\": {\"lodash\": \"4.17.15\"}},\n    \"node_modules/lodash\": {\"version\": \"4.17.15\"}");
    for index in 0..2500 {
        packages.push_str(&format!(
            ",\n    \"node_modules/pkg-{index:04}\": {{\"version\": \"1.0.{}\"}}",
            index % 10
        ));
    }
    packages.push_str("\n  }\n}\n");
    write_file(&root, "package-lock.json", &packages);
    let lockfile_bytes = fs::metadata(root.join("package-lock.json"))
        .map(|meta| meta.len())
        .unwrap_or(0);
    let total_files = 10_000 + 100 + 1;

    let options = NativeOptions {
        web: false,
        wordpress: false,
        network: false,
        authz: false,
        browser: false,
        git_diff: false,
        whitebox: true,
        secrets: true,
        sca: true,
        ..NativeOptions::default()
    };
    let started = Instant::now();
    let assessment = run_assessment(None, Some(root.to_string_lossy().as_ref()), &options, true)
        .expect("assessment perf");
    let elapsed_ms = started.elapsed().as_millis();
    let dependencies = assessment.dependencies.len();
    let findings = assessment.findings.len();
    let observations = assessment.observations.len();

    println!(
        "PERF_F10 files_created={total_files} lockfile_bytes={lockfile_bytes} elapsed_ms={elapsed_ms} findings={findings} dependencies={dependencies} observations={observations}"
    );

    assert!(
        assessment.observations.iter().any(|line| line.contains("truncado a 2000")),
        "el lockfile grande debe activar el tope de dependencias: {:?}",
        assessment.observations
    );
    assert_eq!(dependencies, 2000, "tope MAX_DEPENDENCIES");
    assert!(
        findings >= 1,
        "lodash 4.17.15 debe generar al menos un hallazgo SCA"
    );
    // Cota generosa para evitar flakiness en CI/portátiles lentos; el objetivo
    // es detectar regresiones graves de rendimiento, no medir precisión.
    assert!(
        elapsed_ms < 60_000,
        "el assessment de 10k archivos tardó {elapsed_ms} ms (límite 60 s)"
    );
    assert!(assessment.modules.len() >= 5);
    let _ = fs::remove_dir_all(&root);
}
