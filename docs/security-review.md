# Revisión de seguridad del backend y superficie local (F10)

Fecha: 30-dic-2026 · Versión revisada: 0.13.0 (previo 0.12.0) · Alcance:
backend Tauri (`app/src-tauri`), suite nativa (`crates/native`), límites de
entrada/salida, aislamiento de WebView, redacción de evidencia y actualizador.

## 1. Metodología

Revisión manual de:

- todos los comandos `#[tauri::command]` de `app/src-tauri/src/lib.rs`;
- capacidades/permisos (`app/src-tauri/capabilities/default.json`) y
  configuración CSP/updater (`tauri.conf.json`);
- validadores de URL/host y clientes de red en `crates/native/src/{web,sca,network,wordpress}.rs`;
- aislamiento de la ventana XSS (`xss.rs`, `browser.rs`);
- rutas de redacción de secretos/evidencia y saneo de opciones persistidas;
- dependencias y licencias (`NOTICE.md`).

Cada hallazgo se corrigió con prueba de regresión cuando fue posible (ver §4).

## 2. Superficie revisada y controles existentes

- **Autorización explícita:** CLI y backend rechazan análisis nativo sin
  `authorized=true`; la UI desmarca la autorización al cambiar de objetivo.
- **Capacidad de ventana única:** `capabilities/default.json` aplica solo a
  `windows: ["main"]` y solo incluye diálogos + updater/process. La ventana
  aislada de XSS (`xss-probe-<nonce>`) queda fuera de la capacidad; Tauri
  bloquea IPC desde orígenes remotos sin permiso `remote`.
- **Aislamiento XSS:** ventana WebView2 incógnito con perfil temporal,
  navegación limitada al origen autorizado, sin ventanas emergentes ni
  descargas, perfil eliminado al cerrar.
- **Escaneo de red:** bloqueo de hosts de metadatos/link-local (`network`),
  puertos máx. 128, timeout 200–3000 ms, sin fuerza bruta ni exploits.
- **Web/WordPress:** solo `http(s)`, redirecciones limitadas al mismo origen,
  timeouts y tamaño máximo de cuerpo (600 KB).
- **SCA/avisos:** importación local ≤2 MB y URL de avisos solo HTTPS (o HTTP
  loopback), sin credenciales embebidas.
- **Redacción:** secretos enmascarados con prefijo corto/longitud/hash;
  request log con query/cabeceras sensibles redactadas; WordPress no muestra
  credenciales de backups; persistencia de assessments con opciones saneadas
  (`sanitize_native_options`). En v0.14.0 el detector principal también redacta
  credenciales/tokens en su evidencia y contexto (`redact_sensitive_line`, con
  prueba de regresión y mock demo actualizado) y soporta claves prefijadas,
  JSON citado y tokens de proveedores.
- **SQLite:** consultas parametrizadas de `rusqlite`; sin SQL dinámico con
  entrada de usuario.
- **Navegador/F10:** el actualizador usa feed HTTPS opt-in y verificación
  miniSign; no hay comprobaciones automáticas al iniciar.

## 3. Hallazgos y remediaciones F10

| ID | Severidad | Hallazgo | Remediación aplicada |
|---|---|---|---|
| SEC-F10-01 | Media | `app.security.csp` era `null` en la ventana principal. | CSP de producción restrictiva (`default-src 'self'`, `script-src 'self'`, `style-src 'self' 'unsafe-inline'`, `connect-src 'self' ipc: http://ipc.localhost`, `object-src 'none'`, `base-uri 'self'`, `frame-ancestors 'none'`) y `devCsp` acotada para Vite. Verificada en E2E del release. |
| SEC-F10-02 | Media | `open_url` aceptaba cualquier cadena que empezara con `http://`/`https://` (prefijo, sin parseo ni host). | `validate_open_url` parsea con `url::Url`, exige esquema `http`/`https`, host no vacío, longitud ≤2048 y rechaza controles/espacios; prueba unitaria Tauri. |
| SEC-F10-03 | Media | `write_text_file` no limitaba tamaño de contenido ni validaba caracteres de ruta; un error de UI/origen podría agotar disco/RAM o crear rutas raras. | Límite de 25 MB por exportación, ruta ≤4096 caracteres sin controles/NUL y validación previa a crear carpetas; prueba unitaria Tauri. |
| SEC-F10-04 | Alta | `sca::fetch_advisories_text` seguía hasta 3 redirecciones HTTP sin revalidar esquema/host; una URL HTTPS válida podía derivar a HTTP, loopback o metadatos (SSRF). | `redirect::Policy::none()` (sin redirecciones), bloqueo de hosts de metadatos/link-local con `network::is_blocked_host`, rechazo de credenciales en URL; pruebas unitarias de URL y de respuesta `302` que no se sigue. |
| SEC-F10-05 | Media | `web::validate_url` permitía credenciales embebidas (`https://user:pass@host`) y hosts de metadatos/link-local. | Rechazo de `username`/`password`, bloqueo de hosts de metadatos/link-local (incluido IPv6 link-local), manteniendo loopback para pruebas locales; pruebas unitarias ampliadas. |
| SEC-F10-06 | Media | Actualización de la app sin mecanismo definido; packs/avisos quedaban congelados en el binario. | Integración `tauri-plugin-updater` + `tauri-plugin-process` con clave pública miniSign, endpoint HTTPS placeholder `.invalid`, descarga/instalación solo bajo acción del usuario, verificación de firma y reinicio; UI de Actualizaciones y guía de feed/manifiesto (`docs/distribution.md`, `scripts/update-manifest.mjs`). |
| SEC-F10-07 | Baja | Sin guía operativa de firma/notarización ni inventario de atribución por regla. | Workflow CI con firma Windows condicional (PFX→store→`certificateThumbprint`), variables de firma/notarización macOS condicionales, guía de distribución y guía de atribución por regla en `NOTICE.md` (F9). |
| SEC-F10-08 | Baja | Pruebas de carga/estrés ausentes para repos grandes y lockfiles enormes. | Test ignorado `crates/native/tests/perf_large_repo.rs` con 10.000 archivos + 100 Python + `package-lock.json` de 2.500 paquetes; valida tope de 2.000 dependencias, hallazgo SCA y cota de 60 s. Resultados en `docs/plan.md` §17. |

## 4. Evidencia de verificación

- `crates/native`: `cargo test --lib` → 82 tests OK (incluye nuevos casos de
  URL de avisos, redirección bloqueada, validación web endurecida y red).
- `crates/native`: `cargo test --test perf_large_repo -- --ignored --nocapture`
  → ver §17 de `docs/plan.md`.
- `app/src-tauri`: `cargo test --release` → 8 tests OK (nuevo test
  `security_tests::valida_exportacion_de_reportes_y_urls_externas`).
- `app`: `npm test` → 16 tests OK; E2E del release con CSP activa, diálogo de
  actualizaciones (feed `.invalid` con error controlado), escaneo, Pentesting,
  SARIF/exportación y consola sin errores no controlados.
- Revisión de capacidades: `default.json` solo `main`; sin `remote` ni
  permisos de filesystem globales; `dialog:allow-open/save` para selección
  explícita del usuario.

## 5. Riesgos residuales aceptados

- **DNS rebinding / resoluciones internas:** los validadores bloquean nombres
  de metadatos y IP link-local literales, pero no fijan la IP resuelta por DNS
  para los clientes `reqwest` (web/WordPress/avisos). El usuario debe operar
  solo contra objetivos autorizados y en redes controladas; `network` sí
  resuelve y valida IP antes de conectar.
- **Sin sandbox de sistema operativo:** la app no aísla el proceso ni los
  parsers a nivel de SO; un fallo de memoria en una dependencia nativa
  (tree-sitter, git2/libgit2, reqwest/rustls) afectaría al proceso. Se mitigó
  con límites de tamaño/cantidad, `regex` de tiempo lineal y revisión de
  licencias; no sustituye un entorno aislado para repositorios hostiles.
- **WebView2:** la seguridad depende de que el runtime WebView2 esté
  actualizado; la CSP y el aislamiento de la ventana XSS reducen superficie,
  no eliminan 0-days del motor.
- **Actualizador:** la clave pública incluida es de desarrollo/placeholder y
  el feed `.invalid` no está configurado; hasta publicar un feed real firmado,
  la UI solo muestra el error controlado. La seguridad del canal depende de
  HTTPS + miniSign + custodia de la clave privada en CI.
- **Firma de código:** no hay certificados disponibles en este entorno; los
  instaladores locales no están firmados Authenticode ni notarizados. El
  workflow y la documentación habilitan la firma cuando se configuren secretos.
- **Dependencias de desarrollo frontend:** `npm audit` reporta 2 avisos
  (1 moderado, 1 crítico) en dependencias de build/desarrollo (Vite/esbuild);
  no se empaquetan en el binario de producción. Se recomienda actualizarlas en
  una ventana de mantenimiento y repetir `npm test`/`npm run build`.
- **Historial local y notas:** el usuario puede escribir secretos en notas de
  checklist/hipótesis o en el campo de sesión; las opciones nativas se sanean,
  pero el texto libre de notas no se redacta automáticamente. No pegar
  credenciales reales en notas.

## 6. Conclusión

No se encontraron vulnerabilidades críticas abiertas en los comandos Tauri ni
en los validadores revisados tras las correcciones anteriores. Los riesgos
residuales son los propios de una herramienta local que analiza contenido
hostil y realizan pruebas activas autorizadas; están documentados también en
`docs/guide.md` (modelo de amenazas) y deben revisarse en cada nueva capacidad
que agregue red, ejecución o persistencia.
