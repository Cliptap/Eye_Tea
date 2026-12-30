# Plan maestro — Compliance Harness Desktop

**Actualizado:** 29-dic-2026
**Estado:** plan vivo; reemplaza la lista corta de “Próximos pasos” del README.
**Documentos relacionados:** `VISION.md`, `docs/scope.md`,
`docs/architecture.md`, `docs/pentest-eva-scope-gap.md`, `NOTICE.md`.

Leyenda: `[x]` hecho y verificado · `[~]` en curso / parcial · `[ ]` pendiente.

---

## 1. Estado actual

### 1.1 Producto entregado (v0.2.0)

- [x] Motor Rust con 10 políticas Ley 21.719 (logs, admin, credenciales, tokens,
  API keys, caché, exportaciones, terceros HTTP, retención de clientes y
  facturación). Cobertura efectiva: 5 controles automáticos (002, 003, 006,
  010, 013), 4 indicadores, 2 documentales, 1 manual, 1 sin detector.
- [x] Detección de señales de indicadores separada de hallazgos.
- [x] App Tauri + Vue: Resumen, Hallazgos, Controles/checklist, Historial
  SQLite, Marco normativo, exportación JSON/Markdown/CSV, tema claro/oscuro.
- [x] Vista Arquitectura (grafo): un nodo por archivo, imports/requires,
  capas frontend/backend/datos, coloreado por severidad y por alcance de flujo
  (1–2 saltos), ficha legal del nodo, filtros/zoom.
- [x] Modo pentesting prototipo: checklist 9 fases/38 ítems (HackTricks +
  XalgoRix) y 7 adaptadores PATH (`curl`, `whatweb`, `nuclei`, `nikto`,
  `nmap`, `sslscan/testssl`, `gitleaks`). **A retirar**: el usuario objetivo no
  tiene esas herramientas instaladas.
- [x] Release Windows `compliance-harness-desktop.exe` (13,3 MB) con frontend
  embebido; E2E real de escaneo, grafo, checklist y ejecución `curl`.
- [x] Tests: core 28, backend Tauri 12, frontend 9.

### 1.2 Lote nativo 1 (v0.3.0) — `crates/native`

- [x] Crate `harness-native` con módulos `web.rs`, `whitebox.rs`, `secrets.rs`,
  `sca.rs`, `util.rs` y CLI `native-scan`; 13 tests unitarios/de integración
  en verde (`cargo test` en `crates/native`).
- [x] Integración en Tauri: comando `run_native_scan`; retirados
  `list_pentest_tools`, `run_pentest_tool` y los 7 adaptadores PATH
  (`app/src-tauri/src/pentest.rs` ahora solo carga la checklist y sus estados;
  5 tests de backend Tauri en verde). Frontend sin “Instalada / No instalada”.
- [x] Base local de avisos `packs/advisories.offline.json` (8 avisos iniciales;
  ampliar y documentar actualización en F4).
- [x] Checklist de pentesting ampliada: **12 fases / 70 ítems** (se conservan
  `PT-01…PT-38`; nuevas fases Whitebox multi-stack, WordPress y
  Retest/evidencia/limpieza; ítems de laboratorio, sesiones A/B, IDOR/BFLA,
  OTP/SAML/OAuth, NL2SQL/Zip Slip/XLSX, cripto/backups/TLS de BD y cadena de
  suministro). Copia sincronizada en `app/src/mock/pentest-pack.json`.
- [x] Snapshot mock `app/src/mock/demo-native-report.json` (28 hallazgos,
  stacks Rails/Express/Python, 5 rutas, 5 dependencias) y backend simulado
  (`run_native_scan`) para previsualización sin Tauri.
- [x] Frontend: `PentestView` nativa (URL + repo del escaneo, autorización,
  toggles de módulos, stacks, tarjetas de módulos, filtros, evidencias,
  observaciones, rutas/dependencias) y tests de frontend (10) en verde.
- [x] Docs actualizadas: README, `docs/scope.md`, `docs/architecture.md`,
  `VISION.md`, `docs/pentest-eva-scope-gap.md` y `NOTICE.md`.
- [x] Build release v0.3.0 (`compliance-harness-desktop.exe`, ≈18,1 MB, frontend
  `index-B_7qUpFv.js` embebido) + E2E real verificado (ver registro al final).

### 1.3 Lote nativo 2 — F1 (v0.4.0, 29-dic-2026)

- [x] Motor de sesiones (`engine.rs`): sesiones A/B con cookies aisladas,
  cabeceras personalizadas, Bearer/JWT, cosecha de token CSRF (meta, campos
  ocultos, cookies XSRF/CSRF), importación desde texto pegado o JSON, presupuesto
  de solicitudes, pausa, mismo origen, registro redactado, cancelación
  cooperativa y envío concurrente acotado (carreras, máx. 10).
- [x] Checks F1 (`advanced.rs`, módulo `authz`): matriz de autorización con BFLA
  y diferencial A/B; IDOR/BOLA numérico (vecino + `1x`), UUID y placeholders;
  mass assignment con verificación y rollback; CSRF activo en formularios POST
  sin token; open redirect por parámetro y `Referer`; métodos/TRACE y preflight
  CORS; rate limit con 429/Retry-After y bypass `X-Forwarded-For`; carreras
  controladas; flujos multi-paso con variables `{{token}}`/`{{csrf}}` y replay
  del último paso.
- [x] 12 pruebas de integración locales contra fixture HTTP con roles/tenants
  (modo vulnerable y endurecido) y 5 tests unitarios de `engine` (30 tests
  totales en `harness-native`).
- [x] Tauri: `run_native_scan` transporta `AdvancedConfig`; nuevos comandos
  `cancel_native_scan` y `read_text_file` (importar sesión JSON ≤128 KB).
- [x] UI `PentestView`: toggle del módulo, configuración de sesiones A/B,
  endpoints (autocompletar rutas GET del último análisis), checks, presupuesto,
  pausa, rate limit/XFF, JSON opcional para mass assignment/carreras/flujos,
  botón Cancelar, tablas de matriz y registro de solicitudes; mock actualizado.
- [x] CLI `native-scan --advanced <config.json>`.
- [x] Docs actualizadas (README, arquitectura, alcance, VISION, gap §7, plan).
- [~] Reanudación persistente tras cancelar: hoy se conserva la configuración en
  memoria y se puede re-ejecutar; no hay checkpoint a disco (mejora menor).
- [x] Build release v0.4.0 (`compliance-harness-desktop.exe`, 19.587.072 bytes,
  13:37:40) + E2E real del módulo F1 verificado (ver registro §8).

### 1.4 Lote nativo 3 — F2 (v0.5.0, 29-dic-2026)

- [x] `syntax.rs` (tree-sitter 0.25 + 8 gramáticas), `routes_ast.rs`,
  `taint.rs`, `config_profiles.rs` y `correlation.rs`.
- [x] `whitebox.rs` integra las capas en `assess_repo`: AST con tope de 4000
  archivos, dedupe regex/AST y regex/config, `hypotheses` en `RepoOutcome` y
  `NativeAssessment`, observaciones de AST/frameworks/correlación y resumen del
  módulo con rutas, frameworks e hipótesis.
- [x] Ledger SQLite `hypotheses` + comandos Tauri `list_hypotheses` /
  `save_hypothesis_state` (6 tests de backend Tauri) y tabla editable en
  `PentestView`; mock y `demo-native-report.json` con hallazgos `ast:*` /
  `config-profile:*` y una hipótesis de ejemplo.
- [x] `packs`/checklist sin cambios (los ítems de whitebox de F0 ya cubren la
  fase; la UI de rutas muestra los nuevos campos en el reporte JSON).
- [x] Tests: `harness-native` 55, Tauri 6, frontend 10; build release v0.5.0
  (`compliance-harness-desktop.exe`, 33.276.416 bytes, dist `index-C4-aLwyM.js`)
  y E2E real F2 verificado (ver registro §9).

### 1.5 Lote nativo 4 — F3 (v0.6.0, 29-dic-2026)

- [x] `secrets.rs` reescrito con catálogo ampliado de proveedores (AWS,
  GitHub, GitLab, npm, PyPI, OpenAI, Anthropic, Hugging Face, DigitalOcean,
  Azure Storage, Slack token/webhook, Stripe `sk_live`/`rk_live`/`whsec`,
  Google, SendGrid, Twilio/Mailgun con contexto, JWT, credenciales en URLs,
  PEM/PuTTY, bcrypt) y reglas genéricas con política por regla (`Provider`,
  `Hardcoded`, `UrlCredential`, `GenericToken`, `Contextual`).
- [x] Filtro de entropía de Shannon/clases y contexto de archivo (comentarios,
  docs/tests/ejemplos, lockfiles/bundles, bloques PEM) para reducir falsos
  positivos; proveedores sí se buscan en comentarios.
- [x] Allowlist por proyecto y reglas personalizadas en
  `.compliance-harness/secrets.json` (globs de ruta, regla, hash fnv64 del
  valor, hasta 30 regex propias con severidad/CWE/remediación), supresión
  inline `harness:allow [rule-id]` / `compliance-harness:allow` y
  observaciones con conteo de supresiones/avisos de configuración.
- [x] Historial Git con `git2`: todas las ramas, tags, remotos, stash y reflog
  de HEAD (hasta 500 commits, 6000 blobs únicos, texto hasta 2 MB); detecta
  secretos en commits antiguos/eliminados, `.env`, `master.key`, `wp-config`
  y backups, claves SSH/keystores binarios, `.npmrc`/`.netrc`/etc., blobs
  grandes en rutas sensibles y dumps SQL con PII (`INSERT INTO` + columnas
  sensibles, sin mostrar valores).
- [x] Evidencia siempre redactada: máscara + hash corto (`hash xxxxxxxx`),
  regla, ruta, línea y commit; nunca el valor completo.
- [x] Tests: 3 pruebas nuevas (proveedores/entropía/contexto,
  allowlist/reglas personalizadas, repos Git sintéticos con ramas, tags,
  reflog, blobs grandes y dump SQL) → **6 tests de secretos**, **58 en
  `harness-native`**; Tauri 6 y frontend 10 sin cambios.
- [x] Docs actualizadas (README, arquitectura, alcance, VISION, gap §7,
  `NOTICE.md` con atribución a Nosey Parker/Titus) y build release v0.6.0 +
  E2E verificado (ver registro §10).

### 1.6 Lote nativo 5 — F4 (v0.7.0, 30-dic-2026)

- [x] `sca.rs` ampliado a **20 lockfiles/ecosistemas**: se suman `uv.lock`,
  `Pipfile.lock`, `poetry.lock`, `deno.lock`, `bun.lockb` (cadenas embebidas) y
  `bun.lock`, `gradle.lockfile`, `packages.config`, `Podfile.lock`, `mix.lock`,
  `pubspec.lock` y `composer.lock` completo (paquetes y dev con grafo
  `require`), además de los previos.
- [x] `DependencyInventory` añade `direct: Option<bool>` y `path: Option<String>`;
  manifiestos (`package.json`, `Gemfile.lock`/`Gemfile`, `pyproject.toml`,
  `Pipfile`, `composer.json`, `Cargo.toml`, `build.gradle(.kts)`,
  `deno.json`, `mix.exs`) y BFS de rutas (`root > express > qs`) en npm v1/v2/v3,
  Yarn, Poetry, Composer y Cargo. UI muestra columnas Relación y Ruta.
- [x] Base de avisos `packs/advisories.offline.json` ampliada de 8 a **18
  avisos** con severidad, **CVSS**, vector, CWE y referencia; parser propio +
  schema `Advisory` con `cvss`/`vector`; **importación OSV** (affected/ranges/
  introduced/fixed, severidad, CWE, CVSS 3.1 calculado desde vector) y por
  proyecto en `.compliance-harness/advisories.json`; CLI `--advisories`;
  Tauri `get_advisories_status`, `import_advisories_file`,
  `update_advisories_from_url` (solo HTTPS o loopback, consentimiento
  explícito, 2 MB) y `clear_imported_advisories`; panel F4 en `PentestView`.
- [x] Cadena de suministro: dependencias sin versión fija/comodines/ramas
  dinámicas (npm, Python, Ruby, Composer, Cargo, Gradle), registros/índices
  alternativos (`.npmrc`, `.yarnrc*`, `pip.conf`, `.gemrc`, `nuget.config`,
  `composer.json`, `build.gradle`, `.cargo/config.toml`), scripts de
  instalación sospechosos (`package.json`, `setup.py`) y confusión de
  dependencias npm (`@scope` privado en `.npmrc` resuelto desde otro host en
  `package-lock.json`).
- [x] Comparación de versiones y CVSS 3.1 probadas con casos de varios dígitos,
  prefijo `v`, prerelease y vectores; tests de parsers con fixtures de todos
  los nuevos formatos, importación propia/OSV y cadena de suministro.
- [x] Tests: 5 nuevos de SCA → **9 tests de SCA**, **63 en `harness-native`**;
  Tauri 6, frontend 10. Docs actualizadas y release v0.7.0 + E2E verificado
  (ver registro §11).

### 1.7 Lote nativo 6 — F5 (v0.8.0, 30-dic-2026)

- [x] `crates/native/src/browser.rs` (sin dependencia de Tauri): planificador
  `prepare()` con snapshot HTTP del mismo origen, sesión (cookies/cabeceras),
  CSP, análisis estático de postMessage (HTML + scripts externos del mismo
  origen, hasta 5), 3 payloads canario inertes (script HTML, atributo `"` con
  `<img onerror>`, atributo `'` con `<svg onload>`) con nonce y marcadores
  `data-hx`; sondas reflejadas por parámetro, DOM por fragmento `#` y XSS
  almacenado opcional (envío form-urlencoded + vista + limpieza, mismo origen);
  límites de 8 parámetros y 24 sondas por defecto (máx. 40); `display_url`
  redacta tokens y resume el canario.
- [x] `finalize()` clasifica XSS reflejado/DOM/almacenado confirmado por
  ejecución de `window.__hxHits`, inyección sin ejecución (`*-potential`, se
  omite si otro payload confirmó el mismo contexto), CSP ausente/permisiva y
  `postmessage` (origen comodín `*` y listener sin `event.origin` con sumidero
  DOM); `parse_browser_snapshot()` interpreta la respuesta de WebView2 y
  `cleanup_stored()` ejecuta la limpieza.
- [x] `app/src-tauri/src/xss.rs`: ventana `WebviewWindowBuilder` con label
  `xss-probe-<nonce>` fuera de la capacidad `main`, `incognito(true)`, perfil
  temporal `%TEMP%/harness-xss-<pid>-<nonce>`, navegación solo al origen
  autorizado, sin ventanas emergentes ni descargas, cookies con `set_cookie`,
  `on_page_load`/`eval_with_callback` con timeouts, cancelación entre sondas,
  cierre y borrado del perfil. `run_native_scan` integra el módulo con
  `append_module` y suma su duración; IPC remoto bloqueado por Tauri.
- [x] UI: sexto módulo `Verificación en navegador (WebView2)` en
  `PentestView` con panel de sesión/parámetros/máximo de sondas/fragmento/
  postMessage y XSS almacenado opcional; `store.js` serializa
  `browserOptions`; mock actualizado.
- [x] Tests: 3 de navegador (páginas locales vulnerable y segura, clasificación
  y helpers) + 1 de `append_module` → **67 en `harness-native`**; Tauri 6,
  frontend 10. Docs actualizadas y release v0.8.0 + E2E verificado (registro
  §12).

### 1.8 Lote nativo 7 — F6 (v0.9.0, 30-dic-2026)

- [x] `crates/native/src/wordpress.rs` (módulo `wordpress`, activo por
  defecto; `--no-wordpress` en CLI): detección de versión por meta generator,
  `readme.html`, feed RSS, assets y `wp-includes/version.php` local; plugins y
  temas por HTML/assets/namespaces REST y por `wp-content/plugins|themes`
  (readme `Stable tag`, cabecera PHP, `style.css`); combinación de componentes
  remotos/locales y ubicación preferente local.
- [x] Base local `packs/wordpress.advisories.json` (versión `2026.12-wp-4`, 4
  avisos: Contact Form 7, WP File Manager, Elementor y tema Bricks) +
  override por proyecto `.compliance-harness/wordpress-advisories.json`;
  hallazgos de componente con severidad/CWE/referencia y evidencia sin
  secretos.
- [x] Comprobaciones remotas: `/wp-json/` (namespaces/rutas), usuarios REST,
  ajustes sin auth, Application Passwords, `?author=1..3`, feed RSS
  (`dc:creator`), XML-RPC `system.listMethods` (multicall/wp.*, pingback),
  backups de `wp-config.php` (11 rutas, valores nunca mostrados), `readme.html`,
  listado de `/wp-content/uploads/` con CVs/documentos personales,
  `/wp-content/debug.log` y `/wp-login.php?action=register`.
- [x] Comprobaciones locales (`wp-config.php`): `WP_DEBUG`/`WP_DEBUG_DISPLAY`,
  `DISALLOW_FILE_EDIT`, `FORCE_SSL_ADMIN`, actualizaciones automáticas, salts
  por defecto/ausentes, `$table_prefix` por defecto, Application Passwords sin
  filtro; `wp-content/uploads` con posibles CVs/documentos personales y
  `wp-content/debug.log` en el repositorio.
- [x] UI: séptima tarjeta «WordPress nativo» en `PentestView` con resumen,
  hallazgos y observaciones; `nativeOptions.wordpress` activo por defecto;
  mock actualizado; CLI `--no-wordpress`.
- [x] Tests: 4 nuevos (réplica remota vulnerable, réplica endurecida, repo
  local vulnerable con override de avisos, repo endurecido + sitio no-WP) →
  **71 en `harness-native`**; Tauri 6, frontend 10. Docs actualizadas y release
  v0.9.0 + E2E verificado (registro §13).

### 1.9 Lote nativo 8 — F7 (v0.10.0, 30-dic-2026)

- [x] `crates/native/src/network.rs` (módulo `network`, opt-in con
  `NativeOptions.network` y `networkOptions`, CLI `--no-network`):
  escaneo TCP connect acotado/configurable (host o URL, lista de puertos máx.
  128, timeout 200–3000 ms), bloqueo de hosts link-local/metadatos, banners y
  sondas inofensivas a Redis (`PING`), PostgreSQL (`SSLRequest`),
  MySQL/MariaDB (handshake/versión antigua), Docker API (`GET /version`),
  Elasticsearch (`GET /`) y puertos sensibles (FTP, Telnet, MSSQL, MongoDB,
  Memcached, Docker TLS).
- [x] Dependencias `rustls` 0.23 (ring) y `x509-parser` 0.18: handshake TLS
  1.3/1.2 separado, cifrado negociado y certificado (vencido, próximo a
  vencer, aún no vigente, autofirmado, hostname CN/SAN DNS/IP, firma
  SHA-1/MD5, validez > 398 días); sin claves privadas en evidencia.
- [x] Auditoría local de solo lectura de `Dockerfile*`, `docker-compose*`/
  `compose*` y `.env*`: `privileged`, `cap_add` peligrosas, `user: root`,
  namespaces host, seccomp/AppArmor unconfined, `docker.sock`, API 2375,
  `USER` ausente/root, `ENV DOCKER_HOST` 2375 y base local
  `packs/container.eol.json` (`2026.12-eol`, 13 imágenes) para tags EOL o
  `latest`.
- [x] UI: octava tarjeta «Red, TLS y contenedores» en `PentestView` con panel
  de host, puertos y timeout; `nativeOptions.network` opt-in; mock y CLI
  actualizados.
- [x] Tests: 4 nuevos (Dockerfile/compose/EOL, sondas de servicios con
  servidores locales, TLS con certificado X.509 local, escaneo de puerto
  efímero y validación de hosts) → **75 en `harness-native`**; Tauri 6,
  frontend 10. Docs actualizadas y release v0.10.0 + E2E verificado (registro
  §14).

### 1.10 Lote nativo 9 — F8 (v0.11.0, 30-dic-2026)

- [x] Checklist navegable: búsqueda por ID/título/descripción/nota/herramienta,
  filtros por fase, estado y módulo/herramienta, fases `<details>`
  colapsables con expandir/colapsar todo, contador de ítems visibles y
  progreso global sobre los 70 ítems.
- [x] `NativeFinding.stack` y asignación `assign_finding_stacks` (módulo,
  archivo/lockfile/extensión, origen); filtros de resultados por módulo,
  severidad y stack; agrupación por módulo/severidad/stack/categoría; chips de
  stack; búsqueda ampliada.
- [x] Ficha legal por hallazgo: control CORE sugerido, descripción, modo,
  validación, evidencia esperada, brecha y fuentes de la Ley 21.719 (cita y
  URL BCN) desde el catálogo embebido.
- [x] Exportación del assessment nativo en JSON (assessment + hallazgos
  enriquecidos + referencias de controles), Markdown (resumen, módulos,
  stacks, hallazgos con ficha legal, hipótesis, observaciones, límites) y HTML
  autocontenido sin JavaScript con escape de contenido.
- [x] Historial SQLite `native_assessments`: guarda assessment, módulos,
  conteos y opciones saneadas (sin sesiones A/B, tokens, cabeceras/cuerpos de
  flujos, sesión de navegador ni campos/limpieza de XSS almacenado); comandos
  Tauri de listar/obtener/eliminar/limpiar; sección de historial en la UI con
  abrir, comparar, retest dirigido (objetivo/módulos/config no sensible y
  autorización obligatoria) y eliminar/limpiar; mock actualizado.
- [x] Diff entre ejecuciones: `diffNativeAssessments` por identidad estable
  (sin id/línea), auto-línea base anterior del mismo objetivo/repositorio o
  seleccionada, con tarjetas de nuevos, persistentes y resueltos.
- [x] Tests: 1 nativo nuevo (stack por módulo/archivo/origen → **76 en
  `harness-native`**), 1 Tauri nuevo (historial nativo + saneo de opciones →
  7), 3 frontend nuevos (diff/agrupación/stack y exportaciones nativas JSON/
  Markdown/HTML → 13). Docs actualizadas y release v0.11.0 + E2E verificado
  (registro §15).

### 1.11 Lote nativo 10 — F9 (v0.12.0, 30-dic-2026)

- [x] `crates/native/src/gitdiff.rs`: diff Git local con `git2` en solo lectura
  entre `base`/`head` (ramas, tags, commits, `HEAD~N`); default `HEAD~1..HEAD`
  o árbol vacío si HEAD es el primer commit; head sin base compara `HEAD..head`.
  Clasifica deltas (added/modified/deleted/renamed/copied/typechange/other),
  lista hasta 500 archivos (`truncated`) y cruza hallazgos actuales por archivo
  (`oldPath` incluido). No-git devuelve observación; ref inválida devuelve error
  de módulo.
- [x] Integración `NativeOptions.git_diff`/`git_options`, módulo `gitdiff`
  (orden 4, opt-in), `NativeAssessment.git_diff`; UI con panel base/head,
  sección de diff Git, chip de archivo modificado por hallazgo y clasificación
  de hallazgos resueltos re-ejecutados sobre cambios en el diff F8; mock y
  sanitización de opciones actualizados.
- [x] `crates/native/src/sarif.rs`: SARIF 2.1.0 con reglas deduplicadas,
  niveles error/warning/note, ubicaciones archivo/línea/URL, huellas FNV-1a
  estables, propiedades (CWE/control/stack/evidencia) y metadatos/diff Git;
  exportación SARIF en UI/mock (`buildNativeSarif`) y en exportaciones
  Markdown/HTML/JSON cuando hay diff Git.
- [x] CLI `native-scan` estable: `--format json|sarif|text`, `--output`,
  `--fail-on <nivel|never>` (código 3), `--version`, `--network` +
  `--network-host`/`--network-ports`/`--network-timeout-ms`,
  `--git-diff`/`--git-base`/`--git-head`, códigos 0/1/2/3 documentados.
- [x] `docs/guide.md` (uso GUI/CLI/CI, privacidad, límites, modelo de amenazas
  SSRF/scope/DoS/ejecución/secretos/cadena de suministro) y guía de atribución
  por familia de reglas en `NOTICE.md` con procedimiento al portar reglas.
- [x] Tests: 5 nativos nuevos (3 gitdiff + 2 SARIF → **81 en `harness-native`**),
  2 frontend nuevos (SARIF y clasificación diff Git → **15**); CLI verificado
  sobre repo Git temporal (text/json/sarif, `--output`, `--fail-on` 3, formato
  inválido 2, sin autorización 1). Docs actualizadas y release v0.12.0 + E2E
  verificado (registro §16).

### 1.12 Lote nativo 11 — F10 (v0.13.0, 30-dic-2026)

- [x] `app/src-tauri/tauri.conf.json`: publisher/copyright, CSP de producción
  estricta + `devCsp` para Vite, configuración `plugins.updater` (pubkey
  miniSign de desarrollo + endpoint HTTPS placeholder `.invalid`, modo pasivo
  Windows) y `capabilities/default.json` con `updater:default`/`process:default`
  solo para la ventana `main`.
- [x] Backend: plugins updater/process; hardening de seguridad
  (`validate_export_target` 25 MB/ruta, `validate_open_url` parseado,
  `network::is_blocked_host` reutilizado en `web`/`sca`, sin redirecciones en
  descarga de avisos y bloqueo de metadatos/link-local); tests Tauri 8 y nativo
  82.
- [x] UI de actualizaciones: botón en sidebar, modal `UpdateDialog.vue`,
  acciones/store (`checkForUpdates`/`installUpdate`, progreso y error
  controlado), `api.js` con plugins updater/process y `getVersion`; mock
  devuelve resultado demo sin actualizador real.
- [x] Distribución: `.github/workflows/ci.yml` (tests matrix + bundles
  Windows/Linux/macOS con firma condicional), `scripts/update-manifest.mjs`
  (manifiesto `latest.json` semver/HTTPS/firmas), `docs/distribution.md`.
- [x] Rendimiento: `crates/native/tests/perf_large_repo.rs` ignorado por
  defecto; resultado local medido (10.101 archivos, lockfile 127.731 bytes,
  2.000 dependencias truncadas, 1 hallazgo, assessment ~14 s, test ~57 s).
- [x] Seguridad: `docs/security-review.md` con revisión, hallazgos SEC-F10-01 a
  08, remediaciones, evidencia y riesgos residuales.
- [ ] Pendiente operativo (requiere credenciales/entornos externos): publicar
  feed real firmado, ejecutar workflow CI en GitHub para macOS/Linux y firmar
  builds con certificados reales.

### 1.13 Refinamiento del detector de infracciones (v0.14.0, 30-dic-2026)

- [x] **Evidencia y contexto redactados** (`rules/common.rs`):
  `redact_sensitive_line` enmascara valores entrecomillados/sin comillas tras
  claves sensibles (incluidas prefijadas `DB_PASSWORD`, `JWT_SECRET`,
  `STRIPE_API_KEY` y JSON citado), `Bearer`, claves `sk_live_*`/AWS/GitHub/
  Google/JWT; `trim_evidence` y `build_context` la aplican; mock
  `demo-report.json` actualizado sin secreto.
- [x] **Sentencias lógicas multilínea** (`logical_lines`): une continuaciones
  por paréntesis/corchetes/llaves de objetos de datos, `\`, comas u operadores
  finales; `block_opener` evita concatenar cuerpos de callbacks/funciones; tope
  de 40 líneas/4000 caracteres ante entradas malformadas.
- [x] **Taint por scope, parámetros y destructuring**: `is_scope_boundary` +
  `function_parameters` reinician taint por función y marcan parámetros
  sensibles; `assignment_targets` soporta asignación simple, destructuring JS
  objeto/arreglo y asignaciones múltiples; nombres de variable/campo sensibles
  cuentan como pista; `strip_static_strings` conserva plantillas, claves JSON y
  subíndices (`"email":`, `user["email"]`).
- [x] **Menos falsos positivos:** claves/valores de credenciales se buscan en
  código visible (no en mensajes estáticos con `token=…`); redacción y
  placeholders cubren `redacted`/`sample`/`fake_*`/valores repetidos.
- [x] **Retención:** `sql_statements` agrupa `DELETE`/`TRUNCATE` SQL
  multilínea; `contains_identifier` exige límites de identificador
  (`border`/`reorder` ya no coinciden con `orders`).
- [x] **PHP y catálogo ampliado:** `.php` en `SUPPORTED_EXTENSIONS`/lenguaje;
  sinónimos nuevos de RUT/contacto/credenciales/salud; sumideros ampliados
  para PHP/WordPress, JS/Python/Ruby/Go/Java, `session[...]`, cache, archivo,
  CSV, HTTP y sanitizadores (`cifrar`, `anonimizar`); `admin_context` reconoce
  funciones PHP.
- [x] **Pruebas:** 6 tests de escáner nuevos (redacción/claves
  prefijadas/JSON, multilínea + callbacks, destructuring/claves/subíndices,
  falsos positivos entre scopes/mensajes estáticos, retención SQL/límites,
  PHP) → **28 tests de escáner, 34 en `crates/core`**. Mock y docs
  actualizados; versión 0.14.0.
- [x] Release v0.14.0 reconstruido con ejecutable e instaladores NSIS/MSI,
  CLI y E2E WebView2/CDP verificados (registro §18).

> Nota de seguridad: los tests no deben contener payloads ejecutables literales
> (etiquetas PHP + `eval` + superglobales, etc.) para evitar cuarentenas de
> antivirus. Las reglas que detectan funciones peligrosas se prueban con
> fragmentos generados en memoria o fixtures inertes.

---

## 2. Decisiones vigentes

1. **Cero dependencias de binarios del sistema.** Nada de `PATH`, `pip`, `npm`,
   `gem`, `npx` ni herramientas externas en tiempo de ejecución.
2. **Todo nativo en Rust + WebView2/WebView de Tauri**, offline por defecto.
3. **Multi-stack, no “Rails con extras”.** Rails es el primer perfil profundo
   (caso EVA), pero el motor es genérico: checks HTTP universales + perfiles de
   stack + reglas por lenguaje. El módulo se llama **Whitebox multi-stack**.
4. **Reutilización con licencia:** crates/proyectos MIT/Apache-2.0 con
   atribución (`NOTICE`); copyleft (GPL/AGPL) no se enlaza, se reimplementa
   limpio; herramientas comerciales no se decompilan. REA (`morluto/rea`) es
   solo herramienta de I+D en laboratorio, nunca dependencia del producto.
5. **Pentesting responsable:** autorización explícita, alcance delimitado,
   rate limit, timeouts, sin exploits automáticos ni fuerza bruta destructiva.
6. **Evidencia redactada:** nunca guardar secretos completos, cookies de
   sesión ni credenciales en reportes.

---

## 3. Plan por fases

### F0 — Cerrar el lote nativo 1 (P0, completado 29-dic-2026)

**Objetivo:** el modo Pentesting deja de depender del `PATH` y ejecuta cuatro
módulos nativos con UI, tests y build verificado.

Alcance:

- [x] Compilar `harness-native` y dejar `cargo test` verde (13 tests):
  - `web`: validación de URL, fetch con redirecciones solo mismo origen,
    cabeceras/cookies/CSP/HSTS, CORS (GET + OPTIONS), CSRF heurístico, sondas
    GET seguras (`.git`, `.env`, Rails, WordPress, Spring, dumps), fingerprint.
  - `whitebox`: detección de stack multi-stack, rutas Rails, reglas Ruby/Rails,
    JS/TS, Python, PHP, Java/Kotlin, C#, Go.
  - `secrets`: reglas de proveedores + credenciales hardcodeadas + bcrypt,
    árbol de trabajo e historial Git con `git2`, redacción y deduplicación.
  - `sca`: parsers `Gemfile.lock`, `package-lock.json`, `yarn.lock`,
    `pnpm-lock.yaml`, `requirements*.txt`, `pyproject.toml`, `composer.lock`,
    `go.mod`, `Cargo.lock`, `packages.lock.json`, `*.csproj`; avisos offline;
    cadena de suministro (Gemfile HTTP, package.json remoto, TLS de gestores).
- [x] Tauri: `run_native_scan(target, repo, options, authorized)` y eliminar
  `list_pentest_tools` / `run_pentest_tool` (adaptadores PATH).
- [x] Frontend `PentestView`: tarjetas de módulos nativos, selección de
  módulos, objetivos URL/repositorio, autorización, stacks detectados,
  hallazgos por severidad, observaciones, rutas y dependencias.
- [x] Store/API/mocks actualizados (`runNativeScan`), sin referencias a
  “Instalada / No instalada”.
- [x] Checklist ampliada en `packs/pentest.checklist.json` (12 fases/70 ítems):
  - laboratorio/backups/sesiones A/B y drift de esquema;
  - endpoints dev/paneles (Rails, Sidekiq, Actuator, etc.);
  - IDOR/BFLA con IDs no numéricos, tokens y carreras;
  - cripto/backups/TLS de BD/cadena de suministro;
  - fase whitebox multi-stack;
  - fase WordPress;
  - fase retest/verificación/limpieza.
- [x] `docs/scope.md`, `docs/architecture.md`, README, `NOTICE.md` y
  `docs/plan.md` actualizados con la suite nativa.
- [x] Build release + E2E real (v0.3.0, ejecutado 29-dic-2026):
  - repo demo: stacks Rails/Express/Python detectados, 5 rutas Rails, 3
    hallazgos de secretos (incluido historial Git redactado), 5 de SCA
    (ejs/lodash/PyYAML/express/requests);
  - servidor local: 16 hallazgos web (cabeceras, cookies, CORS, CSRF, `.git`,
    `.env`, `/rails/info/routes`, `/sidekiq`, `X-Powered-By`, `Server`);
  - total 29 hallazgos en 1,5 s; filtros por módulo/severidad OK; rechazo sin
    autorización (UI y backend); persistencia de PT-70 tras recargar y reabrir
    desde Historial; sin errores de consola.

**Criterio de aceptación:** `cargo test` de core, nativo y Tauri en verde;
`npm test` y `npm run build` OK; release lanzado y E2E sin errores; ninguna
referencia a herramientas externas en la UI.

### F1 — Motor HTTP y sesiones avanzado (P0, implementado 29-dic-2026; reanudación persistente pendiente)

**Objetivo:** cubrir la brecha principal frente al pentest real (authN/authZ,
multi-tenant, lógica) sin salir de Rust.

- [x] Gestor de sesiones (`engine.rs`): perfiles A/B, cookies aisladas por
  sesión, cabeceras personalizadas, Bearer/JWT y cosecha de token CSRF (meta,
  campos ocultos, cookies `XSRF-TOKEN`/`csrftoken`).
- [x] Importar sesiones desde JSON (selector de archivo en la app) o texto
  pegado de cookies/cabeceras; sin envío de la sesión a terceros.
- [x] Matriz de autorización: rol × endpoint × método, diferencial A/B,
  detección de BFLA en rutas privilegiadas y observaciones de diferencia.
- [x] IDOR/BOLA: IDs numéricos (vecino), no numéricos (`Nx`), UUID y
  placeholders (`:id`, `{id}`, `<id>`); evidencia con estado/bytes/huella sin
  exponer cuerpos; solo GET/HEAD para no mutar estado.
- [x] Mass assignment: fusión base + campos sensibles, verificación antes y
  después (JSON/texto) y rollback con `restoreFields` o valores originales.
- [x] CSRF activo (formularios POST sin campo token, valores de prueba, sin
  credenciales reales), open redirect (6 parámetros + `Referer`), preflight
  CORS (método DELETE), métodos permitidos (`OPTIONS`/`TRACE`), rate limit con
  ventana configurable (`rateLimitRequests`), `429`/`Retry-After` y prueba de
  bypass con `X-Forwarded-For` rotativo tras el 429.
- [x] Flujos multi-paso (pasos con variables `{{var}}`/`{{csrf}}`, extracción
  regex/Location, cookies absorbidas, replay del último paso para detectar
  tokens de un solo uso) y carreras controladas (envío paralelo, concurrencia
  máx. 10, resumen de estados y recordatorio de limpieza).
- [~] Rate limiting propio por pausa mínima, presupuesto de solicitudes,
  cancelación cooperativa y registro de solicitudes con query sensible
  redactada. La **reanudación persistente** (checkpoint a disco) no se
  implementó: se conserva la configuración en memoria y se puede re-ejecutar.
- [x] Fixtures locales en Rust (`fixtures.rs`, solo tests) con roles/tenants,
  estado de perfil/cupón/reset/rate-limit y modo vulnerable/endurecido; 12
  pruebas de integración en `f1_tests.rs`; sin objetivos externos.
- [x] Documentación y UI del módulo (`PentestView`, `store.js`, mock).
- [x] E2E del release v0.4.0 verificado (ver registro §8).

**Aceptación:** la suite local `crates/native` reproduce de forma genérica y
sin Rails los casos EVA equivalentes: matriz de roles/BFLA, IDOR/BOLA con ID no
numérico, CSRF de login, open redirect, rate limit con bypass por
`X-Forwarded-For`, carreras, replay de token, mass assignment y CORS/métodos,
en versión vulnerable y endurecida.

### F2 — Whitebox multi-stack con AST (P0/P1, implementado 29-dic-2026)

- [x] Incorporar `tree-sitter` 0.25 y gramáticas: Ruby, JS/TS/TSX, Python,
  PHP, Java, C#, Go (`syntax.rs`: parsing tolerante a errores y extracción de
  scopes con parámetros y parámetros anotados).
- [x] Extractores de rutas por framework (`routes_ast.rs`): Rails
  (`config/routes.rb` con namespace/scope/resources anidados), Express/Fastify,
  NestJS, Next.js (API routes), Django (`urls.py`), Flask/FastAPI, Laravel,
  Spring, ASP.NET (atributos y minimal APIs) y Go. Cada ruta lleva `handler` y
  `framework`.
- [x] Catálogo de sumideros por lenguaje con taint-lite por scope
  (`taint.rs`): propagación de variables derivadas de fuentes de petición
  dentro de cada función/método/lambda, sanitización de literales sin
  interpolación (conserva `#{}`, `${}`, f-strings y `$var` PHP), exclusiones
  para consultas parametrizadas y dedupe con las reglas regex de F0.
- [x] Correlación ruta→controlador→vista/sink (`correlation.rs`): resuelve
  handlers por rango o por nombre de acción, incluye vistas Rails
  (ERB/HAML/SLIM), genera hipótesis con clave estable `h-<fnv64>` / `HYP-000n`
  y ledger SQLite (`hypotheses`) con estados Abierta/Confirmada/Descartada/
  Corregida + nota, comandos Tauri `list_hypotheses` / `save_hypothesis_state`
  y tabla editable en `PentestView`.
- [x] Perfiles de configuración/cripto por stack (`config_profiles.rs`):
  Rails (`production.rb` force_ssl/log_level/session, `database.yml` TLS,
  inicializadores CSP/CORS), Django `settings.py` (DEBUG, ALLOWED_HOSTS, CORS,
  cookies, SSL, X-Frame-Options), Laravel `.env`/`config/*.php` (APP_DEBUG,
  cookies, CORS), Spring (`application*.properties|yml`: Actuator, errores,
  datasource TLS, cookies, consola H2), ASP.NET (`web.config`,
  `appsettings*.json`: customErrors, debug, cookies, trace, TLS SQL Server,
  DetailedErrors). Evidencia redactada y dedupe por archivo+línea+categoría.
- [x] Reglas Rails en AST: HTML safe/raw, `send/constantize`, `YAML.load`,
  `Marshal`, `ERB.new`, SQL interpolado, `find` con taint, redirect, SSRF,
  path traversal, command injection, etc. (conviven con las reglas regex).
- [x] Documentar limitaciones: taint-lite intra-archivo/intra-scope, sin flujo
  interprocedural ni entre archivos; extractores y perfiles cubren patrones
  comunes, no todas las variantes de cada framework; los hallazgos son
  indicios `potential` a validar manualmente.
- [x] 22 tests unitarios nuevos (3 sintaxis, 6 rutas, 6 taint, 5 perfiles, 2
  correlación) + 3 pruebas de integración multi-stack (55 en total en
  `harness-native`); E2E del release v0.5.0 con ledger persistente (ver
  registro §9).

### F3 — Secretos e historial Git (P0/P1, implementado v0.6.0 29-dic-2026)

- [x] Ampliar reglas inspiradas en Nosey Parker/Titus (Apache-2.0, atribución
  en `NOTICE`): proveedores cloud, bases de datos (credenciales en URL),
  CI/CD, claves privadas, patrones personalizados.
- [x] Filtro de entropía y contexto (archivo, extensión, comentario) para
  reducir falsos positivos; allowlist por proyecto y reglas personalizadas.
- [x] Historial Git: ramas, tags, remotos, stash, commits eliminados
  (reflog), blobs grandes, dumps SQL con PII, `.env`, `master.key`,
  `wp-config` backups; límites de rendimiento (500 commits / 6000 blobs /
  2 MB por blob / 200 hallazgos).
- [x] Evidencia: nunca mostrar valor completo; incluir hash corto, ruta,
  commit y línea.
- [x] Tests con repositorios Git sintéticos (árbol, historial, ramas, tags,
  reflog, blobs grandes y dump SQL).

### F4 — SCA offline ampliado (P1, implementado v0.7.0 30-dic-2026)

- [x] Más ecosistemas/lockfiles: `uv.lock`, `Pipfile.lock`, `poetry.lock`,
  `deno.lock`, `bun.lockb`/`bun.lock`, `gradle.lockfile`, `packages.config`,
  `Podfile.lock`, `mix.lock`, `pubspec.lock`, `composer.lock` completo.
- [x] Base de avisos más amplia (18 embebidos con CVSS/vector/CWE) e
  importación manual de JSON propio/OSV por proyecto, CLI y UI, más
  actualización online HTTPS bajo consentimiento (límite 2 MB).
- [x] Severidad/CVSS/vector/CWE/referencia en hallazgos; distinguir directa vs
  transitiva (`direct`) y ruta de dependencia (`path`) con BFS cuando el
  lockfile expone el grafo.
- [x] Detección de dependencias sin fijar versión, registries/índices
  alternativos, scripts de instalación sospechosos y confusión de
  dependencias npm.
- [x] Tests de comparación de versiones/CVSS y parseo con fixtures de todos los
  nuevos formatos (9 tests de SCA; 63 en `harness-native`).

### F5 — Verificación en navegador con WebView2/WebView (P1, implementado v0.8.0 30-dic-2026)

- [x] Ventana aislada (sin acceso al filesystem de la app) para cargar páginas
  objetivo con sesión: label fuera de la capacidad `main`, incógnito, perfil
  temporal propio, navegación solo al origen autorizado, sin ventanas
  emergentes ni descargas; cookies de sesión con `set_cookie`; IPC remoto
  bloqueado por Tauri.
- [x] Detección de XSS reflejado/almacenado/DOM con payloads canario inertes y
  verificación de ejecución (nonce), CSP y `postMessage`.
- [x] Captura de evidencia mínima (marcador, URL redactada, nodo DOM del
  canario; sin cuerpos ni datos de terceros) y limpieza de datos de prueba
  (perfil temporal + `cleanupUrl` opcional).
- [x] Nunca ejecutar código del repositorio analizado; solo páginas del
  objetivo autorizado (mismo origen).
- [x] Tests con páginas locales controladas (vulnerable y segura) en
  `harness-native` y E2E WebView2 real.

### F6 — WordPress nativo (P1, implementado v0.9.0 30-dic-2026)

- [x] Detección de versión, plugins y temas por HTML, readme, feed, assets,
  REST y `wp-includes/version.php` local.
- [x] REST `/wp-json` (usuarios, ajustes, application passwords), enumeración
  de usuarios (`?author=`, feeds), XML-RPC/pingback (`system.listMethods`),
  backups `wp-config`, `readme.html`, CVs/uploads expuestos y `debug.log`.
- [x] Avisos locales de plugins/temas (`packs/wordpress.advisories.json` +
  override de proyecto `.compliance-harness/wordpress-advisories.json`).
- [x] Checks de configuración (`WP_DEBUG`, `DISALLOW_FILE_EDIT`,
  `FORCE_SSL_ADMIN`, actualizaciones automáticas, salts, prefijo,
  `users_can_register` en remoto, app passwords, uploads y debug.log).
- [x] Checklist WordPress específica (ya en F0) y pruebas contra réplica local
  (remota y de repositorio, vulnerable y endurecida).

### F7 — Red, TLS y contenedores nativos (P1/P2, implementado v0.10.0 30-dic-2026; Cloud/AWS diferido)

- [x] Escáner TCP/TLS en Rust (connect scan configurable, banners, TLS
  versiones/cifrados/certificado con `rustls` + `x509-parser`).
- [x] Detección de servicios sensibles y TLS débil; sin escaneo de 95k NVTs.
- [x] Contenedores/Docker: socket expuesto, `--privileged`, capabilities,
  usuario root, imágenes base EOL (solo lectura, opt-in local).
- [x] Bases de datos: puertos expuestos, TLS desactivado (PostgreSQL
  `SSLRequest`, Redis/MySQL sin TLS) y versión/privilegios básicos de
  MariaDB/PostgreSQL/Redis cuando el usuario autoriza el host (Redis sin auth
  CRÍTICO, auth sin TLS ALTO; PostgreSQL sin TLS ALTO; MySQL/MariaDB versión
  antigua).
- [ ] Cloud/AWS: módulo nativo futuro con credenciales opt-in y permisos de
  solo lectura; nunca por defecto (diferido, fuera de este lote).

### F8 — Checklist, UX y evidencia de la suite nativa (P1, implementado v0.11.0 30-dic-2026)

- [x] Checklist ampliada terminada y navegable (búsqueda, filtros, fases
  colapsables, progreso).
- [x] Resultados nativos: filtros por módulo/severidad/stack, agrupación,
  exportación JSON/Markdown/HTML del assessment.
- [x] Historial de assessments nativos en SQLite con diff entre ejecuciones y
  retest dirigido.
- [x] Relación de cada hallazgo con controles CORE (cuando aplique) y ficha
  legal.
- [x] Ledger de hipótesis con estados y evidencia (persistido por repositorio
  desde F2 y exportado en Markdown/HTML del assessment).

### F9 — Retest, CI y documentación (P2, implementado v0.12.0 30-dic-2026)

- [x] Diff Git por rama/commit y re-ejecución de checks sobre hallazgos
  corregidos (módulo `gitdiff`, cruce con hallazgos y marca de resueltos
  re-ejecutados sobre archivos modificados).
- [x] Exportación SARIF/JSON para CI y comando CLI `native-scan` estable
  (`--format`, `--output`, `--fail-on`, `--version`, flags de red/Git).
- [x] Guía de uso, privacidad, límites y modelo de amenazas del propio scanner
  (SSRF/scope/DoS contra el objetivo) en `docs/guide.md`.
- [x] `NOTICE.md` con dependencias, inspiraciones y guía de atribución por
  familia de reglas/regla portada y procedimiento de incorporación.

### F10 — Distribución y calidad continua (P2, implementado v0.13.0 30-dic-2026)

- [x] Instaladores Windows (NSIS/MSI) y builds macOS/Linux con CI
  (`.github/workflows/ci.yml`, `bundle.publisher`/`copyright`; builds locales
  Windows verificados y bundles CI configurados para Ubuntu/macOS).
- [x] Firma de código/notarización (cuando haya certificados): workflow
  condicional Authenticode (PFX→store→config temporal con
  `certificateThumbprint`/timestamp) y variables Apple de firma/notarización;
  guía en `docs/distribution.md`. Sin certificados en este entorno.
- [x] Autoactualización de la app y packs/avisos embebidos:
  `tauri-plugin-updater` + `tauri-plugin-process`, diálogo Actualizaciones en
  sidebar, clave pública miniSign, endpoint HTTPS placeholder `.invalid`,
  descarga/instalación opt-in con progreso y reinicio; generador/validador de
  manifiesto `scripts/update-manifest.mjs` y guía de feed real.
- [x] Pruebas de rendimiento en repos grandes: `perf_large_repo.rs` (10.000
  docs + 100 Python + `package-lock.json` de 2.500 paquetes) con cota de 60 s y
  validación de topes; resultado local en §17.
- [x] Revisión de seguridad del backend (`docs/security-review.md`): CSP
  estricta + devCsp, validadores de exportación/enlaces/URLs de avisos y web,
  bloqueo de redirecciones SSRF, capacidades acotadas y revisión de
  redacción/aislamiento; tests de regresión.

---

## 4. Backlog priorizado (resumen)

| ID | Tema | Prio | Estado | Depende de |
|---|---|---|---|---|
| F0 | Cerrar suite nativa 1 (web/whitebox/secrets/sca/UI/checklist) | P0 | [x] | — |
| F1 | HTTP/sesiones, roles/tenant, IDOR/BOLA, CSRF/rate limit/carreras | P0 | [~] | F0 |
| F2 | Whitebox multi-stack AST + perfiles por framework | P0/P1 | [x] | F0 |
| F3 | Secretos/Git ampliado (reglas NP/Titus, rendimiento) | P0/P1 | [x] | F0 |
| F4 | SCA offline ampliado + base de avisos actualizable | P1 | [x] | F0 |
| F5 | WebView2 XSS/DOM/CSP | P1 | [x] | F1 |
| F6 | WordPress nativo | P1 | [x] | F0 |
| F7 | Red/TLS/contenedores/BD (cloud futuro) | P1/P2 | [x] | F0 |
| F8 | UX/resultados/historial/exportación nativa | P1 | [x] | F0 |
| F9 | Retest Git, SARIF/CI, docs/amenazas | P2 | [x] | F1–F3 |
| F10 | Instaladores, firma, updates, rendimiento | P2 | [x] | F0–F4 |

---

## 5. Riesgos y mitigaciones

| Riesgo | Mitigación |
|---|---|
| Falsos positivos de antivirus por fixtures de test (ocurrió con un ejemplo PHP en `whitebox.rs`) | Sin payloads ejecutables literales en el repo; tests con fragmentos generados en memoria o fixtures inertes; revisar antes de commit. |
| Escaneo activo contra terceros por error | Autorización obligatoria, validación de URL/host, mismas-origen en redirecciones, rate limit, timeouts, registro de solicitudes. |
| Licencias incompatibles al reutilizar código open source | Matriz de licencias; MIT/Apache con atribución; copyleft solo reimplementación limpia; `NOTICE`. |
| Avisos SCA desactualizados | Base local versionada + importación manual/actualización opt-in; mostrar fecha/versión de la base. |
| Falsos positivos whitebox/secretos | Severidad `potential`, evidencia redactada, allowlist, límites y revisión manual; tests de calibración. |
| WebView2 ausente en algún Windows | Detectar y mostrar requisito/instalador oficial; degradar F5 sin romper el resto. |
| Alcance demasiado grande | Fases con criterios de aceptación; F0 cerrado antes de abrir F5/F7. |

---

## 6. Próximos pasos inmediatos (siguiente iteración: abrir F1)

1. [x] Compilar y corregir `crates/native`; ejecutar sus tests (13 en verde).
2. [x] Integrar `harness-native` en `app/src-tauri` y retirar adaptadores PATH.
3. [x] Reescribir `PentestView` y store/mock para la suite nativa.
4. [x] Ampliar checklist a 70 ítems y actualizar snapshots.
5. [x] Ejecutar `cargo test` (core 28, native 13, Tauri 5), `npm test` (10) y
   `npm run build`.
6. [x] Rebuild release y E2E real; actualizar README/scope/architecture/plan.
7. [x] F1 implementado y verificado con suite de integración local (§8).
8. [x] F2 implementado y verificado (whitebox AST + ledger de hipótesis, §9).
9. [x] F3 implementado y verificado (secretos e historial Git ampliado, §10).
10. [x] F4 implementado y verificado (SCA offline ampliado, §11).
11. [x] F5 implementado y verificado (verificación XSS en WebView2 aislado, §12).
12. [x] F6 implementado y verificado (WordPress nativo, §13).
13. [x] F7 implementado y verificado (red/TLS/contenedores, §14).
14. [x] F8 implementado y verificado (UX/resultados/historial/exportación
   nativa, §15).
15. [x] F9 implementado y verificado (retest Git/SARIF/CI/documentación y
   modelo de amenazas, §16).
16. [x] F10 implementado y verificado (distribución, firmas condicionales,
   autoactualización, rendimiento, revisión de seguridad y CI; §17).
17. [x] Plan F0–F10 completado y refinamiento del detector v0.14.0 verificado
   (§18). Próximos pasos sugeridos: ejecutar el workflow
   CI en GitHub para validar bundles macOS/Linux, configurar secretos de firma y
   feed de actualización real, y abordar mejoras menores pendientes de F1:
   reanudar análisis cancelados con checkpoint persistente (hoy se re-ejecuta
   con la configuración en memoria)
   y taint interprocedural/entre archivos en F2. En F4 queda como mejora futura
   importar también NVD/GitHub Advisories en formatos nativos (hoy OSV y el
   esquema propio) y rutas de dependencia en lockfiles sin grafo explícito. En
   F5 quedan como mejoras: pruebas de postMessage en tiempo de ejecución (hoy
   análisis estático), soporte de interacción con formularios/flujos más allá
   del envío almacenado simple e inyección de cabeceras Authorization en la
   ventana WebView (hoy solo cookies; Bearer se aplica en las solicitudes HTTP
   del plan). En F6 quedan como mejoras: ampliar la base local de avisos
   WordPress (hoy 4 entradas), validar plugins/temas por hash contra el paquete
   oficial (PT-67) e inspeccionar contenido de documentos en uploads (hoy solo
   nombre/extensión y listados). En F7 quedan como mejoras: Cloud/AWS opt-in
   con permisos de solo lectura (diferido), detección de TLS 1.0/1.1 y suites
   CBC/RC4 (rustls solo negocia TLS moderno), escaneo/concurrencia para
   muchos puertos, auditoría de Kubernetes/Compose avanzado y verificación de
   TLS de PostgreSQL/MySQL más allá del nivel de protocolo. En F8 quedan como
   mejoras: diff por cambio de evidencia con similitud (hoy la identidad incluye
   evidencia y un cambio de evidencia cuenta como nuevo+resuelto), exportación
   PDF/SARIF (SARIF previsto en F9), restauración de sesiones para retest de los
   módulos authz/navegador (hoy se ingresan de nuevo por seguridad), paginación/
   purga automática del historial de assessments y ficha legal ampliada con
   sanciones/plazos del catálogo. En F9 quedan como mejoras: incluir cambios sin
   commit del árbol de trabajo en el diff Git, agrupación SARIF por CWE/taxonomía
   y baseline de SARIF para CI, escape/atajo para reglas personalizadas, y un
   escaneo de secretos acotado al rango del diff en lugar de solo marcar
   hallazgos actuales.

---

## 7. Registro de verificación — v0.3.0 (29-dic-2026)

- `crates/core`: `cargo test` → 28 tests OK (2 unitarios + 4 grafo + 22
  escáner).
- `crates/native`: `cargo test` → 13 tests OK; `native-scan` CLI ejecutado
  contra repositorio fixture + servidor local → 29 hallazgos (web 16, whitebox
  5, secretos 3, SCA 5), 5 rutas, 5 dependencias, 12 observaciones.
- `app/src-tauri`: `cargo test` → 5 tests OK (4 SQLite + 1 checklist embebida).
- `app`: `npm test` → 10 tests OK; `npm run build` OK.
- `npx tauri build --no-bundle` → release v0.3.0, exe 18.964.992 bytes
  (12:27:05), dist `index-B_7qUpFv.js` / `index-BN0-cKAy.css` (12:11:56).
- E2E WebView2/CDP sobre el release: escaneo de repo demo, Pentesting (4
  módulos, badges, 12 fases/70 ítems, sin “Instalada/No instalada”), ejecución
  (29 hallazgos, 3 stacks, 3 detalles colapsables), filtros web=16 /
  críticos=4, backend rechaza `authorized=false`, persistencia de PT-70
  (`done` + nota) tras recargar y reabrir desde Historial, botón deshabilitado
  sin autorización; `consoleErrors: []`.
- Limpieza: sin procesos de la app ni servidores de prueba; puertos 9225/8791
  libres; `%APPDATA%\cl.compliance.harness.desktop` eliminado.
- Nota: el E2E se ejecutó con un fixture temporal fuera del repositorio
  (creado en `%TEMP%`), eliminado al terminar; no quedan secretos ni datos de
  prueba en el repo.

---

## 8. Registro de verificación — v0.4.0 / F1 (29-dic-2026)

- `crates/native`: `cargo test` → **30 tests OK** (13 base + 5 `engine` + 12
  integración F1 en modo vulnerable y endurecido). La prueba de rate limit
  comprueba además que la query `token=secreto-e2e` queda como
  `token=REDACTADO` en observaciones, hallazgos, registro y que no aparece en
  claro.
- `crates/core`: sin cambios; 28 tests OK en la verificación anterior.
- `app/src-tauri`: `cargo test` → 5 tests OK; nuevos comandos
  `cancel_native_scan` y `read_text_file` (prueba de compilación/registro).
- `app`: `npm test` → 10 tests OK; `npm run build` OK (dist
  `index-BZWfO2x_.js`, `index-DCXjTYIP.css`, `backend-CaTidEJt.js`).
- `npx tauri build --no-bundle` → release v0.4.0,
  `compliance-harness-desktop.exe` 19.587.072 bytes (13:37:40).
- E2E F1 WebView2/CDP sobre el release final (servidor local 127.0.0.1:8792 y
  repo fixture temporal):
  - badges "5 módulos nativos", 5 tarjetas, configuración authz oculta hasta
    activar el módulo;
  - fase A: solo Whitebox → 5 rutas Rails extraídas; autocompletar endpoints
    GET (6 líneas, sin verbos de escritura);
  - fase B (5 módulos, sesiones viewer/admin, endpoints `/admin/users` y
    `/api/projects/1`, rate limit `/api/limited?token=secreto-e2e`):
    **20 hallazgos** (web 7, authz 10, whitebox 1, secretos 0, SCA 2), 4 filas
    de matriz, 31 solicitudes registradas, token redactado en observaciones y
    registro (sin aparición en claro), filtro por módulo authz = 10;
  - cancelación cooperativa en una segunda ejecución: resultados parciales con
    observación "detenido: cancelado por el usuario; 0 solicitud(es)
    ejecutadas de 150 de presupuesto";
  - botón deshabilitado sin autorización; `consoleErrors: []`.
- Limpieza: app y servidor detenidos, puertos 9225/8792 libres,
  `%APPDATA%\cl.compliance.harness.desktop` y fixture temporal en `%TEMP%`
  eliminados. No quedan sesiones, tokens ni datos de prueba en el repo.

---

## 9. Registro de verificación — v0.5.0 / F2 (29-dic-2026)

- `crates/native`: `cargo test` → **55 tests OK** (30 previos + 22 unitarios
  F2: 3 `syntax`, 6 `routes_ast`, 6 `taint`, 5 `config_profiles`, 2
  `correlation` + 3 integración multi-stack `f2_tests`). Suite ejecutada 3
  veces seguidas sin fallos tras corregir el fixture HTTP local (accept
  bloqueante en lugar de sondeo non-blocking; error de red con cadena de causas
  en `engine.rs`).
- `crates/native` CLI `native-scan --repo <fixture> --authorized --no-web
  --text`: 13 archivos whitebox (12 parseados con AST), 9 rutas en 8
  frameworks (`rails=2, express=1, flask=1, django=1, laravel=1, spring=1,
  aspnet=1, go=1`), 14 hallazgos whitebox (7 de taint-lite + perfiles), 11
  hipótesis. Pruebas de dedupe: `id = params[:id]; User.find(id)` se reporta
  como `ast:ruby.find_params` en la línea 4 (la regex por línea no lo veía) y
  `User.where("name = '#{q}'")` queda solo como `regla:ruby.sql_interpolation`
  (sin duplicado AST).
- `app/src-tauri`: `cargo test` → **6 tests OK** (incluye ledger
  `hypotheses`: alta, actualización, aislamiento por repositorio y estado
  inválido rechazado).
- `app`: `npm test` → 10 tests OK (snapshot F2: hallazgos `ast:*` /
  `config-profile:*` e hipótesis); `npm run build` OK.
- `npx tauri build --no-bundle` → release v0.5.0,
  `compliance-harness-desktop.exe` 33.276.416 bytes (15:41:25), dist
  `index-C4-aLwyM.js` / `index-Bdq1SYHw.css` / `backend-BGFU43OO.js`.
- E2E F2 WebView2/CDP sobre el release final (fixture multi-stack temporal;
  solo Whitebox activo): **14 hallazgos** (7 con fuente `ast:*` o
  `config-profile:*` verificada en la UI), **9 rutas** listadas, **11
  hipótesis** con handlers Rails/Express/Flask/Django/Laravel/Spring/ASP.NET/Go
  y vista ERB (`GET /users/:id → users#show → app/views/users/show.html.erb`);
  ledger: primera hipótesis marcada **Confirmada** + nota “Confirmada en E2E”,
  guardada vía `save_hypothesis_state` (clave `h-1ed00c5b9be6255d`), y tras
  `Page.reload` + reabrir el escaneo desde Historial + re-ejecutar Whitebox la
  tabla muestra 11 filas con la misma hipótesis en estado `confirmed` y la nota
  intacta; `consoleErrors: []`.
- Limpieza: app detenida, puertos 9225 libres, `%APPDATA%\...` y fixture
  temporal en `%TEMP%` eliminados. `examples/probe.rs` temporal eliminado del
  repo antes del build.

---

## 10. Registro de verificación — v0.6.0 / F3 (29-dic-2026)

- `crates/native`: `cargo test` → **58 tests OK** (55 previos + 3 nuevos de
  secretos: proveedores/entropía/contexto, allowlist/reglas personalizadas y
  repos Git sintéticos con ramas, tags, reflog, blobs grandes y dump SQL; 6
  tests de secretos en total). `secrets::` ejecutado dos veces sin fallos.
- `app/src-tauri`: `cargo test` → **6 tests OK** (sin cambios de esquema).
- `app`: `npm test` → 10 tests OK; `npm run build` OK (dist
  `index-DfBjUvD1.js` / `index-Bdq1SYHw.css` / `backend-BGFU43OO.js`).
- `npx tauri build --no-bundle` → release v0.6.0,
  `compliance-harness-desktop.exe` 33.418.752 bytes (16:55:08, ≈31,9 MB).
- CLI `native-scan --repo <fixture> --authorized --no-web --no-whitebox
  --no-sca --text` sobre repo Git temporal → **9 hallazgos** de secretos en
  474 ms: 3 en árbol (`secret.gitlab_token`, `secret.hardcoded_credential`,
  regla personalizada `secret.internal_token`; `config/legacy.env` y
  `docs/setup.md` suprimidos) y 6 en historial (rama `feature/secrets`, tag
  `v-legacy`, reflog tras reset, `.env` eliminado y dump SQL con PII), todos
  redactados con hash corto y commit.
- E2E F3 WebView2/CDP sobre el release final (fixture Git temporal, solo
  módulo Secretos activo): **9 hallazgos** (3 de árbol + 6 de historial) con
  títulos/evidencia/meta esperados; observaciones de UI: 3 hallazgos en 4
  archivos, historial con 2 ramas / 1 tag / 14 entradas de reflog / 9 commits
  y 5 blobs, y configuración `.compliance-harness/secrets.json` con 2
  entradas de allowlist, 1 regla personalizada y **2 coincidencias
  suprimidas**; ningún valor completo aparece en el DOM (verificado contra
  los 8 valores sintéticos y PII), todos los hallazgos de valor muestran
  `hash xxxxxxxx`; `consoleErrors: []`.
- Limpieza: app detenida, puertos 9225/8792 libres,
  `%APPDATA%\cl.compliance.harness.desktop` y fixture temporal en `%TEMP%`
  eliminados; sin secretos ni datos de prueba en el repositorio.

---

## 11. Registro de verificación — v0.7.0 / F4 (30-dic-2026)

- `crates/native`: `cargo test` → **63 tests OK** (58 previos + 5 nuevos de
  SCA: comparación de versiones/CVSS, 20 lockfiles con directa/transitiva y
  ruta, importación propia/OSV con CVSS/CWE, cadena de suministro/confusión y
  URL/estado de avisos; 9 tests de SCA en total).
- `app/src-tauri`: `cargo test` → **6 tests OK** (nuevos comandos F4:
  `get_advisories_status`, `import_advisories_file`,
  `update_advisories_from_url`, `clear_imported_advisories`).
- `app`: `npm test` → 10 tests OK; `npm run build` OK (dist
  `index-BTfWXBDE.js` / `index-BJetiQwp.css` / `backend-Be6Me4P_.js`).
- `npx tauri build --no-bundle` → release v0.7.0,
  `compliance-harness-desktop.exe` 33.749.504 bytes (30-dic-2026 09:29:08,
  ≈32,2 MB).
- CLI `native-scan --repo <fixture> --advisories <osv.json> --authorized
  --no-web --no-whitebox --no-secrets --text` → **18 hallazgos** y **18
  dependencias** (15 directas, 3 transitivas) en 204 ms: avisos embebidos
  (`lodash`, `requests`, `idna`), aviso de proyecto `PROJ-2026-01` en
  `.compliance-harness/advisories.json` y aviso OSV `OSV-2026-E2E` importado,
  todos con CVSS/vector/CWE en el detalle; cadena de suministro (confusión
  `@acme/ui`, `postinstall`, `setup.py`, Gradle dinámico/Maven HTTP, `.npmrc`
  TLS/registro, versiones sin fijar).
- E2E F4 WebView2/CDP sobre el release final (repo temporal multi-ecosistema;
  base OSV global simulada en `%APPDATA%` y base de proyecto; solo módulo SCA):
  - panel F4: «Embebidos: 18 · 2026.12-offline-18» e «Importados: 1»;
  - **18 hallazgos** y **18 dependencias** con columnas Relación/Ruta
    (`express` directa, `qs` transitiva con `root > express > qs`, `idna`
    transitiva, `demo-pkg`/`requests` directas por `requirements.txt`,
    `pyproject.toml` y `uv.lock`);
  - observaciones: avisos de `.compliance-harness/advisories.json` (1) y
    `advisories.imported.json` (1), base `18 embebidos + 2 importados = 20
    activos`, 15 directas / 3 transitivas / 0 sin relación;
  - fuentes verificadas en la UI: `advisories.offline.json`,
    `.compliance-harness/advisories.json`, `advisories.imported.json`; detalle
    con CVSS 9.8/7.5/7.2/6.1 y vector;
  - «Quitar importada» → «Importados: 0»; re-ejecutar elimina `OSV-2026-E2E`
    (de **18 a 17 hallazgos**) y mantiene el aviso de proyecto; `consoleErrors:
    []`.
- Limpieza: app detenida, puertos 9225/8792 libres,
  `%APPDATA%\cl.compliance.harness.desktop` y fixture temporal en `%TEMP%`
  eliminados; sin secretos ni datos de prueba en el repositorio.

---

## 12. Registro de verificación — v0.8.0 / F5 (30-dic-2026)

- `crates/native`: `cargo test` → **67 tests OK** (63 previos + 3 de
  `browser`: planificación con páginas locales vulnerable/segura, clasificación
  reflejado/DOM/hash/almacenado y helpers CSP/snapshot, + 1 de
  `append_module`).
- `app/src-tauri`: `cargo test` → **6 tests OK**; se añade `src/xss.rs` y la
  dependencia `url = "2"` (ventana aislada WebView2, cookies, navegación,
  evaluación y limpieza).
- `app`: `npm test` → 10 tests OK; `npm run build` OK (dist
  `index-CAW4hUwP.js` / `index-D9QT13O3.css` / `backend-BuKHkMKv.js`).
- `npx tauri build --no-bundle` → release v0.8.0,
  `compliance-harness-desktop.exe` 34.107.392 bytes (30-dic-2026 10:29:18,
  ≈32,5 MB).
- E2E F5 WebView2/CDP sobre el release final contra servidor HTTP local
  (`127.0.0.1:8792`) con páginas vulnerable `/vuln` y segura `/safe`:
  - UI: 6 tarjetas de módulos; solo `browser` activo; panel F5 con sesión
    `Cookie: session=demo`, parámetro `q`, fragmento y postMessage activos,
    XSS almacenado en `/vuln/stored` y `/safe/stored`.
  - Página vulnerable: **6 hallazgos** en 6905 ms — XSS reflejado confirmado
    en `q` (HIGH, payload `html-script` ejecutado), XSS DOM vía fragmento `#`
    (HIGH, payload `attr-double`), XSS almacenado confirmado (CRITICAL),
    CSP ausente (MEDIUM), `postMessage` con origen comodín `*` (MEDIUM) y
    listener sin validación de origen con sumidero DOM (HIGH); **7/7 sondas**
    cargadas, 10 observaciones, `session=demo` ausente del reporte, envío
    POST/vista/limpieza DELETE HTTP 200, perfil temporal eliminado.
  - Página segura: **0 hallazgos** en 6917 ms; CSP estricta detectada
    (`script-src 'self'`), 1 uso de postMessage con 0 hallazgos, 7/7 sondas
    cargadas, 0 XSS confirmados/potenciales, almacenamiento escapado y luego
    limpiado.
  - `storedAfter` vacío en ambos almacenes, 0 perfiles `harness-xss-*` en
    `%TEMP%`, `consoleErrors: []`.
- Limpieza: app y servidor detenidos, puertos 9225/8792 libres,
  `%APPDATA%\cl.compliance.harness.desktop` y fixture temporal eliminados.

---

## 13. Registro de verificación — v0.9.0 / F6 (30-dic-2026)

- `crates/native`: `cargo test` → **71 tests OK** (67 previos + 4 de
  `wordpress`: réplica remota vulnerable, réplica remota endurecida, repo local
  vulnerable con override de avisos y repo local endurecido + sitio no-WP).
- `app/src-tauri`: `cargo test` → **6 tests OK** (sin cambios de backend; el
  módulo WordPress corre en `harness-native`).
- `app`: `npm test` → 10 tests OK; `npm run build` OK (dist
  `index-x1udxNQL.js` / `index-D9QT13O3.css` / `backend-mem93pFr.js`).
- `npx tauri build --no-bundle` → release v0.9.0,
  `compliance-harness-desktop.exe` 34.449.920 bytes (30-dic-2026 11:50:46,
  ≈32,9 MB).
- E2E F6 WebView2/CDP sobre el release final con dos lanzamientos (réplica
  remota + repositorio local):
  - UI: 7 tarjetas de módulos; solo `wordpress` activo.
  - Escenario vulnerable (servidor `127.0.0.1:8792` + repo con wp-config
    vulnerable, plugins/tema desactualizados, `uploads/cv-ana.pdf` y
    `debug.log`): **23 hallazgos** en 277 ms — CRÍTICOS: backup
    `/wp-config.php.bak`, salts por defecto, contact-form-7 5.3.1
    (CVE-2020-35489), wp-file-manager 6.8 (CVE-2020-25213), tema bricks 1.9.6
    (CVE-2024-25600); ALTOS: ajustes REST sin auth, CVs en uploads remoto,
    XML-RPC multicall, pingback, debug.log remoto/local, `WP_DEBUG`, CV local;
    MEDIOS: `?author=`, usuarios REST, feed RSS, registro abierto,
    actualizaciones deshabilitadas, `FORCE_SSL_ADMIN`, edición de archivos;
    BAJOS: `readme.html`, Application Passwords, prefijo `wp_`. Versión 6.4.2
    por 4 fuentes; 2 plugins + 1 tema combinados remoto/local; 11
    observaciones; `ClaveSecretaE2E!`, `SuperSecretaE2E` y `secret_db` ausentes
    del reporte.
  - Escenario endurecido (servidor `127.0.0.1:8793` + repo con wp-config
    endurecido, plugins/tema corregidos, mu-plugin que restringe Application
    Passwords): **0 hallazgos** en 226 ms; versión 6.5.2 por feed; REST
    usuarios 401, XML-RPC 403, uploads 403, registro 404, backups 404; 15
    observaciones; `consoleErrors: []` en ambos escenarios.
- Limpieza: apps y servidores detenidos, puertos 9225/8792/8793 libres,
  `%APPDATA%\cl.compliance.harness.desktop` y fixtures temporales eliminados.

---

## 14. Registro de verificación — v0.10.0 / F7 (30-dic-2026)

- `crates/native`: `cargo test` → **75 tests OK** (71 previos + 4 de
  `network`: Dockerfile/compose/EOL, sondas Redis/PostgreSQL/MySQL/Docker/
  Elasticsearch con servidores locales, TLS con certificado X.509 local y
  escaneo de puerto efímero/validación de hosts).
- `app/src-tauri`: `cargo test` → **6 tests OK**; `crates/native` añade
  `rustls` 0.23 + `x509-parser` 0.18 (compilados en release; se liberó espacio
  eliminando `app/src-tauri/target/debug` tras el fallo inicial de disco).
- `app`: `npm test` → 10 tests OK; `npm run build` OK (dist
  `index-DO3n1Z5x.js` / `index-D9QT13O3.css` / `backend-Izcc0UsD.js`).
- `npx tauri build --no-bundle` → release v0.10.0,
  `compliance-harness-desktop.exe` 35.040.768 bytes (30-dic-2026 12:26:03,
  ≈33,4 MB).
- E2E F7 WebView2/CDP sobre el release final con dos lanzamientos y servicios
  locales:
  - UI: 8 tarjetas; solo `network` activo; panel F7 de host/puertos/timeout.
  - Escenario vulnerable (servidores locales 5432/6379/2375/8443/9200 + repo
    con Dockerfile node:14 sin USER, compose con privileged/user root/pid host/
    cap_add SYS_ADMIN+NET_ADMIN/seccomp unconfined/docker.sock/2375,
    python:3.8-slim, redis:latest y `.env` DOCKER_HOST 2375): **23 hallazgos**
    en 974 ms — 15 de contenedores y 8 de red/TLS: Docker API 2375 CRÍTICO,
    Redis sin auth CRÍTICO, PostgreSQL sin TLS ALTO + servicio MEDIO,
    Elasticsearch sin auth ALTO, certificado autofirmado ALTO, TLS 1.2 y
    validez excesiva BAJOS, más los hallazgos de compose/Dockerfile/EOL. 5/5
    puertos abiertos, 11 observaciones.
  - Escenario endurecido (repo con Dockerfile node:22.11 con USER node,
    compose postgres:15.6 no root/cap_drop ALL/read_only/no-new-privileges y
    puertos 65000/65001 cerrados): **0 hallazgos** en 1225 ms; 0/2 puertos
    abiertos, 3 observaciones; `consoleErrors: []` en ambos.
  - Nota: el puerto 3306 estaba ocupado por otro proceso local, por lo que la
    sonda MySQL se verificó en tests unitarios con servidor efímero.
- Limpieza: apps y servidores detenidos, puertos 9225/5432/6379/2375/8443/9200
  libres, `%APPDATA%\cl.compliance.harness.desktop` y fixtures temporales
  eliminados.

---

## 15. Registro de verificación — v0.11.0 / F8 (30-dic-2026)

- `crates/native`: `cargo test --lib` → **76 tests OK** (75 previos + 1 de
  `assign_finding_stacks` por módulo/archivo/lockfile/origen).
- `app/src-tauri`: `cargo test --release` → **7 tests OK** (6 previos + 1 de
  historial `native_assessments`: guardar/listar/obtener/borrar/limpiar,
  conteos, módulos y opciones saneadas sin sesiones A/B, flujos/cabeceras,
  cuerpos, sesión de navegador ni contraseñas). Se usó perfil release para
  reutilizar dependencias ya compiladas tras liberar `target/debug`.
- `app`: `npm test` → **13 tests OK** (10 previos + diff/agrupación/stack,
  exportación nativa JSON/Markdown con ficha legal y ledger, HTML autocontenida
  con escape); `npm run build` OK (dist `index-U1Jjib4i.js` /
  `index-DHjGuJ_N.css` / `backend-CdLYBYAZ.js`).
- `npx tauri build --no-bundle` → release v0.11.0,
  `compliance-harness-desktop.exe` **35.546.112 bytes** (30-dic-2026 13:16:01,
  ≈33,9 MB; 3m 06s de compilación incremental).
- E2E F8 WebView2/CDP sobre el release final con appdata limpio y repo temporal:
  - Checklist: inicial 70/70 ítems visibles, 12 fases, 2 abiertas; búsqueda
    «WordPress» → 1 ítem visible, 1 fase abierta; filtro estado `issue` sin
    estados guardados → estado vacío; «Colapsar fases» → 0 abiertas;
    «Expandir fases» → 12 abiertas.
  - Run 1 (solo módulo `network`, repo con Dockerfile `node:14-alpine` sin
    `USER`): **2 hallazgos** en 5 ms, **2 fichas legales** desplegadas con
    `CORE-CHECK-001` (Ley 21.719 Art. 14° quáter/quinquies) y `CORE-CHECK-002`
    (Art. 14° bis/34° ter/34° quáter); botones de exportación JSON, Markdown y
    HTML habilitados.
  - Filtros/agrupación: severidad `MEDIUM` → 1 hallazgo; stack `network` → 2
    hallazgos y únicos stacks ofrecidos `all`/`network`; agrupar por severidad
    → grupos `HIGH` y `MEDIUM`; quitar filtros restaura todo.
  - Run 2 (Dockerfile `node:22.11-bookworm-slim` con `USER node` y multi-stage):
    **0 hallazgos** en 7 ms; diff contra #1 con **0 nuevos, 0 persistentes, 2
    resueltos**; historial con #2 actual y #1 como línea base.
  - Historial: «Abrir» #1 → 2 hallazgos y #1 actual; «Comparar» contra #2 →
    2 nuevos / 0 resueltos; «Retest» dirigido desde #1 → guarda #3 (0
    hallazgos, 1 ms) y muestra 2 resueltos frente a #1; eliminar #2 deja 2
    assessments (#3 actual, #1 línea base).
  - `consoleErrors: []`.
- Limpieza: app y procesos detenidos, puerto CDP 9225 libre,
  `%APPDATA%\cl.compliance.harness.desktop` y fixtures/scripts temporales
  eliminados.

---

## 16. Registro de verificación — v0.12.0 / F9 (30-dic-2026)

- `crates/native`: `cargo test --lib` → **81 tests OK** (76 previos + 3 de
  `gitdiff`: ramas `main`/`feature` con añadido/modificado/eliminado y cruce de
  hallazgos, default `HEAD~1`/primer commit contra árbol vacío + ref inválida +
  carpeta no Git, base única contra HEAD; + 2 de `sarif`: reglas/niveles/
  ubicaciones/huellas/propiedades y caso vacío).
- `app/src-tauri`: `cargo test --release` → **7 tests OK** (sin cambios de
  schema; el assessment nativo con `gitDiff` se serializa en `assessment_json`).
- `app`: `npm test` → **15 tests OK** (13 previos + SARIF 2.1.0 en UI/mock y
  clasificación de resueltos contra diff Git); `npm run build` OK (dist
  `index-BTF7UpsQ.js` / `index-DWQQrlcD.css` / `backend-BVrPMgYj.js`).
- `npx tauri build --no-bundle` → release v0.12.0,
  `compliance-harness-desktop.exe` **35.613.696 bytes** (30-dic-2026 13:37:23,
  ≈34,0 MB; 2m 07s incremental). Se corrigió en la verificación que la opción
  frontend se llama `gitDiff` (camelCase) para coincidir con
  `NativeOptions.git_diff`; el id del módulo sigue siendo `gitdiff`.
- CLI `native-scan` verificado sobre repo Git temporal (`main` con
  `requirements.txt` requests 2.30.0, rama `fix` con 2.31.0):
  - `--version` → `native-scan 0.12.0`.
  - `--git-base main --git-head fix --format text --fail-on low` → 1 hallazgo
    SCA MEDIUM, diff `main..fix` con 1 archivo modificado y 1 hallazgo en
    archivo modificado; código de salida **3**.
  - `--format json --output out.json --fail-on never` → código **0**; JSON con
    `gitDiff` (`baseRef`/`headRef`, commits, `modified: 1`, `changedFiles`
    `requirements.txt`, `findingsInChanges` con id `NAT-0001` tras numeración).
  - `--format sarif --output out.sarif` → SARIF 2.1.0 con `tool.driver.name`
    “Compliance Harness Native”, 1 regla `advisories.offline.json`, 1 resultado
    `warning` con ubicación `requirements.txt`, huella FNV-1a de 16 hex y
    propiedades `gitDiff`.
  - `--format nope` → código **2**; sin `--authorized` → código **1**.
- E2E F9 WebView2/CDP sobre el release final con repo Git temporal y appdata
  limpio:
  - 9 tarjetas; solo SCA + Diff Git activos; panel F9 de base/head visible.
  - Run 1 (`main..fix`, árbol en `main`): **1 hallazgo** en 182 ms; sección
    «Diff Git local F9» con `main (b38122a366c7) → fix (de07c384e3be)`, 1
    modificado, tabla `modified requirements.txt`; chip «Diff Git: modified» en
    el hallazgo; `findingsInChanges` `NAT-0001`; botones JSON/Markdown/HTML/
    **SARIF** habilitados; historial `#1` actual.
  - Checkout a `fix` y run 2: **0 hallazgos** en 20 ms; diff contra #1 con
    **1 resuelto** y pill **«Re-ejecutados sobre cambios: 1»**; el resuelto
    muestra **«Re-ejecutado · archivo modified»**; historial `#2` actual y `#1`
    línea base.
  - Reabrir #2 desde SQLite conserva la sección de diff Git y el baseline #1.
  - `consoleErrors: []`.
- Limpieza: app y procesos detenidos, puerto CDP 9225 libre,
  `%APPDATA%\cl.compliance.harness.desktop` y fixtures/scripts temporales
  eliminados.

---

## 17. Registro de verificación — v0.13.0 / F10 (30-dic-2026)

- `crates/native`: `cargo test --lib` → **82 tests OK** (81 previos + test de
  seguridad de avisos: URL con metadatos/link-local bloqueada y redirección
  `302` que no se sigue).
- Rendimiento (`cargo test --test perf_large_repo -- --ignored --nocapture`):
  10.101 archivos creados (10.000 documentos de texto, 100 Python y
  `package-lock.json` de 127.731 bytes con 2.500 paquetes); assessment nativo
  ~14,1 s (medición en caliente; 24,6 s en la primera ejecución), 2.000
  dependencias (tope `MAX_DEPENDENCIES` con observación de truncado), 1 hallazgo
  SCA (`lodash 4.17.15`), 8 observaciones y cota de 60 s cumplida; test completo
  ~57 s incluyendo creación de archivos (test ignorado por defecto).
- `app/src-tauri`: `cargo test --release` → **8 tests OK** (7 previos + test de
  seguridad de exportación ≤25 MB/ruta y validación estricta de enlaces
  `http(s)`).
- `app`: `npm test` → **16 tests OK** (15 previos + manifiesto de actualización
  `latest.json` con versión semver/HTTPS/firmas/plataformas); `npm run build`
  OK (50 módulos; dist `index-DoeV3r0o.js` / `index-CGdiYY6Z.css` /
  `backend-BVrPMgYj.js` + chunks de plugins updater/process).
- `npx tauri build --bundles nsis,msi` → release v0.13.0 y bundles Windows
  (compilación release de 9m 30s; descarga/validación de NSIS 3.13 y WiX
  3.14.1):
  - `compliance-harness-desktop.exe`: **37.376.000 bytes** (30-dic-2026
    15:24:24, ≈35,6 MB).
  - NSIS `Compliance Harness Desktop_0.13.0_x64-setup.exe`: **7.088.422
    bytes** (≈6,76 MiB), SHA-256
    `9FFA9E98E34A1F319490414CC7C1BCB55D3C4776F17ED7A1BA3C377A8540A2C1`.
  - MSI `Compliance Harness Desktop_0.13.0_x64_en-US.msi`: **10.215.424
    bytes** (≈9,74 MiB), SHA-256
    `AB7241B4C447C14DEEB8D6D942485A02B681487A182FC825D12D36EB2FC313EB`.
  - Ambos `Get-AuthenticodeSignature` → `NotSigned` (sin certificado local; CI
    y `docs/distribution.md` documentan firma Authenticode y notarización macOS).
- Script `scripts/update-manifest.mjs` ejecutado en CLI → `latest.json` válido
  con versión 0.13.0, URL HTTPS y firma; casos inválidos cubiertos en tests.
- E2E F10 WebView2/CDP sobre el release final con appdata limpio:
  - La app carga bajo CSP estricta (título `Compliance Harness Desktop`,
    estilos aplicados, sin errores de consola).
  - Botón `Actualizaciones` del sidebar abre el modal; muestra versión actual
    `v0.13.0`; «Buscar actualizaciones» consulta el feed placeholder `.invalid`
    y devuelve error controlado (`error sending request for url
    (https://updates.compliance-harness.invalid/latest.json)`), reaparece el
    botón habilitado y no genera errores de consola.
  - Escaneo de `examples/demo-app` funciona bajo CSP; vista Pentesting muestra
    9 tarjetas de módulos y 70 ítems de checklist; `consoleErrors: []`.
- CI: `.github/workflows/ci.yml` creado y revisado (tests matrix
  Windows/Ubuntu/macOS; bundles en tags/`workflow_dispatch`; firma/notarización
  condicional por secretos). No ejecutado en GitHub desde esta máquina; builds
  macOS/Linux pendientes de validación en runners reales.
- Revisión de seguridad: `docs/security-review.md` con hallazgos SEC-F10-01 a
  08, remediaciones y riesgos residuales; `npm audit` reporta 2 avisos en
  dependencias de desarrollo/build (Vite/esbuild), no empaquetadas en el
  binario.
- Limpieza: app y procesos detenidos, puerto CDP 9225 libre,
  `%APPDATA%\cl.compliance.harness.desktop`, fixtures y scripts temporales
  eliminados.

---

## 18. Registro de verificación — v0.14.0 / refinamiento del detector (30-dic-2026)

- `crates/core`: `cargo test` → **34 tests OK** (2 unitarios, 4 de grafo y 28
  de escáner; 6 nuevos de refinamiento: redacción de secretos/claves
  prefijadas/JSON, multilínea + callbacks, destructuring/claves/subíndices,
  falsos positivos entre scopes/mensajes estáticos, retención SQL/límites y
  PHP).
- CLI `harness-scan -- examples/demo-app` (JSON) → 11 archivos, **17
  hallazgos**, **16 señales**, mismas políticas (log 4, admin 3, reset 2,
  api_key 2, caché 1, export 1, terceros 1, hard_delete 1, billing 2);
  `v2.api_key` muestra `api_key = "***"` y el JSON **no contiene** el valor
  de ejemplo de la API key (`demo-key-value-2026`).
- `app`: `npm test` → **16 tests OK** (mock `demo-report.json` actualizado con
  `***`); `app/src-tauri`: `cargo test --release` → **8 tests OK**.
- `npx tauri build --bundles nsis,msi` → release v0.14.0:
  - `compliance-harness-desktop.exe`: **37.434.880 bytes** (30-dic-2026
    16:44:12, ≈35,7 MB).
  - NSIS `Compliance Harness Desktop_0.14.0_x64-setup.exe`: **7.103.212 bytes**
    (≈6,77 MiB), SHA-256
    `9C4F620D35E00C784BF7D2A6D1F6BC65C75831830E5A47A88962E7350F618ADD`.
  - MSI `Compliance Harness Desktop_0.14.0_x64_en-US.msi`: **10.240.000 bytes**
    (≈9,77 MiB), SHA-256
    `9FECB8A89C27AC69E163E4384B6A1622CE1D8BC6F81A8F33E218CAFF29960282`;
    ambos `NotSigned`.
  - Nota: el primer intento de build con bundles agotó el timeout de 10 min
    durante el empaquetado tras compilar el exe; se relanzó y completó con el
    ejecutable ya compilado en 4m 39s.
- E2E WebView2/CDP sobre el release v0.14.0 (appdata limpio, `examples/demo-app`):
  escaneo → **17 hallazgos**; vista Hallazgos contiene `***` y **no** contiene
  el secreto `sk_live_58e9…`; diálogo Actualizaciones muestra `v0.14.0`;
  `consoleErrors: []`.
- Limpieza: app y procesos detenidos, puerto CDP 9225 libre,
  `%APPDATA%\cl.compliance.harness.desktop`, fixtures/scripts temporales y
  bundles antiguos 0.13.0 eliminados.
