# Arquitectura

## Vista general

```text
┌──────────────────────────────────────────────────────────────────┐
│  app/ (Vue 3 + Vite)                                             │
│  - Resumen, Hallazgos, Controles, Arquitectura (grafo),          │
│    Pentesting, Historial, Marco normativo                        │
│  - Fichas laterales, modal de exportación, toasts, temas         │
│  - store reactivo + api.js (invoke / mock en dev sin Tauri)      │
└───────────────────────────┬──────────────────────────────────────┘
                            │ IPC Tauri (invoke + evento scan-progress)
┌───────────────────────────▼──────────────────────────────────────┐
│  app/src-tauri (Rust)                                            │
│  - lib.rs: comandos                                              │
│  - store.rs: SQLite (scans, control_status, pentest_checklist)   │
│  - pentest.rs: checklist embebida (sin adaptadores PATH)         │
└───────────────┬──────────────────────────────┬───────────────────┘
                │ llamadas de librería          │
┌───────────────▼──────────────────┐ ┌─────────▼───────────────────┐
│  crates/core (Rust)              │ │  crates/native (Rust)       │
│  - contracts.rs: ScanReport,     │ │  - web.rs: HTTP/cabeceras/  │
│    Finding, Signal, progreso     │ │    cookies/CORS/CSRF/sondas │
│  - pack.rs / info.rs: catálogo   │ │  - whitebox.rs: stacks,     │
│  - rules/: 10 políticas guiadas  │ │    reglas multi-stack, rutas│
│  - graph.rs: imports, capas,     │ │  - secrets.rs: árbol + Git  │
│    alcance de flujo              │ │  - sca.rs: lockfiles +      │
│  - scanner.rs: recorrido,        │ │    avisos offline           │
│    progreso, normalización       │ │  - bin/native-scan.rs: CLI  │
└──────────────────────────────────┘ └─────────────────────────────┘
```

## Contrato de salida (`ScanReport`)

- `root` (sin prefijo verbatim de Windows), `pack_id`, `pack_version`,
  `generated_at`, `duration_ms`, `files_scanned`, `files_skipped`,
  `bytes_scanned`, `languages`.
- `findings`: `id`, `control_id`, `policy_id`, `severity`, `outcome`, `file`,
  `line`, `message`, `evidence`, `remediation`, `context`.
- `signals`: pistas de indicadores de código (no son hallazgos).
- `controls`: `mode` efectivo (`automatic`, `indicator`, `documentary`,
  `manual`, `no_detector`), `validation_mode`, `findings`, `affected_files`,
  `signals`.

## Motor de reglas (10 políticas)

- `RuleSet::new(catalog)` compila una vez por escaneo sumideros, categorías de
  datos por sinónimos, claves/patrones de credenciales, términos de retención y
  sanitizadores.
- Detectores:
  - `sink_exposure`: `v2.log_pii`, `v2.admin_exposure`,
    `v2.credential_response`, `v2.cache_pii`, `v2.export_pii`,
    `v2.third_party_pii`.
  - `credential_exposure`: `v2.reset_token`, `v2.api_key`.
  - `retention_deletion`: `v2.customer_hard_delete`, `v2.billing_retention`.
- Sumideros usados: log, response, redirect, csv, file, http y cache
  (`redis.set`, `cache.set`, `cache.put`, `memcached.set`), ampliados en
  v0.14.0 con patrones PHP/WordPress (`error_log`, `print_r`, `Log::*`,
  `wp_send_json`, `response()->json`, `file_put_contents`, `fputcsv`,
  `wp_remote_*`, `curl_exec`, `set_transient`, `Cache::*`), JS/Python/Ruby/Go
  y Java (`console.info`, `process.stdout.write`, `aiohttp`,
  `urllib.request`, `Net::HTTP`, `Faraday`, `RestClient`, `System.err`,
  `fmt.Println`, `log.*`), además de `session[...]`/`cache.set`.
- **Sentencias lógicas y taint por scope (v0.14.0):** `common::logical_lines`
  une continuaciones por paréntesis/corchetes, llaves de objetos de datos,
  `\`, comas u operadores finales, sin concatenar cuerpos de
  callbacks/funciones (`block_opener`); `assignment_targets` reconoce
  assignment simple, destructuring JS objeto/arreglo y asignaciones múltiples;
  `strip_static_strings` conserva plantillas, claves de objeto y subíndices;
  `is_scope_boundary`/`function_parameters` reinician taint por función y
  marcan parámetros sensibles; `redact_sensitive_line` enmascara credenciales y
  tokens en evidencia/contexto antes de emitir el `Finding` (incluye claves
  prefijadas y JSON citado).
- **Retención:** `sql_statements` agrupa sentencias SQL multilínea por `;`;
  `contains_identifier` exige límites de identificador para evitar que
  `border`/`reorder` coincidan con `orders`.
- **Lenguajes del detector principal:** Python, JS/TS, Ruby, PHP, Vue, Svelte
  y SQL (`scanner.rs`).
- Una política específica de credenciales en una línea suprime las genéricas
  (`credential_response`, `log_pii`) en esa misma línea; las claves/valores de
  credenciales se buscan solo en código visible (no en mensajes estáticos).
- `IndicatorScanner`: 2 señales por indicador/archivo y 25 por indicador.
- El scanner normaliza `severity = max(policy.severity, control.severity)`,
  descarta controles fuera del pack y asigna IDs `FND-0001…`.
- `mode` efectivo: si alguna política implementada referencia el control, se
  presenta como `automatic` (002, 003, 006, 010, 013).

## Grafo de arquitectura (`graph.rs`)

- Recorre los mismos archivos que el escáner (mismas extensiones, límite de
  500 KB, carpetas omitidas), hasta 5000 nodos (`truncated = true` si recorta).
- Extrae imports/requieres y los resuelve contra archivos del proyecto:
  - JS/TS/Vue/Svelte: `import … from`, `import "x"`, `export … from`,
    `require()`, `import()`; relativos, `@/`, `~/`, `/`; extensiones
    `.js/.ts/.jsx/.tsx/.mjs/.cjs/.vue/.svelte/.json`, `index.*` y mapeo
    `.js → .ts/.tsx`.
  - Python: `from … import …`, `from . import modulo`, `import a.b`; relativos
    por puntos y búsqueda en raíz, `src/`, `backend/`, `app/`, `api/`,
    `server/`, `lib/` y directorio del archivo.
  - Ruby: `require` / `require_relative` con prefijos `app/`, `lib/`,
    `app/services/`, etc.
- Capas (`classify_layer`): `tests`, `data` (SQL/migraciones), `infra`,
  `frontend`, `backend`, `shared`.
- `annotate_findings`:
  - nodos primarios = archivos con hallazgos (`flowDepth = 0`, severidad
    máxima, controles y políticas);
  - BFS por imports no dirigido hasta 2 saltos: vecinos no primarios reciben
    `flowDepth = 1|2` y `flowControls` heredados;
  - aristas con ambos extremos en el alcance se marcan `flow = true`.
- `layers` resume archivos, archivos primarios y hallazgos por capa.
- DTO serializado en camelCase para la UI. Comando: `get_repo_graph(root, findings)`.

## Persistencia SQLite (`compliance-harness.db`)

- `scans`: reporte completo (`report_json`), contadores por severidad, pack,
  duración, archivos; índices por repositorio y fecha.
- `control_status`: checklist por repositorio/control con nota y evidencia
  local opcional.
- `pentest_checklist`: `repo_key`, `item_id`, `status`
  (`pending|done|issue|na`), `note`, `updated_at`; `repo_key` es la raíz del
  repositorio o `general` si no hay escaneo.
- `hypotheses`: ledger de hipótesis F2 (`repo_key`, `hypothesis_key`,
  `status` `open|confirmed|dismissed|fixed`, `note`, `updated_at`); comandos
  `list_hypotheses(repo)` y `save_hypothesis_state(repo, key, status, note)`.
  La clave estable permite re-correlacionar en cada ejecución sin perder el
  estado ni la nota.

## Suite nativa de pentesting (`crates/native` + `app/src-tauri/src/pentest.rs`)

- **Checklist (`pentest.rs`):** `packs/pentest.checklist.json` (12 fases, 70
  ítems) se embebe con `include_str!`. Cada ítem tiene severidad, categoría,
  módulos/herramientas sugeridas y enlace a HackTricks. La app solo expone
  `get_pentest_pack`, `get_pentest_states`, `save_pentest_state` y
  `run_native_scan`; no hay adaptadores que ejecuten binarios del `PATH`.
- **Orquestación (`lib.rs`):** `run_assessment(target, repo, options,
  authorized) -> NativeAssessment` exige autorización, valida URL `http(s)` y
  carpeta del repositorio, ejecuta los módulos habilitados, fusiona stacks,
  ordena hallazgos por severidad y asigna IDs `NAT-0001…`. El DTO se serializa
  en camelCase (`generatedAt`, `durationMs`, `modules`, `findings`, `routes`,
  `dependencies`, `stacks`, `observations`, `matrix`, `requestLog`).
  `NativeOptions` incluye `authz` y `advanced` (`AdvancedConfig`) para el
  módulo F1.
- **`web.rs`:** `reqwest` bloqueante con `rustls`, sin seguir redirecciones
  fuera del mismo origen, UA `ComplianceHarness-Native/0.3`, timeout y lectura
  máxima de 600 KB. Un GET principal + chequeo de cabeceras/cookies/CSRF +
  CORS (GET/OPTIONS con `Origin: https://cors-probe.invalid`) + sondas GET
  seguras con pausa de 45 ms por ruta. Evidencia redactada (cookies sin valor).
- **`whitebox.rs`:** detección de stacks por archivos/dependencias; tabla
  `CodeRule` compilada una vez (Ruby/Rails, JS/TS, Python, PHP, Java/Kotlin,
  C#, Go); parser de `config/routes.rb` con pila de `namespace`/`scope` y
  recursos/rutas. Rails es el primer perfil profundo; el motor es multi-stack.
- **`secrets.rs`:** reglas de proveedores + credenciales hardcodeadas +
  `master.key`; árbol de trabajo y hasta 300 commits / 4000 blobs con `git2`
  (omite blobs idénticos a HEAD y binarios); deduplicación por hash FNV-1a y
  valores siempre enmascarados (`mask_secret`).
- **`sca.rs` (F4):** parsers de lockfiles de 20 ecosistemas/formatos
  (`package-lock`, `yarn.lock`, `pnpm-lock`, `bun.lockb`/`bun.lock`,
  `Gemfile.lock`, `requirements*.txt`, `pyproject.toml`, `uv.lock`,
  `Pipfile.lock`, `poetry.lock`, `composer.lock`, `go.mod`, `Cargo.lock`,
  `packages.lock.json`, `*.csproj`, `packages.config`, `deno.lock`,
  `gradle.lockfile`, `Podfile.lock`, `mix.lock`, `pubspec.lock`). Cada
  dependencia lleva `direct`/`path` (ruta `root > …` con BFS cuando el lockfile
  expone el grafo: npm v1/v2/v3, Yarn, Poetry, Composer, Cargo). Base embebida
  `packs/advisories.offline.json` (18 avisos con severidad, CVSS, vector, CWE y
  referencia) + `.compliance-harness/advisories.json` del proyecto + rutas de
  importación (`NativeOptions.advisory_import_paths`, CLI `--advisories`, base
  global importada por Tauri). El parser de importación acepta el esquema
  propio y arreglos OSV (`affected[].ranges[].events`, `introduced`/`fixed`,
  severidad, CWE, vector y cálculo de CVSS 3.1 base). Checks de cadena de
  suministro: dependencias sin fijar versión (npm, Python, Ruby, Composer,
  Cargo, Gradle), registros/índices alternativos (`.npmrc`, `.yarnrc*`,
  `pip.conf`, `.gemrc`, `nuget.config`, `composer.json`, `build.gradle`,
  `.cargo/config.toml`), scripts de instalación sospechosos
  (`package.json`/`setup.py`) y confusión de dependencias npm (ámbito privado
  en `.npmrc` resuelto desde otro host en `package-lock.json`). Límite de 2000
  dependencias y 5000 avisos. Comandos Tauri: `get_advisories_status`,
  `import_advisories_file`, `update_advisories_from_url` (solo HTTPS o
  loopback, consentimiento explícito, límite 2 MB) y
  `clear_imported_advisories`; `run_native_scan` inyecta la base global
  importada.
- **`wordpress.rs` (F6):** `assess(target, repo)` combina comprobaciones
  remotas (si hay URL) y locales (si hay repositorio):
  - **Versión:** meta generator, `readme.html`, feed RSS
    (`wordpress.org/?v=`), assets `wp-includes/...?ver=` y
    `wp-includes/version.php` local; observa fuentes.
  - **Componentes:** plugins/temas desde `/wp-content/{plugins,themes}/<slug>/`
    en HTML/assets/namespaces REST; versiones desde `readme.txt` (`Stable tag`),
    `style.css` (`Version:`), cabecera PHP de plugin o `?ver=`; localmente
    recorre `wp-content/plugins|themes`; combina por `(kind, slug)` y prefiere
    ubicación local si existe. Avisos embebidos en
    `packs/wordpress.advisories.json` (versión `2026.12-wp-4`, 4 entradas) +
    override por proyecto `.compliance-harness/wordpress-advisories.json`
    (clave `id+kind+slug` reemplaza la base); evidencia con ubicación, aviso y
    fuente, sin valores sensibles.
  - **Superficie remota:** `/wp-json/` (namespaces, rutas, mapeo de namespaces
    conocidos a plugins), `/wp-json/wp/v2/users` (enumeración, solo cuenta y
    slugs truncados), `/wp-json/wp/v2/settings` sin auth,
    `/wp-json/wp/v2/users/me/application-passwords` sin auth, `?author=1..3`
    (solo redirecciones `/author/<slug>/`), feed RSS (`dc:creator`), XML-RPC con
    POST `system.listMethods` (detecta `system.multicall` + `wp.getUsersBlogs/
    wp.*` y `pingback.ping` sin invocarlo), backups de `wp-config` (11 rutas,
    markers `DB_NAME/DB_PASSWORD/table_prefix/AUTH_KEY`, valores nunca
    mostrados), `readme.html`, listado `/wp-content/uploads/` (CVs/documentos
    personales por nombre/extensión), `/wp-content/debug.log` y
    `/wp-login.php?action=register`. Presupuesto de 110 solicitudes, mismas
    redirecciones de host/puerto o upgrade http→https, cliente con timeouts.
  - **Configuración local (`wp-config.php`):** `WP_DEBUG`/`WP_DEBUG_DISPLAY`,
    `DISALLOW_FILE_EDIT`, `FORCE_SSL_ADMIN`, `AUTOMATIC_UPDATER_DISABLED`/
    `WP_AUTO_UPDATE_CORE`, 8 salts (frase por defecto/ausentes), prefijo
    `wp_` por defecto, Application Passwords sin filtro
    `wp_is_application_passwords_available` en wp-config/mu-plugins/plugins;
    `wp-content/uploads` con posibles CVs/documentos personales y
    `wp-content/debug.log` presente. `users_can_register` se indica como no
    verificable localmente y se prueba en remoto.
- **`network.rs` (F7):** módulo `network`, opt-in (`NativeOptions.network`,
  `networkOptions`: `host`, `ports`, `timeoutMs`; CLI `--no-network`):
  - **Escaneo TCP connect acotado:** host desde `networkOptions.host` o de la
    URL objetivo; valida host y bloquea `169.254.169.254`/link-local y nombres
    de metadatos; lista por defecto de 14 puertos (máx. 128, deduplicada) y
    timeout 200–3000 ms (600 por defecto); sin SYN scan, fuerza bruta ni
    exploits. Resuelve el host una vez y prueba cada puerto.
  - **Sondas inofensivas:** Redis `PING` (+PONG → CRÍTICO sin auth; -NOAUTH →
    ALTO auth sin TLS), PostgreSQL `SSLRequest` (S → TLS soportado a nivel de
    protocolo; N → ALTO sin TLS) y servicio accesible MEDIO, MySQL/MariaDB
    lectura del handshake/banner (servicio accesible MEDIO; versión < 8.4
    MySQL o < 10.6 MariaDB → MEDIO EOL), Docker API `GET /version` (JSON
    Docker → CRÍTICO API sin TLS; abierto no concluyente → ALTO), Elasticsearch
    `GET /` (cluster_name/version → ALTO sin auth; no concluyente → MEDIO),
    banners genéricos en puertos SSH/FTP/SMTP/web y hallazgos para 21/23
    (FTP/Telnet), 1433 (MSSQL), 27017 (MongoDB), 11211 (Memcached) y 2376
    (Docker TLS). TLS: handshakes separados TLS 1.3 y TLS 1.2 con rustls
    (`ring`, sin verificación de cadena) para obtener versión/cifrado y
    certificado; TLS 1.2 → BAJO; x509-parser evalúa vencimiento (CRÍTICO
    vencido, MEDIO <30 días), aún no vigente, autofirmado, hostname
    CN/SAN DNS/IP, firma SHA-1/MD5 (OIDs) y validez > 398 días; observación
    con sujeto/emisor/vencimiento/cifrado (sin claves privadas).
  - **Contenedores (solo lectura local):** `audit_containers` recorre
    `Dockerfile*`, `docker-compose*.yml|yaml`/`compose*.yml|yaml` y `.env*`.
    Dockerfile: `FROM` EOL/latest (pack `packs/container.eol.json`,
    `2026.12-eol`, 13 imágenes), `USER` ausente/root, `ENV DOCKER_HOST` 2375,
    `EXPOSE 2375`, `docker.sock` en COPY/ADD/RUN, `--privileged`.
    Compose: `privileged: true`, `network_mode/pid/ipc: host`, `cap_add`
    peligrosas (ALL/SYS_ADMIN/SYS_MODULE CRÍTICO; NET_ADMIN/SYS_PTRACE/
    DAC_READ_SEARCH ALTO), `seccomp/AppArmor unconfined`, `user: root/0`,
    `docker.sock`, puertos/DOCKER_HOST 2375 e imágenes EOL/latest. `.env`:
    `DOCKER_HOST` con 2375. Sin llamadas al daemon Docker.
- **`browser.rs` y `app/src-tauri/src/xss.rs` (F5):**
  - `browser.rs` (crate `harness-native`, sin dependencia de Tauri):
    `BrowserXssOptions` (parámetros GET, `hashProbe`, `postMessageProbe`,
    `sessionText`, `stored` opcional, `maxProbes`, `nonce` solo para tests);
    `prepare()` valida la URL y el mismo origen, obtiene el snapshot HTTP con
    cookies/cabeceras de sesión (sin seguirlas a otro origen), analiza CSP
    (`Content-Security-Policy` en cabecera/meta: ausente, permisiva con
    `unsafe-inline`/`unsafe-eval`/`*`/`data:`/`http:` o presente), analiza
    `postMessage` en HTML + scripts externos del mismo origen (hasta 5) y
    planifica sondas con 3 payloads canario inertes (script HTML, atributo
    `"` con `<img onerror>`, atributo `'` con `<svg onload>`) que llaman a
    `window.__harnessXssFire(marcador)` sin red ni efectos. Genera un nonce
    aleatorio por ejecución y marcadores `data-hx`; limita a 8 parámetros y
    24 sondas por defecto (máx. 40). Las sondas reflejadas consultan también
    la respuesta HTTP para distinguir reflejado (payload crudo en respuesta)
    de DOM (no está en la respuesta). El XSS almacenado opcional valida que
    envío, vista y limpieza sean del mismo origen, envía un formulario
    `POST/PUT/PATCH` form-urlencoded con el canario (`{{payload}}`), consulta
    la vista y registra la limpieza (`DELETE/POST/PUT/PATCH`). Redacta
    valores sensibles de query/fragmento y resume el canario en
    `display_url`.
  - `init_script()` define `window.__hxHits`/`__harnessXssFire` al inicio del
    documento; `snapshot_script()` (ejecutado con `eval_with_callback`) solo
    devuelve marcadores ejecutados, nodos `[data-hx]` (outerHTML acotado a
    240 chars), CSP en meta y errores: nunca texto libre de la página.
    `parse_browser_snapshot()` interpreta la respuesta anidada de WebView2.
    `finalize()` produce hallazgos `xss-reflected`, `xss-dom`, `xss-stored`
    (confirmados, con nonce y evidencia mínima), `*-potential` (nodo inyectado
    sin ejecución, p. ej. bloqueado por CSP; se omiten si otro payload confirmó
    el mismo parámetro/contexto), `browser-csp` y `postmessage`. `cleanup_stored()`
    ejecuta la limpieza configurada.
  - `xss.rs` (Tauri): `WebviewWindowBuilder` con label `xss-probe-<nonce>`
    fuera de la capacidad `main` (sin permisos de la app), `incognito(true)`,
    `data_directory(%TEMP%/harness-xss-<pid>-<nonce>)`, navegación permitida
    solo a `about:blank` y al origen autorizado, `on_new_window` denegado,
    descargas denegadas, cookies de sesión aplicadas con
    `webview.set_cookie`, espera `PageLoadEvent::Finished` con timeout 10 s,
    pausa de 220 ms y `eval_with_callback` con timeout 5 s. El contenido
    remoto no puede invocar comandos Tauri (Tauri bloquea IPC desde orígenes
    remotos sin capability `remote`; `default.json` solo incluye `main`).
    `run_native_scan` agrega el módulo `browser` al `NativeAssessment` con
    `append_module` (reordena y renumera `NAT-xxxx`), suma su duración y
    respeta `cancel_native_scan` entre sondas. Al terminar cierra la ventana y
    elimina el perfil temporal (reintentos); la UI muestra solo el resultado.
- **`engine.rs` (motor F1):** `SessionProfile` con cookies aisladas, cabeceras
  personalizadas, Bearer/JWT y cosecha de token CSRF (`meta[name=csrf-token]`,
  campos ocultos, cookies `XSRF-TOKEN`/`csrftoken`) y parseo de sesión pegada
  (cookies crudas, bloque de cabeceras o JSON). `NativeEngine` aplica presupuesto
  de solicitudes (`maxRequests`), pausa mínima (`delayMs`), resolución solo del
  mismo origen, sin seguir redirecciones, `MAX_BODY_BYTES`, cancelación
  cooperativa (`request_cancel`/`reset_cancel`/`cancel_requested`), registro
  `RequestLogEntry` (método, URL con query sensible redactada, sesión, check,
  estado, bytes, ms) y envío concurrente acotado (`send_parallel`, máx. 10)
  para carreras. `HttpResponse::fingerprint()` = `estado|bytes|hash` para
  comparar respuestas sin exponer cuerpos.
- **`advanced.rs` (checks F1, módulo `authz`):** config `AdvancedConfig`
  (sesiones A/B, endpoints `MÉTODO /ruta`, checks, `massAssignment`, `races`,
  `flows`, `csrfPaths`, `redirectPaths`, `rateLimitPath`, `xffBypass`).
  - matriz: `MatrixRow` por sesión × endpoint, BFLA en rutas privilegiadas
    (`/admin`, `/internal`, `/manage`, `/staff`, `/superuser`, `/backoffice`,
    `/actuator`, `/sidekiq`, …) con rol no privilegiado y diferenciales A/B;
  - IDOR: solo GET/HEAD; IDs numéricos (vecino + variante `Nx`), UUID
    (mutación de último dígito) y placeholders (`:id`, `{id}`, `<id>` → 1 y 2);
  - mass assignment: GET antes → inyección → GET después → rollback con
    `restoreFields` o valores originales derivados;
  - CSRF activo: descubre formularios POST sin campo token en la página base
    y `csrfPaths`, los envía con valores de prueba y sin token (sesión A si
    existe) y marca 2xx/3xx como potencial;
  - open redirect: parámetros `next`, `return_to`, `redirect_to`, `redirect`,
    `url`, `return` con `https://redirect-probe.invalid/` y `Referer` externo;
  - métodos: `OPTIONS /`, `TRACE /` y preflight CORS con método `DELETE`;
  - rate limit: N GET a `rateLimitPath`, 429/Retry-After y, tras el 429, 3
    intentos con `X-Forwarded-For` rotativo;
  - carreras: `send_parallel` y alerta si ≥2 respuestas 2xx/3xx;
  - flujos: pasos secuenciales con variables `{{var}}`/`{{csrf}}`, extracción
    por regex/Location, absorción de `Set-Cookie` y replay del último paso para
    detectar tokens de un solo uso reutilizables.
  - Cancelación: `cancel_native_scan` marca la bandera global; el módulo
    devuelve resultados parciales y una observación "detenido: cancelado…".
- **Capa AST F2 (`syntax.rs`, `routes_ast.rs`, `taint.rs`,
  `config_profiles.rs`, `correlation.rs`):**
  - `syntax.rs`: registro de lenguajes tree-sitter (Ruby, JavaScript,
    TypeScript, TSX, Python, PHP, Java, C#, Go) con parsing tolerante a
    errores, extracción de `Scope` (función/método/lambda) con rangos de línea
    y parámetros (incluye parámetros anotados como tainted en Java `@RequestParam`
    y C# `[FromQuery]`).
  - `routes_ast.rs`: extractores de rutas por framework → `RouteSummary` con
    `handler` y `framework` + `RouteBinding` (archivo/acción/rango sugerido del
    handler). Rails sobre AST (namespace/scope/resources anidados,
    member/collection, match via), Express/Fastify y NestJS/Next.js,
    Django/Flask/FastAPI, Laravel, Spring, ASP.NET (atributos y minimal APIs)
    y Go.
  - `taint.rs`: taint-lite por scope con fuentes por lenguaje (params,
    req.query, request.args, $_GET, request.getParameter, Request.Query,
    c.Query, …), propagación por asignaciones del mismo scope (incluye
    desestructuración JS y `+=`), sanitización de literales sin interpolación
    (conserva `#{}`, `${}`, f-strings, `{...}` y `$var` PHP) y catálogo de
    sumideros por lenguaje con `arg_must`/`arg_skip` para consultas
    parametrizadas. Los hallazgos usan `source: ast:<rule>` y se omiten si una
    regla regex ya reportó la misma línea y categoría.
  - `config_profiles.rs`: perfiles Rails/Django/Laravel/Spring/ASP.NET sobre
    archivos de configuración; evidencia redactada (password/pwd/secret/token y
    credenciales en URLs) y dedupe por archivo+línea+categoría frente a regex.
  - `correlation.rs`: resuelve el handler (por rango o nombre de acción en los
    scopes del archivo sugerido, con resolución por sufijo de ruta), asocia
    vistas Rails (`app/views/<controller>/<action>.{erb,haml,slim}`) y emite
    `Hypothesis` con clave estable `h-<fnv64>` e ID `HYP-000n` para cada
    hallazgo whitebox dentro del handler o su vista.
  - `whitebox.rs`: integra las tres capas en `assess_repo` (tope de 4000
    archivos AST), añade `hypotheses` a `RepoOutcome` y al DTO
    `NativeAssessment`, y resume frameworks/rutas/hipótesis en observaciones.
- **`secrets.rs` (F3):** catálogo de reglas de proveedores + genéricas con
  política por regla (`Provider`, `Hardcoded`, `UrlCredential`, `GenericToken`,
  `Contextual`), filtro de entropía/clases y contexto de archivo (docs/tests/
  ejemplos, lockfiles, líneas de comentario). Configuración opcional por
  proyecto en `.compliance-harness/secrets.json` (`allowlist` por glob/regla/
  hash fnv64 y `customRules` regex hasta 30) y supresión inline
  `harness:allow [rule-id]`. Árbol de trabajo (hasta 6000 archivos, texto hasta
  1,2 MB) y **historial Git** con `git2`: todas las ramas, tags, remotos,
  `refs/stash` y reflog de HEAD (hasta 500 commits, 6000 blobs únicos, 2 MB por
  blob); detecta secretos, `master.key`, `.env`, `wp-config`/backups, claves
  SSH/keystores binarios, credenciales en `.npmrc`/`.netrc`/etc., dumps SQL con
  PII (`INSERT INTO` con columnas sensibles, sin valores) y blobs grandes en
  rutas sensibles. Evidencia con hash corto, regla, ruta, línea y commit.
- **UX, historial y evidencia F8 (`crates/native/src/lib.rs`, `store.rs`,
  `app/src/lib/native.js`, `PentestView.vue`):**
  - `NativeFinding.stack` opcional: `assign_finding_stacks` lo asigna tras
    ejecutar/append_module por módulo (`wordpress`, `network`, `web`, `repo`) y
    por archivo/lockfile/extensión o fuente (`ruby`, `node`, `python`, `php`,
    `java`, `dotnet`, `go`, `rust`, `env`, `sql`, etc.); la UI infiere el mismo
    valor para assessments antiguos.
  - SQLite `native_assessments` (F8): guarda fecha, objetivo, repositorio,
    duración, conteos por severidad, `modules_json`, `options_json` y
    `assessment_json`. `sanitize_native_options` elimina sesiones A/B,
    mass assignment, carreras, flujos (cabeceras/cuerpos), sesión del
    navegador, campos/limpieza de XSS almacenado y rutas locales de avisos.
    `run_native_scan` persiste el assessment al terminar; comandos
    `list_native_assessments`, `get_native_assessment`,
    `delete_native_assessment`, `clear_native_assessments`.
  - Diff: `diffNativeAssessments` usa identidad estable módulo/categoría/
    título/archivo/URL/evidencia-detalle (sin id ni línea) y devuelve nuevos,
    persistentes y resueltos. La UI auto-selecciona como línea base el
    assessment anterior del mismo objetivo/repositorio o el indicado por un
    retest; también permite elegir uno del historial («Comparar»).
  - Exportación nativa (`lib/native.js`): JSON con assessment, hallazgos
    enriquecidos con stack y ficha legal, y referencias de controles CORE;
    Markdown con resumen, módulos, stacks, hallazgos con ficha legal,
    hipótesis, observaciones y límites; HTML autocontenido con CSS embebido,
    sin JavaScript y con escape de todo contenido dinámico.
  - Ficha legal: `legalSheetFor(controlId, state.pack.controls)` devuelve
    título, descripción, modo, validación, evidencia esperada, brecha y
    `legalSources` (artículo, cita y URL BCN) para mostrar en cada hallazgo.
  - Checklist navegable: búsqueda por ID/título/descripción/nota/herramienta,
    filtros por fase, estado y módulo/herramienta, fases `<details>`
    controladas (`phaseOpen`, expandir/colapsar todo) y contador de ítems
    visibles; el progreso global sigue calculándose sobre los 70 ítems.
  - Historial UI: lista global o filtrada por repositorio actual, con badges
    de severidad/módulos, abrir, comparar, retest dirigido (carga objetivo,
    toggles y configuración de red/navegador no sensible; exige confirmación de
    autorización) y eliminar/limpiar.
- **Retest Git, SARIF y CLI F9 (`crates/native/src/gitdiff.rs`,
  `crates/native/src/sarif.rs`, `bin/native-scan.rs`, `docs/guide.md`):**
  - `GitDiffOptions { base, head }` y `NativeOptions.git_diff`/`git_options`
    (camelCase `gitDiff`/`gitOptions`); `NativeAssessment.git_diff` opcional
    (`GitDiffSummary`: refs, commits, conteos, `changedFiles`, `truncated`,
    `findingsInChanges`).
  - `gitdiff::assess(root, options, findings)` abre el repo con `git2` en solo
    lectura, resuelve refs (`revparse_single().peel_to_commit()`), usa
    `diff_tree_to_tree` y clasifica deltas (`Delta` -> added/modified/deleted/
    renamed/copied/typechange/other). Base vacía + head `HEAD` usa `HEAD~1` o
    árbol vacío si es el primer commit; head explícito sin base compara `HEAD`
    con esa ref. Cruza `finding.file` normalizado (incluye `oldPath` de
    renombrados) y lista hasta 500 archivos (`truncated`). No es repo Git devuelve
    outcome sin diff; ref inválida devuelve error de módulo. Los IDs de
    `findingsInChanges` se completan tras la numeración final. Módulo `gitdiff`
    (orden 4, entre `network` y `whitebox`), opt-in.
  - `sarif::build_sarif/to_sarif_string`: SARIF 2.1.0 con `tool.driver.rules`
    deduplicadas por `rule_id` (`source` o `native-<x>/<categoría>` o
    `compliance-harness/<módulo>/<categoría>`), niveles CRITICAL/HIGH→error,
    MEDIUM→warning, LOW/INFO→note, `locations` por archivo/línea o URL,
    `partialFingerprints["complianceHarness/v1"]` (FNV-1a 64), propiedades
    (severidad, outcome, módulo, categoría, CWE, controlId, stack, source,
    evidencia) y metadatos del assessment/diff Git. La UI replica el mismo
    contrato en `lib/native.js` (`buildNativeSarif`) y lo despacha con
    `buildNativeExport("sarif")`.
  - CLI `native-scan` estable: `--format json|sarif|text` (`--text` alias),
    `--output FILE`, `--fail-on <nivel|never>` (código 3 si hay hallazgos >=
    nivel; el reporte se emite antes), `--version`, `--network`/`--network-host`/
    `--network-ports`/`--network-timeout-ms`, `--git-diff`/`--git-base`/
    `--git-head`, `--advanced`, `--advisories`, flags `--no-*`. Códigos: 0 OK,
    1 error de ejecución/escritura, 2 uso inválido, 3 umbral superado.
  - `docs/guide.md`: guía de uso GUI/CLI/CI, privacidad, límites y modelo de
    amenazas (SSRF/scope, DoS contra objetivo y local, ejecución de código,
    secretos, HTML/SARIF, cadena de suministro). `NOTICE.md` añade guía de
    atribución por familia de reglas y procedimiento al portar reglas.
- **Distribución, actualizaciones y seguridad F10:**
  - `tauri.conf.json`: CSP de producción restrictiva (`default-src 'self'`,
    `script-src 'self'`, `style-src 'self' 'unsafe-inline'`, `img/font/connect`
    acotados, `object-src 'none'`, `base-uri 'self'`,
    `frame-ancestors 'none'`) y `devCsp` para Vite; `bundle.publisher`/
    `copyright`; `plugins.updater` con `pubkey` miniSign de desarrollo y
    endpoint HTTPS placeholder `.invalid` (`windows.installMode = passive`).
  - Plugins Tauri `tauri-plugin-updater` + `tauri-plugin-process` (Rust y JS)
    registrados en `lib.rs`; capacidades `updater:default` y `process:default`
    solo para la ventana `main`. `api.js` envuelve `check()`,
    `update.downloadAndInstall(event => ...)`, `relaunch()` y `getVersion()`;
    `store.js` mantiene `showUpdate/update/appVersion` y acciones
    `checkForUpdates/installUpdate`; `UpdateDialog.vue` muestra versión actual,
    notas, progreso y error controlado sin consultas automáticas.
  - Hardening backend: `validate_export_target` (ruta ≤4096 sin controles,
    contenido ≤25 MB), `validate_open_url` (parseo `url`, solo `http(s)` con
    host y sin controles), `network::is_blocked_host` reutilizado en
    `web::validate_url` (rechaza credenciales y metadatos/link-local) y
    `sca::validate_advisory_url` + `fetch_advisories_text` (sin redirecciones,
    bloqueo de metadatos/link-local, User-Agent versionado). Tests unitarios en
    Tauri y suite nativa.
  - Distribución: `.github/workflows/ci.yml` (tests matrix
    Windows/Ubuntu/macOS; job de bundles en tags/`workflow_dispatch` con
    `npx tauri build` y upload de artefactos; firma Windows por PFX importado y
    config temporal con `certificateThumbprint`; variables Apple para
    firma/notarización). `scripts/update-manifest.mjs` genera/valida
    `latest.json` (semver, HTTPS, firmas, plataformas); `docs/distribution.md`
    documenta build local/CI, secretos, firma/notarización, generación de claves
    y publicación del feed.
  - Rendimiento: `crates/native/tests/perf_large_repo.rs` (ignorado por
    defecto) genera 10.101 archivos y lockfile de 2.500 paquetes, valida topes
    (`MAX_DEPENDENCIES=2000`, observación de truncado), hallazgo SCA y cota de
    60 s; `docs/security-review.md` documenta la revisión F10, remediaciones y
    riesgos residuales.
- **Salvaguardas:** sin ejecución de código del repositorio, sin exploits ni
  fuerza bruta, límites de tamaño/profundidad, solo lectura en el repo.

## Frontend

- `store.js` centraliza estado/acciones; `api.js` abstrae Tauri y activa el
  backend simulado solo en desarrollo sin Tauri.
- Vistas: `WelcomeView`, `OverviewView`, `FindingsView`, `ControlsView`,
  `GraphView`, `PentestView`, `HistoryView`, `PolicyView`; overlays:
  `FindingDrawer`, `ControlDrawer`, `ExportDialog`, `ConfirmDialog`,
  `ToastHost`.
- `GraphView`: layout de fuerzas determinista en mundo 1000×620, SVG con
  paneo/zoom/arrastre, filtros, leyenda, detalle legal del nodo. Cap local de
  240 nodos priorizando hallazgos, flujo y grado.
- `PentestView`: URL objetivo + repositorio del escaneo abierto, autorización,
  toggles de los 9 módulos nativos, configuración guiada del módulo F1
  (sesiones A/B con rol/importación JSON, endpoints y botón “usar rutas del
  último análisis”, checks, presupuesto/pausa/rate limit, y JSON opcional para
  mass assignment, carreras y flujos), botón Cancelar, resumen con stacks
  detectados, tarjetas de módulos, hallazgos filtrables (texto/módulo/
  severidad/stack) y agrupables (módulo/severidad/stack/categoría) con
  evidencia, stack, control sugerido y ficha legal desplegable, exportación
  nativa JSON/Markdown/HTML/SARIF, panel y sección de diff Git con archivos
  cambiados/findings en cambios, diff contra línea base con marca de resueltos
  re-ejecutados sobre archivos modificados, tarjetas de módulos, tablas
  colapsables de matriz A/B, registro de solicitudes, rutas/dependencias,
  observaciones, historial de assessments nativos y checklist por fases con
  búsqueda/filtros/contraer.
- Comandos Tauri adicionales F1: `cancel_native_scan` y `read_text_file`
  (importar sesión JSON ≤128 KB elegida por el usuario).
- Ledger F2 en `PentestView`: tabla “Ledger de hipótesis ruta → controlador →
  sink” con ruta, framework/handler, hallazgo, ubicación (incluida vista),
  estado y nota; `store.js` lo persiste por repositorio vía
  `list_hypotheses`/`save_hypothesis_state`.
- Panel F4 en `PentestView`: estado de la base de avisos (embebidos/importados),
  botones “Importar JSON”, “Quitar importada” y “Actualizar desde URL” (solo
  HTTPS, bajo consentimiento), y tabla de dependencias con columnas de relación
  (directa/transitiva) y ruta.
- Panel F5 en `PentestView`: sesión (cookies/cabeceras), parámetros GET,
  máximo de sondas, checkboxes de fragmento `#` y postMessage, y sección
  colapsable de XSS almacenado opcional (envío/vista/limpieza y campos JSON
  con `{{payload}}`). El módulo aparece como sexta tarjeta nativa; `store.js`
  serializa `options.browserOptions` y el modo simulado añade un módulo
  `browser` de ejemplo.
- Módulo F6 en `PentestView`: tarjeta «WordPress nativo» (séptima tarjeta,
  activa por defecto en `nativeOptions`) con hallazgos y observaciones del
  módulo `wordpress`; no requiere configuración adicional. El modo simulado
  añade un módulo `wordpress` de ejemplo.
- Panel F7 en `PentestView`: tarjeta «Red, TLS y contenedores» (opt-in) y
  configuración de host (vacío = host de la URL), puertos TCP y timeout;
  `store.js` serializa `options.networkOptions`; el modo simulado añade un
  módulo `network` de ejemplo.
- F8 en `PentestView`/`store.js`/`native.js`: barra de exportación nativa,
  sección de diff, filtros y agrupación de hallazgos, ficha legal por hallazgo,
  sección «Historial de assessments nativos» con abrir/comparar/retest/eliminar
  y toolbar de checklist. `api.js` expone los comandos de historial nativo; el
  backend simulado mantiene un historial en memoria y sanea opciones igual que
  Rust. `store.js` auto-carga la línea base anterior tras ejecutar y tras abrir
  un assessment del historial.
- F9 en `PentestView`/`store.js`/`mock`/`native.js`: tarjeta y panel «Diff Git y
  retest» (`state.git.base/head`, `options.gitOptions`), sección de resultado
  con refs/commits/conteos/archivos y hallazgos en cambios, chip de diff en cada
  hallazgo, marca de resueltos re-ejecutados en el diff F8, botón de exportación
  SARIF y sección de diff Git en Markdown/HTML. El mock añade módulo `gitdiff`,
  `report.gitDiff` simulado y observaciones `[gitdiff]`.
- F10 en frontend: botón **Actualizaciones** en `Sidebar.vue` y modal
  `UpdateDialog.vue` (montado en `App.vue`, cerrar con Escape), con estados
  checking/installing/result/error/progress en `store.js`; `api.js` usa
  `@tauri-apps/plugin-updater`, `@tauri-apps/plugin-process` y
  `@tauri-apps/api/app` (`getVersion`) solo en Tauri y devuelve un resultado
  demo sin actualizador real en navegador. `UpdateDialog` explica que actualizar
  la app actualiza packs/avisos embebidos y muestra el feed placeholder. El test
  frontend importa `scripts/update-manifest.mjs` para validar el manifiesto.

## Principios

- El motor no ejecuta código del repositorio analizado.
- Todo es local y offline; no hay telemetría.
- Los packs son la fuente de verdad normativa; las reglas referencian
  `control_id` / `policy_id`.
- La suite de pentesting es nativa (Rust), local y con autorización explícita;
  no depende de binarios instalados en el sistema.
