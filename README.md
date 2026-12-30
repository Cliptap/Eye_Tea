# Compliance Harness Desktop

Aplicación de escritorio, local y offline, para analizar un repositorio de
código y detectar posibles infracciones de la **Ley 21.719** (Chile) sobre
protección de datos personales, con evidencia concreta, remediación, checklist
por control, mapa de arquitectura y modo de pentesting ético autorizado.

> Estado: **v0.14.0 — detector refinado + suite nativa de pentesting en Rust**.
> Core Rust con 34 tests OK (detector de infracciones refinado: evidencia
> redactada, sentencias multilínea, taint por scope, destructuring, PHP y
> retención SQL), crate `harness-native` con 82 tests (+1 test de rendimiento ignorado
> por defecto: 10.000 archivos y lockfile grande) que cubren motor HTTP,
> sesiones A/B y autorización, WordPress nativo, red/TLS/contenedores, diff Git
> local y SARIF 2.1.0, verificación XSS en navegador WebView2 aislado, whitebox
> multi-stack con tree-sitter, secretos/historial Git ampliado y SCA offline;
> backend Tauri con 8 tests (SQLite/historial de escaneos, assessments nativos
> con diff/retest, checklist/ledger de hipótesis, seguridad de exportación/URL),
> frontend Vue 3 con 16 tests y distribución con instaladores Windows, CI
> multi-plataforma, actualizador firmado opt-in, revisión de seguridad y prueba
> de rendimiento. Sin herramientas externas ni dependencias del `PATH` en tiempo
> de ejecución.

## Qué hace

### 1. Detección normativa (10 políticas guiadas por catálogo)

- **Logs y consola** (`v2.log_pii`): PII con taint simple intra-archivo.
- **Respuestas de administración** (`v2.admin_exposure`): contexto por
  archivo/clase/función/ruta admin.
- **Credenciales en respuestas** (`v2.credential_response`).
- **Tokens de reseteo** (`v2.reset_token`) y **claves API / secretos**
  (`v2.api_key`) hardcodeados o expuestos.
- **Caché** (`v2.cache_pii`): datos personales o credenciales guardados en
  caché (`redis.set`, `cache.set`, `cache.put`, `memcached.set`).
- **Exportaciones** (`v2.export_pii`): PII escrita a archivos o CSV
  (`csv.writer`, `writerow`, `open`, `.write`).
- **Terceros** (`v2.third_party_pii`): PII enviada por HTTP (`requests.`,
  `httpx.`, `fetch(`, `axios.`); sugiere revisar encargo/cesión (Art. 15° bis)
  y transferencia internacional (Art. 27°).
- **Retención** (`v2.customer_hard_delete`, `v2.billing_retention`): borrado
  físico de clientes (730 días) y facturación (6 años) como **riesgo
  potencial**.

El motor reduce falsos positivos: reemplaza llamadas a sanitizadores
(`mask_email`, `hashPassword`, `redactRut`…), ignora mensajes estáticos
(`logger.info("correo enviado")`), distingue rutas HTTP `.delete(...)` de
borrados de base de datos y evita duplicar políticas genéricas cuando una
específica ya disparó. La severidad del hallazgo se normaliza con la del
control (la mayor).

**Refinamientos del detector (v0.14.0):**

- **Evidencia y contexto redactados:** los valores de credenciales/tokens
  (`api_key`, `DB_PASSWORD`, JSON `"token": "…"`, `Bearer …`, claves
  `sk_live_…`/AWS/GitHub/etc.) se reemplazan por `***` en evidencia y contexto;
  nunca se filtran al reporte, historial ni exportaciones. Las claves con
  prefijo/sufijo (`DB_PASSWORD`, `JWT_SECRET`, `STRIPE_API_KEY`, JSON citado)
  también se detectan.
- **Sentencias multilínea:** llamadas y asignaciones partidas en varias líneas
  (logs, HTTP, CSV, objetos/`return {…}`, paréntesis/corchetes/`\`) se agrupan
  en una sentencia lógica con la línea inicial, sin unir cuerpos de
  callbacks/funciones; los mensajes estáticos con `token=…` ya no disparan
  falsos positivos de `reset_token`.
- **Taint por scope + parámetros:** el taint se reinicia en cada
  función/método/clase y los parámetros con nombre sensible (`def log_it(token)`)
  se marcan en su propio ámbito; ya no se hereda taint entre funciones.
- **Destructuring y campos:** `const { email, phone: celular } = req.body`,
  `const [a, b] = …`, asignaciones múltiples (`email, phone = …`), claves JSON
  (`"email": …`), accesos por subíndice (`user["email"]`) y nombres de
  variable sensibles se reconocen como datos personales/credenciales.
- **Retención:** sentencias SQL multilínea (`DELETE FROM\n invoices …`) y
  coincidencia por identificador completo (`border.delete()`/`reorder.delete()`
  ya no activan `orders`).
- **PHP y catálogo ampliado:** soporte `.php` (logs `error_log`/`print_r`/
  `Log::*`, respuestas `echo`/`wp_send_json`/`response()->json`, CSV/archivo,
  HTTP/WordPress/cache) y más sinónimos de datos personales, credenciales y
  sanitizadores (`cifrar`, `anonimizar`, etc.).

### 2. Cobertura honesta de los 13 controles CORE

| Modo | Controles | Qué aporta la app |
|---|---|---|
| Automático (5) | 002, 003, 006, 010, 013 | Hallazgos con archivo/línea y remediación. En 006/013 el borrado es riesgo potencial. |
| Indicador (4) | 005, 007, 011, 012 | Señales de código no concluyentes + checklist. |
| Documental (2) | 008, 009 | Checklist, nota y evidencia opcional; sin detector. |
| Manual (1) | 004 | Evaluación manual + checklist. |
| Sin detector (1) | 001 | Ficha guía + checklist; sin detector automático. |

### 3. Resumen, hallazgos, checklist e historial

- **Resumen:** KPIs, exposición orientativa, cobertura por modo, cambios frente
  al escaneo anterior (nuevos / resueltos / persisten) y hallazgos prioritarios.
- **Hallazgos:** búsqueda y filtros por severidad, control y resultado; orden;
  ficha lateral con contexto de código, remediación, marcos de referencia y
  control asociado.
- **Controles y checklist:** Pendiente / Listo / No aplica por repositorio,
  nota con autoguardado y evidencia local opcional. Ficha completa por control.
- **Historial SQLite:** cada escaneo guarda su reporte íntegro; reabrir,
  comparar, eliminar o limpiar.
- **Exportación:** JSON (reporte + checklist), Markdown y CSV.
- **Marco normativo:** 13 controles, leyes, sanciones y las 10 políticas.

### 4. Arquitectura del repositorio (grafo tipo Graphify)

- Un **nodo por archivo** analizable y una **flecha por import/require**
  resuelto dentro del proyecto (JS/TS/Vue/Svelte, Python y Ruby).
- **Capas detectadas por ruta/extensión:** Frontend (celeste), Backend
  (violeta), Datos (ámbar), Compartido (gris), Pruebas e Infraestructura.
- **Nodos con hallazgos:** se pintan con el color de su severidad máxima
  (crítica, alta, media…) y muestran el número de hallazgos.
- **Alcance de flujo:** los archivos vecinos por imports (hasta 2 saltos) de un
  archivo con hallazgos se pintan en verde azulado con anillo discontinuo
  (profundidad 1 o 2), para revisar si propagan el dato o la exposición.
- **Ficha lateral del nodo:** estado, hallazgos clicables, vecinos
  importados/importadores, capa, tamaño y **“Qué hacer según la ley”** por cada
  control involucrado (con enlace a la ficha del control).
- Búsqueda, filtro por capa, filtro “solo hallazgos y flujo”, zoom, paneo,
  arrastre de nodos y selección con teclado. En repositorios grandes se
  priorizan hasta 240 nodos (hallazgos, flujo y conexiones) y se indica el
  recorte.
- La separación de capas y el flujo son heurísticos (imports estáticos); no
  prueban una infracción por sí solos.

### 5. Suite nativa de pentesting ético (HackTricks + XalgoRix)

Todo el análisis corre en Rust dentro de la app, sin instalar herramientas,
sin `PATH`, sin Python/Node en tiempo de ejecución y sin nube.

- **Checklist metodológica embebida** de 12 fases y 70 ítems, inspirada en la
  metodología web de HackTricks y en las fases de XalgoRix: alcance y
  autorización, reconocimiento, enumeración, autenticación y sesión,
  autorización y lógica de negocio, inyección, configuración/TLS/secretos,
  privacidad y Ley 21.719, evidencia/reporte, **Whitebox multi-stack**,
  **WordPress (si aplica)** y **Retest, evidencia y limpieza**.
- Estados por ítem: **Pendiente / Revisado / Con hallazgo / No aplica**, con
  nota/evidencia opcional; se guarda por repositorio en SQLite
  (`pentest_checklist`).
- **Cinco módulos nativos** (crate `crates/native`, activables por separado):
  - **Motor HTTP y sesiones** (`web.rs`): un GET principal con redirecciones
    solo dentro del mismo origen, revisión de cabeceras (CSP, HSTS, XCTO,
    X-Frame-Options/frame-ancestors, Referrer-Policy, Permissions-Policy,
    disclosure), flags de cookies (HttpOnly/Secure/SameSite), CORS (GET y
    preflight OPTIONS con Origin de prueba), heurística de CSRF en
    formularios POST, sondas GET seguras a rutas sensibles (`.git/config`,
    `.env*`, `config/master.key`, `Gemfile`, `config/database.yml`,
    `/rails/info/*`, `/__web_console`, Rails Conductor, `/sidekiq`, WordPress
    `wp-json/wp/v2/users`, `?author=1`, `xmlrpc.php`, backups de `wp-config`,
    `readme.html`, Actuator, dumps SQL, `server-status`, `phpinfo.php`),
    fingerprint de stack y observaciones (`robots.txt`, `security.txt`).
  - **Whitebox multi-stack** (`whitebox.rs` + capa AST F2): detecta el stack
    (Rails/Ruby, Django/Flask/FastAPI, Express/Nest/Next/React/Vue, Laravel,
    WordPress/PHP, Spring/Java, ASP.NET, Go y genérico). Las reglas regex de
    F0 se complementan con **tree-sitter** (8 gramáticas: Ruby, JavaScript,
    TypeScript/TSX, Python, PHP, Java, C#, Go):
    - **Extractores de rutas por framework:** Rails (`config/routes.rb` con
      `namespace`/`scope`/`resources` anidados, `member`/`collection`),
      Express/Fastify, NestJS, Next.js (API routes), Django (`urls.py`),
      Flask/FastAPI, Laravel, Spring, ASP.NET (atributos y minimal APIs) y Go
      (gin/echo/chi/net-http). Cada ruta incluye `handler` y `framework`.
    - **Taint-lite por scope real:** propaga variables derivadas de fuentes de
      petición (`params`, `req.query`, `request.args`, `$_GET`, `@RequestParam`,
      `[FromQuery]`, etc.) dentro de cada función/método/lambda y marca
      sumideros (SQL, comandos, eval/deserialización, XSS, path traversal,
      SSRF, redirect, SSTI) solo si el argumento es controlable. Ignora
      literales sin interpolación y respeta límites de scope; los hallazgos
      nuevos usan `source: ast:*` y no duplican los de reglas regex.
    - **Perfiles de configuración/cripto por stack:** Rails (`production.rb`,
      `database.yml`, inicializadores CSP/CORS), Django `settings.py`, Laravel
      `.env`/`config/*.php`, Spring `application*.properties|yml`, ASP.NET
      `web.config`/`appsettings*.json` (TLS de BD, cookies, CORS, debug,
      Actuator, errores detallados). Evidencia redactada.
    - **Correlación ruta → controlador → vista/sink:** cruza rutas, scopes y
      hallazgos y genera **hipótesis** con clave estable (`h-…`, `HYP-000n`),
      incluidas vistas ERB/HAML/SLIM de Rails. La UI muestra el ledger por
      repositorio (Abierta / Confirmada / Descartada / Corregida + nota)
      persistido en SQLite (`hypotheses`).
  - **Secretos e historial Git (F3)** (`secrets.rs`):
    - **Reglas de proveedores** propias (inspiradas en Nosey Parker/Titus,
      Apache-2.0; ver `NOTICE.md`): AWS, GitHub, GitLab, npm, PyPI, OpenAI,
      Anthropic, Hugging Face, DigitalOcean, Slack (token y webhook), Stripe
      (`sk_live`, `rk_live`, `whsec`), Google, SendGrid, Azure Storage
      (`AccountKey`), Twilio y Mailgun (con contexto), JWT hardcodeado,
      credenciales en URLs (`usuario:password@host`), claves privadas PEM/PuTTY,
      bcrypt y credenciales hardcodeadas genéricas.
    - **Entropía y contexto**: filtro de entropía/clases para credenciales
      genéricas y tokens de alta entropía sin proveedor conocido; no se marcan
      literales sin fuerza, comentarios para reglas genéricas, documentación/
      tests/ejemplos (salvo valores fuertes), lockfiles/bundles ni cuerpos de
      bloques PEM/certificados. Los proveedores sí se buscan también en
      comentarios.
    - **Allowlist y reglas personalizadas por proyecto** en
      `.compliance-harness/secrets.json`: entradas `{ "path": "glob", "rule":
      "id|*" }`, `{ "hash": "<hex fnv64>" }`, supresión inline
      `harness:allow [rule-id]` (o `compliance-harness:allow`) y `customRules`
      con regex propia (máx. 30).
    - **Historial Git con `git2`**: todas las ramas, tags, remotos y reflog
      (commits eliminados por reset), hasta 500 commits / 6000 blobs únicos;
      escaneo de blobs de texto hasta 2 MB y aviso de blobs grandes en rutas
      sensibles; detección de `.env`, `master.key`, `wp-config` y backups,
      claves SSH/keystores, archivos de credenciales y **dumps SQL con PII**
      (sin mostrar valores).
    - Evidencia siempre redactada con **hash corto** (`hash xxxxxxxx`), regla,
      ruta, línea y commit; `config/master.key` en árbol de trabajo.
  - **Dependencias y SCA offline (F4)** (`sca.rs`):
    - **20 ecosistemas/lockfiles**: npm (`package-lock`, `yarn.lock`,
      `pnpm-lock`, `bun.lockb`/`bun.lock`), Bundler (`Gemfile.lock`), Python
      (`requirements*.txt`, `pyproject.toml`, `uv.lock`, `Pipfile.lock`,
      `poetry.lock`), Composer (`composer.lock`), Go, Cargo, NuGet
      (`packages.lock.json`, `*.csproj`, `packages.config`), Deno (`deno.lock`),
      Gradle (`gradle.lockfile`), CocoaPods (`Podfile.lock`), Hex (`mix.lock`)
      y Pub (`pubspec.lock`).
    - **Directa vs transitiva y ruta**: `DependencyInventory` añade `direct` y
      `path`; rutas reales cuando el lockfile expone el grafo (npm v1/v2/v3,
      Yarn, Poetry, Composer, Cargo) y relación directa/transitiva también en
      pip/uv/Pipfile, Go, Gradle, Hex, Pub, CocoaPods y NuGet.
    - **Base de avisos ampliada**: `packs/advisories.offline.json` con **18
      avisos** curados con severidad, **CVSS**, vector, CWE y referencia.
      Importación por proyecto en `.compliance-harness/advisories.json` (esquema
      propio u OSV), por CLI `--advisories FILE`, o desde la UI
      («Importar JSON» / «Actualizar desde URL» solo HTTPS bajo consentimiento).
      Los OSV se convierten a rangos (`introduced`/`fixed`) y calculan CVSS 3.1
      desde el vector.
    - **Cadena de suministro**: dependencias sin fijar versión en npm, Python,
      Ruby, Composer, Cargo y Gradle; registros/índices alternativos en
      `.npmrc`, `.yarnrc*`, `pip.conf`, `.gemrc`, `nuget.config`,
      `composer.json`, `build.gradle`, `.cargo/config.toml`; scripts de
      instalación sospechosos en `package.json`/`setup.py`; confusión de
      dependencias npm (ámbito privado configurado en `.npmrc` resuelto desde
      otro registro en `package-lock.json`).
  - **Sesiones y autorización A/B** (`engine.rs` + `advanced.rs`, módulo F1):
    perfiles de sesión aislados (cookies, cabeceras, Bearer/JWT, cosecha de
    token CSRF desde meta/campos/cookies), importación de sesión desde JSON o
    texto pegado; **matriz de autorización** rol × endpoint × método con
    detección de **BFLA** en rutas privilegiadas y diferenciales A/B;
    **IDOR/BOLA** con sustitución de IDs numéricos, UUID, placeholders
    (`:id`, `{id}`, `<id>`) y variante no numérica (`1x`) con evidencia de
    huellas sin exponer cuerpos; **mass assignment** opcional con verificación
    antes/después y rollback; **CSRF activo** en formularios POST sin token
    (valores de prueba, sin credenciales reales); **open redirect** por
    parámetros de retorno y `Referer`; **métodos HTTP/TRACE** y **preflight
    CORS** con métodos de escritura; **rate limit** con ventana configurable,
    detección de 429/Retry-After y prueba de bypass con `X-Forwarded-For`;
    **carreras controladas** (concurrencia limitada a 10) y **flujos
    multi-paso** con extracción de variables (`{{token}}`, `{{csrf}}`) y
    replay del último paso para detectar tokens de un solo uso reutilizables.
    Incluye presupuesto de solicitudes por ejecución, pausa mínima,
    cancelación cooperativa, registro de solicitudes con query sensible
    redactada y rechazo de URLs fuera del origen objetivo.
  - **Verificación en navegador (F5)** (`browser.rs` + `app/src-tauri/src/xss.rs`):
    abre una **ventana WebView2 aislada** (label propio fuera de la capacidad
    `main`, sin permisos de la app; incógnito y con perfil temporal propio;
    navegación limitada al origen autorizado; sin ventanas emergentes ni
    descargas) para verificar XSS con **payloads canario inertes** y un
    **nonce** único. Sondea XSS **reflejado** en parámetros GET, **DOM** por
    parámetro y por fragmento `#`, y **XSS almacenado opcional** mediante envío
    `POST/PUT/PATCH` form-urlencoded y vista del contenido, ambos solo del mismo
    origen. Verifica la ejecución real (`window.__hxHits`) y la presencia del
    nodo inyectado (`data-hx`), distingue reflejado/DOM comparando la respuesta
    HTTP, evalúa **CSP** (ausente, permisiva o presente) y analiza usos
    estáticos de **postMessage** (origen comodín `*`, listeners sin validación
    de `event.origin` y sumideros DOM). Aplica cookies de sesión a la ventana
    y a las solicitudes HTTP (Bearer/cabeceras personalizadas solo en HTTP),
    captura evidencia mínima (marcador, URL redactada, nodo del canario; sin
    cuerpos ni datos de terceros), ejecuta limpieza del dato almacenado si se
    configura `cleanupUrl` y elimina el perfil temporal al cerrar.
  - **WordPress nativo (F6)** (`wordpress.rs`):
    - **Detección de versión** por meta generator, `readme.html`, feed RSS
      (`wordpress.org/?v=`), assets `?ver=` y `wp-includes/version.php` local.
    - **Plugins y temas** por HTML/assets/wrappers REST y por
      `wp-content/plugins|themes` local (readme `Stable tag`, cabecera
      `Version:` de PHP/style.css); **avisos locales** propios en
      `packs/wordpress.advisories.json` (4 iniciales: Contact Form 7, WP File
      Manager, Elementor y tema Bricks) con importación/override por proyecto
      en `.compliance-harness/wordpress-advisories.json`.
    - **Superficie remota:** `/wp-json/` (namespaces/rutas), usuarios REST
      (`/wp-json/wp/v2/users`), ajustes REST sin autenticación, endpoint de
      Application Passwords, enumeración `?author=1..3` y feed RSS
      (`dc:creator`), XML-RPC (`system.listMethods` inofensivo; detecta
      `system.multicall` + métodos autenticados y `pingback.ping` sin
      invocarlo), backups de `wp-config.php` (`.bak`, `.old`, `.save`, `.txt`,
      `~`, `.swp`, etc., sin mostrar credenciales), `readme.html`, listado de
      `/wp-content/uploads/` y CVs/documentos personales, `debug.log` expuesto
      y registro abierto en `/wp-login.php?action=register`.
    - **Configuración local (`wp-config.php`):** `WP_DEBUG`/`WP_DEBUG_DISPLAY`,
      `DISALLOW_FILE_EDIT`, `FORCE_SSL_ADMIN`, actualizaciones automáticas,
      salts por defecto/ausentes, prefijo `wp_` por defecto, Application
      Passwords sin filtro restrictivo; `wp-content/uploads` con posibles
      CVs/documentos personales y `wp-content/debug.log` en el repositorio.
  - **Red, TLS y contenedores (F7)** (`network.rs`, opt-in; CLI
    `--no-network`):
    - **Escaneo TCP connect acotado y configurable** (host de la URL o
      override, lista de puertos, timeout 200–3000 ms, máx. 128 puertos, sin
      fuerza bruta ni exploits; bloquea hosts de metadatos/link-local).
    - **Banners y sondas inofensivas:** Redis (`PING`: sin auth CRÍTICO /
      requiere auth sin TLS ALTO), PostgreSQL (`SSLRequest`: TLS ausente ALTO),
      MySQL/MariaDB (banner/versión antigua), Docker API `GET /version`
      (expuesta sin TLS CRÍTICO), Elasticsearch `GET /` (sin auth ALTO) y
      puertos sensibles (FTP/Telnet/SMB/MSSQL/MongoDB/Memcached).
    - **TLS con rustls + x509-parser:** negociación TLS 1.3/1.2 por separado,
      cifrado negociado, certificado (vencimiento/Próximo a vencer, aún no
      vigente, autofirmado, hostname/SAN–CN, firma SHA-1/MD5, validez > 398
      días, autofirmado y coincidencia de host).
    - **Contenedores (solo lectura local):** `Dockerfile`, `docker-compose`/
      `compose` y `.env`: `privileged`, `network_mode/pid/ipc: host`,
      `cap_add` peligrosas (SYS_ADMIN/ALL/NET_ADMIN/SYS_PTRACE/…),
      `seccomp/AppArmor unconfined`, `user: root`, `docker.sock`, API 2375,
      `USER` ausente/root e imágenes EOL o `latest` según
      `packs/container.eol.json` (13 imágenes, actualizable).
  - **UX, historial y evidencia nativa (F8)** (`app/src/lib/native.js`,
    `store.js`, `PentestView.vue`, `store.rs`):
    - **Checklist navegable:** búsqueda por ítem/ID/nota/herramienta, filtros
      por fase, estado y módulo/herramienta, fases colapsables con
      expandir/colapsar todo, contador de ítems visibles y progreso global
      (70 ítems, 12 fases).
    - **Resultados nativos:** filtros combinables por módulo, severidad y
      **stack** (asignado en Rust o inferido por archivo/módulo), búsqueda
      ampliada, agrupación por módulo/severidad/stack/categoría, chips de stack
      en cada hallazgo y exportación del assessment en **JSON, Markdown y
      HTML** autocontenido (con resumen, módulos, hallazgos, evidencias,
      observaciones, hipótesis y descargo).
    - **Controles CORE y ficha legal:** cada hallazgo muestra su control
      sugerido y una ficha legal desplegable con descripción, modo/validación,
      evidencia esperada, brecha del control y fuentes de la Ley 21.719
      (artículos y enlaces BCN) tomadas del catálogo embebido.
    - **Historial de assessments en SQLite:** cada ejecución nativa se guarda
      con fecha, objetivo, repositorio, duración, conteos por severidad,
      módulos, assessment completo y opciones **saneadas** (sin sesiones,
      tokens, cabeceras, cuerpos de flujos, sesión de navegador ni campos de
      XSS almacenado). La UI lista los assessments, permite abrirlos,
      comparar contra el resultado actual, preparar un **retest dirigido** con
      objetivo/módulos/configuración guardados (exige confirmar autorización)
      y eliminarlos o limpiar el historial.
    - **Diff entre ejecuciones:** compara el assessment actual contra la
      línea base elegida (o la anterior del mismo objetivo/repositorio) y
      muestra hallazgos nuevos, persistentes y resueltos con su severidad.
  - **Retest Git, CI y documentación (F9)**:
    - **Diff Git local (`crates/native/src/gitdiff.rs`, opt-in; CLI
      `--git-diff/--git-base/--git-head`):** compara dos referencias Git
      (ramas, tags, commits o `HEAD~N`) con `git2` en solo lectura, sin hooks
      ni comandos externos. Lista archivos añadidos/modificados/eliminados/
      renombrados, marca los hallazgos actuales que caen en archivos
      modificados y, combinado con el retest dirigido F8, clasifica los
      hallazgos resueltos cuyo archivo cambió como **re-ejecutados sobre
      cambios** (y los demás como “sin cambio en diff Git”).
    - **SARIF 2.1.0 (`crates/native/src/sarif.rs` + exportación UI):** reglas
      derivadas de `source`/módulo/categoría, resultados con nivel
      `error`/`warning`/`note`, ubicación física por archivo/línea o URL,
      huellas estables, propiedades (CWE, control CORE, stack, evidencia
      redactada) y metadatos del diff Git. La UI añade exportación SARIF; JSON,
      Markdown y HTML incluyen el diff Git cuando existe.
    - **CLI `native-scan` estable:** `--format json|sarif|text`, `--output`,
      `--fail-on critical|high|medium|low|info|never` (código 3 si se supera el
      umbral), `--version`, `--network` con host/puertos/timeout,
      `--git-diff/--git-base/--git-head`; códigos de salida documentados
      (`0` OK, `1` error, `2` uso inválido, `3` umbral).
    - **Guía y modelo de amenazas:** `docs/guide.md` con uso GUI/CLI, CI/SARIF,
      privacidad, límites y modelo de amenazas del propio scanner (SSRF/scope,
      DoS contra el objetivo, ejecución de código, ReDoS, cadena de suministro);
      `NOTICE.md` incluye guía de atribución por familia de reglas.
  - **Distribución y calidad continua (F10)**:
    - **Instaladores y CI:** workflow `.github/workflows/ci.yml` con tests en
      Windows/Ubuntu/macOS y job de bundles (NSIS/MSI en Windows; `.deb`/`.rpm`/
      `.AppImage` en Linux; `.app`/`.dmg` en macOS cuando se ejecuta en runner o
      localmente). `app/src-tauri/tauri.conf.json` añade publisher/copyright y
      CSP de producción restrictiva (`devCsp` para Vite).
    - **Firma y notarización:** soporte condicional en CI y guía
      `docs/distribution.md` (Authenticode con PFX/thumbprint + timestamp;
      variables de firma/notarización Apple en macOS). Sin certificados en este
      entorno, los bins locales quedan sin firmar; el workflow los firma si se
      configuran los secretos.
    - **Autoactualización app + packs embebidos:** `tauri-plugin-updater` +
      `tauri-plugin-process`, diálogo **Actualizaciones** en el sidebar con
      búsqueda opt-in, notas, progreso, descarga/instalación verificada por
      miniSign y reinicio. Feed HTTPS placeholder
      `updates.compliance-harness.invalid` y clave pública de desarrollo en
      `tauri.conf.json` (sin consultas en segundo plano); guía para publicar
      feed real y `scripts/update-manifest.mjs` para generar `latest.json`.
    - **Rendimiento:** test ignorado
      `crates/native/tests/perf_large_repo.rs` (10.101 archivos, 100 Python,
      `package-lock.json` de 2.500 paquetes/127 KB) que valida tope de 2.000
      dependencias, hallazgo SCA y cota de 60 s. Resultado local registrado en
      `docs/plan.md` §17.
    - **Revisión de seguridad (`docs/security-review.md`):** CSP estricta,
      validación de URLs de enlaces/objetivos/avisos con bloqueo de
      metadatos/link-local y credenciales, sin redirecciones en descarga de
      avisos, límites de exportación (25 MB), capacidades acotadas a la ventana
      `main` y revisión de redacción/aislamiento WebView documentada.
- **Salvaguardas:** autorización obligatoria (se desmarca al cambiar la URL
  objetivo), validación estricta de URL `http(s)`, sin seguir redirecciones
  fuera del mismo origen, pausas entre sondas, timeouts, límites de tamaño y
  profundidad, y sin exploits ni fuerza bruta. Los resultados viven en memoria
  durante la sesión y los assessments se guardan en SQLite local (con opciones
  saneadas); cada hallazgo se relaciona con un control sugerido de la
  Ley 21.719 cuando aplica y ofrece su ficha legal.
- **Fingerprint y SCA:** la base de avisos offline es un arranque curado (18
  avisos con CVSS/vector/CWE) y admite importación manual u OSV; el valor está
  en el motor de parseo, inventario, rutas y coincidencia. Contrasta siempre con
  NVD/OSV/GitHub Advisories antes de concluir.

## Qué no es

- No es asesoría legal ni certificación de cumplimiento.
- No es un servicio en la nube ni envía código a terceros.
- No ejecuta el código escaneado ni descarga herramientas de pentesting: la
  suite es 100% nativa y offline.
- No incluye exploits ni pruebas destructivas; la suite nativa cubre
  reconocimiento, checks HTTP, WordPress, red/TLS/contenedores, diff Git,
  whitebox, secretos/Git, SCA y verificación XSS en navegador, y la checklist
  guía las pruebas manuales autorizadas (sesiones A/B, IDOR, lógica, etc.).
- No incluye los plugins sectoriales de salud/e-commerce, RoPA, grafo de
  linaje documental ni registro documental de evidencias del harness original.

## Estructura

```text
packs/                      Packs embebidos (13 controles CORE, catálogo v2, checklist pentest y avisos SCA offline)
crates/core/                Motor Rust: contratos, packs, info, reglas, grafo, scanner, CLI
crates/native/              Suite nativa: web, sesiones/autorización, WordPress, red/TLS/contenedores,
                            whitebox multi-stack con AST (syntax, routes_ast, taint, config_profiles,
                            correlation), secretos/Git, SCA, diff Git y SARIF 2.1.0 + CLI
app/                        Frontend Vue 3 + Vite y proyecto Tauri (src-tauri)
  src-tauri/src/pentest.rs  Checklist embebida + estados persistidos (sin adaptadores PATH)
  src-tauri/src/store.rs    SQLite: scans, control_status, pentest_checklist, hypotheses, native_assessments
  src/lib/native.js         F8/F9: diff, agrupación por stack, exportación nativa JSON/Markdown/HTML/SARIF,
                            ficha legal y clasificación de resueltos contra diff Git
  src/components/           Vistas y overlays (incluye GraphView y PentestView)
  src/mock/                 Backend simulado para previsualizar sin Tauri
examples/demo-app/          Repositorio de ejemplo (11 archivos, 17 hallazgos)
scripts/update-manifest.mjs  F10: genera latest.json (Tauri updater) con versión, URLs HTTPS y firmas
.github/workflows/ci.yml     F10: tests multiplataforma + bundles NSIS/MSI/AppImage/deb/dmg y firma condicional
docs/                       Alcance, arquitectura, guía de uso/amenazas (guide.md), distribución
                            (distribution.md) y revisión de seguridad (security-review.md)
```

## Cómo se levanta

Requisitos: Rust con toolchain MSVC y herramientas C++ de Visual Studio,
Node.js 18+ y WebView2 (Windows).

```powershell
# Núcleo
cd crates\core
cargo test
cargo run --bin harness-scan -- ..\..\examples\demo-app --text
cargo run --bin harness-scan -- ..\..\examples\demo-app --graph
cargo run --bin harness-scan -- --pack-info

# Suite nativa de pentesting (web / whitebox / secretos / SCA)
cd crates\native
cargo test
cargo run --bin native-scan -- --repo ..\..\examples\demo-app --authorized --no-web
cargo run --bin native-scan -- --target http://127.0.0.1:8080 --authorized --text
cargo run --bin native-scan -- --target http://127.0.0.1:8080 --advanced authz.json --authorized --text

# App de escritorio (desarrollo)
cd app
npm install
npm run tauri dev

# Tests y build
npm test
npm run build
npx tauri build --no-bundle   # ejecutable en src-tauri\target\release\
npm run tauri build           # instalador (NSIS/MSI según plataforma)
```

**Ejecutable de producción:** `app\src-tauri\target\release\compliance-harness-desktop.exe`
(v0.14.0, 37.434.880 bytes ≈ 35,7 MB; lleva el frontend, el detector normativo
refinado, la suite nativa y los plugins de actualización embebidos —incluye TLS,
lectura de Git y las 8 gramáticas tree-sitter del whitebox AST— y no necesita
Vite, herramientas externas ni internet).

**Instaladores Windows verificados localmente (v0.14.0, sin firmar):**

- NSIS: `app\src-tauri\target\release\bundle\nsis\Compliance Harness Desktop_0.14.0_x64-setup.exe`
  — 7.103.212 bytes (≈6,77 MiB) · SHA-256 `9C4F620D35E00C784BF7D2A6D1F6BC65C75831830E5A47A88962E7350F618ADD`.
- MSI: `app\src-tauri\target\release\bundle\msi\Compliance Harness Desktop_0.14.0_x64_en-US.msi`
  — 10.240.000 bytes (≈9,77 MiB) · SHA-256 `9FECB8A89C27AC69E163E4384B6A1622CE1D8BC6F81A8F33E218CAFF29960282`.
- `Get-AuthenticodeSignature` → `NotSigned` (no hay certificado en este
  entorno); la firma Authenticode y la notarización macOS se activan con
  secretos en CI (`docs/distribution.md`).
- Linux/macOS: configuración y workflow CI listos; no se compilaron desde esta
  máquina Windows.

**Vista previa sin Tauri:** `cd app && npm run dev` usa un backend simulado con
datos del repositorio demo (incluye grafo y checklist de pentesting de ejemplo).

## Repositorio de ejemplo

`examples/demo-app` contiene 11 archivos compatibles con casos deliberadamente
vulnerables y un control negativo (`backend/clean.py`). El escaneo produce
**17 hallazgos** (10 críticos, 7 altos) y **16 señales**:

| Política | Hallazgos |
|---|---:|
| `v2.log_pii` | 4 |
| `v2.admin_exposure` | 3 |
| `v2.reset_token` | 2 |
| `v2.api_key` | 2 |
| `v2.cache_pii` | 1 |
| `v2.export_pii` | 1 |
| `v2.third_party_pii` | 1 |
| `v2.customer_hard_delete` | 1 |
| `v2.billing_retention` | 2 |
| `v2.credential_response` | 0 (cubierto por tests; no duplica) |

El grafo del demo tiene 11 nodos, 3 imports internos (frontend → utils,
backend → helpers → formatting), 5 archivos con hallazgos y 3 archivos en
alcance de flujo.

## Tests

- **Core Rust (34):** 28 de integración del escáner (incluye 6 pruebas nuevas
  de refinamiento: redacción de secretos en evidencia/contexto y claves
  prefijadas/JSON, llamadas y asignaciones multilínea + callbacks, destructuring
  y claves/subíndices, reducción de falsos positivos entre scopes/mensajes
  estáticos, retención SQL multilínea y por identificador, y PHP), 4 de
  integración del grafo (imports JS/Python/Ruby, capas, anotación, flujo a 2
  saltos) y 2 unitarios de normalización/clasificación.
- **Suite nativa (82, `cargo test` en `crates/native`; +1 test de rendimiento ignorado):** motor HTTP contra
  servidor local (cabeceras, cookies, CORS, CSRF, sondas), whitebox multi-stack
  (stack, reglas por lenguaje, **F2: capa tree-sitter con 22 tests unitarios**
  — sintaxis de 8 lenguajes, extractores de rutas de 9 frameworks, taint-lite
  por scope, perfiles de configuración y correlación ruta→controlador→vista/
  sink — más 3 pruebas de integración F2 sobre repos multi-stack), **secretos e
  historial Git (F3: 6 tests — proveedores nuevos, entropía/contexto,
  allowlist/reglas personalizadas y repos Git sintéticos con ramas, tags,
  reflog, blobs grandes y dumps SQL)**, **SCA offline F4 (9 tests — 20
  lockfiles/ecosistemas con directa/transitiva y ruta, importación propia y
  OSV con CVSS/CWE, cadena de suministro y confusión de dependencias,
  comparación de versiones)**, **verificación en navegador F5 (3 tests — plan
  de sondas, CSP y postMessage contra páginas locales vulnerable/segura,
  clasificación reflejado/DOM/hash/almacenado, redacción de URL y snapshot del
  navegador; + 1 test de `append_module`)**, **WordPress nativo F6 (4 tests —
  réplica remota WordPress vulnerable y endurecida, repositorio local con
  wp-config/plugins/tema/uploads/debug.log y override de avisos por proyecto,
  sitio no-WordPress)**, **red/TLS/contenedores F7 (4 tests — auditoría de
  Dockerfile/compose/.env e imágenes EOL, sondas Redis/PostgreSQL/MySQL/
  Docker/Elasticsearch con servidores TCP/TLS locales, TLS con certificado
  X.509 y escaneo de puerto efímero/validación de hosts)**, **F8 (1 test de asignación de stack por módulo/archivo/origen)**, **F9 (3 tests de diff Git — ramas, default HEAD~1/árbol vacío, una sola base y errores/no-git, cruce con hallazgos — y 2 tests de SARIF 2.1.0 — reglas/niveles/ubicaciones/huellas y caso vacío)**, **F10 (1 test de seguridad: redirección 302 en avisos no se sigue y hosts de metadatos/link-local bloqueados)**, motor de
  sesiones/presupuesto y **12 pruebas de
  integración F1** contra un fixture HTTP local con roles y tenants (modo
  vulnerable y endurecido: matriz/BFLA, IDOR numérico/UUID/no numérico/
  placeholder, mass assignment con rollback, CSRF activo, open redirect,
  TRACE/CORS, rate limit/XFF, carrera, flujo reset con replay, presupuesto,
  cancelación y alcance).
- **Backend Tauri (8):** SQLite (escaneos, checklist de controles, checklist de
  pentesting, **ledger de hipótesis**, **historial de assessments nativos F8
  con conteos, módulos, opciones saneadas y sin sesiones/tokens/cuerpos**),
  pack embebido de checklist (12 fases/70 ítems), estados de pentesting e
  hipótesis; `run_native_scan` delega en `harness-native` y persiste el
  assessment; **F10: validación de exportaciones (25 MB/ruta) y enlaces
  externos `http(s)` con test unitario de seguridad**.
- **Frontend (16, `npm test`):** diff de escaneos, exposición, checklist,
  exportación JSON/Markdown/CSV y snapshots de demo, grafo, checklist y reporte
  nativo de ejemplo (28 hallazgos), **F8: diff/agrupación de assessments
  nativos e inferencia de stack, exportación nativa JSON/Markdown con ficha
  legal y HTML autocontenida con escape de contenido**, **F9: exportación SARIF
  2.1.0 (reglas, niveles, ubicaciones, huellas, despacho) y clasificación de
  resueltos contra diff Git**, **F10: manifiesto de actualización (versión,
  HTTPS, firmas, plataformas)**.
- **Rendimiento (F10, test ignorado):** `cargo test --test perf_large_repo --
  --ignored --nocapture` → 10.101 archivos creados (10.000 docs, 100 Python,
  lockfile de 2.500 paquetes y 127.731 bytes), assessment en ~14 s, 2.000
  dependencias (tope con observación de truncado), 1 hallazgo SCA y 8
  observaciones; test completo ~57 s incluyendo creación de archivos.
- **CLI y CI (F9):** `native-scan --version`, `--format text|json|sarif`,
  `--output`, `--fail-on` (códigos 3/2/0 verificados sobre repo Git temporal con
  ramas `main` y `fix`: diff `main..fix`, 1 archivo modificado, 1 hallazgo SCA
  en archivo cambiado y SARIF 2.1.0 válido). La documentación de uso, privacidad,
  límites y modelo de amenazas está en `docs/guide.md`.
- **E2E en el release real (WebView2/CDP):** escaneo del repo demo; fase F0
  (checklist 70 ítems, 29 hallazgos, filtros, persistencia tras recargar y
  reabrir desde Historial); fase F1 (módulo de sesiones con 5 tarjetas, sesiones
  viewer/admin, autocompletar 6 rutas GET del whitebox, ejecución contra
  servidor local con **10 hallazgos authz**: BFLA, IDOR + `1x`, CSRF, open
  redirect, TRACE/CORS, rate limit/XFF, 4 filas de matriz y 31 solicitudes con
  token redactado, filtro por módulo, cancelación cooperativa con resultado
  parcial y botón deshabilitado sin autorización); fase F2 (whitebox AST sobre
  repo multi-stack: 14 hallazgos con fuentes `ast:*` y `config-profile:*`, 9
  rutas en 8 frameworks, **11 hipótesis** ruta→controlador→sink incluyendo
  vista ERB, ledger editable y persistencia de estado/nota tras recargar y
  reabrir desde Historial); fase F3 (secretos con repo Git temporal: 9
  hallazgos redactados y 2 suprimidos por allowlist); fase F4 (SCA sobre repo
  multi-ecosistema: 18 hallazgos con CVSS/vector/CWE, avisos embebidos +
  proyecto + OSV importado, 18 dependencias con directa/transitiva y ruta,
  cadena de suministro y confusión de dependencias; quitar base importada y
  re-ejecutar elimina el aviso OSV: 17 hallazgos); fase F5 (verificación en
  ventana WebView2 aislada contra servidor local: 6 hallazgos en la página
  vulnerable —XSS reflejado, DOM por fragmento, almacenado con limpieza,
  CSP ausente y dos usos inseguros de postMessage—, 0 hallazgos en la página
  segura con CSP estricta y origen validado, sesión por cookie aplicada,
  perfiles temporales eliminados y sin restos en `%TEMP%`); fase F6 (WordPress
  nativo contra réplica remota y repositorio local: 23 hallazgos en el sitio
  vulnerable —versión/plugins/tema con avisos, REST/usuarios/feed/`?author=`,
  XML-RPC multicall/pingback, backup de wp-config, uploads/CV, debug.log,
  registro abierto y configuración wp-config.php—, 0 hallazgos en la réplica y
  repo endurecidos, credenciales nunca mostradas); fase F7 (red/TLS/
  contenedores contra servidores locales: 23 hallazgos —Docker API 2375,
  Redis sin auth, PostgreSQL sin TLS, Elasticsearch sin auth, TLS
  autofirmado/TLS 1.2/validez excesiva y auditoría de Dockerfile/compose/.env
  con privilegios, capabilities, root, socket Docker, API 2375 e imágenes
  EOL/latest—, 0 hallazgos en repo/servicios endurecidos); fase F8 (checklist
  con búsqueda —«WordPress» deja 70 → 1 ítem visible y 1 fase abierta—, filtro
  por estado sin coincidencias con estado vacío, colapsar 0 fases abiertas /
  expandir 12 y contador de visibles; dos ejecuciones sobre el mismo repo:
  run 1 con 2 hallazgos de contenedor y 2 fichas legales abiertas, filtro por
  severidad MEDIUM = 1, filtro por stack network = 2 y únicos stacks
  ofrecidos `network`, agrupación por severidad `HIGH`/`MEDIUM`, botones de
  exportación JSON/Markdown/HTML habilitados; repo endurecido → run 2 con 0
  hallazgos y diff con 2 resueltos; abrir #1, comparar contra #2 con 2 nuevos,
  retest dirigido desde #1 → #3 con 2 resueltos frente a #1 y eliminación de
  #2 dejando 2 assessments); exportación JSON/Markdown/HTML verificada en
  unitarios; fase F9 (9 tarjetas; solo SCA + diff Git sobre repo Git temporal
  con ramas `main` 2.30.0 y `fix` 2.31.0: run 1 con 1 hallazgo, sección «Diff
  Git local» `main → fix`, 1 archivo modificado `requirements.txt`, hallazgo
  `NAT-0001` marcado en archivo modificado, chip «Diff Git: modified» y botones
  JSON/Markdown/HTML/**SARIF** habilitados; checkout a `fix` y run 2 → 0
  hallazgos, 1 resuelto con «Re-ejecutado · archivo modified» y pill
  «Re-ejecutados sobre cambios: 1»; reabrir #2 desde SQLite conserva el diff
  Git); CLI verificada sobre repo Git temporal (`--format text|json|sarif`,
  `--output`, `--fail-on low` → código 3, JSON/SARIF con `gitDiff` y SARIF
  2.1.0, formato inválido → 2, sin autorización → 1); fase F10 (release con
  CSP estricta activa: la app carga y escanea `examples/demo-app`; botón
  **Actualizaciones** abre el modal y muestra versión `v0.13.0`; «Buscar
  actualizaciones» contra el feed placeholder `.invalid` devuelve error
  controlado visible, reactiva el botón y no deja errores de consola; vista
  Pentesting muestra 9 módulos y 70 ítems de checklist); bundles Windows
  NSIS/MSI generados y hasheados; manifiesto `latest.json` generado por script;
  cero errores de consola. Fase de refinamiento v0.14.0 (release final:
  escaneo de `examples/demo-app` → 17 hallazgos/16 señales; vista Hallazgos
  muestra `***` y nunca `sk_live_58e9…`; diálogo Actualizaciones indica
  `v0.14.0`; `consoleErrors: []`; CLI `harness-scan` verificado con el mismo
  reporte redactado).

## Límites conocidos

- Extensiones analizadas: `.py`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`,
  `.rb`, `.php`, `.vue`, `.svelte`, `.sql`; archivos de hasta 500 KB; se omiten
  carpetas vendidas (`node_modules`, `dist`, `target`, `.venv`, etc.). El
  detector principal sigue siendo heurístico de línea/sentencia lógica + taint
  por scope; no es un AST completo y puede tener falsos positivos/negativos.
- Reglas de línea + taint simple intra-archivo; sin AST ni flujo entre
  archivos. Puede haber falsos positivos/negativos.
- Retención: `potential_risk`; el escáner no conoce el plazo real configurado.
- Grafo: imports estáticos; alias/gestores dinámicos pueden no resolverse; se
  limita a 5000 archivos en backend y 240 nodos visibles en la UI.
- Pentesting nativo: las reglas whitebox y de secretos son heurísticas de
  línea/patrón y **taint-lite por scope** (sin análisis interprocedural ni
  propagación entre archivos); los extractores de rutas y perfiles de
  configuración cubren patrones comunes de cada framework, no todas sus
  variantes. En secretos, la entropía y el contexto reducen falsos positivos
  pero pueden omitir secretos débiles o poco comunes; los límites de historial
  (500 commits, 6000 blobs, 2 MB por blob, 200 hallazgos) pueden dejar fuera
  repositorios muy grandes, y los commits inalcanzables sin reflog/tag no se
  recorren. Puede haber falsos positivos/negativos. La base SCA offline incluye
  18 avisos curados e importación OSV/propia; los parsers cubren formatos
  comunes y la ruta de dependencia solo se reconstruye cuando el lockfile
  expone el grafo (para el resto se informa directa/transitiva). En F5, la
  verificación XSS cubre parámetros GET, fragmento y un envío almacenado
  configurado explícitamente; no automatiza formularios complejos ni bypass de
  CSP, el análisis de postMessage es estático (puede requerir revisión manual)
  y los payloads que quedan reflejados pero bloqueados se reportan como
  potenciales. Solo se aplican cookies a la ventana aislada (las cabeceras
  personalizadas/Bearer se usan en las solicitudes HTTP del plan). En F6, la
  base de avisos WordPress es un conjunto inicial curado de 4 entradas
  ampliable por proyecto; la versión de plugins/temas depende de assets,
  readme o style.css y puede no determinarse; XML-RPC solo lista métodos
  (`system.listMethods`, sin autenticar ni explotar), la exposición de
  CVs/uploads se apoya en listados abiertos y nombres de archivo, y
  `users_can_register` solo se verifica en la réplica remota. En F7, el escaneo
  TCP es connect scan acotado (sin SYN scan, fingerprint avanzado ni fuerza
  bruta); rustls solo negocia TLS moderno (no detecta TLS 1.0/1.1 ni suites
  CBC/RC4 obsoletas); TLS de PostgreSQL/MySQL solo se comprueba a nivel de
  protocolo cuando se indica; la auditoría de contenedores es estática sobre
  Dockerfile/compose/.env (no consulta el daemon Docker ni Kubernetes) y la
  lista EOL es una base local aproximada de 13 imágenes actualizable; los
  hallazgos de exposición de servicios son indicios a validar manualmente. En
  F8, la exportación HTML es un documento estático autocontenido (sin
  JavaScript) y la ficha legal refleja el catálogo embebido, no un dictamen
  legal; el historial de assessments nativos no guarda sesiones/tokens/cuerpos
  sensibles, por lo que un retest dirigido de los módulos que dependen de
  sesión (authz/navegador) requiere volver a ingresarlas; el diff usa
  identidad estable por módulo/categoría/título/ubicación/evidencia y puede
  considerar nuevo un hallazgo cuya evidencia cambió; la UI elimina assessments
  de a uno o todos, sin purga automática por antigüedad. En F9, el diff Git
  compara referencias confirmadas (no cambios sin commit del árbol de trabajo)
  y no calcula blame/submódulos/LFS; la agrupación de reglas SARIF usa
  `source`/categoría y el nivel `error` agrupa CRITICAL y HIGH; `--fail-on`
  devuelve código 3 tras emitir el reporte; la exportación SARIF de la UI se
  genera en el frontend con el mismo contrato que la CLI (probado por
  unitarios); la guía incluye modelo de amenazas y supuestos, no una auditoría
  formal. En F10, el actualizador incluido usa una clave pública de
  desarrollo/placeholder y un endpoint `.invalid` no configurado: la UI muestra
  un error controlado hasta publicar un feed real firmado y reemplazar la clave
  pública; no hay comprobaciones automáticas en segundo plano. Los instaladores
  Windows locales no están firmados (no hay certificado Authenticode
  disponible) y los bundles macOS/Linux solo están configurados en el workflow
  CI, no ejecutados desde esta máquina. La prueba de rendimiento es un test
  ignorado por defecto (no bloquea `cargo test`) y mide tiempo/topes, no perfil
  de memoria por asignador; `npm audit` mantiene 2 avisos en dependencias de
  desarrollo/build frontend (no empaquetadas en el binario). Ver
  `docs/security-review.md` para riesgos residuales completos.
- La paridad con el corpus del harness Python original queda pendiente (ese
  corpus no está en este repositorio).

## Decisiones de diseño

- **Local y offline por diseño:** packs con `include_str!`; SQLite en el
  directorio de datos de la app; sin telemetría.
- **Los controles son datos:** ley, artículos, severidad, evidencia y
  mitigaciones viven en `packs/`; el motor referencia `control_id`/`policy_id`.
- **Cobertura explícita:** modo efectivo por control; las señales no cuentan
  como hallazgos.
- **Pentesting responsable y nativo:** autorización explícita, Rust puro sin
  `PATH`, validación de URL, mismo origen, timeouts y sin exploits.
- **Arquitectura explicable:** grafo determinista, colores por capa/severidad/
  flujo y ficha con la acción legal sugerida.
