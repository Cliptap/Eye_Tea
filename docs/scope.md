# Alcance del MVP

## Entra (implementado)

- Escanear una carpeta local con progreso en vivo y cancelación.
- Aplicar los 13 controles `CORE-CHECK-*` con cobertura declarada: 5
  automáticos (002, 003, 006, 010, 013), 4 indicadores (005, 007, 011, 012),
  2 documentales (008, 009), 1 manual (004) y 1 sin detector (001).
- 10 políticas de detección activas:
  - `v2.log_pii`, `v2.admin_exposure`, `v2.credential_response`.
  - `v2.reset_token`, `v2.api_key` (secretos hardcodeados y expuestos).
  - `v2.cache_pii`, `v2.export_pii`, `v2.third_party_pii`.
  - `v2.customer_hard_delete`, `v2.billing_retention` (riesgo potencial).
- Señales de indicadores de código separadas de los hallazgos.
- Hallazgos con control, política, severidad normalizada, resultado,
  archivo/línea, evidencia, remediación en español, contexto y marcos de
  referencia.
- Resumen con KPIs, exposición orientativa, cobertura, cambios vs. escaneo
  anterior y prioridades.
- Hallazgos con búsqueda, filtros, orden y ficha lateral.
- Checklist por control con estado, nota autoguardada y evidencia opcional.
- **Arquitectura (grafo):** nodos por archivo, aristas por imports, capas
  frontend/backend/datos/compartido/pruebas/infra, colores por severidad y por
  alcance de flujo (1-2 saltos), ficha del nodo con hallazgos, vecinos y acción
  legal sugerida.
- **Pentesting ético (suite nativa Rust):** checklist embebida de 12
  fases/70 ítems basada en HackTricks y XalgoRix, estados y notas por
  repositorio en SQLite, y ocho módulos nativos ejecutados dentro de la app
  (sin `PATH`, sin instalar herramientas) con autorización obligatoria:
  - motor HTTP (cabeceras, cookies, CORS, CSRF heurístico, sondas GET seguras a
    rutas sensibles, fingerprint de stack);
  - **Sesiones y autorización A/B** (F1): perfiles de sesión importables
    (cookies/cabeceras/Bearer/JSON, cosecha de token CSRF), matriz
    rol × endpoint × método con BFLA y diferenciales A/B, IDOR/BOLA (IDs
    numéricos, UUID, placeholders y variantes no numéricas), mass assignment
    con verificación y rollback, CSRF activo en formularios sin token, open
    redirect por parámetro y `Referer`, métodos HTTP/TRACE y preflight CORS,
    rate limit con `429`/`Retry-After` y prueba de bypass con
    `X-Forwarded-For`, carreras controladas (concurrencia ≤10) y flujos
    multi-paso con replay de token. Presupuesto de solicitudes, pausa,
    cancelación cooperativa y registro de solicitudes con redacción;
  - **Whitebox multi-stack con AST (tree-sitter)** (F2): detección de stack;
    reglas regex por lenguaje; extractores de rutas por framework (Rails,
    Express/Fastify, NestJS, Next.js, Django, Flask/FastAPI, Laravel, Spring,
    ASP.NET, Go); taint-lite por scope (función/método/lambda) desde fuentes de
    petición hacia sumideros SQL/comando/eval/deserialización/XSS/path
    traversal/SSRF/redirect/SSTI; perfiles de configuración y cripto (Rails,
    Django, Laravel, Spring, ASP.NET); correlación ruta → controlador →
    vista/sink con ledger de hipótesis por repositorio en SQLite; y
    limitaciones documentadas (heurístico, sin flujo interprocedural);
  - **Secretos e historial Git (F3):** reglas de proveedores cloud/DB/CI/CD y
    de claves privadas, credenciales hardcodeadas y tokens de alta entropía;
    filtro de entropía/contexto (comentarios, docs, tests, lockfiles);
    allowlist y reglas personalizadas por proyecto en
    `.compliance-harness/secrets.json` + supresión inline `harness:allow`;
    historial Git con ramas, tags, remotos y reflog; dumps SQL con PII, blobs
    grandes y archivos sensibles; evidencia redactada con hash corto, ruta,
    línea y commit;
  - **Dependencias y SCA offline (F4):** inventario en 20 lockfiles/ecosistemas
    (npm/yarn/pnpm/bun, Bundler, pip/uv/Pipfile/Poetry, Composer, Go, Cargo,
    NuGet, Deno, Gradle, CocoaPods, Hex, Pub) con relación directa/transitiva y
    ruta cuando el lockfile expone el grafo; base embebida de 18 avisos con
    CVSS/vector/CWE + importación por proyecto (`.compliance-harness/advisories.json`),
    CLI (`--advisories`) y UI (esquema propio u OSV, actualización HTTPS solo
    con consentimiento); detección de dependencias sin versión fija, registros
    alternativos, scripts de instalación sospechosos y confusión de
    dependencias npm;
  - **Verificación en navegador WebView2 aislado (F5):** ventana incógnito con
    perfil temporal propio, sin permisos de la app (label fuera de la capacidad
    `main`), navegación limitada al origen autorizado, sin ventanas emergentes
    ni descargas; XSS reflejado (parámetros GET), DOM (parámetro y fragmento
    `#`) y almacenado opcional (envío form-urlencoded + vista + limpieza) con
    payloads canario inertes, nonce único y verificación de ejecución real;
    evaluación de CSP (ausente/permisiva/presente) y análisis estático de
    postMessage (origen comodín y listeners sin validar `event.origin`);
    cookies de sesión aplicadas a la ventana y a las solicitudes HTTP; evidencia
    mínima redactada (marcador, URL sin valores sensibles, nodo del canario) y
    limpieza de datos/perfil temporal;
  - **WordPress nativo (F6):** detección de versión (meta generator,
    readme.html, feed, assets y `wp-includes/version.php`), plugins/temas por
    HTML/assets/REST y por `wp-content/plugins|themes`, contraste con base
    local `packs/wordpress.advisories.json` (4 avisos iniciales, ampliable con
    `.compliance-harness/wordpress-advisories.json`); REST `/wp-json`
    (usuarios, ajustes, application passwords), enumeración `?author=` y feed
    RSS, XML-RPC (`system.multicall`, `pingback.ping`, solo `system.listMethods`),
    backups de `wp-config.php`, `readme.html`, listado de uploads/CVs,
    `debug.log` y registro abierto; en local revisa `wp-config.php`
    (`WP_DEBUG`, `DISALLOW_FILE_EDIT`, `FORCE_SSL_ADMIN`, actualizaciones,
    salts, prefijo de tablas, Application Passwords), uploads con posibles
    CVs/documentos personales y `debug.log`;
  - **Red, TLS y contenedores (F7):** escaneo TCP connect acotado y
    configurable (host/puertos/timeout, bloqueo de metadatos/link-local),
    banners, sondas inofensivas a Redis (`PING`), PostgreSQL (`SSLRequest`),
    MySQL/MariaDB (versión), Docker API (`GET /version`) y Elasticsearch
    (`GET /`), puertos sensibles (FTP/Telnet/MSSQL/MongoDB/Memcached);
    inspección TLS 1.2/1.3 con rustls y certificado X.509 con x509-parser
    (vencimiento, autofirmado, host, firma débil, validez); auditoría local de
    solo lectura de Dockerfile, compose y `.env` (privilegios, capabilities,
    root, socket Docker, API 2375, imágenes EOL/latest según
    `packs/container.eol.json`).
- Historial local de escaneos en SQLite con reapertura, eliminación y limpieza.
- Exportación JSON, Markdown y CSV.
- **F8 — UX, historial y evidencia nativa:** checklist navegable (búsqueda,
  filtros por fase/estado/módulo, fases colapsables, contador y progreso);
  resultados nativos con filtros por módulo/severidad/stack, agrupación,
  chips de stack y exportación JSON/Markdown/HTML autocontenida; ficha legal
  por hallazgo (control CORE, descripción, modo/validación, evidencia esperada
  y fuentes de la Ley 21.719); historial de assessments nativos en SQLite con
  opciones saneadas (sin sesiones/tokens/cuerpos), apertura, diff
  nuevos/persistentes/resueltos y retest dirigido con autorización.
- **F9 — Retest Git, CI y documentación:** diff Git local en solo lectura entre
  referencias (ramas/tags/commits; base/head), archivos añadidos/modificados/
  eliminados/renombrados y cruce con hallazgos actuales en archivos
  modificados; clasificación de hallazgos resueltos re-ejecutados sobre cambios
  en el diff F8; exportación SARIF 2.1.0 (JSON/Markdown/HTML también incluyen
  el diff); CLI `native-scan` estable (`--format json|sarif|text`, `--output`,
  `--fail-on` con código 3, `--version`, `--git-*`, `--network*`); guía de uso,
  privacidad, límites y modelo de amenazas del scanner (`docs/guide.md`) y guía
  de atribución por regla en `NOTICE.md`.
- **F10 — Distribución y calidad continua:** instaladores Windows NSIS/MSI y
  bundles Linux/macOS vía CI multi-plataforma (`.github/workflows/ci.yml`);
  firma Authenticode y notarización macOS condicionales por secretos
  (`docs/distribution.md`); autoactualización opt-in de la app y packs/avisos
  embebidos con `tauri-plugin-updater`/`process`, firma miniSign, diálogo
  **Actualizaciones** y generador de manifiesto `scripts/update-manifest.mjs`;
  prueba de rendimiento ignorada con 10.000+ archivos y lockfile grande; y
  revisión de seguridad del backend con CSP, validación estricta de
  URLs/exportaciones, bloqueo de redirecciones SSRF en avisos y modelo de
  riesgos residuales (`docs/security-review.md`).
- Vista de marco normativo embebido (controles, leyes, sanciones, políticas).
- Tema oscuro/claro, icono propio, ventana adaptada a pantallas pequeñas y
  modo demo en navegador.

## No entra (por ahora)

- Plugins sectoriales de salud (`CL-DATAPROT-*`, `HEALTH-*`) y e-commerce
  (`ECOM-*`).
- App demo de clínica del repo original.
- Instalador de skills/agentes/reglas del harness y su corpus de evaluación.
- **RoPA**, grafo de linaje de datos a nivel de tablas/campos y módulo de
  evidencia documental gestionada (consentimientos, solicitudes, incidentes).
- **Pentesting ofensivo:** explotación automática, fuerza bruta de credenciales,
  bypass de WAF, payloads destructivos o descarga/instalación de herramientas.
  La suite nativa cubre reconocimiento, checks HTTP, WordPress, red/TLS/
  contenedores, whitebox, secretos/Git, SCA y verificación XSS en navegador; la
  checklist guía las pruebas manuales autorizadas (sesiones A/B, IDOR, lógica
  de negocio, etc.).
- Empaquetado/firma para macOS y Linux desde esta máquina (configuración Tauri
  incluida; el binario verificado es Windows).
- Firma de código y autoactualización.

## Lenguajes

- **v1 (implementado):** Python, JavaScript/TypeScript, Ruby y PHP; además
  `.vue`, `.svelte` y `.sql`. El detector principal usa sentencias lógicas
  multilínea y taint por scope con redacción de credenciales en evidencia.
- **Después:** Go, Java, Kotlin, C# y otros en el detector normativo principal
  (la suite whitebox nativa ya cubre AST tree-sitter para 8 lenguajes).

## Fuera de alcance explícito

- Producción, red o servicios externos.
- Envío de datos a terceros.
- Certificación legal o asesoría legal.
