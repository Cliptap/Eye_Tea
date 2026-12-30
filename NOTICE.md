# Avisos de terceros y atribución

Compliance Harness Desktop es una aplicación local de análisis de código y
pruebas de seguridad asistidas. Este archivo resume las dependencias y las
referencias externas del proyecto. No se ha copiado código fuente de los
proyectos citados como inspiración; solo se han usado sus ideas y documentación
pública, salvo donde se indique que existe una dependencia directa de Cargo.

## Dependencias Rust (lote nativo `crates/native`)

| Crate | Licencia | Uso |
|---|---|---|
| `reqwest` | MIT / Apache-2.0 | Cliente HTTP del motor web nativo. |
| `hyper`, `hyper-util`, `http` | MIT | Base HTTP de `reqwest`. |
| `rustls`, `rustls-webpki`, `webpki-roots`, `ring` | Apache-2.0 / MIT / ISC | TLS nativo (sin OpenSSL del sistema). |
| `git2` | MIT / Apache-2.0 | Lectura del historial Git local. |
| `libgit2-sys` / libgit2 | GPL-2.0 con excepción de enlazado | Biblioteca subyacente a `git2`; se enlaza como dependencia dinámica/estática habitual bajo la excepción de libgit2 (no modifica su código). |
| `regex` | MIT / Apache-2.0 | Reglas whitebox, secretos, HTTP y SCA. |
| `url` | MIT / Apache-2.0 | Validación y resolución de URLs. |
| `rustls`, `rustls-pki-types`, `rustls-webpki`, `ring` | Apache-2.0 / MIT / ISC | Handshake TLS 1.2/1.3 nativo para el módulo de red (F7), sin OpenSSL del sistema. |
| `x509-parser`, `asn1-rs`, `der-parser`, `oid-registry` | MIT / Apache-2.0 | Parseo del certificado X.509 del servidor en la inspección TLS (F7). |
| `walkdir` | MIT / Unlicense | Recorrido de repositorios. |
| `serde`, `serde_json` | MIT / Apache-2.0 | Serialización de DTOs y packs. |
| `tempfile` (solo tests) | MIT / Apache-2.0 | Directorios temporales en pruebas. |
| `tree-sitter` | MIT | Parser incremental para la capa AST whitebox (F2). |
| `tree-sitter-ruby`, `tree-sitter-javascript`, `tree-sitter-typescript`, `tree-sitter-python`, `tree-sitter-php`, `tree-sitter-java`, `tree-sitter-c-sharp`, `tree-sitter-go` | MIT | Gramáticas de los 8 lenguajes soportados por el whitebox AST. Se enlazan como dependencias de Cargo; no se modifica su código. |
| `tauri-plugin-updater`, `tauri-plugin-process`, `minisign-verify`, `zip` (árbol transitivo de Tauri) | MIT / Apache-2.0 | Actualizador opt-in de la app (verificación miniSign) y reinicio tras instalar (F10). |
| `@tauri-apps/plugin-updater`, `@tauri-apps/plugin-process` (npm) | MIT / Apache-2.0 | Envoltura JS de actualizador y reinicio en el frontend (F10). |

El detalle exacto de versiones y árbol de licencias se puede obtener con
`cargo tree` / `cargo about` (no incluido como dependencia).

## Proyectos citados como inspiración (sin código copiado)

- **Nosey Parker** (`praetorian-inc/noseyparker`, Apache-2.0) y **Titus**
  (`praetorian-inc/titus`, Apache-2.0): inspiración para las reglas de
  detección de secretos (proveedores cloud, bases de datos, CI/CD, JWT, URLs
  con credenciales, claves privadas, tokens genéricos de alta entropía) y su
  modelo de allowlist/contexto. Las expresiones regulares y el código de
  `crates/native/src/secrets.rs` son propios (no se copió código ni catálogos
  de reglas); esta atribución reconoce la inspiración y el modelo de datos.
- **Nuclei** (`projectdiscovery/nuclei`, MIT): inspiración para el catálogo de
  checks web nativos; no se embebe su motor Go ni sus plantillas.
- **Trivy**, **Grype**, **osv-scanner** (Apache-2.0 / datos OSV abiertos):
  inspiración para parsers de lockfiles y modelo de avisos SCA. La base
  `packs/advisories.offline.json` es un conjunto inicial propio y curado de 18
  avisos con CVSS/vector/CWE y referencias a NVD; la importación admite el
  esquema propio y arreglos con formato OSV (los datos importados conservan su
  origen y se muestran con la fuente en la evidencia).
- **WPScan / WordPress Advisories** (datos públicos de NVD/WPScan): inspiración
  para los chequeos de WordPress (versión, plugins/temas, REST/XML-RPC,
  backups/configuración). La base `packs/wordpress.advisories.json` es un
  conjunto inicial propio y curado con referencias a NVD; el código de
  `crates/native/src/wordpress.rs` es propio y no copia catálogos ni código de
  WPScan.
- **Docker/Trivy/Grype (inspiración):** la auditoría estática de
  Dockerfile/compose y la base local `packs/container.eol.json` son propias;
  no se enlaza Docker ni herramientas de escaneo de imágenes.
- **feroxbuster** (`epi052/feroxbuster`, MIT): inspiración para descubrimiento
  acotado de contenido.
- **tree-sitter** (MIT) y sus gramáticas (MIT): usados en el whitebox con AST
  (fase F2 de `docs/plan.md`; ver detalle de crates más abajo).
- **HackTricks** y **XalgoRix**: la checklist de `packs/pentest.checklist.json`
  es redacción propia inspirada en metodologías públicas de pentesting web; se
  enlazan sus guías como referencia. No se reproduce texto de esas fuentes.
- **REA** (`morluto/rea`, MIT): herramienta de I+D en laboratorio, nunca
  empaquetada ni usada en tiempo de ejecución.

## Guía de atribución por regla portada

Todas las reglas, expresiones regulares, parsers y catálogos embebidos de
`crates/native` son de implementación propia. La tabla siguiente documenta la
inspiración o fuente de datos de cada familia y qué atribución debe conservarse
si se modifica o amplía. No hay código fuente copiado de los proyectos citados
como inspiración; las dependencias de Cargo se enlazan bajo su licencia y se
listan arriba.

| Familia / archivo | Inspiración o fuente de datos | Licencia / condición | Implementación y atribución |
|---|---|---|---|
| `web.rs` (cabeceras, cookies, CORS, CSRF, rutas sensibles) | Nuclei (projectdiscovery/nuclei), OWASP Cheat Sheets, feroxbuster | MIT (Nuclei/feroxbuster); documentación pública | Reglas y cliente HTTP propios; sin motor Go ni plantillas de Nuclei. Mantener mención “inspirado en” en `NOTICE.md` si se añaden checks. |
| `whitebox.rs`, `syntax.rs`, `routes_ast.rs`, `taint.rs`, `config_profiles.rs`, `correlation.rs` | Reglas y documentación pública de Rails/Express/Django/Laravel/Spring/ASP.NET/Go; gramáticas `tree-sitter` | Crates tree-sitter MIT; documentación pública | Parsers AST con crates `tree-sitter` (dependencia directa, licencia MIT); reglas, extractores y taint-lite propios. |
| `secrets.rs` (proveedores, entropía, contexto, allowlist, historial Git) | Nosey Parker y Titus (Praetorian), gitleaks (inspiración de flujo) | Apache-2.0 (Nosey Parker/Titus); MIT (gitleaks) | Reglas regex y lógica propias; sin catálogos ni código copiado. Mantener atribución a Nosey Parker/Titus y gitleaks si se amplían reglas. |
| `sca.rs` y `packs/advisories.offline.json` | Trivy, Grype, osv-scanner, OSV, NVD/GitHub Advisories (datos) | Apache-2.0 (herramientas); datos OSV/NVD con sus términos | Parsers de lockfiles y modelo de avisos propios; 18 avisos curados propios con referencia a NVD. Los avisos importados conservan su fuente y origen. |
| `wordpress.rs` y `packs/wordpress.advisories.json` | WPScan / WordPress Advisories, NVD (datos públicos) | Datos públicos; código WPScan no usado | Chequeos y catálogo inicial propio (4 avisos) con referencia a NVD; sin copiar código ni catálogos de WPScan. |
| `network.rs` y `packs/container.eol.json` | Docker/Trivy/Grype (ideas de auditoría de contenedores), documentación TLS | Apache-2.0 (Trivy/Grype); documentación pública | Escaneo TCP/TLS y auditoría estática propios; crates `rustls`/`x509-parser` bajo Apache/MIT/ISC. Base EOL curada propia de 13 imágenes. |
| `browser.rs` y `app/src-tauri/src/xss.rs` | Prácticas OWASP sobre XSS/CSP/postMessage | Documentación pública | Planificador, payloads canario inertes propios y ventana WebView2 aislada de Tauri. |
| `gitdiff.rs` (F9) | Documentación `git2`/libgit2 y formato Git | `git2` MIT/Apache-2.0; libgit2 GPL-2.0 con excepción de enlazado | Diff local en solo lectura propio; no ejecuta hooks/filtros ni comandos Git. |
| `sarif.rs` (F9) y exportación UI | Estándar OASIS SARIF 2.1.0 | Estándar abierto; serializadores propios | Documento SARIF 2.1.0 generado con `serde_json`/JS propios; sin SDK de terceros. Mantener referencia a SARIF 2.1.0 en documentación. |
| `packs/pentest.checklist.json` | HackTricks y XalgoRix | Guías públicas enlazadas como referencia | Redacción propia de 12 fases/70 ítems; no se reproduce texto de esas fuentes. |
| `packs/catalog.v2.json`, `packs/ley-21719.core.json` | Ley 21.719 y Ley 19.628 (texto público, BCN) | Normativa pública | Catálogo propio con citas y enlaces a BCN. |

### Procedimiento al añadir o portar reglas

1. Preferir implementación propia a partir de documentación pública.
2. Si se reutiliza código con licencia permisiva (MIT/Apache/BSD/ISC), conservar
   el archivo de licencia y el aviso de copyright, registrar la fuente y el
   archivo afectado en esta guía, y no mezclar licencias incompatibles.
3. No enlazar ni copiar código GPL/AGPL/SSPL; si se necesita su idea,
   reimplementarla de forma limpia y documentarlo aquí.
4. Los datos de avisos (CVE, NVD, OSV, WordPress) deben conservar su
   identificador, fuente y URL; no inventar CVE ni presentar datos curados como
   oficiales.
5. Cualquier regla o fixture nuevo debe evitar payloads ejecutables literales y
   secretos reales en el repositorio y en los tests.

## Límites

Esta aplicación no incluye exploits, no ejecuta código del repositorio
analizado y no incorpora herramientas binarias de terceros. Los hallazgos son
indicios a validar manualmente y no constituyen asesoría legal. La guía de uso,
privacidad, límites y modelo de amenazas del propio scanner está en
`docs/guide.md`.
