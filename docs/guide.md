# Guía de uso, privacidad, límites y modelo de amenazas

Compliance Harness Desktop es una aplicación local para apoyo técnico de
cumplimiento de la Ley 21.719 (Chile) y pentesting ético autorizado. Este
documento cubre el uso diario, la integración con CI, el manejo de datos y el
modelo de amenazas del propio scanner.

> Herramienta de apoyo técnico. No constituye asesoría legal ni certificación
> de cumplimiento. Los hallazgos son heurísticos o de exposición observada y
> requieren validación humana.

## 1. Qué incluye y qué no

Incluye:

- Escaneo de repositorio con 10 políticas guiadas por catálogo y checklist de
  13 controles CORE.
- Grafo de arquitectura por archivos/imports/capas.
- Suite nativa de pentesting en Rust con **9 módulos** ejecutados dentro de la
  app (sin `PATH`, sin instalar herramientas):
  1. Motor HTTP y sesiones.
  2. Sesiones y autorización A/B (opt-in; requiere URL y configuración).
  3. WordPress nativo (activo por defecto).
  4. Red, TLS y contenedores (opt-in; TCP/TLS, bases de datos y Dockerfile/compose).
  5. **Diff Git y retest** (opt-in; diff local entre referencias con `git2`).
  6. Whitebox multi-stack con AST (tree-sitter).
  7. Secretos e historial Git.
  8. Dependencias y SCA offline.
  9. Verificación XSS en navegador WebView2 aislado (opt-in; solo app Tauri).
- Exportación de assessments nativos en JSON, Markdown, HTML autocontenido y
  **SARIF 2.1.0**, además de JSON/Markdown/CSV del reporte de cumplimiento.
- Historial local en SQLite con diff entre ejecuciones y retest dirigido.
- CLI nativa `native-scan` para ejecuciones reproducibles y CI.

No incluye: explotación automática, fuerza bruta, pruebas destructivas,
instalación/descarga de herramientas de pentesting, ejecución de código del
repositorio analizado, telemetría ni envío de datos a la nube. La única
descarga remota posible es la actualización de avisos SCA por URL HTTPS que el
usuario solicita explícitamente en la UI.

## 2. Instalación y ejecución

Requisitos de compilación: Rust con toolchain MSVC, herramientas C++ de Visual
Studio, Node.js 18+ y WebView2 (Windows). El ejecutable final no necesita
Node, Vite, Python ni herramientas externas.

```powershell
# Aplicación de escritorio (desde app\)
cd app
npm install
npx tauri build --no-bundle
.\src-tauri\target\release\compliance-harness-desktop.exe

# Suite nativa (desde crates\native\)
cargo test
cargo run --bin native-scan -- --version
```

Vista previa de UI sin Tauri: `cd app && npm run dev` usa un backend simulado
(no ejecuta análisis real).

## 3. Flujo en la aplicación

1. **Escanear repositorio:** elige una carpeta local y ejecuta el escaneo de
   cumplimiento. Revisa Resumen, Hallazgos, Controles/checklist, Marco
   normativo, Arquitectura e Historial.
2. **Pentesting ético:** abre la vista, indica una URL objetivo y/o usa el
   repositorio del escaneo abierto. Confirma la autorización escrita; el check
   se desmarca automáticamente si cambias el objetivo.
3. **Elige módulos:** activa solo los que necesites. Los módulos de red,
   navegador, autorización y diff Git son opt-in y muestran su propio panel de
   configuración.
4. **Ejecuta:** el botón “Ejecutar análisis nativo” llama a Rust en local. Cada
   assessment queda en el historial con opciones saneadas.
5. **Revisa resultados:** filtra por módulo, severidad o stack; agrupa por
   módulo/severidad/stack/categoría; abre la ficha legal de cada hallazgo para
   ver control CORE, modo/validación, evidencia esperada y fuentes de la Ley
   21.719.
6. **Compara y exporta:** el diff contra la línea base muestra hallazgos
   nuevos/persistentes/resueltos. Exporta JSON, Markdown, HTML o SARIF según el
   destino.
7. **Checklist:** cada ítem tiene estado (Pendiente/Revisado/Con hallazgo/No
   aplica) y nota persistidos por repositorio. Usa búsqueda, filtros por
   fase/estado/módulo y fases colapsables.

## 4. CLI `native-scan`

Comando estable (códigos de salida documentados abajo):

```text
native-scan [--repo <carpeta>] [--target <url>] --authorized [opciones]
```

Opciones principales:

| Opción | Uso |
|---|---|
| `--authorized` | Obligatorio: confirma autorización escrita del objetivo/repositorio. |
| `--repo PATH` | Repositorio local para whitebox, secretos/Git, SCA, contenedores y diff Git. |
| `--target URL` | Objetivo `http(s)` para motor web, WordPress, autorización, navegador (no CLI) y red. |
| `--no-web`, `--no-whitebox`, `--no-secrets`, `--no-sca`, `--no-wordpress`, `--no-network` | Desactiva módulos activos por defecto o red. |
| `--advanced FILE` | Activa F1 con configuración JSON (sesiones A/B, endpoints, checks, mass assignment, carreras, flujos). |
| `--advisories FILE` | Agrega avisos SCA (esquema propio u OSV) para la ejecución. |
| `--network`, `--network-host HOST`, `--network-ports LISTA`, `--network-timeout-ms MS` | Activa F7 y ajusta host, puertos (coma/espacio) y timeout (200–3000 ms). |
| `--git-diff` | Activa F9 con base por defecto `HEAD~1` (o árbol vacío si es el primer commit) y head `HEAD`. |
| `--git-base REF`, `--git-head REF` | Referencias Git base/head (rama, tag, commit, `HEAD~N`); implican `--git-diff`. |
| `--format json\|sarif\|text` | Salida: assessment JSON (defecto), SARIF 2.1.0 o texto legible. |
| `--text` | Alias de `--format text`. |
| `--output FILE` | Escribe la salida en archivo UTF-8; deja stdout limpio (aviso por stderr). |
| `--fail-on critical\|high\|medium\|low\|info\|never` | Devuelve código 3 si existe algún hallazgo con severidad >= nivel. Defecto `never`. |
| `--version`, `--help` | Versión y ayuda. |

Códigos de salida: `0` OK; `1` error de ejecución o escritura; `2` uso
inválido; `3` umbral `--fail-on` superado (el reporte ya fue emitido/escrito).

Ejemplos:

```powershell
# Resumen legible de un repositorio (sin módulos web ni red)
native-scan --repo C:\src\mi-app --authorized --no-web --text

# SARIF para CI, falla si hay hallazgos altos o críticos, escribe archivo
native-scan --repo C:\src\mi-app --authorized --no-web --format sarif --output sarif\results.sarif --fail-on high

# Análisis web autorizado contra un entorno de pruebas
native-scan --target https://staging.ejemplo.cl --authorized --no-wordpress --format json --output reporte.json

# Diff Git entre main y la rama de corrección + retest del repositorio actual
native-scan --repo C:\src\mi-app --authorized --git-base main --git-head fix/authz --format text
```

El JSON de salida mantiene los campos de `NativeAssessment` (`generatedAt`,
`durationMs`, `target`, `repo`, `stacks`, `modules`, `findings`,
`observations`, `routes`, `dependencies`, `matrix`, `requestLog`,
`hypotheses` y, cuando aplica, `gitDiff`). Los campos nuevos se agregan de
forma aditiva y opcional para no romper integraciones existentes.

### 4.1 CI y SARIF

- `--format sarif` genera SARIF 2.1.0 con `tool.driver.rules`,
  `results` (`ruleId`, `level` `error`/`warning`/`note`, `message`,
  `locations`, `partialFingerprints` y `properties`) y `invocations`.
- `--format json` sirve para guardar evidencia completa o alimentar un paso
  posterior.
- Usa `--output` para artefactos y `--fail-on high` (o `medium`) para cortar el
  pipeline. Si no quieres que el pipeline falle por hallazgos, omite
  `--fail-on` o usa `never`.
- Ejemplo de paso en GitHub Actions (ejecutable ya compilado en el runner):

```yaml
- name: Native security assessment
  run: |
    ./compliance-harness-desktop/native-scan \
      --repo . --authorized --no-web \
      --format sarif --output results.sarif --fail-on high
- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

- Los reportes pueden contener rutas internas, URLs de staging y evidencia
  redactada; trátalos como artefactos sensibles y no los publiques en repos
  públicos sin revisión.

## 5. Diff Git y retest dirigido (F9)

1. Ejecuta un assessment inicial sobre el repositorio (queda en el historial
   SQLite con su assessment y opciones saneadas).
2. Corrige los hallazgos en una rama o commit.
3. Ejecuta de nuevo con el módulo **Diff Git y retest** activo:
   - En la UI, indica referencia base y head (vacío = `HEAD~1`/`HEAD`).
   - En CLI, `--git-base main --git-head fix` o `--git-diff`.
4. El módulo muestra archivos añadidos/modificados/eliminados/renombrados y
   marca los hallazgos actuales que caen en archivos modificados.
5. Al abrir o re-ejecutar un retest desde el historial (botón “Retest” en F8),
   el diff indica qué hallazgos resueltos tienen su archivo modificado en el
   diff Git (“Re-ejecutado · archivo modified/deleted/…”). Los resueltos sin
   cambio en el diff se muestran como “Sin cambio en diff Git” para revisión
   manual.

El diff compara commits/referencias, no cambios sin confirmar del árbol de
trabajo. No ejecuta hooks, filtros ni comandos externos; solo lectura con
`git2`. Si la carpeta no es un repositorio Git o una referencia no resuelve, el
módulo lo informa (error de módulo en el assessment, sin abortar el resto).

## 6. Privacidad y manejo de datos

- **Local por defecto:** no hay telemetría ni carga automática a la nube. Los
  packs legales/avisos van embebidos (`include_str!`).
- **SQLite local:** la base `compliance-harness.db` se guarda en el directorio
  de datos de la app (`%APPDATA%\cl.compliance.harness.desktop` en Windows) y
  contiene escaneos, estados de controles/checklist, ledger de hipótesis,
  assessments nativos y opciones saneadas. Puedes borrar entradas desde la UI o
  eliminar el directorio de datos al desinstalar.
- **Opciones saneadas en historial nativo:** antes de persistir se eliminan
  sesiones A/B, tokens, `massAssignment`, carreras, flujos (cabeceras/cuerpos),
  sesión del navegador, campos/limpieza de XSS almacenado y rutas locales de
  avisos. Por eso un retest de módulos que dependen de sesión requiere
  ingresarlas de nuevo.
- **Evidencia redactada:** el detector principal (Ley 21.719) enmascara
  credenciales y tokens en evidencia y contexto (`api_key = "***"`,
  `DB_PASSWORD = "***"`, JSON `"token": "***"`, `Bearer ***`, claves
  `sk_live_…`/AWS/GitHub); los módulos de secretos, WordPress, HTTP, red,
  navegador y SCA también redactan credenciales, tokens y valores sensibles; los
  request logs redactan query/cabeceras sensibles. Aun así, revisa siempre la
  evidencia antes de compartir un reporte.
- **Navegador aislado:** la verificación XSS usa una ventana WebView2 con
  label fuera de la capacidad `main`, perfil temporal/incógnito, navegación al
  mismo origen, sin ventanas emergentes ni descargas, y borra el perfil al
  terminar. Las cookies de sesión se aplican solo a esa ventana y a las
  solicitudes HTTP del plan.
- **Exportaciones:** los archivos se escriben solo donde el usuario elige. La
  exportación HTML no incluye JavaScript y escapa el contenido dinámico; SARIF
  y JSON son texto estructurado. Trátalos como confidenciales.
- **Red:** el motor web, WordPress, red y la actualización explícita de avisos
  SCA por URL HTTPS realizan tráfico de red hacia los destinos indicados; nada
  más sale de la máquina.

## 7. Límites conocidos de detección

- Reglas whitebox y secretos: heurísticas de línea/patrón con taint-lite por
  scope; sin flujo interprocedural ni propagación entre archivos; pueden
  existir falsos positivos/negativos. Límites de tamaño/profundidad y de
  historial Git (500 commits, 6000 blobs, 2 MB/blob, 200 hallazgos).
- SCA: 18 avisos embebidos curados, base importable propia/OSV y 20 lockfiles;
  la ruta de dependencia solo se reconstruye si el lockfile expone el grafo.
  Contrasta con NVD/OSV/GitHub Advisories antes de concluir.
- WordPress: base inicial de 4 avisos, ampliable por proyecto; versión de
  plugins/temas según assets/readme/style.css; XML-RPC solo enumera métodos;
  registro abierto solo en réplica remota.
- Red/TLS: TCP connect acotado (máx. 128 puertos, timeout 200–3000 ms), TLS
  moderno con rustls (no detecta TLS 1.0/1.1 ni suites obsoletas), auditoría
  estática de Dockerfile/compose/.env sin consultar el daemon Docker, base EOL
  local de 13 imágenes.
- Navegador: parámetros GET, fragmento, XSS almacenado configurado y análisis
  estático de CSP/postMessage; no automatiza formularios complejos ni bypass de
  CSP.
- Diff Git: solo referencias confirmadas (no árbol de trabajo sin commit); no
  calcula blame ni revisa submodules/LFS.
- Retest/diff de assessments: identidad estable por módulo/categoría/título/
  ubicación/evidencia; un cambio de evidencia puede contar como nuevo+resuelto.
- El motor de cumplimiento y la ficha legal son apoyo; no sustituyen revisión
  legal ni pruebas manuales autorizadas.

## 8. Modelo de amenazas del propio scanner

Activos a proteger: la máquina del analista, el repositorio local, las
credenciales de sesión que el usuario pegue en la configuración, los reportes y
la base SQLite local; del lado del objetivo, la disponibilidad y los datos del
sistema autorizado.

| Amenaza | Escenario | Mitigaciones | Riesgo residual |
|---|---|---|---|
| SSRF / acceso a metadatos | URL o host manipulado apunta a `169.254.169.254`, `metadata.google.internal` o link-local | Validación `http(s)`, bloqueo de nombres de metadatos y link-local en red (`network.rs`), navegación del navegador limitada al origen autorizado, redirecciones HTTP solo mismo origen | DNS rebinding o resoluciones internas legítimas hacia servicios sensibles; usar solo sobre objetivos autorizados y revisar configuración de red |
| Escape de alcance | URL objetivo redirige a otro dominio o recurso fuera de alcance | Redirecciones mismo origen, validación estricta de URL, bloqueo de hosts de metadatos, navegador aislado sin IPC remoto | Cambios de DNS/balanceadores dentro del mismo host; validar alcance con el cliente |
| DoS contra el objetivo | Escaneo/IPs o presupuesto demasiado agresivo | Escaneo TCP acotado (máx. 128 puertos, timeout), presupuesto de solicitudes F1 (máx. 1000), rate-limit de sondeo, pausa configurable, timeouts, límites de cuerpo; sin fuerza bruta ni exploits | Un objetivo frágil puede degradarse incluso con tráfico acotado; ejecutar en ventana autorizada y con contacto de guardia |
| Daño por pruebas activas | Mass assignment, carreras o flujos modifican estado | Requieren configuración explícita; concurrencia limitada (≤10); rollback/limpieza opcional documentados; autorización obligatoria | Datos de prueba residuales si el usuario no configura limpieza; usar cuentas y datos descartables |
| Ejecución de código del repo | Repositorio malicioso intenta ejecutar código al escanear | El motor no ejecuta código del repo, no ejecuta hooks/filtros Git (`git2` en lectura), no descarga binarios; parsers propios con límites | Vulnerabilidades en dependencias nativas/parsers (tree-sitter, git2/libgit2, regex, rustls, x509-parser) o en WebView2; actualizar dependencias y navegador |
| Fuga de secretos al historial/reportes | Sesiones o tokens quedan en SQLite, request log o exportaciones | Evidencia redactada; `sanitize_native_options` antes de persistir; request log redactado; formularios/URLs de exportación solo en memoria | El usuario puede pegar secretos en notas/checklist o en campos de flujo (no persisten en opciones nativas, sí pueden quedar en el reporte como evidencia textual); evitar pegar credenciales reales |
| Contenido activo en exportación HTML | Título/evidencia con `<script>` al abrir HTML exportado | `buildNativeHtmlExport` escapa HTML y no incluye JavaScript | Visores/extensiones del navegador del usuario; abrir reportes en entorno confiable |
| ReDoS / agotamiento local | Repositorio enorme, lockfiles gigantes, regex maliciosas personalizadas | Límites de archivos (20k), texto (512 KB), historial Git, 30 reglas personalizadas; motor `regex` de tiempo lineal; topes de AST y sondeos de navegador (máx. 40) | Repositorios extremos pueden consumir tiempo/CPU; ejecutar en equipos con recursos suficientes |
| Cadena de suministro | Dependencia o actualización comprometida | Dependencias declaradas en `Cargo.toml`/`package.json`, licencias permisivas documentadas en `NOTICE.md`, sin binarios externos en runtime | CVEs en crates/WebView2; no hay autoactualización firmada (F10 pendiente) |
| Manipulación de SARIF/CI | Hallazgo con título/evidencia rompe el JSON o el visor SARIF | Serialización JSON de `serde_json`/JS, escape de contenido, huellas estables; `--output` escribe archivo elegido por el usuario | El pipeline debe tratar el reporte como dato no confiable y limitar permisos del job |

Supuestos: el equipo del analista y la app son confiables; el usuario tiene
autorización escrita para los objetivos; WebView2 está actualizado; el
repositorio y el objetivo pueden ser hostiles. La app no aísla el proceso a
nivel de sistema operativo (no es una sandbox de malware): no analices
repositorios de origen desconocido en una máquina con credenciales valiosas sin
aislamiento adicional.

## 9. Atribución y reglas

Las reglas y el código de los módulos son propios; las inspiraciones y
dependencias con licencia permisiva están en `NOTICE.md`, incluida la guía de
atribución por familia de reglas. Si añades una regla o reutilizas código:

1. Verifica la licencia (MIT/Apache/BSD/ISC permitidas; copyleft no se enlaza).
2. Si copias código, conserva el aviso de copyright y añade la atribución y el
   texto de licencia correspondiente en `NOTICE.md`.
3. Si te inspiras en ideas/documentación, regístralo como inspiración sin
   copiar código ni catálogos.
4. Añade pruebas sin payloads ejecutables literales ni secretos reales.

## 10. Resolución de problemas

- **“WebView2 no disponible”:** instala el runtime WebView2 oficial; el resto de
  la app y la CLI siguen funcionando.
- **“Confirma la autorización”:** marca la casilla en la UI o usa
  `--authorized` en CLI; cambiar la URL objetivo desmarca la autorización.
- **“No se pudo resolver la referencia Git”:** verifica que el repositorio sea
  Git y que la rama/tag/commit exista (`git rev-parse <ref>`); en CLI usa
  `--git-base`/`--git-head`.
- **No aparece el diff esperado:** confirma que los cambios estén en commits
  (el módulo compara referencias, no el árbol de trabajo sin confirmar).
- **SARIF no sube al visor:** verifica que el archivo sea JSON válido y que el
  workflow tenga permisos de carga de SARIF; revisa `runs[0].results`.
- **Datos locales:** cierra la app y elimina
  `%APPDATA%\cl.compliance.harness.desktop` para borrar historial y estados; no
  borra archivos de tus repositorios.
