/**
 * Backend simulado SOLO para desarrollo/previsualización en navegador
 * (cuando no estamos dentro de Tauri). La app de escritorio usa los comandos
 * reales de Rust definidos en app/src-tauri/src/lib.rs.
 */
import packInfoJson from "./pack-info.json";
import demoReportJson from "./demo-report.json";
import demoGraphJson from "./demo-graph.json";
import pentestPackJson from "./pentest-pack.json";
import demoNativeReportJson from "./demo-native-report.json";

const MOCK_REPO = "C:\\demo\\demo-app";
const MOCK_EVIDENCE = "C:\\demo\\evidencia\\procedimiento-incidentes.pdf";

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const clone = (value) => JSON.parse(JSON.stringify(value));
const nowSec = () => Math.floor(Date.now() / 1000);

function downloadInBrowser(filename, contents) {
  const blob = new Blob([contents], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 500);
}

export function createMockBackend() {
  const packInfo = clone(packInfoJson);
  const baseReport = clone(demoReportJson);
  baseReport.root = MOCK_REPO;
  const listeners = new Set();
  let nextScanId = 3;
  let cancelled = false;

  const controlsState = new Map();
  const setControlSeed = (id, status, note = null, evidencePath = null) => {
    controlsState.set(`${MOCK_REPO}::${id}`, {
      status,
      note,
      evidencePath,
      updatedAt: nowSec() - 3600,
    });
  };
  setControlSeed("CORE-CHECK-008", "ready", "Procedimiento de incidentes y registro de brechas aprobados (v2, marzo).", MOCK_EVIDENCE);
  setControlSeed("CORE-CHECK-009", "ready", "EIPD firmada antes del lanzamiento; no hay perfilamiento automatizado.");
  setControlSeed("CORE-CHECK-005", "ready", "Registro de consentimientos por finalidad y versión en la base de datos.", null);

  const pentestStates = new Map();
  const hypothesesStates = new Map();
  let importedAdvisories = null;
  const setPentestSeed = (itemId, status, note = null) => {
    pentestStates.set(`${MOCK_REPO}::${itemId}`, {
      itemId,
      status,
      note,
      updatedAt: nowSec() - 2400,
    });
  };
  setPentestSeed("PT-01", "done", "Autorización firmada por el equipo de seguridad (demo).");
  setPentestSeed("PT-02", "done", "Alcance: repositorio demo-app y https://demo.example.com.");
  setPentestSeed("PT-03", "done", "Solo cuentas de prueba; límite 10 req/s; contacto de guardia definido.");
  setPentestSeed("PT-04", "done", "Subdominios revisados con fuentes pasivas.");
  setPentestSeed("PT-22", "issue", "Demostración: parámetro de búsqueda reflejado en error SQL (simulado).");
  setPentestSeed("PT-27", "na", "La aplicación demo no permite carga de archivos.");

  const history = [];

  const sanitizeMockOptions = (options) => {
    const copy = clone(options || {});
    if (copy.advanced) {
      delete copy.advanced.sessionA;
      delete copy.advanced.sessionB;
      delete copy.advanced.massAssignment;
      copy.advanced.races = [];
      copy.advanced.flows = [];
    }
    if (copy.browserOptions) {
      copy.browserOptions.sessionText = "";
      if (copy.browserOptions.stored) {
        copy.browserOptions.stored.fields = {};
        copy.browserOptions.stored.cleanupUrl = null;
      }
    }
    delete copy.advisoryImportPaths;
    return copy;
  };

  const makeNativeSummary = (id, assessment, options) => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    for (const finding of assessment.findings || []) {
      const key = String(finding.severity || "INFO").toUpperCase();
      counts[key] = (counts[key] || 0) + 1;
    }
    return {
      id,
      createdAt: assessment.generatedAt || nowSec(),
      target: assessment.target || null,
      repo: assessment.repo || null,
      durationMs: assessment.durationMs || 0,
      findingsCount: (assessment.findings || []).length,
      criticalCount: counts.CRITICAL,
      highCount: counts.HIGH,
      mediumCount: counts.MEDIUM,
      lowCount: counts.LOW,
      infoCount: counts.INFO,
      modules: clone(assessment.modules || []),
    };
  };

  const nativeHistory = [];
  let nextNativeId = 1;
  {
    const seed = clone(demoNativeReportJson);
    seed.generatedAt = (seed.generatedAt || nowSec()) - 86400;
    seed.findings = [
      ...(seed.findings || []),
      {
        id: "NAT-9001",
        module: "web",
        category: "headers",
        title: "Hallazgo resuelto de ejemplo (demo)",
        severity: "MEDIUM",
        outcome: "confirmed",
        detail: "Hallazgo simulado presente solo en la línea base para mostrar el diff.",
        evidence: "cabecera de ejemplo ausente",
        file: null,
        line: null,
        url: seed.target,
        remediation: "Aplicar la cabecera recomendada.",
        controlId: "CORE-CHECK-001",
        cwe: "CWE-200",
        source: "native-web",
        stack: "web",
      },
    ];
    const seedId = nextNativeId++;
    nativeHistory.push({
      summary: makeNativeSummary(seedId, seed, { web: true, whitebox: true, secrets: true, sca: true }),
      options: { web: true, whitebox: true, secrets: true, sca: true },
      assessment: seed,
    });
  }

  const makeSummary = (id, report, scannedAt = report.generated_at || nowSec(), durationMs = report.duration_ms || 0) => {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    for (const finding of report.findings || []) {
      counts[finding.severity] = (counts[finding.severity] || 0) + 1;
    }
    return {
      id,
      repoPath: report.root,
      scannedAt,
      durationMs,
      filesScanned: report.files_scanned || 0,
      findingsCount: (report.findings || []).length,
      criticalCount: counts.CRITICAL,
      highCount: counts.HIGH,
      mediumCount: counts.MEDIUM,
      lowCount: counts.LOW,
      infoCount: counts.INFO,
      controlsAffected: (report.controls || []).filter((control) => control.findings > 0).length,
      packId: report.pack_id,
      packVersion: report.pack_version,
    };
  };

  // Escaneo antiguo con dos hallazgos que ya no existen: sirve para mostrar el diff.
  const oldReport = clone(baseReport);
  oldReport.generated_at = (baseReport.generated_at || nowSec()) - 3 * 86400;
  oldReport.duration_ms = 1640;
  oldReport.findings = [
    ...clone(baseReport.findings),
    {
      id: "FND-9001",
      control_id: "CORE-CHECK-002",
      policy_id: "v2.log_pii",
      severity: "CRITICAL",
      outcome: "confirmed_violation",
      file: "legacy/reports.py",
      line: 44,
      message: "Dato personal identificable enviado a un log, consola o salida de depuración.",
      evidence: 'logger.info("exportando", user.email)',
      remediation: "Quita el dato del log o enmascáralo antes de registrar.",
      context: [
        { line: 43, text: "def export():" , focus: false },
        { line: 44, text: '    logger.info("exportando", user.email)', focus: true },
      ],
    },
    {
      id: "FND-9002",
      control_id: "CORE-CHECK-003",
      policy_id: "v2.admin_exposure",
      severity: "HIGH",
      outcome: "confirmed_violation",
      file: "legacy/views.py",
      line: 17,
      message: "Respuesta de una ruta de administración expone datos personales sin enmascarar.",
      evidence: 'return jsonify({"email": user.email, "rut": user.rut})',
      remediation: "Devuelve solo los campos necesarios y enmascara RUT, email y teléfono en respuestas de administración.",
      context: [
        { line: 16, text: "def admin_export():" , focus: false },
        { line: 17, text: '    return jsonify({"email": user.email, "rut": user.rut})', focus: true },
      ],
    },
  ];
  oldReport.findings.forEach((finding, index) => {
    finding.id = `FND-${String(index + 1).padStart(4, "0")}`;
  });

  history.push({ summary: makeSummary(1, oldReport), report: oldReport });
  history.push({ summary: makeSummary(2, baseReport), report: clone(baseReport) });

  const progressFiles = [
    "backend/app.py",
    "backend/clean.py",
    "backend/formatting.py",
    "backend/helpers.py",
    "db/migrations/003_cleanup.sql",
    "web/src/api.js",
    "web/src/components/AgeGate.vue",
    "web/src/components/ConsentForm.vue",
    "web/src/utils/users.js",
    "ruby/app/controllers/admin/users_controller.rb",
    "ruby/app/services/audit_logger.rb",
  ];

  const handlers = {
    async run_scan(args) {
      cancelled = false;
      const repo = String(args.path || "").trim() || MOCK_REPO;
      const total = progressFiles.length;
      for (let step = 1; step <= total; step += 1) {
        await sleep(120);
        if (cancelled) {
          throw new Error("cancelado");
        }
        const payload = {
          filesScanned: step,
          bytesScanned: step * 2140,
          findings: Math.round((step / total) * (baseReport.findings?.length || 0)),
          currentFile: progressFiles[step - 1],
        };
        for (const listener of listeners) listener(payload);
      }
      const report = clone(baseReport);
      report.root = repo;
      report.generated_at = nowSec();
      report.duration_ms = 1180 + Math.floor(Math.random() * 500);
      const id = nextScanId;
      nextScanId += 1;
      history.push({ summary: makeSummary(id, report), report });
      return { scanId: id, persisted: true, warning: null, report: clone(report) };
    },
    async cancel_scan() {
      cancelled = true;
      return null;
    },
    async get_pack_info() {
      return clone(packInfo);
    },
    async list_controls(args) {
      const repo = args.repo;
      return packInfo.controls.map((control) => {
        const state = controlsState.get(`${repo}::${control.id}`);
        return {
          ...clone(control),
          status: state?.status || "pending",
          note: state?.note ?? null,
          evidencePath: state?.evidencePath ?? null,
          updatedAt: state?.updatedAt ?? null,
        };
      });
    },
    async save_control_status(args) {
      const { repo, control, status, note, evidence } = args;
      if (!["pending", "ready", "not_applicable"].includes(status)) {
        throw new Error(`Estado inválido: ${status}`);
      }
      const updatedAt = nowSec();
      controlsState.set(`${repo}::${control}`, {
        status,
        note: note ? String(note).trim() || null : null,
        evidencePath: evidence ? String(evidence).trim() || null : null,
        updatedAt,
      });
      return updatedAt;
    },
    async list_history(args) {
      const repo = args.repo || null;
      return history
        .filter((entry) => !repo || entry.summary.repoPath === repo)
        .map((entry) => clone(entry.summary))
        .sort((a, b) => b.scannedAt - a.scannedAt || b.id - a.id);
    },
    async get_scan(args) {
      const entry = history.find((item) => item.summary.id === args.id);
      if (!entry) throw new Error(`No se encontró el escaneo #${args.id}.`);
      return { summary: clone(entry.summary), report: clone(entry.report) };
    },
    async delete_scan(args) {
      const index = history.findIndex((item) => item.summary.id === args.id);
      if (index === -1) return false;
      history.splice(index, 1);
      return true;
    },
    async clear_history(args) {
      const repo = args.repo || null;
      const before = history.length;
      if (repo) {
        for (let i = history.length - 1; i >= 0; i -= 1) {
          if (history[i].summary.repoPath === repo) history.splice(i, 1);
        }
      } else {
        history.length = 0;
      }
      return before - history.length;
    },
    async write_text_file(args) {
      const filename = String(args.path || "reporte.txt").split(/[\\/]/).pop() || "reporte.txt";
      downloadInBrowser(filename, args.contents);
      return null;
    },
    async get_repo_graph(args) {
      await sleep(350);
      const graph = clone(demoGraphJson);
      graph.root = args.root || graph.root;
      return graph;
    },
    async get_pentest_pack() {
      return clone(pentestPackJson);
    },
    async run_native_scan(args) {
      if (!args.authorized) {
        throw new Error("Debes confirmar que tienes autorización para probar este objetivo antes de ejecutar el análisis nativo.");
      }
      const options = args.options || {};
      const target = String(args.target || "").trim() || null;
      const repo = String(args.repo || "").trim() || null;
      if (!target && !repo) {
        throw new Error("Indica una URL objetivo, un repositorio a analizar o ambos.");
      }
      if (target && !/^https?:\/\//i.test(target)) {
        throw new Error("La URL debe comenzar con http:// o https://.");
      }
      if (!Object.values(options).some(Boolean)) {
        throw new Error("Activa al menos un módulo nativo.");
      }
      await sleep(550);
      const report = clone(demoNativeReportJson);
      report.generatedAt = nowSec();
      report.durationMs = 520 + Math.floor(Math.random() * 180);
      report.target = target;
      report.repo = repo;
      report.matrix = [];
      report.requestLog = [];
      const enabled = new Set();
      if (options.web) enabled.add("web");
      if (options.wordpress) enabled.add("wordpress");
      if (options.whitebox) enabled.add("whitebox");
      if (options.secrets) enabled.add("secrets");
      if (options.sca) enabled.add("sca");

      const findings = [];
      for (const finding of report.findings || []) {
        const needed = finding.module === "web" ? Boolean(target) : Boolean(repo);
        if (!enabled.has(finding.module) || !needed) continue;
        findings.push(finding);
      }

      // Modulo F1 simulado: solo cuando el usuario activa authz y configura sesiones/endpoints.
      let authzModule = {
        id: "authz",
        title: "Sesiones y autorización A/B",
        status: "skipped",
        summary: "Módulo desactivado para este análisis.",
        findings: 0,
        observations: 0,
        durationMs: 0,
      };
      if (options.authz) {
        const advanced = options.advanced;
        if (!target) {
          authzModule.summary = "Requiere una URL objetivo http(s).";
        } else if (!advanced) {
          authzModule.summary = "Configura sesiones A/B, endpoints y checks del módulo.";
        } else {
          const base = String(target).replace(/\/$/, "");
          const roleA = advanced.sessionA?.role || "viewer";
          const roleB = advanced.sessionB?.role || "admin";
          report.matrix = [
            { method: "GET", path: "/admin/users", session: "A", role: roleA, status: 200, statusClass: "ok", bytes: 512, fingerprint: "200|512|a1b2c3d4", note: "Ruta privilegiada accesible con rol no privilegiado" },
            { method: "GET", path: "/admin/users", session: "B", role: roleB, status: 200, statusClass: "ok", bytes: 512, fingerprint: "200|512|a1b2c3d4", note: "Ruta privilegiada con rol privilegiado" },
            { method: "GET", path: "/api/projects/1", session: "A", role: roleA, status: 200, statusClass: "ok", bytes: 72, fingerprint: "200|72|91030fb6" },
            { method: "GET", path: "/api/projects/2", session: "A", role: roleA, status: 200, statusClass: "ok", bytes: 72, fingerprint: "200|72|19f5ef41", note: "Ruta no privilegiada" },
          ];
          report.requestLog = [
            { seq: 1, at: report.generatedAt, check: "matrix", session: "A", method: "GET", url: `${base}/admin/users`, status: 200, bytes: 512, elapsedMs: 24 },
            { seq: 2, at: report.generatedAt, check: "matrix", session: "B", method: "GET", url: `${base}/admin/users`, status: 200, bytes: 512, elapsedMs: 19 },
            { seq: 3, at: report.generatedAt, check: "idor", session: "A", method: "GET", url: `${base}/api/projects/2`, status: 200, bytes: 72, elapsedMs: 21 },
            { seq: 4, at: report.generatedAt, check: "rate-limit", session: "A", method: "GET", url: `${base}/api/limited`, status: 429, bytes: 32, elapsedMs: 15 },
          ];
          const authzFindings = [
            {
              id: "",
              module: "authz",
              category: "bfla",
              title: "Posible BFLA: la sesión A accede a una ruta privilegiada",
              severity: "HIGH",
              outcome: "potential",
              detail: `La sesión A (rol ${roleA}) obtuvo HTTP 200 en GET /admin/users, una ruta de apariencia administrativa. Podría faltar autorización por rol a nivel de función (BFLA).`,
              evidence: `GET /admin/users · sesión A (rol ${roleA}) → HTTP 200 (512 bytes)`,
              file: null,
              line: null,
              url: null,
              remediation: "Verifica la autorización por rol en el servidor para cada método y ruta, deniega por defecto y agrega pruebas de matriz de roles.",
              controlId: "CORE-CHECK-003",
              cwe: "CWE-285",
              source: "native-advanced/matrix",
            },
            {
              id: "",
              module: "authz",
              category: "idor",
              title: "Posible IDOR/BOLA: el ID vecino /api/projects/2 devuelve otro objeto",
              severity: "HIGH",
              outcome: "potential",
              detail: "La sesión A (rol viewer) obtuvo HTTP 200 en GET /api/projects/2 con un contenido distinto al de su propio ID (HTTP 200). Si el ID pertenece a otro tenant, hay acceso horizontal indebido.",
              evidence: "GET /api/projects/1 → HTTP 200 (huella 200|72|91030fb6); /api/projects/2 → HTTP 200 (huella 200|72|19f5ef41)",
              file: null,
              line: null,
              url: null,
              remediation: "Verifica la propiedad del recurso en el servidor (scope por usuario/tenant + authorize por registro) y agrega pruebas de acceso cruzado A/B.",
              controlId: "CORE-CHECK-003",
              cwe: "CWE-639",
              source: "native-advanced/idor",
            },
          ];
          findings.push(...authzFindings);
          const authzObservations = [
            "[authz] Matriz de autorización: 4 fila(s) en 2 endpoint(s) y 2 sesión(es); 1 hallazgo(s) de acceso a rutas privilegiadas.",
            "[authz] IDOR/BOLA: 1 endpoint(s) con identificador analizados; 1 hallazgo(s).",
            "[authz] Rate limit: HTTP 429 observado tras 3 de 12 peticiones a /api/limited.",
            "[authz] Vista previa simulada: el análisis real se ejecuta en la app de escritorio con Tauri.",
          ];
          report.observations.push(...authzObservations);
          authzModule = {
            id: "authz",
            title: "Sesiones y autorización A/B",
            status: "ok",
            summary: `Sesiones A/B y autorización: ${authzFindings.length} hallazgo(s), 4 fila(s) de matriz y 4 solicitudes de ${advanced.maxRequests || 200} de presupuesto.`,
            findings: authzFindings.length,
            observations: authzObservations.length,
            durationMs: 340,
          };
        }
      }
      // Modulo F6 simulado: WordPress nativo (remoto/local).
      let wordpressModule = {
        id: "wordpress",
        title: "WordPress nativo",
        status: "skipped",
        summary: "Módulo desactivado para este análisis.",
        findings: 0,
        observations: 0,
        durationMs: 0,
      };
      if (options.wordpress) {
        if (target || repo) {
          const wpFindings = [
            {
              id: "",
              module: "wordpress",
              category: "wp-component",
              title: "Componente WordPress vulnerable: plugin contact-form-7 5.3.1 (CVE-2020-35489)",
              severity: "CRITICAL",
              outcome: "confirmed",
              detail:
                "Vista previa simulada: Contact Form 7 5.3.1 es anterior a 5.3.2 (CVE-2020-35489). En la app real se detectan versión de WordPress, plugins/temas por HTML, readme, feed, assets y REST, avisos locales y configuración wp-config.php.",
              evidence: "wp-content/plugins/contact-form-7: contact-form-7 5.3.1 — aviso CVE-2020-35489 (fuente wordpress.advisories.json)",
              file: "wp-content/plugins/contact-form-7",
              line: null,
              url: null,
              remediation: "Actualiza Contact Form 7 a 5.3.2 o superior y revisa los archivos subidos en formularios.",
              controlId: "CORE-CHECK-001",
              cwe: "CWE-434",
              source: "wordpress.advisories.json",
            },
          ];
          findings.push(...wpFindings);
          const wpObs = [
            "[wordpress] Vista previa simulada: WordPress 6.4.2 detectado (plugin contact-form-7, tema bricks) y configuración local de ejemplo.",
            "[wordpress] Avisos WordPress: 2026.12-wp-4 (4 embebido(s)); 1 hallazgo(s).",
          ];
          report.observations.push(...wpObs);
          wordpressModule = {
            id: "wordpress",
            title: "WordPress nativo",
            status: "ok",
            summary:
              "WordPress 6.4.2: 1 plugin(s), 1 tema(s); 1 hallazgo(s) (versión, componentes, REST/XML-RPC, backups/uploads y configuración).",
            findings: wpFindings.length,
            observations: wpObs.length,
            durationMs: 360,
          };
        } else {
          wordpressModule.summary = "Requiere una URL objetivo o un repositorio.";
        }
      }

      // Modulo F7 simulado: red/TLS/contenedores.
      let networkModule = {
        id: "network",
        title: "Red, TLS y contenedores",
        status: "skipped",
        summary: "Módulo desactivado para este análisis.",
        findings: 0,
        observations: 0,
        durationMs: 0,
      };
      if (options.network) {
        if (target || repo) {
          const netFindings = [
            {
              id: "",
              module: "network",
              category: "container",
              title: "Imagen base EOL o sin soporte (node:14-alpine)",
              severity: "MEDIUM",
              outcome: "confirmed",
              detail:
                "Vista previa simulada: la imagen base node:14-alpine es anterior a la versión mínima soportada en la base local. En la app real se escanean los puertos configurados, servicios Redis/PostgreSQL/MySQL/Docker/Elasticsearch, TLS/certificado y Dockerfile/compose/.env.",
              evidence: "Dockerfile:1 → image node:14-alpine (mínimo soportado 22.0.0)",
              file: "Dockerfile",
              line: 1,
              url: null,
              remediation: "Usa una versión LTS soportada de Node (22 o superior).",
              controlId: "CORE-CHECK-001",
              cwe: "CWE-1104",
              source: "native-network/container",
            },
          ];
          findings.push(...netFindings);
          const netObs = [
            "[network] Vista previa simulada: escaneo TCP/TLS y auditoría de contenedores solo en la app de escritorio.",
            "[network] Escaneo TCP connect acotado a 127.0.0.1: 14 puerto(s) probado(s), 2 abierto(s); timeout 600 ms.",
            "[network] Contenedores/Docker: 1 Dockerfile(s), 1 compose(s) auditados en solo lectura.",
          ];
          report.observations.push(...netObs);
          networkModule = {
            id: "network",
            title: "Red, TLS y contenedores",
            status: "ok",
            summary:
              "Red/TLS/contenedores: 127.0.0.1 (2/14 puertos abiertos); 1 hallazgo(s) en total (1 de contenedores).",
            findings: netFindings.length,
            observations: netObs.length,
            durationMs: 520,
          };
        }
      }

      // Modulo F9 simulado: diff Git local y cruce con hallazgos actuales.
      let gitdiffModule = {
        id: "gitdiff",
        title: "Diff Git y retest",
        status: "skipped",
        summary: "Módulo desactivado para este análisis.",
        findings: 0,
        observations: 0,
        durationMs: 0,
      };
      if (options.gitDiff) {
        if (!repo) {
          gitdiffModule.summary = "Requiere un repositorio local analizado o abierto.";
        } else {
          const baseRef = String(options.gitOptions?.base || "HEAD~1");
          const headRef = String(options.gitOptions?.head || "HEAD");
          const changedFiles = [
            { path: "app/controllers/admin/users_controller.rb", status: "modified" },
            { path: "Dockerfile", status: "modified" },
            { path: "config/routes.rb", status: "added" },
          ];
          const findingsInChanges = findings
            .filter((finding) => finding.file && changedFiles.some((file) => file.path === finding.file))
            .map((finding) => ({
              id: finding.id || "NAT-0000",
              title: finding.title,
              severity: finding.severity,
              module: finding.module,
              file: finding.file,
              changeStatus: changedFiles.find((file) => file.path === finding.file).status,
            }));
          report.gitDiff = {
            baseRef,
            baseCommit: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            headRef,
            headCommit: "f6e5d4c3b2a1f6e5d4c3b2a1f6e5d4c3b2a1f6e5",
            added: 1,
            modified: 2,
            deleted: 0,
            renamed: 0,
            other: 0,
            changedFiles,
            truncated: false,
            findingsInChanges,
          };
          const gitObs = [
            `[gitdiff] Vista previa simulada: diff Git ${baseRef}..${headRef}; 3 archivo(s) cambiado(s) y ${findingsInChanges.length} hallazgo(s) actuales en archivos modificados.`,
            "[gitdiff] El cálculo real con git2 (solo lectura) se ejecuta en la app de escritorio.",
          ];
          report.observations.push(...gitObs);
          gitdiffModule = {
            id: "gitdiff",
            title: "Diff Git y retest",
            status: "ok",
            summary: `Diff Git ${baseRef}..${headRef}: 3 archivo(s) cambiado(s); ${findingsInChanges.length} hallazgo(s) en archivos modificados.`,
            findings: 0,
            observations: gitObs.length,
            durationMs: 120,
          };
        }
      }

      // Modulo F5 simulado: ventana aislada WebView2 para XSS.
      let browserModule = {
        id: "browser",
        title: "Verificación en navegador (WebView2)",
        status: "skipped",
        summary: "Módulo desactivado para este análisis.",
        findings: 0,
        observations: 0,
        durationMs: 0,
      };
      if (options.browser) {
        if (!target) {
          browserModule.summary = "Requiere una URL objetivo http(s).";
        } else {
          const browserFindings = [
            {
              id: "",
              module: "browser",
              category: "xss-reflected",
              title: "XSS reflejado confirmado en el parámetro «q»",
              severity: "HIGH",
              outcome: "confirmed",
              detail:
                "Vista previa simulada: la ventana aislada habría ejecutado el canario inerte y verificado el nonce en window.__hxHits. En la app real se evalúan reflejado/DOM/almacenado y CSP.",
              evidence: `${target}?q=<canario> · marcador demo · ejecución verificada por window.__hxHits`,
              file: null,
              line: null,
              url: String(target),
              remediation: "Codifica la salida según el contexto (HTML/atributo/JS/URL) y aplica CSP estricta sin unsafe-inline.",
              controlId: "CORE-CHECK-001",
              cwe: "CWE-79",
              source: "native-browser/webview2",
            },
          ];
          findings.push(...browserFindings);
          const browserObs = [
            `[browser] Vista previa simulada: la ventana WebView2 aislada (incógnito, perfil temporal) solo se ejecuta en la app de escritorio.`,
            `[browser] HTTP objetivo: 200 en ${target} (origen autorizado).`,
          ];
          report.observations.push(...browserObs);
          browserModule = {
            id: "browser",
            title: "Verificación en navegador (WebView2)",
            status: "ok",
            summary:
              "Ventana aislada (WebView2 incógnito): 1 XSS confirmado(s), 0 inyección(es) potencial(es), CSP ausente; 0 hallazgo(s) postMessage; 1/1 sondas cargadas.",
            findings: browserFindings.length,
            observations: browserObs.length,
            durationMs: 410,
          };
        }
      }
      report.modules = [...(report.modules || []), browserModule];
      report.modules.splice(1, 0, authzModule);
      report.modules.splice(2, 0, wordpressModule);
      report.modules.splice(3, 0, networkModule);
      report.modules.splice(4, 0, gitdiffModule);

      const sortRank = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, INFO: 1 };
      findings.sort(
        (a, b) => (sortRank[b.severity] || 0) - (sortRank[a.severity] || 0) || String(a.module).localeCompare(String(b.module)),
      );
      findings.forEach((finding, index) => {
        finding.id = `NAT-${String(index + 1).padStart(4, "0")}`;
      });
      report.findings = findings;

      for (const mod of report.modules) {
        if (mod.id === "authz" || mod.id === "browser" || mod.id === "wordpress" || mod.id === "network" || mod.id === "gitdiff") continue;
        const active = enabled.has(mod.id) && (mod.id === "web" ? Boolean(target) : Boolean(repo));
        if (!active) {
          mod.status = "skipped";
          mod.findings = 0;
          mod.observations = 0;
          mod.durationMs = 0;
          mod.summary = mod.id === "web"
            ? "Requiere una URL objetivo http(s)."
            : "Requiere un repositorio local analizado o abierto.";
        } else {
          mod.status = "ok";
          mod.findings = findings.filter((finding) => finding.module === mod.id).length;
        }
      }
      report.routes = options.whitebox && repo ? report.routes : [];
      report.hypotheses = options.whitebox && repo ? report.hypotheses || [] : [];
      report.dependencies = options.sca && repo ? report.dependencies : [];
      report.stacks = report.stacks.filter((stack) => {
        if (stack.id === "rails" || stack.id === "generic") return Boolean(repo) && options.whitebox;
        return Boolean(repo) || Boolean(target);
      });
      report.observations = report.observations.filter((line) => {
        if (line.startsWith("[web]")) return enabled.has("web") && Boolean(target);
        if (line.startsWith("[repo]")) return Boolean(repo);
        if (line.startsWith("[authz]")) return authzModule.status === "ok";
        if (line.startsWith("[wordpress]")) return Boolean(options.wordpress) && Boolean(target || repo);
        if (line.startsWith("[network]")) return Boolean(options.network) && Boolean(target || repo);
        if (line.startsWith("[gitdiff]")) return Boolean(options.gitDiff) && Boolean(repo);
        if (line.startsWith("[browser]")) return Boolean(options.browser) && Boolean(target);
        return false;
      });
      const savedOptions = sanitizeMockOptions(options);
      const savedId = nextNativeId++;
      nativeHistory.push({
        summary: makeNativeSummary(savedId, report, savedOptions),
        options: savedOptions,
        assessment: clone(report),
      });
      return report;
    },
    async cancel_native_scan() {
      return null;
    },
    async list_native_assessments(args) {
      const repo = args.repo || null;
      return nativeHistory
        .filter((entry) => !repo || entry.summary.repo === repo)
        .map((entry) => clone(entry.summary))
        .sort((a, b) => b.createdAt - a.createdAt || b.id - a.id);
    },
    async get_native_assessment(args) {
      const entry = nativeHistory.find((item) => item.summary.id === args.id);
      if (!entry) throw new Error(`No se encontró el assessment nativo #${args.id}.`);
      return clone({ summary: entry.summary, options: entry.options, assessment: entry.assessment });
    },
    async delete_native_assessment(args) {
      const index = nativeHistory.findIndex((item) => item.summary.id === args.id);
      if (index === -1) return false;
      nativeHistory.splice(index, 1);
      return true;
    },
    async clear_native_assessments(args) {
      const repo = args.repo || null;
      const before = nativeHistory.length;
      if (repo) {
        for (let i = nativeHistory.length - 1; i >= 0; i -= 1) {
          if (nativeHistory[i].summary.repo === repo) nativeHistory.splice(i, 1);
        }
      } else {
        nativeHistory.length = 0;
      }
      return before - nativeHistory.length;
    },
    async read_text_file() {
      return JSON.stringify({
        label: "A",
        role: "viewer",
        cookies: { sessionid: "demo-session" },
        headers: { "X-Tenant": "demo" },
      });
    },
    async get_advisories_status() {
      return {
        builtinVersion: "2026.12-offline-18",
        builtinCount: 18,
        importedCount: importedAdvisories ? importedAdvisories.count : 0,
        importedVersion: importedAdvisories ? importedAdvisories.version : null,
        importedPath: importedAdvisories ? "advisories.imported.json" : null,
        error: null,
      };
    },
    async import_advisories_file(args) {
      const filename = String(args.path || "aviso.json").split(/[\\/]/).pop();
      importedAdvisories = { version: "importada", count: 1, ecosystems: ["npm"], warnings: [] };
      return { ...importedAdvisories, filename };
    },
    async update_advisories_from_url() {
      importedAdvisories = { version: "2026.12-osv", count: 1, ecosystems: ["pypi"], warnings: [] };
      return { ...importedAdvisories };
    },
    async clear_imported_advisories() {
      importedAdvisories = null;
      return null;
    },
    async get_pentest_states(args) {
      const scope = String(args.repo || "").trim() || "general";
      const prefix = `${scope}::`;
      return [...pentestStates.entries()]
        .filter(([key]) => key.startsWith(prefix))
        .map(([, value]) => clone(value))
        .sort((a, b) => a.itemId.localeCompare(b.itemId));
    },
    async save_pentest_state(args) {
      if (!["pending", "done", "na", "issue"].includes(args.status)) {
        throw new Error(`Estado de checklist inválido: ${args.status}`);
      }
      const scope = String(args.repo || "").trim() || "general";
      const updatedAt = nowSec();
      pentestStates.set(`${scope}::${args.item}`, {
        itemId: args.item,
        status: args.status,
        note: args.note ? String(args.note).trim() || null : null,
        updatedAt,
      });
      return updatedAt;
    },
    async list_hypotheses(args) {
      const scope = String(args.repo || "").trim() || "general";
      const prefix = `${scope}::`;
      return [...hypothesesStates.entries()]
        .filter(([key]) => key.startsWith(prefix))
        .map(([, value]) => clone(value))
        .sort((a, b) => a.hypothesisKey.localeCompare(b.hypothesisKey));
    },
    async save_hypothesis_state(args) {
      if (!["open", "confirmed", "dismissed", "fixed"].includes(args.status)) {
        throw new Error(`Estado de hipótesis inválido: ${args.status}`);
      }
      const scope = String(args.repo || "").trim() || "general";
      const updatedAt = nowSec();
      hypothesesStates.set(`${scope}::${args.key}`, {
        hypothesisKey: args.key,
        status: args.status,
        note: args.note ? String(args.note).trim() || null : null,
        updatedAt,
      });
      return updatedAt;
    },
    async open_path() {
      return null;
    },
    async reveal_path() {
      return null;
    },
    async open_url(args) {
      if (args.url) window.open(args.url, "_blank", "noopener,noreferrer");
      return null;
    },
  };

  return {
    invoke(command, args = {}) {
      const handler = handlers[command];
      if (!handler) {
        return Promise.reject(new Error(`Comando simulado desconocido: ${command}`));
      }
      return handler(args);
    },
    pickRepo: () => MOCK_REPO,
    pickEvidence: () => MOCK_EVIDENCE,
    saveFile: ({ defaultPath }) => defaultPath,
    onScanProgress(handler) {
      listeners.add(handler);
      return () => listeners.delete(handler);
    },
  };
}
