import {
  SEVERITY_ORDER,
  basename,
  outcomeLabel,
  severityLabel,
} from "./format.js";
import { EXPORT_DISCLAIMER } from "./export.js";

export const NATIVE_DISCLAIMER = EXPORT_DISCLAIMER;

const NATIVE_OUTCOME_LABEL = {
  confirmed: "Confirmado",
  potential: "Potencial",
};

const STACK_LABELS = {
  rails: "Rails (Ruby)",
  ruby: "Ruby",
  node: "Node.js / JavaScript",
  javascript: "JavaScript / TypeScript",
  express: "Express (Node.js)",
  python: "Python",
  php: "PHP",
  laravel: "Laravel (PHP)",
  wordpress: "WordPress",
  java: "Java / Kotlin",
  spring: "Spring (Java)",
  dotnet: ".NET / C#",
  go: "Go",
  rust: "Rust",
  sql: "SQL",
  env: "Entorno (.env)",
  infra: "Infraestructura / contenedores",
  config: "Configuración",
  web: "Web / HTTP",
  network: "Red, TLS y contenedores",
  repo: "Repositorio",
  generic: "Genérico",
  deno: "Deno",
  dart: "Dart / Flutter",
  elixir: "Elixir",
  swift: "Swift",
};

export function stackLabel(id) {
  if (!id) return "";
  return STACK_LABELS[id] || id;
}

export function nativeOutcomeLabel(outcome) {
  return NATIVE_OUTCOME_LABEL[outcome] || outcomeLabel(outcome) || "—";
}

const HYPOTHESIS_STATUS_LABEL = {
  open: "Abierta",
  confirmed: "Confirmada",
  dismissed: "Descartada",
  fixed: "Corregida",
};

export function hypothesisStatusLabel(status) {
  return HYPOTHESIS_STATUS_LABEL[status] || status || "Abierta";
}

/** Cruza las hipótesis del assessment con el ledger persistido (estado/nota). */
export function hypothesisLedgerRows(assessment, ledger) {
  const saved = ledger && typeof ledger === "object" ? ledger : {};
  return (assessment?.hypotheses || []).map((hyp) => {
    const state = saved[hyp.key] || {};
    return {
      key: hyp.key,
      id: hyp.id,
      route: hyp.route,
      method: hyp.method,
      path: hyp.path,
      framework: hyp.framework,
      handler: hyp.handler,
      file: hyp.file,
      line: hyp.line ?? null,
      title: hyp.title,
      severity: hyp.severity,
      evidence: hyp.evidence || null,
      status: state.status || "open",
      note: state.note || null,
    };
  });
}

/**
 * Stack/superficie de un hallazgo. Los assessments nuevos traen `stack` desde
 * Rust; para assessments antiguos se infiere de forma determinista aquí.
 */
export function findingStack(finding) {
  if (!finding) return "generic";
  if (finding.stack) return finding.stack;
  const module = String(finding.module || "");
  if (module === "wordpress") return "wordpress";
  if (module === "network") return "network";
  if (module === "web" || module === "authz" || module === "browser") return "web";
  if (module === "repo") return "repo";
  const file = String(finding.file || "").toLowerCase();
  const name = file.split(/[\\/]/).pop() || "";
  const lockStacks = {
    "package-lock.json": "node",
    "npm-shrinkwrap.json": "node",
    "yarn.lock": "node",
    "pnpm-lock.yaml": "node",
    "bun.lock": "node",
    "bun.lockb": "node",
    "deno.lock": "deno",
    "gemfile.lock": "ruby",
    "gems.locked": "ruby",
    "requirements.txt": "python",
    "uv.lock": "python",
    "pipfile.lock": "python",
    "poetry.lock": "python",
    "pdm.lock": "python",
    "composer.lock": "php",
    "go.sum": "go",
    "go.mod": "go",
    "cargo.lock": "rust",
    "packages.lock.json": "dotnet",
    "paket.lock": "dotnet",
    "pubspec.lock": "dart",
    "mix.lock": "elixir",
    "podfile.lock": "swift",
    "package.resolved": "swift",
    "gradle.lockfile": "java",
    "build.gradle": "java",
    "build.gradle.kts": "java",
  };
  if (lockStacks[name]) return lockStacks[name];
  const ext = name.includes(".") ? name.split(".").pop() : name === ".env" ? "env" : "";
  const extStacks = {
    rb: "ruby",
    rake: "ruby",
    gemspec: "ruby",
    js: "node",
    jsx: "node",
    ts: "node",
    tsx: "node",
    mjs: "node",
    cjs: "node",
    vue: "node",
    svelte: "node",
    py: "python",
    php: "php",
    java: "java",
    kt: "java",
    kts: "java",
    gradle: "java",
    cs: "dotnet",
    csproj: "dotnet",
    fsproj: "dotnet",
    vbproj: "dotnet",
    go: "go",
    rs: "rust",
    sql: "sql",
    env: "env",
    tf: "infra",
    tfvars: "infra",
    yml: "config",
    yaml: "config",
  };
  if (extStacks[ext]) return extStacks[ext];
  const source = String(finding.source || "").toLowerCase();
  if (source.includes("ruby") || source.includes("rails")) return "ruby";
  if (source.includes("javascript") || source.includes("node") || source.includes("typescript")) return "node";
  if (source.includes("python")) return "python";
  if (source.includes("php") || source.includes("laravel")) return "php";
  if (source.includes("java") || source.includes("spring")) return "java";
  if (source.includes("dotnet") || source.includes("csharp") || source.includes("c#")) return "dotnet";
  if (source.includes("golang") || source.endsWith(":go")) return "go";
  return "generic";
}

/**
 * Identidad estable de un hallazgo nativo entre ejecuciones. No incluye la
 * línea (que se mueve al editar) ni el id correlativo.
 */
export function nativeFindingKey(finding) {
  return [
    finding.module || "",
    finding.category || "",
    finding.title || "",
    finding.file || "",
    finding.url || "",
    finding.evidence || finding.detail || "",
  ].join("|");
}

/** Mapa ruta -> estado para un diff Git (incluye oldPath de renombrados). */
export function gitDiffChangedMap(gitDiff) {
  const map = new Map();
  for (const file of gitDiff?.changedFiles || []) {
    if (file.path) map.set(String(file.path).replace(/\\/g, "/"), file.status || "modified");
    if (file.oldPath) map.set(String(file.oldPath).replace(/\\/g, "/"), file.status || "modified");
  }
  return map;
}

/** Estado del archivo del hallazgo en el diff Git, o null si no cambió. */
export function gitDiffStatusForFinding(finding, gitDiff) {
  if (!gitDiff || !finding?.file) return null;
  return gitDiffChangedMap(gitDiff).get(String(finding.file).replace(/\\/g, "/")) || null;
}

/** Clasifica los hallazgos resueltos según si su archivo fue modificado en el diff Git (F9). */
export function classifyResolvedForRetest(diff, gitDiff) {
  if (!diff) return [];
  return (diff.resolved || []).map((finding) => ({
    finding,
    status: gitDiffStatusForFinding(finding, gitDiff),
  }));
}

export function nativeSeverityCounts(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const finding of findings || []) {
    const key = String(finding.severity || "INFO").toUpperCase();
    counts[key] = (counts[key] || 0) + 1;
  }
  return counts;
}

export function diffNativeAssessments(current, previous) {
  if (!current || !previous) return null;
  const remaining = new Map();
  for (const finding of previous.findings || []) {
    const key = nativeFindingKey(finding);
    remaining.set(key, (remaining.get(key) || 0) + 1);
  }
  const newFindings = [];
  let persistent = 0;
  for (const finding of current.findings || []) {
    const key = nativeFindingKey(finding);
    const count = remaining.get(key) || 0;
    if (count > 0) {
      remaining.set(key, count - 1);
      persistent += 1;
    } else {
      newFindings.push(finding);
    }
  }
  const resolved = [];
  for (const finding of previous.findings || []) {
    const key = nativeFindingKey(finding);
    const count = remaining.get(key) || 0;
    if (count > 0) {
      remaining.set(key, count - 1);
      resolved.push(finding);
    }
  }
  return {
    newFindings,
    resolved,
    persistent,
    previousTotal: (previous.findings || []).length,
    currentTotal: (current.findings || []).length,
  };
}

export function groupNativeFindings(findings, groupBy, report) {
  const list = findings || [];
  if (!groupBy || groupBy === "none") {
    return list.length ? [{ key: "all", label: "Todos los hallazgos", findings: list }] : [];
  }
  const stackNames = new Map((report?.stacks || []).map((stack) => [stack.id, stack.name]));
  const groups = new Map();
  const keyFor = (finding) => {
    if (groupBy === "module") return finding.module || "sin-modulo";
    if (groupBy === "severity") return finding.severity || "INFO";
    if (groupBy === "stack") return findingStack(finding);
    if (groupBy === "category") return finding.category || "general";
    return "all";
  };
  const labelFor = (key) => {
    if (groupBy === "severity") return `${severityLabel(key)} (${key})`;
    if (groupBy === "module") return key;
    if (groupBy === "stack") return stackNames.get(key) || stackLabel(key);
    if (groupBy === "category") return key;
    return key;
  };
  for (const finding of list) {
    const key = keyFor(finding);
    if (!groups.has(key)) groups.set(key, { key, label: labelFor(key), findings: [] });
    groups.get(key).findings.push(finding);
  }
  const result = [...groups.values()];
  if (groupBy === "severity") {
    result.sort(
      (a, b) => SEVERITY_ORDER.indexOf(a.key) - SEVERITY_ORDER.indexOf(b.key),
    );
  }
  return result;
}

function controlMap(controls) {
  const map = new Map();
  for (const control of controls || []) {
    if (control?.id) map.set(control.id, control);
  }
  return map;
}

export function legalSheetFor(controlId, controls) {
  if (!controlId) return null;
  const control = controlMap(controls).get(controlId);
  if (!control) return null;
  return {
    id: control.id,
    title: control.title || control.id,
    description: control.description || "",
    mode: control.mode || "",
    validationMode: control.validationMode || control.validation_mode || "",
    evidenceKind: control.evidenceKind || control.evidence_kind || "",
    evidenceNote: control.evidenceNote || control.evidence_note || "",
    gapReason: control.gapReason || control.gap_reason || "",
    legalSources: control.legalSources || control.legal_sources || [],
  };
}

function referencedControlIds(assessment) {
  const ids = [];
  for (const finding of assessment?.findings || []) {
    if (finding.controlId && !ids.includes(finding.controlId)) ids.push(finding.controlId);
  }
  return ids;
}

function legalReferences(assessment, controls) {
  const map = controlMap(controls);
  return referencedControlIds(assessment)
    .map((id) => map.get(id))
    .filter(Boolean)
    .map((control) => ({
      id: control.id,
      title: control.title,
      severity: control.severity,
      mode: control.mode,
      description: control.description,
      legalSources: (control.legalSources || []).map((source) => ({
        law: source.law || null,
        lawName: source.lawName || source.law || null,
        article: source.article || null,
        citation: source.citation || null,
        url: source.url || null,
      })),
    }));
}

export function buildNativeJsonExport({ assessment, controls, historyId, hypothesisLedger }) {
  const payload = {
    exported_at: new Date().toISOString(),
    tool: "Compliance Harness Desktop",
    disclaimer: NATIVE_DISCLAIMER,
    history_id: historyId || null,
    assessment,
    findings_enriched: (assessment?.findings || []).map((finding) => ({
      ...finding,
      stack: findingStack(finding),
      legal: legalSheetFor(finding.controlId, controls),
    })),
    hypothesis_ledger: hypothesisLedgerRows(assessment, hypothesisLedger),
    control_references: legalReferences(assessment, controls),
  };
  return `${JSON.stringify(payload, null, 2)}\n`;
}

function escapeCell(value) {
  return String(value ?? "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .trim();
}

function inlineCode(value) {
  return String(value ?? "").replace(/`/g, "'");
}

function legalLines(finding, controls) {
  const sheet = legalSheetFor(finding.controlId, controls);
  if (!sheet) return [];
  const lines = [`- **Control CORE:** \`${sheet.id}\` — ${sheet.title}`];
  if (sheet.legalSources.length) {
    lines.push("- **Ficha legal:**");
    for (const source of sheet.legalSources) {
      const label = source.citation || `${source.lawName || source.law || ""} — ${source.article || ""}`;
      lines.push(`  - ${label}${source.url ? ` — ${source.url}` : ""}`);
    }
  } else {
    lines.push("- **Ficha legal:** sin fuentes legales registradas para este control.");
  }
  return lines;
}

function fnv1aHex(text) {
  let hash = 0xcbf29ce484222325n;
  const bytes = new TextEncoder().encode(String(text ?? ""));
  for (const byte of bytes) {
    hash ^= BigInt(byte);
    hash = BigInt.asUintN(64, hash * 0x100000001b3n);
  }
  return hash.toString(16).padStart(16, "0");
}

export function sarifLevel(severity) {
  const value = String(severity || "").trim().toUpperCase();
  if (value === "CRITICAL" || value === "HIGH") return "error";
  if (value === "MEDIUM") return "warning";
  return "note";
}

export function nativeSarifRuleId(finding) {
  const source = String(finding?.source || "").trim();
  if (!source) return `compliance-harness/${finding?.module || "unknown"}/${finding?.category || "general"}`;
  if (source.startsWith("native-") && !source.includes("/") && !source.includes(":")) {
    return `${source}/${finding?.category || "general"}`;
  }
  return source;
}

function nativeSarifFingerprint(finding) {
  return fnv1aHex(
    [
      finding.module || "",
      finding.category || "",
      finding.title || "",
      finding.file || "",
      finding.url || "",
      finding.evidence || finding.detail || "",
    ].join("|"),
  );
}

export function buildNativeSarif({ assessment }) {
  const ruleIndexes = new Map();
  const rules = [];
  for (const finding of assessment?.findings || []) {
    const id = nativeSarifRuleId(finding);
    if (ruleIndexes.has(id)) continue;
    ruleIndexes.set(id, rules.length);
    const tags = [finding.module, finding.category, finding.cwe, finding.controlId].filter(Boolean);
    rules.push({
      id,
      name: String(finding.category || id).replace(/[^A-Za-z0-9_-]/g, "-") || "regla-nativa",
      shortDescription: { text: finding.title || id },
      fullDescription: { text: finding.detail || finding.title || id },
      help: { text: finding.remediation || "Revisar el hallazgo." },
      defaultConfiguration: { level: sarifLevel(finding.severity) },
      properties: {
        tags,
        module: finding.module || null,
        category: finding.category || null,
        cwe: finding.cwe || null,
        controlId: finding.controlId || null,
        source: finding.source || null,
      },
    });
  }
  const results = (assessment?.findings || []).map((finding) => {
    const ruleId = nativeSarifRuleId(finding);
    const result = {
      ruleId,
      ruleIndex: ruleIndexes.get(ruleId) || 0,
      level: sarifLevel(finding.severity),
      message: {
        text: `${finding.title || "Hallazgo"} — ${finding.detail || ""}`,
        markdown: `**${finding.title || "Hallazgo"}**\n\n${finding.detail || ""}`,
      },
      partialFingerprints: { "complianceHarness/v1": nativeSarifFingerprint(finding) },
      properties: {
        findingId: finding.id || null,
        severity: finding.severity || null,
        outcome: finding.outcome || null,
        module: finding.module || null,
        category: finding.category || null,
        title: finding.title || null,
        remediation: finding.remediation || null,
        cwe: finding.cwe || null,
        controlId: finding.controlId || null,
        stack: finding.stack || findingStack(finding),
        source: finding.source || null,
        evidence: finding.evidence || null,
      },
    };
    if (finding.file) {
      const physicalLocation = {
        artifactLocation: { uri: String(finding.file).replace(/\\/g, "/") },
      };
      if (finding.line) physicalLocation.region = { startLine: Math.max(1, Number(finding.line) || 1) };
      result.locations = [{ physicalLocation }];
    } else if (finding.url) {
      result.locations = [{ physicalLocation: { artifactLocation: { uri: String(finding.url) } } }];
    }
    return result;
  });
  const modules = (assessment?.modules || []).filter((mod) => mod.status === "ok").map((mod) => mod.id);
  const stacks = (assessment?.stacks || []).map((stack) => stack.id);
  const gitDiff = assessment?.gitDiff
    ? {
        baseRef: assessment.gitDiff.baseRef,
        baseCommit: assessment.gitDiff.baseCommit || null,
        headRef: assessment.gitDiff.headRef,
        headCommit: assessment.gitDiff.headCommit,
        changedFiles: (assessment.gitDiff.changedFiles || []).length,
      }
    : null;
  const document = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Compliance Harness Native",
            semanticVersion: "0.14.0",
            rules,
          },
        },
        invocations: [{ executionSuccessful: true, commandLine: "native-scan" }],
        properties: {
          disclaimer: NATIVE_DISCLAIMER,
          target: assessment?.target || null,
          repo: assessment?.repo || null,
          modules,
          stacks,
          findingsCount: (assessment?.findings || []).length,
          durationMs: assessment?.durationMs || 0,
          generatedAt: assessment?.generatedAt || 0,
          gitDiff,
        },
        results,
      },
    ],
  };
  return `${JSON.stringify(document, null, 2)}\n`;
}

export function buildNativeMarkdownExport({ assessment, controls, historyId, hypothesisLedger }) {
  const count = (assessment?.findings || []).length;
  const counts = nativeSeverityCounts(assessment?.findings || []);
  const lines = [];
  lines.push("# Assessment de seguridad — Suite nativa Rust", "");
  lines.push(
    `> **Objetivo:** ${assessment?.target ? `\`${inlineCode(assessment.target)}\`` : "—"} · **Repositorio:** ${assessment?.repo ? `\`${inlineCode(assessment.repo)}\`` : "—"}`,
  );
  lines.push(
    `> **Ejecutado:** ${assessment?.generatedAt ? new Date(assessment.generatedAt * 1000).toISOString() : "—"} · **Duración:** ${assessment?.durationMs ?? 0} ms${historyId ? ` · **Historial:** #${historyId}` : ""}`,
  );
  lines.push(
    `> **Hallazgos:** ${count} · **Módulos:** ${(assessment?.modules || []).length} · **Observaciones:** ${(assessment?.observations || []).length} · **Hipótesis:** ${(assessment?.hypotheses || []).length}`,
  );
  lines.push("", `> ${NATIVE_DISCLAIMER}`, "");

  lines.push("## Resumen por severidad", "");
  lines.push("| Severidad | Hallazgos |", "|---|---:|");
  for (const severity of SEVERITY_ORDER) {
    lines.push(`| ${severityLabel(severity)} (\`${severity}\`) | ${counts[severity] || 0} |`);
  }
  lines.push(`| **Total** | **${count}** |`, "");

  lines.push("## Módulos ejecutados", "");
  lines.push("| Estado | Módulo | Hallazgos | Observaciones | ms | Resumen |", "|---|---|---:|---:|---:|---|");
  for (const mod of assessment?.modules || []) {
    lines.push(
      `| ${escapeCell(mod.status)} | ${escapeCell(mod.title || mod.id)} | ${mod.findings ?? 0} | ${mod.observations ?? 0} | ${mod.durationMs ?? 0} | ${escapeCell(mod.summary || "")} |`,
    );
  }
  lines.push("");

  if (assessment?.stacks?.length) {
    lines.push("## Stacks detectados", "");
    for (const stack of assessment.stacks) {
      lines.push(`- **${stack.name}** (${stack.confidence || "—"}): ${(stack.evidence || []).join("; ")}`);
    }
    lines.push("");
  }

  if (assessment?.gitDiff) {
    const git = assessment.gitDiff;
    const total = (git.added || 0) + (git.modified || 0) + (git.deleted || 0) + (git.renamed || 0) + (git.other || 0);
    lines.push("## Diff Git local", "");
    lines.push(
      `- **Referencias:** \`${git.baseRef}\` (${git.baseCommit || "vacío"}) → \`${git.headRef}\` (${git.headCommit || "—"})`,
    );
    lines.push(
      `- **Archivos cambiados:** ${total} (${git.added || 0} añadidos, ${git.modified || 0} modificados, ${git.deleted || 0} eliminados, ${git.renamed || 0} renombrados/copiados, ${git.other || 0} otros)${git.truncated ? " — listado truncado" : ""}`,
    );
    if ((git.findingsInChanges || []).length) {
      lines.push("- **Hallazgos actuales en archivos modificados:**");
      for (const item of git.findingsInChanges) {
        lines.push(`  - \`${item.id || "—"}\` · ${item.title} (\`${item.severity}\`) — \`${item.file}\` (${item.changeStatus})`);
      }
    }
    if ((git.changedFiles || []).length) {
      lines.push("", "| Estado | Archivo | Archivo anterior |", "|---|---|---|");
      for (const file of git.changedFiles) {
        lines.push(`| ${escapeCell(file.status)} | \`${escapeCell(file.path)}\` | ${file.oldPath ? `\`${escapeCell(file.oldPath)}\`` : "—"} |`);
      }
    }
    lines.push("");
  }

  lines.push("## Hallazgos", "");
  if (!count) {
    lines.push("No se detectaron hallazgos en los módulos ejecutados.", "");
  }
  (assessment?.findings || []).forEach((finding, index) => {
    lines.push(
      `### ${index + 1}. \`${finding.severity}\` · ${finding.title}${finding.id ? ` (\`${finding.id}\`)` : ""}`,
      "",
    );
    lines.push(
      `- **Módulo / categoría / stack:** ${finding.module || "—"} · ${finding.category || "—"} · ${stackLabel(findingStack(finding))}`,
    );
    lines.push(
      `- **Resultado:** ${nativeOutcomeLabel(finding.outcome)} (\`${finding.outcome || "—"}\`)`,
    );
    const location = finding.file
      ? `${finding.file}${finding.line ? `:${finding.line}` : ""}`
      : finding.url || "—";
    lines.push(`- **Ubicación:** \`${inlineCode(location)}\``);
    if (finding.evidence) {
      lines.push(`- **Evidencia:** \`${inlineCode(finding.evidence)}\``);
    }
    lines.push(`- **Detalle:** ${finding.detail || "—"}`);
    if (finding.remediation) {
      lines.push(`- **Remediación:** ${finding.remediation}`);
    }
    if (finding.cwe || finding.source) {
      lines.push(
        `- **CWE / origen:** ${finding.cwe || "—"} · \`${inlineCode(finding.source || "—")}\``,
      );
    }
    for (const line of legalLines(finding, controls)) lines.push(line);
    lines.push("");
  });

  const ledgerRows = hypothesisLedgerRows(assessment, hypothesisLedger);
  if (ledgerRows.length) {
    lines.push("## Ledger de hipótesis (evidencia estática)", "");
    for (const hyp of ledgerRows) {
      lines.push(
        `- \`${hyp.id}\` · ${hyp.method} ${hyp.path} · ${hyp.handler} · ${hyp.framework} · ${hyp.title} (\`${hyp.severity}\`) — \`${hyp.file}${hyp.line ? `:${hyp.line}` : ""}\` — estado: **${hypothesisStatusLabel(hyp.status)}**${hyp.evidence ? ` — evidencia: ${hyp.evidence}` : ""}${hyp.note ? ` — nota: ${hyp.note}` : ""}`,
      );
    }
    lines.push("");
  }

  if ((assessment?.observations || []).length) {
    lines.push("## Observaciones", "");
    for (const observation of assessment.observations) {
      lines.push(`- ${observation}`);
    }
    lines.push("");
  }

  lines.push("## Metodología y límites", "");
  lines.push(
    "- Suite nativa local de pentesting ético con autorización expresa; sin herramientas externas ni PATH en tiempo de ejecución.",
  );
  lines.push(
    "- Los hallazgos son heurísticos o de exposición observada y requieren validación manual antes de concluir cumplimiento o explotabilidad.",
  );
  lines.push(
    "- Los secretos, sesiones y tokens se redactan en la evidencia; el historial de assessments guarda las opciones sin sesiones, cabeceras ni cuerpos sensibles.",
  );
  lines.push(
    "- La ficha legal relaciona cada control CORE con las fuentes de la Ley 21.719 embebidas en el catálogo; no constituye asesoría legal.",
  );
  lines.push("", `> ${NATIVE_DISCLAIMER}`, "");
  return `${lines.join("\n")}\n`;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeHttpUrl(value) {
  const raw = String(value || "").trim();
  return /^https?:\/\//i.test(raw) ? raw : null;
}

export function buildNativeHtmlExport({ assessment, controls, historyId, hypothesisLedger }) {
  const counts = nativeSeverityCounts(assessment?.findings || []);
  const severityRows = SEVERITY_ORDER.map(
    (severity) =>
      `<tr><td><span class="sev sev-${severity.toLowerCase()}">${escapeHtml(severityLabel(severity))}</span> (${severity})</td><td class="num">${counts[severity] || 0}</td></tr>`,
  ).join("");
  const moduleRows = (assessment?.modules || [])
    .map(
      (mod) =>
        `<tr><td>${escapeHtml(mod.status)}</td><td>${escapeHtml(mod.title || mod.id)}</td><td class="num">${mod.findings ?? 0}</td><td class="num">${mod.observations ?? 0}</td><td class="num">${mod.durationMs ?? 0}</td><td>${escapeHtml(mod.summary || "")}</td></tr>`,
    )
    .join("");
  const stackItems = (assessment?.stacks || [])
    .map(
      (stack) =>
        `<li><strong>${escapeHtml(stack.name)}</strong> (${escapeHtml(stack.confidence || "—")}): ${escapeHtml((stack.evidence || []).join("; "))}</li>`,
    )
    .join("");
  const gitDiffSection = assessment?.gitDiff
    ? `<h2>Diff Git local</h2>
  <p class="meta"><strong>Referencias:</strong> <code>${escapeHtml(assessment.gitDiff.baseRef)}</code> (${escapeHtml(assessment.gitDiff.baseCommit || "vacío")}) → <code>${escapeHtml(assessment.gitDiff.headRef)}</code> (${escapeHtml(assessment.gitDiff.headCommit || "—")})</p>
  <p class="meta"><strong>Archivos cambiados:</strong> ${(assessment.gitDiff.changedFiles || []).length} listados · ${assessment.gitDiff.added || 0} añadidos · ${assessment.gitDiff.modified || 0} modificados · ${assessment.gitDiff.deleted || 0} eliminados · ${assessment.gitDiff.renamed || 0} renombrados/copiados · ${assessment.gitDiff.other || 0} otros${assessment.gitDiff.truncated ? " (listado truncado)" : ""}</p>
  ${
    (assessment.gitDiff.changedFiles || []).length
      ? `<table><thead><tr><th>Estado</th><th>Archivo</th><th>Archivo anterior</th></tr></thead><tbody>${assessment.gitDiff.changedFiles
          .slice(0, 200)
          .map(
            (file) =>
              `<tr><td>${escapeHtml(file.status)}</td><td><code>${escapeHtml(file.path)}</code></td><td>${file.oldPath ? `<code>${escapeHtml(file.oldPath)}</code>` : "—"}</td></tr>`,
          )
          .join("")}</tbody></table>`
      : "<p>Sin archivos cambiados entre las referencias.</p>"
  }
  ${
    (assessment.gitDiff.findingsInChanges || []).length
      ? `<p class="meta"><strong>Hallazgos actuales en archivos modificados:</strong> ${(assessment.gitDiff.findingsInChanges || [])
          .map((item) => `${escapeHtml(item.id || "—")} ${escapeHtml(item.title)} (${escapeHtml(item.severity)}) en <code>${escapeHtml(item.file)}</code> [${escapeHtml(item.changeStatus)}]`)
          .join("; ")}</p>`
      : ""
  }`
    : "";
  const findingCards = (assessment?.findings || [])
    .map((finding, index) => {
      const sheet = legalSheetFor(finding.controlId, controls);
      const location = finding.file
        ? `${finding.file}${finding.line ? `:${finding.line}` : ""}`
        : finding.url || "—";
      const legal = sheet
        ? `<div class="legal"><strong>Control CORE:</strong> <code>${escapeHtml(sheet.id)}</code> — ${escapeHtml(sheet.title)}${
            sheet.description ? `<p>${escapeHtml(sheet.description)}</p>` : ""
          }${
            sheet.legalSources.length
              ? `<ul>${sheet.legalSources
                  .map((source) => {
                    const url = safeHttpUrl(source.url);
                    const label = source.citation || `${source.lawName || source.law || ""} — ${source.article || ""}`;
                    return `<li>${escapeHtml(label)}${url ? ` — <a href="${escapeHtml(url)}" rel="noreferrer">${escapeHtml(url)}</a>` : ""}</li>`;
                  })
                  .join("")}</ul>`
              : "<p>Sin fuentes legales registradas para este control.</p>"
          }</div>`
        : "";
      return `<article class="finding sev-border-${escapeHtml(String(finding.severity || "INFO").toLowerCase())}">
  <h3><span class="sev sev-${escapeHtml(String(finding.severity || "INFO").toLowerCase())}">${escapeHtml(severityLabel(finding.severity))}</span> ${escapeHtml(index + 1)}. ${escapeHtml(finding.title)} <small>${escapeHtml(finding.id || "")}</small></h3>
  <p class="meta">Módulo: ${escapeHtml(finding.module || "—")} · Categoría: ${escapeHtml(finding.category || "—")} · Stack: ${escapeHtml(stackLabel(findingStack(finding)))} · Resultado: ${escapeHtml(nativeOutcomeLabel(finding.outcome))}</p>
  <p>${escapeHtml(finding.detail || "—")}</p>
  ${finding.evidence ? `<pre>${escapeHtml(finding.evidence)}</pre>` : ""}
  <p class="meta">Ubicación: <code>${escapeHtml(location)}</code>${finding.cwe ? ` · CWE: ${escapeHtml(finding.cwe)}` : ""}${finding.source ? ` · Origen: <code>${escapeHtml(finding.source)}</code>` : ""}</p>
  ${finding.remediation ? `<p><strong>Remediación:</strong> ${escapeHtml(finding.remediation)}</p>` : ""}
  ${legal}
</article>`;
    })
    .join("");
  const hypothesisItems = hypothesisLedgerRows(assessment, hypothesisLedger)
    .map(
      (hyp) =>
        `<li><code>${escapeHtml(hyp.id)}</code> ${escapeHtml(hyp.method)} ${escapeHtml(hyp.path)} · ${escapeHtml(hyp.handler)} (${escapeHtml(hyp.framework)}) · <strong>${escapeHtml(hyp.title)}</strong> [${escapeHtml(hyp.severity)}] — <code>${escapeHtml(hyp.file)}${hyp.line ? `:${hyp.line}` : ""}</code> · estado: <strong>${escapeHtml(hypothesisStatusLabel(hyp.status))}</strong>${hyp.evidence ? ` — evidencia: ${escapeHtml(hyp.evidence)}` : ""}${hyp.note ? ` — nota: ${escapeHtml(hyp.note)}` : ""}</li>`,
    )
    .join("");
  const observationItems = (assessment?.observations || [])
    .map((observation) => `<li>${escapeHtml(observation)}</li>`)
    .join("");
  const target = assessment?.target || "—";
  const repo = assessment?.repo || "—";
  const generated = assessment?.generatedAt
    ? new Date(assessment.generatedAt * 1000).toISOString()
    : "—";

  return `<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Assessment de seguridad — Suite nativa</title>
<style>
  :root { color-scheme: light; --ink:#0f172a; --muted:#475569; --line:#cbd5e1; --bg:#f8fafc; --card:#ffffff; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 28px; font-family: ui-sans-serif, system-ui, "Segoe UI", sans-serif; color: var(--ink); background: var(--bg); line-height: 1.5; }
  main { max-width: 1040px; margin: 0 auto; }
  h1 { margin: 0 0 6px; font-size: 26px; } h2 { margin: 30px 0 10px; font-size: 19px; border-bottom: 1px solid var(--line); padding-bottom: 5px; }
  h3 { margin: 0 0 6px; font-size: 16px; } h3 small { color: var(--muted); font-weight: 400; }
  .meta { color: var(--muted); font-size: 12.5px; margin: 4px 0; }
  .top { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 18px; }
  .notice { border-left: 4px solid #0ea5e9; padding: 8px 12px; background: #eff6ff; font-size: 13px; margin-top: 12px; }
  table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--line); font-size: 13px; }
  th, td { text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--line); vertical-align: top; }
  td.num, th.num { text-align: right; white-space: nowrap; }
  .finding { background: var(--card); border: 1px solid var(--line); border-left: 4px solid #64748b; border-radius: 8px; padding: 14px; margin: 12px 0; }
  .sev-border-critical { border-left-color: #b91c1c; } .sev-border-high { border-left-color: #dc2626; } .sev-border-medium { border-left-color: #d97706; } .sev-border-low { border-left-color: #2563eb; }
  .sev { display: inline-block; padding: 1px 7px; border-radius: 999px; font-size: 11.5px; font-weight: 600; border: 1px solid var(--line); }
  .sev-critical { background: #fee2e2; color: #7f1d1d; } .sev-high { background: #ffedd5; color: #9a3412; } .sev-medium { background: #fef3c7; color: #92400e; } .sev-low { background: #dbeafe; color: #1e3a8a; } .sev-info { background: #e2e8f0; color: #334155; }
  code, pre { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 12px; }
  pre { background: #f1f5f9; padding: 8px; border-radius: 6px; white-space: pre-wrap; word-break: break-word; }
  .legal { margin-top: 10px; padding: 9px 11px; background: #f8fafc; border: 1px dashed var(--line); border-radius: 6px; font-size: 12.5px; }
  .legal p { margin: 4px 0; } .legal ul { margin: 4px 0 0 18px; padding: 0; }
  footer { margin-top: 28px; color: var(--muted); font-size: 12px; }
  @media print { body { background: #fff; padding: 0; } .finding, table, .top { break-inside: avoid; } }
</style>
</head>
<body>
<main>
  <header class="top">
    <h1>Assessment de seguridad — Suite nativa Rust</h1>
    <p class="meta"><strong>Objetivo:</strong> ${escapeHtml(target)} · <strong>Repositorio:</strong> ${escapeHtml(repo)}</p>
    <p class="meta"><strong>Ejecutado:</strong> ${escapeHtml(generated)} · <strong>Duración:</strong> ${escapeHtml(assessment?.durationMs ?? 0)} ms${historyId ? ` · <strong>Historial:</strong> #${escapeHtml(historyId)}` : ""}</p>
    <p class="meta"><strong>Hallazgos:</strong> ${(assessment?.findings || []).length} · <strong>Módulos:</strong> ${(assessment?.modules || []).length} · <strong>Observaciones:</strong> ${(assessment?.observations || []).length} · <strong>Hipótesis:</strong> ${(assessment?.hypotheses || []).length}</p>
    <p class="notice">${escapeHtml(NATIVE_DISCLAIMER)}</p>
  </header>

  <h2>Resumen por severidad</h2>
  <table><thead><tr><th>Severidad</th><th class="num">Hallazgos</th></tr></thead><tbody>${severityRows}<tr><td><strong>Total</strong></td><td class="num"><strong>${(assessment?.findings || []).length}</strong></td></tr></tbody></table>

  <h2>Módulos ejecutados</h2>
  <table><thead><tr><th>Estado</th><th>Módulo</th><th class="num">Hallazgos</th><th class="num">Obs.</th><th class="num">ms</th><th>Resumen</th></tr></thead><tbody>${moduleRows || '<tr><td colspan="6">Sin módulos ejecutados.</td></tr>'}</tbody></table>

  ${stackItems ? `<h2>Stacks detectados</h2><ul>${stackItems}</ul>` : ""}

  ${gitDiffSection}

  <h2>Hallazgos (${(assessment?.findings || []).length})</h2>
  ${findingCards || "<p>No se detectaron hallazgos en los módulos ejecutados.</p>"}

  ${hypothesisItems ? `<h2>Ledger de hipótesis (evidencia estática)</h2><ul>${hypothesisItems}</ul>` : ""}
  ${observationItems ? `<h2>Observaciones</h2><ul>${observationItems}</ul>` : ""}

  <h2>Metodología y límites</h2>
  <ul>
    <li>Suite nativa local de pentesting ético con autorización expresa; sin herramientas externas ni PATH en tiempo de ejecución.</li>
    <li>Los hallazgos son heurísticos o de exposición observada y requieren validación manual antes de concluir cumplimiento o explotabilidad.</li>
    <li>Los secretos, sesiones y tokens se redactan en la evidencia; el historial de assessments guarda las opciones sin sesiones, cabeceras ni cuerpos sensibles.</li>
    <li>La ficha legal relaciona cada control CORE con las fuentes de la Ley 21.719 embebidas en el catálogo; no constituye asesoría legal.</li>
  </ul>
  <footer>${escapeHtml(NATIVE_DISCLAIMER)}</footer>
</main>
</body>
</html>
`;
}

export function buildNativeExport(format, payload) {
  if (format === "json") return buildNativeJsonExport(payload);
  if (format === "md") return buildNativeMarkdownExport(payload);
  if (format === "html") return buildNativeHtmlExport(payload);
  if (format === "sarif") return buildNativeSarif(payload);
  throw new Error(`Formato de exportación nativo desconocido: ${format}`);
}

export function nativeExportName(assessment, extension) {
  const raw = assessment?.repo
    ? basename(assessment.repo)
    : assessment?.target
      ? String(assessment.target).replace(/^https?:\/\//i, "").replace(/[^a-zA-Z0-9.-]+/g, "-")
      : "objetivo";
  const scope =
    String(raw || "objetivo")
      .replace(/[^a-zA-Z0-9-_]+/g, "-")
      .replace(/^-+|-+$/g, "") || "objetivo";
  const date = new Date((assessment?.generatedAt || Math.floor(Date.now() / 1000)) * 1000);
  const stamp = `${date.getFullYear()}${String(date.getMonth() + 1).padStart(2, "0")}${String(
    date.getDate(),
  ).padStart(2, "0")}-${String(date.getHours()).padStart(2, "0")}${String(
    date.getMinutes(),
  ).padStart(2, "0")}`;
  return `pentest-nativo-${scope}-${stamp}.${extension}`;
}
