import {
  SEVERITY_ORDER,
  checklistStats,
  computeExposure,
  countBySeverity,
  evidenceKindLabel,
  exposureLevel,
  formatBytes,
  formatDate,
  formatDuration,
  modeLabel,
  outcomeLabel,
  requirementLabel,
  severityLabel,
  statusLabel,
} from "./format.js";

export const EXPORT_DISCLAIMER =
  "Herramienta de apoyo técnico. No constituye asesoría legal ni certificación de cumplimiento.";

export function buildJsonExport({ report, controls, scanId }) {
  const payload = {
    exported_at: new Date().toISOString(),
    tool: "Compliance Harness Desktop",
    disclaimer: EXPORT_DISCLAIMER,
    scan_id: scanId || null,
    pack: {
      id: report.pack_id,
      version: report.pack_version,
    },
    report,
    checklist: (controls || []).map((control) => ({
      control_id: control.id,
      title: control.title,
      severity: control.severity,
      mode: control.mode,
      status: control.status,
      note: control.note || null,
      evidence_path: control.evidencePath || null,
      updated_at: control.updatedAt || null,
    })),
  };
  return `${JSON.stringify(payload, null, 2)}\n`;
}

function escapeCell(value) {
  return String(value ?? "")
    .replace(/\|/g, "\\|")
    .replace(/\r?\n/g, " ")
    .trim();
}

function fenceLanguage(file) {
  const extension = String(file || "").split(".").pop().toLowerCase();
  return (
    {
      py: "python",
      js: "javascript",
      jsx: "jsx",
      ts: "typescript",
      tsx: "tsx",
      mjs: "javascript",
      cjs: "javascript",
      rb: "ruby",
      vue: "vue",
      svelte: "svelte",
      sql: "sql",
    }[extension] || "text"
  );
}

function controlTitle(controlId, controls) {
  return controls?.find((control) => control.id === controlId)?.title || controlId;
}

function findingSources(finding, controls) {
  const control = controls?.find((item) => item.id === finding.control_id);
  const sources = control?.legalSources || [];
  return sources
    .map((source) => {
      const label = `${source.lawName || source.law} — ${source.article}`;
      return source.url ? `${label} (${source.url})` : label;
    })
    .join("; ");
}

export function buildMarkdownExport({ report, controls, scanId }) {
  const counts = countBySeverity(report.findings);
  const exposure = computeExposure(report.findings);
  const level = exposureLevel(exposure);
  const stats = checklistStats(controls || []);
  const packControls = controls || [];
  const affected = (report.controls || []).filter((control) => control.findings > 0);
  const lines = [];

  lines.push("# Reporte de cumplimiento — Ley 21.719", "");
  lines.push(`> **Repositorio:** \`${report.root}\``);
  lines.push(
    `> **Escaneo:** ${scanId ? `#${scanId} · ` : ""}${formatDate(report.generated_at)} · ${formatDuration(
      report.duration_ms,
    )} · pack \`${report.pack_id}\` v${report.pack_version}`,
  );
  lines.push(
    `> **Archivos evaluados:** ${report.files_scanned} (${formatBytes(report.bytes_scanned)}) · **Hallazgos:** ${
      report.findings.length
    } · **Señales de código:** ${report.signals?.length || 0}`,
  );
  lines.push(
    `> **Exposición orientativa:** ${exposure}/100 (${level.label}) · **Checklist:** ${stats.ready}/${stats.applicable} listos`,
  );
  lines.push("", `> ${EXPORT_DISCLAIMER}`, "");

  lines.push("## Resumen por severidad", "");
  lines.push("| Severidad | Hallazgos |", "|---|---:|");
  for (const severity of SEVERITY_ORDER) {
    lines.push(`| ${severityLabel(severity)} (\`${severity}\`) | ${counts[severity] || 0} |`);
  }
  lines.push(`| **Total** | **${report.findings.length}** |`, "");

  lines.push("## Controles con hallazgos", "");
  if (affected.length === 0) {
    lines.push("Sin hallazgos automáticos en este escaneo.", "");
  } else {
    lines.push("| Control | Título | Modo | Severidad | Hallazgos | Archivos |", "|---|---|---|---|---:|---:|");
    for (const control of affected) {
      lines.push(
        `| \`${control.id}\` | ${escapeCell(control.title)} | ${modeLabel(control.mode)} | ${severityLabel(
          control.severity,
        )} | ${control.findings} | ${control.affected_files ?? "—"} |`,
      );
    }
    lines.push("");
  }

  lines.push("## Hallazgos", "");
  if (report.findings.length === 0) {
    lines.push("No se detectaron hallazgos automáticos.", "");
  }
  report.findings.forEach((finding, index) => {
    lines.push(`### ${index + 1}. \`${finding.control_id}\` · ${finding.message}`, "");
    lines.push(
      `- **Control:** ${controlTitle(finding.control_id, packControls)} (\`${finding.control_id}\`)`,
    );
    lines.push(
      `- **Severidad / resultado:** ${severityLabel(finding.severity)} (\`${finding.severity}\`) · ${outcomeLabel(
        finding.outcome,
      )} (\`${finding.outcome}\`)`,
    );
    lines.push(`- **Política:** \`${finding.policy_id}\``);
    lines.push(`- **Ubicación:** \`${finding.file}:${finding.line}\``);
    if (finding.evidence) {
      lines.push(`- **Evidencia:** \`${finding.evidence.replace(/`/g, "'")}\``);
    }
    if (finding.remediation) {
      lines.push(`- **Remediación:** ${finding.remediation}`);
    }
    const sources = findingSources(finding, packControls);
    if (sources) {
      lines.push(`- **Fuentes legales:** ${sources}`);
    }
    if (finding.context?.length) {
      lines.push("", `~~~${fenceLanguage(finding.file)}`);
      for (const line of finding.context) {
        lines.push(`${line.focus ? ">" : " "} ${String(line.line).padStart(4)} | ${line.text}`);
      }
      lines.push("~~~");
    }
    lines.push("");
  });

  lines.push("## Checklist de controles", "");
  lines.push("| Control | Modo | Estado | Hallazgos | Señales | Nota | Evidencia |", "|---|---|---|---:|---:|---|---|");
  for (const control of packControls) {
    const summary = (report.controls || []).find((item) => item.id === control.id);
    lines.push(
      `| \`${control.id}\` ${escapeCell(control.title)} | ${modeLabel(control.mode)} | ${statusLabel(
        control.status,
      )} | ${summary?.findings ?? 0} | ${summary?.signals ?? 0} | ${escapeCell(control.note || "")} | ${escapeCell(
        control.evidencePath || "",
      )} |`,
    );
  }
  lines.push("", `Controles listos: ${stats.ready} · Pendientes: ${stats.pending} · No aplica: ${stats.notApplicable}`, "");

  const signals = report.signals || [];
  lines.push("## Señales de código (no concluyentes)", "");
  lines.push(
    "> Los indicadores encontrados en código no prueban cumplimiento ni incumplimiento; orientan la revisión humana del control.",
    "",
  );
  if (signals.length === 0) {
    lines.push("No se encontraron señales de indicadores en este escaneo.", "");
  } else {
    const byControl = new Map();
    for (const signal of signals) {
      if (!byControl.has(signal.control_id)) byControl.set(signal.control_id, []);
      byControl.get(signal.control_id).push(signal);
    }
    for (const [controlId, items] of byControl) {
      lines.push(`### \`${controlId}\` · ${controlTitle(controlId, packControls)} (${items.length} señales)`, "");
      for (const signal of items) {
        lines.push(
          `- \`${signal.indicator}\` — \`${signal.file}:${signal.line}\` — ${String(signal.evidence || "").replace(
            /\s+/g,
            " ",
          )}`,
        );
      }
      lines.push("");
    }
  }

  lines.push("## Metodología y límites", "");
  lines.push(
    "- Los hallazgos automáticos son heurísticos (reglas de línea, taint simple y contexto de ruta); pueden existir falsos positivos y falsos negativos.",
  );
  lines.push(
    "- Los hallazgos de retención se marcan como **riesgo potencial**: el escáner no puede verificar el valor real del plazo de retención.",
  );
  lines.push(
    "- Las **señales de código** son indicadores para revisión humana; no equivalen a hallazgos ni a evidencia de cumplimiento.",
  );
  lines.push(
    "- Los controles documentales y manuales se acreditan con el checklist y evidencia; no se detectan automáticamente.",
  );
  lines.push(`- ${EXPORT_DISCLAIMER}`, "");

  return `${lines.join("\n")}\n`;
}

function csvCell(value) {
  return `"${String(value ?? "").replace(/"/g, '""')}"`;
}

export function buildCsvExport({ report, controls }) {
  const header = [
    "id",
    "control_id",
    "control_title",
    "policy_id",
    "severity",
    "outcome",
    "file",
    "line",
    "message",
    "evidence",
    "remediation",
    "context",
  ];
  const rows = [header.map(csvCell).join(",")];
  for (const finding of report.findings || []) {
    const context = (finding.context || [])
      .map((line) => `${line.focus ? ">" : " "} ${line.line} | ${line.text}`)
      .join("\n");
    rows.push(
      [
        finding.id,
        finding.control_id,
        controlTitle(finding.control_id, controls),
        finding.policy_id,
        finding.severity,
        finding.outcome,
        finding.file,
        finding.line,
        finding.message,
        finding.evidence || "",
        finding.remediation || "",
        context,
      ]
        .map(csvCell)
        .join(","),
    );
  }
  return `\uFEFF${rows.join("\r\n")}\r\n`;
}

export function buildExport(format, payload) {
  if (format === "json") return buildJsonExport(payload);
  if (format === "md") return buildMarkdownExport(payload);
  if (format === "csv") return buildCsvExport(payload);
  throw new Error(`Formato de exportación desconocido: ${format}`);
}

export { evidenceKindLabel, requirementLabel };
