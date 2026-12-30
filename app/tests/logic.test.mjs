import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { diffReports, findingKey } from "../src/lib/diff.js";
import {
  checklistStats,
  computeExposure,
  controlModeCounts,
  ensureExtension,
  exposureLevel,
  mitigationParts,
  severityCountLabel,
  suggestedExportName,
} from "../src/lib/format.js";
import {
  buildCsvExport,
  buildExport,
  buildJsonExport,
  buildMarkdownExport,
} from "../src/lib/export.js";
import { buildUpdateManifest } from "../../scripts/update-manifest.mjs";
import {
  buildNativeExport,
  buildNativeHtmlExport,
  buildNativeJsonExport,
  buildNativeMarkdownExport,
  buildNativeSarif,
  classifyResolvedForRetest,
  diffNativeAssessments,
  findingStack,
  gitDiffStatusForFinding,
  groupNativeFindings,
  nativeExportName,
  nativeFindingKey,
  nativeSarifRuleId,
} from "../src/lib/native.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const readJson = (relative) =>
  JSON.parse(fs.readFileSync(path.join(here, "..", relative), "utf8"));

const demoReport = readJson("src/mock/demo-report.json");
const packInfo = readJson("src/mock/pack-info.json");
const demoGraph = readJson("src/mock/demo-graph.json");
const pentestPack = readJson("src/mock/pentest-pack.json");

function checklistFromPack() {
  return packInfo.controls.map((control, index) => ({
    ...control,
    status: index === 7 ? "ready" : index === 8 ? "not_applicable" : "pending",
    note: index === 7 ? "Procedimiento | aprobado" : null,
    evidencePath: index === 7 ? "C:/evidencia/dpa.pdf" : null,
  }));
}

test("snapshots del modo demo son coherentes con el núcleo", () => {
  assert.equal(packInfo.controls.length, 13);
  assert.equal(packInfo.policies.length, 10);
  assert.equal(demoReport.findings.length, 17);
  assert.equal(demoReport.files_scanned, 11);
  assert.equal(demoReport.signals.length, 16);
  const modes = controlModeCounts(packInfo.controls);
  assert.deepEqual(modes, {
    automatic: 5,
    indicator: 4,
    documentary: 2,
    manual: 1,
    no_detector: 1,
  });
  const policyIds = demoReport.findings.map((finding) => finding.policy_id);
  for (const policy of ["v2.cache_pii", "v2.export_pii", "v2.third_party_pii"]) {
    assert.ok(policyIds.includes(policy), `falta ${policy}`);
  }
});

test("snapshots del grafo y checklist de pentesting son coherentes", () => {
  assert.equal(demoGraph.nodes.length, 11);
  assert.equal(demoGraph.edges.length, 3);
  assert.equal(demoGraph.nodes.filter((node) => node.flowDepth === 0).length, 5);
  assert.equal(demoGraph.nodes.filter((node) => node.flowDepth === 1).length, 2);
  assert.equal(demoGraph.nodes.filter((node) => node.flowDepth === 2).length, 1);
  const helpers = demoGraph.nodes.find((node) => node.id === "backend/helpers.py");
  assert.equal(helpers.layer, "backend");
  assert.equal(helpers.findings, 0);
  assert.ok(helpers.flowControls.includes("CORE-CHECK-002"));
  assert.deepEqual(
    demoGraph.layers.map((layer) => layer.layer),
    ["frontend", "backend", "data"],
  );

  assert.equal(pentestPack.phases.length, 12);
  assert.equal(pentestPack.phases.reduce((total, phase) => total + phase.items.length, 0), 70);
  const itemIds = pentestPack.phases.flatMap((phase) => phase.items.map((item) => item.id));
  assert.equal(new Set(itemIds).size, 70);
  assert.equal(itemIds[0], "PT-01");
  // Los IDs históricos PT-01..PT-38 se conservan estables; los nuevos llegan hasta PT-70.
  for (let number = 1; number <= 38; number += 1) {
    assert.ok(itemIds.includes(`PT-${String(number).padStart(2, "0")}`), `falta PT-${String(number).padStart(2, "0")}`);
  }
  assert.ok(itemIds.includes("PT-70"));
  for (const phaseId of ["whitebox", "wordpress", "verification"]) {
    assert.ok(pentestPack.phases.some((phase) => phase.id === phaseId), `falta fase ${phaseId}`);
  }
  assert.ok(pentestPack.sources.some((source) => source.name.includes("HackTricks")));
  assert.ok(pentestPack.sources.some((source) => source.name.includes("XalgoRix")));
});

test("snapshot del reporte nativo de ejemplo es coherente", () => {
  const report = readJson("src/mock/demo-native-report.json");
  assert.ok(report.modules.length >= 4);
  const ids = new Set(report.modules.map((mod) => mod.id));
  for (const id of ["web", "whitebox", "secrets", "sca"]) {
    assert.ok(ids.has(id), `falta módulo ${id}`);
  }
  assert.ok(report.findings.length >= 8);
  assert.ok(report.stacks.some((stack) => stack.id === "rails"));
  assert.ok(report.routes.some((route) => route.path === "/admin/users"));
  assert.ok(report.dependencies.some((dep) => dep.name === "lodash"));
  assert.ok(Array.isArray(report.matrix));
  assert.ok(Array.isArray(report.requestLog));
  // F2: el snapshot incluye hallazgos AST/config y una hipotesis ruta→sink.
  assert.ok(report.findings.some((finding) => String(finding.source || "").startsWith("ast:")), "falta hallazgo ast:*");
  assert.ok(report.findings.some((finding) => String(finding.source || "").startsWith("config-profile:")), "falta hallazgo config-profile:*");
  assert.ok(Array.isArray(report.hypotheses) && report.hypotheses.length >= 1);
  const hypothesis = report.hypotheses[0];
  assert.ok(hypothesis.key.startsWith("h-"));
  assert.ok(hypothesis.route.includes("/"));
  assert.ok(hypothesis.handler.includes("#"));
  assert.ok(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].includes(hypothesis.severity));
  const findingIds = report.findings.map((finding) => finding.id);
  assert.equal(new Set(findingIds).size, findingIds.length);
  for (const finding of report.findings) {
    assert.ok(finding.title && finding.detail && finding.remediation, `hallazgo incompleto ${finding.id}`);
    assert.ok(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].includes(finding.severity));
  }
  // Ningún valor de secreto de demo debe aparecer en claro en la evidencia.
  const serialized = JSON.stringify(report);
  assert.ok(!serialized.includes("DemoSigningKeyValue2026"));
  assert.ok(!serialized.includes("DemoReportPass!2026"));
  assert.ok(!serialized.includes("0123456789abcdef0123456789abcdef"));
});

test("diffReports distingue nuevos, persistentes y resueltos", () => {
  const previous = structuredClone(demoReport);
  previous.findings = previous.findings.slice(0, 10);
  const current = structuredClone(demoReport);
  current.findings = current.findings.slice(4);
  const diff = diffReports(current, previous);
  assert.equal(diff.persistent, 6);
  assert.equal(diff.newFindings.length, 7);
  assert.equal(diff.resolved.length, 4);

  const same = diffReports(demoReport, structuredClone(demoReport));
  assert.equal(same.newFindings.length, 0);
  assert.equal(same.resolved.length, 0);
  assert.equal(same.persistent, demoReport.findings.length);
  assert.equal(diffReports(demoReport, null), null);
});

test("diffReports respeta hallazgos duplicados en la misma ubicación", () => {
  const finding = { ...demoReport.findings[0] };
  const previous = { findings: [finding] };
  const current = { findings: [finding, { ...finding }] };
  const diff = diffReports(current, previous);
  assert.equal(diff.persistent, 1);
  assert.equal(diff.newFindings.length, 1);
  assert.equal(diff.resolved.length, 0);
  assert.equal(findingKey(finding), findingKey({ ...finding, line: finding.line + 10 }));
});

test("exposición y checklist se calculan de forma acotada", () => {
  assert.equal(computeExposure([]), 0);
  assert.ok(computeExposure(demoReport.findings) > computeExposure(demoReport.findings.slice(0, 1)));
  assert.ok(computeExposure(demoReport.findings) <= 100);
  assert.equal(exposureLevel(10).tone, "success");
  assert.equal(exposureLevel(35).tone, "warning");
  assert.equal(exposureLevel(80).tone, "danger");

  const stats = checklistStats(checklistFromPack());
  assert.equal(stats.total, 13);
  assert.equal(stats.ready, 1);
  assert.equal(stats.notApplicable, 1);
  assert.equal(stats.applicable, 12);
  assert.equal(stats.pending, 11);
  assert.equal(stats.pct, 8);
});

test("utilidades de formato en español", () => {
  assert.equal(severityCountLabel(8, "CRITICAL"), "8 críticas");
  assert.equal(severityCountLabel(1, "CRITICAL"), "1 crítica");
  assert.equal(severityCountLabel(6, "HIGH"), "6 altas");
  assert.equal(mitigationParts("apply:mask").verb, "Aplicar");
  assert.match(mitigationParts("apply:mask").text, /Enmascarar/);
  assert.match(mitigationParts("document:unknown_token_here").text, /Unknown token here/);
  assert.equal(ensureExtension("C:/reporte", "md"), "C:/reporte.md");
  assert.equal(ensureExtension("C:/reporte.MD", "md"), "C:/reporte.MD");
  assert.match(suggestedExportName(demoReport, "csv"), /^reporte-compliance-demo-app-\d{8}-\d{4}\.csv$/);
});

test("exportación JSON incluye reporte, checklist y descargo", () => {
  const controls = checklistFromPack();
  const parsed = JSON.parse(buildJsonExport({ report: demoReport, controls, scanId: 7 }));
  assert.equal(parsed.scan_id, 7);
  assert.equal(parsed.report.findings.length, 17);
  assert.equal(parsed.checklist.length, 13);
  assert.equal(parsed.checklist[7].status, "ready");
  assert.match(parsed.disclaimer, /No constituye asesoría legal/);
});

test("exportación Markdown contiene secciones, hallazgos y checklist", () => {
  const controls = checklistFromPack();
  const markdown = buildMarkdownExport({ report: demoReport, controls, scanId: 7 });
  for (const heading of [
    "# Reporte de cumplimiento — Ley 21.719",
    "## Resumen por severidad",
    "## Controles con hallazgos",
    "## Hallazgos",
    "## Checklist de controles",
    "## Señales de código (no concluyentes)",
    "## Metodología y límites",
  ]) {
    assert.ok(markdown.includes(heading), `falta sección: ${heading}`);
  }
  assert.equal((markdown.match(/^### \d+\. /gm) || []).length, 17);
  assert.ok(markdown.includes("| `CORE-CHECK-008`"));
  assert.ok(markdown.includes("Procedimiento \\| aprobado"));
  assert.ok(markdown.includes("v2.cache_pii"));
  assert.ok(markdown.includes("~~~python"));
  assert.ok(!markdown.includes("undefined"));
});

test("exportación CSV tiene una fila por hallazgo y comillas balanceadas", () => {
  const csv = buildCsvExport({ report: demoReport, controls: checklistFromPack() });
  assert.ok(csv.startsWith("\uFEFF"));
  const lines = csv.replace(/^\uFEFF/, "").trim().split("\r\n");
  assert.equal(lines.length, demoReport.findings.length + 1);
  assert.ok(lines[0].startsWith('"id","control_id","control_title"'));
  for (const line of lines.slice(0, 5)) {
    assert.equal((line.match(/"/g) || []).length % 2, 0);
  }
  assert.throws(() => buildExport("xml", { report: demoReport, controls: [] }), /Formato/);
});

test("diff y agrupación de assessments nativos respetan identidad y stack", () => {
  const current = readJson("src/mock/demo-native-report.json");
  const previous = structuredClone(current);
  const removed = previous.findings.pop();
  previous.findings.push({
    ...removed,
    id: "NAT-9999",
    title: "Hallazgo resuelto de prueba",
  });
  const diff = diffNativeAssessments(current, previous);
  assert.equal(diff.persistent, current.findings.length - 1);
  assert.equal(diff.newFindings.length, 1);
  assert.equal(diff.newFindings[0].title, removed.title);
  assert.equal(diff.resolved.length, 1);
  assert.equal(diff.resolved[0].title, "Hallazgo resuelto de prueba");
  assert.equal(diffNativeAssessments(current, null), null);
  assert.equal(nativeFindingKey(removed), nativeFindingKey({ ...removed, line: 999 }));

  // Stack: campo explícito, inferencia por archivo y por módulo.
  assert.equal(findingStack({ ...removed, stack: "rails" }), "rails");
  assert.equal(findingStack({ module: "network", title: "x" }), "network");
  assert.equal(findingStack({ module: "sca", file: "package-lock.json" }), "node");
  assert.equal(findingStack({ module: "whitebox", file: "app/models/user.rb" }), "ruby");
  assert.equal(findingStack({ module: "whitebox", file: "src/app.ts" }), "node");

  const groups = groupNativeFindings(current.findings, "severity", current);
  assert.ok(groups.length >= 3);
  assert.ok(groups[0].key === "CRITICAL" || groups[0].key === "HIGH");
  const byModule = groupNativeFindings(current.findings, "module", current);
  const scaGroup = byModule.find((group) => group.key === "sca");
  assert.ok(scaGroup && scaGroup.findings.every((finding) => finding.module === "sca"));
  assert.equal(groupNativeFindings([], "module", current).length, 0);
});

test("exportación nativa JSON y Markdown incluye ficha legal y resumen", () => {
  const assessment = readJson("src/mock/demo-native-report.json");
  const hypothesisKey = assessment.hypotheses[0].key;
  const payload = {
    assessment,
    controls: packInfo.controls,
    historyId: 12,
    hypothesisLedger: {
      [hypothesisKey]: { status: "confirmed", note: "Verificado con prueba manual controlada" },
    },
  };
  const parsed = JSON.parse(buildNativeJsonExport(payload));
  assert.equal(parsed.history_id, 12);
  assert.equal(parsed.assessment.findings.length, assessment.findings.length);
  assert.match(parsed.disclaimer, /No constituye asesoría legal/);
  assert.ok(parsed.findings_enriched.every((finding) => finding.stack));
  const sca = parsed.findings_enriched.find((finding) => finding.module === "sca");
  assert.ok(sca.legal && sca.legal.legalSources.length >= 1);
  assert.ok(parsed.control_references.some((control) => control.id === "CORE-CHECK-001"));
  assert.equal(parsed.hypothesis_ledger.length, assessment.hypotheses.length);
  assert.equal(parsed.hypothesis_ledger[0].status, "confirmed");
  assert.equal(parsed.hypothesis_ledger[0].note, "Verificado con prueba manual controlada");
  assert.ok(parsed.hypothesis_ledger[0].evidence);

  const markdown = buildNativeMarkdownExport(payload);
  for (const heading of [
    "# Assessment de seguridad — Suite nativa Rust",
    "## Resumen por severidad",
    "## Módulos ejecutados",
    "## Hallazgos",
    "## Metodología y límites",
  ]) {
    assert.ok(markdown.includes(heading), `falta sección: ${heading}`);
  }
  assert.ok(markdown.includes("**Ficha legal:**"));
  assert.ok(markdown.includes("Ley 19.628 reformada por Ley 21.719 Art. 14° quáter"));
  assert.ok(markdown.includes("**Control CORE:** `CORE-CHECK-001`"));
  assert.ok(markdown.includes("## Ledger de hipótesis (evidencia estática)"));
  assert.ok(markdown.includes("estado: **Confirmada**"));
  assert.ok(markdown.includes("Verificado con prueba manual controlada"));
  assert.ok(markdown.includes("ejs 3.1.6"));
  assert.ok(!markdown.includes("undefined"));
  assert.throws(() => buildNativeExport("xml", payload), /Formato/);
});

test("exportación nativa HTML es autocontenida y escapa contenido", () => {
  const assessment = structuredClone(readJson("src/mock/demo-native-report.json"));
  assessment.findings[0].title = '<script>alert("xss")</script> & "comillas"';
  assessment.findings[0].evidence = "<img src=x onerror=alert(1)>";
  const html = buildNativeHtmlExport({ assessment, controls: packInfo.controls, historyId: 3 });
  assert.ok(html.startsWith("<!DOCTYPE html>"));
  assert.ok(html.includes('<meta charset="utf-8">'));
  assert.ok(html.includes("Ficha legal") || html.includes("Control CORE:"));
  assert.ok(html.includes("CORE-CHECK-001"));
  assert.ok(html.includes("Resumen por severidad"));
  assert.ok(html.includes("Metodología y límites"));
  assert.ok(!html.includes('<script>alert("xss")</script>'));
  assert.ok(!html.includes("<img src=x"));
  assert.ok(html.includes("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));
  assert.match(nativeExportName(assessment, "html"), /^pentest-nativo-demo-app-\d{8}-\d{4}\.html$/);
});

test("F9: exportación SARIF 2.1.0 mapea reglas, niveles, ubicaciones y huellas", () => {
  const assessment = readJson("src/mock/demo-native-report.json");
  const parsed = JSON.parse(buildNativeSarif({ assessment }));
  assert.equal(parsed.version, "2.1.0");
  assert.equal(parsed.$schema, "https://json.schemastore.org/sarif-2.1.0.json");
  const run = parsed.runs[0];
  assert.equal(run.tool.driver.name, "Compliance Harness Native");
  assert.equal(run.tool.driver.semanticVersion, "0.14.0");
  assert.equal(run.results.length, assessment.findings.length);
  assert.ok(run.tool.driver.rules.length >= 4);
  const critical = run.results.find((result) => result.properties.severity === "CRITICAL");
  const high = run.results.find((result) => result.properties.severity === "HIGH");
  const medium = run.results.find((result) => result.properties.severity === "MEDIUM");
  const low = run.results.find((result) => result.properties.severity === "LOW");
  assert.equal(critical.level, "error");
  assert.equal(high.level, "error");
  assert.equal(medium.level, "warning");
  assert.equal(low.level, "note");
  assert.match(critical.partialFingerprints["complianceHarness/v1"], /^[0-9a-f]{16}$/);
  assert.notEqual(
    critical.partialFingerprints["complianceHarness/v1"],
    high.partialFingerprints["complianceHarness/v1"],
  );
  assert.ok(critical.ruleId && critical.ruleIndex >= 0);
  assert.equal(run.tool.driver.rules[critical.ruleIndex].id, critical.ruleId);
  assert.equal(nativeSarifRuleId({ source: "native-web", category: "headers" }), "native-web/headers");
  const located = run.results.find((result) => result.locations?.[0]?.physicalLocation?.region);
  assert.ok(located, "falta ubicación con línea");
  const lineFinding = assessment.findings.find(
    (finding) => finding.file && finding.line && finding.title === located.properties.title,
  );
  assert.equal(
    located.locations[0].physicalLocation.artifactLocation.uri,
    lineFinding.file.replace(/\\/g, "/"),
  );
  assert.equal(located.locations[0].physicalLocation.region.startLine, lineFinding.line);
  const urlResult = run.results.find(
    (result) => result.locations?.[0]?.physicalLocation?.artifactLocation?.uri?.startsWith("https://"),
  );
  assert.ok(urlResult, "falta ubicación por URL");
  assert.equal(run.properties.findingsCount, assessment.findings.length);
  const viaDispatch = JSON.parse(
    buildNativeExport("sarif", { assessment, controls: packInfo.controls }),
  );
  assert.equal(viaDispatch.version, "2.1.0");
  assert.match(nativeExportName(assessment, "sarif"), /^pentest-nativo-demo-app-\d{8}-\d{4}\.sarif$/);
});

test("F10: manifiesto de actualización valida versión, HTTPS y firmas", () => {
  const manifest = buildUpdateManifest({
    version: "0.13.0",
    notes: "Actualiza packs y avisos",
    pubDate: "2026-12-30T12:00:00Z",
    platforms: {
      "windows-x86_64": {
        url: "https://downloads.example.org/ComplianceHarness_0.13.0_x64-setup.exe",
        signature: "firma-minisign-demo",
      },
      "darwin-aarch64": {
        url: "https://downloads.example.org/ComplianceHarness_0.13.0_aarch64.app.tar.gz",
        signature: "otra-firma",
      },
    },
  });
  assert.equal(manifest.version, "0.13.0");
  assert.equal(manifest.pub_date, "2026-12-30T12:00:00.000Z");
  assert.equal(Object.keys(manifest.platforms).length, 2);
  assert.equal(manifest.platforms["windows-x86_64"].signature, "firma-minisign-demo");
  assert.throws(() => buildUpdateManifest({ version: "v1", platforms: {} }), /Versión inválida/);
  assert.throws(
    () => buildUpdateManifest({ version: "0.13.0", platforms: {} }),
    /al menos una plataforma/,
  );
  assert.throws(
    () =>
      buildUpdateManifest({
        version: "0.13.0",
        platforms: { "windows-x86_64": { url: "http://example.org/a.exe", signature: "x" } },
      }),
    /debe ser https/,
  );
  assert.throws(
    () =>
      buildUpdateManifest({
        version: "0.13.0",
        platforms: { "solaris-x86_64": { url: "https://example.org/a", signature: "x" } },
      }),
    /Plataforma no soportada/,
  );
});

test("F9: clasificación de resueltos contra diff Git", () => {
  const previous = readJson("src/mock/demo-native-report.json");
  const current = structuredClone(previous);
  const removed = previous.findings.find((finding) => finding.file && finding.module === "sca");
  current.findings = current.findings.filter(
    (finding) => nativeFindingKey(finding) !== nativeFindingKey(removed),
  );
  const diff = diffNativeAssessments(current, previous);
  const gitDiff = {
    baseRef: "main",
    headRef: "feature/fix",
    changedFiles: [
      { path: removed.file, status: "modified" },
      { path: "legacy/old.py", oldPath: "src/old.py", status: "renamed" },
    ],
  };
  assert.equal(gitDiffStatusForFinding(removed, gitDiff), "modified");
  assert.equal(gitDiffStatusForFinding({ file: "src/old.py" }, gitDiff), "renamed");
  assert.equal(gitDiffStatusForFinding({ file: "sin/cambio.py" }, gitDiff), null);
  const classified = classifyResolvedForRetest(diff, gitDiff);
  assert.equal(classified.length, diff.resolved.length);
  const target = classified.find((item) => item.finding.title === removed.title);
  assert.equal(target.status, "modified");
  assert.equal(classifyResolvedForRetest(diff, null)[0].status, null);
  assert.deepEqual(classifyResolvedForRetest(null, gitDiff), []);
});
