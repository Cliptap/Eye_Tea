<script setup>
import { computed } from "vue";
import Icon from "./Icon.vue";
import WelcomeView from "./WelcomeView.vue";
import { actions, state } from "../store.js";
import { diffReports } from "../lib/diff.js";
import {
  MODE_LABEL,
  MODE_ORDER,
  SEVERITY_ORDER,
  basename,
  checklistStats,
  computeExposure,
  controlModeCounts,
  countBySeverity,
  exposureLevel,
  formatBytes,
  formatDate,
  formatDuration,
  formatNumber,
  formatRelative,
  modeLabel,
  severityClass,
  severityCountLabel,
  severityLabel,
  truncate,
} from "../lib/format.js";

const report = computed(() => state.report);
const counts = computed(() => countBySeverity(report.value?.findings || []));
const exposure = computed(() => computeExposure(report.value?.findings || []));
const level = computed(() => exposureLevel(exposure.value));
const checklist = computed(() => checklistStats(state.controls));
const modeCounts = computed(() => controlModeCounts(report.value?.controls || []));

const severitySummary = computed(() =>
  SEVERITY_ORDER.filter((severity) => counts.value[severity] > 0).map((severity) => ({
    severity,
    count: counts.value[severity],
  })),
);

const affectedControls = computed(() => {
  const items = (report.value?.controls || []).filter((control) => control.findings > 0);
  return [...items].sort((a, b) => {
    const sev = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);
    return sev !== 0 ? sev : b.findings - a.findings || a.id.localeCompare(b.id);
  });
});

const topFindings = computed(() => {
  const items = [...(report.value?.findings || [])];
  items.sort((a, b) => {
    const sev = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);
    if (sev !== 0) return sev;
    return a.file.localeCompare(b.file) || a.line - b.line;
  });
  return items.slice(0, 4);
});

const diff = computed(() => diffReports(report.value, state.previousReport));

const modeItems = computed(() =>
  MODE_ORDER.map((mode) => ({
    mode,
    label: MODE_LABEL[mode],
    count: modeCounts.value[mode] || 0,
    pct: report.value?.controls?.length
      ? Math.round(((modeCounts.value[mode] || 0) / report.value.controls.length) * 100)
      : 0,
  })).filter((item) => item.count > 0),
);

const signalSummary = computed(() => {
  const groups = new Map();
  for (const signal of report.value?.signals || []) {
    groups.set(signal.control_id, (groups.get(signal.control_id) || 0) + 1);
  }
  return [...groups.entries()]
    .map(([id, count]) => {
      const control = state.pack?.controls?.find((item) => item.id === id);
      const summary = report.value?.controls?.find((item) => item.id === id);
      return {
        id,
        count,
        findings: summary?.findings || 0,
        title: control?.title || summary?.title || id,
      };
    })
    .sort((a, b) => b.count - a.count || a.id.localeCompare(b.id));
});

const gaugeRadius = 42;
const gaugeCircumference = 2 * Math.PI * gaugeRadius;
const gaugeOffset = computed(() => gaugeCircumference * (1 - Math.min(100, Math.max(0, exposure.value)) / 100));
const exposureTone = computed(() => `tone-${level.value.tone}`);

const languageChips = computed(() => {
  const items = report.value?.languages || [];
  const shown = items.slice(0, 4);
  const rest = items.length - shown.length;
  return { shown, rest };
});

const totalSignals = computed(() => report.value?.signals?.length || 0);
const previousLabel = computed(() => {
  if (!state.previousSummary) return "";
  return `${formatDate(state.previousSummary.scannedAt)} · ${state.previousSummary.findingsCount} hallazgos`;
});
</script>

<template>
  <WelcomeView v-if="!report" />
  <div v-else class="overview">
    <section class="report-head">
      <div class="report-identity">
        <div class="report-icon"><Icon name="folder-open" :size="24" /></div>
        <div class="report-title">
          <h2>{{ basename(report.root) }}</h2>
          <p class="mono path-line" :title="report.root">{{ report.root }}</p>
          <div class="meta-row">
            <span v-if="state.scanId" class="meta-chip"><Icon name="scan" :size="12" /> Escaneo #{{ state.scanId }}</span>
            <span class="meta-chip"><Icon name="clock" :size="12" /> {{ formatDate(report.generated_at) }}</span>
            <span class="meta-chip"><Icon name="activity" :size="12" /> {{ formatDuration(report.duration_ms) }}</span>
            <span class="meta-chip"><Icon name="shield" :size="12" /> {{ report.pack_id }} v{{ report.pack_version }}</span>
            <span class="meta-chip muted-chip">{{ formatRelative(report.generated_at) }}</span>
          </div>
        </div>
      </div>
      <div class="report-actions">
        <button type="button" class="btn btn-secondary" @click="actions.rescan()">
          <Icon name="refresh" :size="15" />
          Re-escanear
        </button>
        <button type="button" class="btn btn-primary" @click="actions.openExport()">
          <Icon name="download" :size="15" />
          Exportar reporte
        </button>
      </div>
    </section>

    <div v-if="state.scanWarning" class="banner banner-warning">
      <Icon name="alert" :size="16" />
      <span>{{ state.scanWarning }}</span>
    </div>

    <section class="kpi-grid">
      <article class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">Hallazgos</span>
          <span class="kpi-icon tone-danger"><Icon name="alert" :size="16" /></span>
        </div>
        <div class="kpi-value">{{ formatNumber(report.findings.length) }}</div>
        <div class="kpi-sev">
          <span v-for="item in severitySummary" :key="item.severity" class="sev-pill sm" :class="severityClass(item.severity)">
            {{ severityCountLabel(item.count, item.severity) }}
          </span>
          <span v-if="!severitySummary.length" class="muted small">Sin hallazgos automáticos</span>
        </div>
      </article>

      <article class="kpi-card kpi-gauge-card">
        <div class="kpi-gauge">
          <svg viewBox="0 0 100 100" class="gauge" :class="exposureTone" aria-hidden="true">
            <circle cx="50" cy="50" :r="gaugeRadius" class="gauge-track" />
            <circle
              cx="50"
              cy="50"
              :r="gaugeRadius"
              class="gauge-value"
              :stroke-dasharray="gaugeCircumference"
              :stroke-dashoffset="gaugeOffset"
            />
          </svg>
          <div class="gauge-number">
            <strong>{{ exposure }}</strong>
            <span>/100</span>
          </div>
        </div>
        <div class="kpi-gauge-copy">
          <span class="kpi-label">Exposición detectada</span>
          <span class="tone-pill" :class="exposureTone">{{ level.label }}</span>
          <p class="kpi-hint">Orientativo, según severidad de los hallazgos del escaneo.</p>
        </div>
      </article>

      <article class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">Checklist</span>
          <span class="kpi-icon tone-success"><Icon name="clipboard" :size="16" /></span>
        </div>
        <div class="kpi-value">
          {{ checklist.ready }}<span class="kpi-value-sub">/ {{ checklist.total }}</span>
        </div>
        <div class="progress-track thin">
          <div class="progress-fill success" :style="{ width: `${checklist.pct}%` }"></div>
        </div>
        <div class="kpi-foot">
          <span>{{ checklist.pending }} pendientes</span>
          <span v-if="checklist.notApplicable">· {{ checklist.notApplicable }} no aplica</span>
        </div>
      </article>

      <article class="kpi-card">
        <div class="kpi-top">
          <span class="kpi-label">Archivos evaluados</span>
          <span class="kpi-icon tone-accent"><Icon name="code" :size="16" /></span>
        </div>
        <div class="kpi-value">{{ formatNumber(report.files_scanned) }}</div>
        <div class="kpi-foot">
          <span>{{ formatBytes(report.bytes_scanned) }}</span>
          <span v-if="report.files_skipped">· {{ report.files_skipped }} omitidos</span>
        </div>
        <div class="lang-chips">
          <span v-for="lang in languageChips.shown" :key="lang.language" class="lang-chip">
            {{ lang.language }} <b>{{ lang.files }}</b>
          </span>
          <span v-if="languageChips.rest > 0" class="lang-chip">+{{ languageChips.rest }}</span>
        </div>
      </article>
    </section>

    <div class="overview-grid">
      <div class="overview-main">
        <section class="card">
          <div class="card-head">
            <div>
              <span class="eyebrow">Prioridades</span>
              <h2>Controles con hallazgos</h2>
            </div>
            <span class="count-pill">{{ affectedControls.length }} de {{ report.controls.length }}</span>
          </div>

          <div v-if="affectedControls.length" class="control-list">
            <button
              v-for="control in affectedControls"
              :key="control.id"
              type="button"
              class="control-row"
              @click="actions.openControl(control.id)"
            >
              <span class="sev-bar" :class="severityClass(control.severity)"></span>
              <div class="control-row-main">
                <div class="control-row-top">
                  <code class="control-id">{{ control.id }}</code>
                  <span class="mode-badge" :class="`mode-${control.mode}`">{{ modeLabel(control.mode) }}</span>
                  <span class="sev-pill sm" :class="severityClass(control.severity)">{{ severityLabel(control.severity) }}</span>
                </div>
                <strong class="control-row-title">{{ control.title }}</strong>
                <small class="control-row-sub">
                  {{ control.findings }} {{ control.findings === 1 ? "hallazgo" : "hallazgos" }}
                  · {{ control.affected_files }} {{ control.affected_files === 1 ? "archivo" : "archivos" }}
                  <template v-if="control.signals"> · {{ control.signals }} señales de código</template>
                </small>
              </div>
              <div class="control-row-count">
                <span>{{ control.findings }}</span>
                <Icon name="chevron-right" :size="17" />
              </div>
            </button>
          </div>

          <div v-else class="empty-success">
            <div class="empty-icon success"><Icon name="shield-check" :size="26" /></div>
            <div>
              <h3>Sin hallazgos automáticos</h3>
              <p>
                Las políticas de esta versión no detectaron patrones de riesgo en los archivos compatibles.
                Revisa igualmente el checklist: hay controles documentales, manuales e indicadores que no
                se pueden probar solo con código.
              </p>
            </div>
            <button type="button" class="btn btn-secondary btn-sm" @click="actions.setView('controls')">
              Revisar checklist
            </button>
          </div>
        </section>

        <section v-if="topFindings.length" class="card">
          <div class="card-head">
            <div>
              <span class="eyebrow">Evidencia</span>
              <h2>Hallazgos prioritarios</h2>
            </div>
            <button type="button" class="btn btn-ghost btn-sm" @click="actions.setView('findings')">
              Ver todos ({{ report.findings.length }}) <Icon name="arrow-right" :size="14" />
            </button>
          </div>
          <div class="priority-list">
            <button
              v-for="finding in topFindings"
              :key="finding.id"
              type="button"
              class="priority-row"
              @click="actions.openFinding(finding.id)"
            >
              <span class="sev-pill sm" :class="severityClass(finding.severity)">{{ severityLabel(finding.severity) }}</span>
              <div class="priority-main">
                <strong>{{ truncate(finding.message, 96) }}</strong>
                <small>
                  <code>{{ finding.control_id }}</code>
                  · <span class="mono">{{ finding.file }}:{{ finding.line }}</span>
                </small>
              </div>
              <Icon name="chevron-right" :size="16" class="priority-arrow" />
            </button>
          </div>
        </section>
      </div>

      <aside class="overview-side">
        <section class="card diff-card">
          <div class="card-head compact">
            <div>
              <span class="eyebrow">Comparativa</span>
              <h2>Cambios desde el escaneo anterior</h2>
            </div>
          </div>

          <p v-if="state.previousLoading" class="muted small">Buscando escaneo anterior…</p>

          <template v-else-if="diff">
            <p class="diff-ref">{{ previousLabel }}</p>
            <div class="diff-stats">
              <div class="diff-stat tone-danger">
                <span class="diff-num">+{{ diff.newFindings.length }}</span>
                <span>Nuevos</span>
              </div>
              <div class="diff-stat tone-success">
                <span class="diff-num">−{{ diff.resolved.length }}</span>
                <span>Resueltos</span>
              </div>
              <div class="diff-stat tone-neutral">
                <span class="diff-num">{{ diff.persistent }}</span>
                <span>Persisten</span>
              </div>
            </div>

            <div v-if="diff.newFindings.length" class="diff-list">
              <span class="diff-list-title">Nuevos hallazgos</span>
              <button
                v-for="finding in diff.newFindings.slice(0, 3)"
                :key="finding.id"
                type="button"
                class="diff-item"
                @click="actions.openFinding(finding.id)"
              >
                <span class="dot dot-danger"></span>
                <span class="diff-item-text">
                  <strong>{{ finding.control_id }}</strong>
                  <small class="mono">{{ finding.file }}:{{ finding.line }}</small>
                </span>
              </button>
              <button v-if="diff.newFindings.length > 3" type="button" class="btn btn-ghost btn-sm" @click="actions.setView('findings')">
                Ver los {{ diff.newFindings.length }} nuevos
              </button>
            </div>

            <div v-if="diff.resolved.length" class="diff-list">
              <span class="diff-list-title">Resueltos</span>
              <div v-for="finding in diff.resolved.slice(0, 3)" :key="`${finding.id}-${finding.file}-${finding.line}`" class="diff-item static">
                <span class="dot dot-success"></span>
                <span class="diff-item-text">
                  <strong>{{ finding.control_id }}</strong>
                  <small class="mono">{{ finding.file }}:{{ finding.line }}</small>
                </span>
              </div>
              <span v-if="diff.resolved.length > 3" class="muted small">y {{ diff.resolved.length - 3 }} más</span>
            </div>
          </template>

          <div v-else class="diff-empty">
            <div class="diff-empty-icon"><Icon name="git-compare" :size="20" /></div>
            <div>
              <strong>Primer escaneo de este repositorio</strong>
              <p class="muted small">
                Cuando vuelvas a escanearlo verás aquí los hallazgos nuevos, los resueltos y los que persisten.
              </p>
            </div>
          </div>
        </section>

        <section class="card coverage-card">
          <div class="card-head compact">
            <div>
              <span class="eyebrow">Honestidad de cobertura</span>
              <h2>Cobertura del análisis</h2>
            </div>
          </div>
          <div class="coverage-bar" role="img" aria-label="Distribución de controles por modo de validación">
            <span
              v-for="item in modeItems"
              :key="item.mode"
              class="coverage-seg"
              :class="`mode-${item.mode}`"
              :style="{ width: `${item.pct}%` }"
              :title="`${item.label}: ${item.count}`"
            ></span>
          </div>
          <ul class="coverage-legend">
            <li v-for="item in modeItems" :key="item.mode">
              <span class="legend-dot" :class="`mode-${item.mode}`"></span>
              <span class="legend-label">{{ item.label }}</span>
              <span class="legend-count">{{ item.count }}</span>
            </li>
          </ul>
          <p class="card-note">
            Solo los controles <strong>automáticos</strong> generan hallazgos. Los <strong>indicadores</strong>
            aportan señales para revisión humana; los <strong>documentales</strong> y <strong>manuales</strong> se
            acreditan en el checklist.
          </p>
        </section>

        <section class="card signals-card">
          <div class="card-head compact">
            <div>
              <span class="eyebrow">Pistas, no veredictos</span>
              <h2>Señales de código</h2>
            </div>
            <span class="count-pill">{{ totalSignals }}</span>
          </div>
          <div v-if="signalSummary.length" class="signal-list">
            <button
              v-for="item in signalSummary.slice(0, 4)"
              :key="item.id"
              type="button"
              class="signal-row"
              @click="actions.openControl(item.id)"
            >
              <div class="signal-main">
                <code>{{ item.id }}</code>
                <small>{{ truncate(item.title, 58) }}</small>
              </div>
              <span class="signal-count">{{ item.count }}</span>
            </button>
            <button type="button" class="btn btn-ghost btn-sm" @click="actions.setView('controls')">
              Revisar controles <Icon name="arrow-right" :size="14" />
            </button>
          </div>
          <p v-else class="muted small">
            No se encontraron palabras clave de indicadores (consentimiento, política, roles, retención…) en el código.
          </p>
        </section>
      </aside>
    </div>
  </div>
</template>
