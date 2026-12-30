<script setup>
import { computed, ref, watch } from "vue";
import Icon from "./Icon.vue";
import ConfirmDialog from "./ConfirmDialog.vue";
import { actions, state } from "../store.js";
import {
  basename,
  dateParts,
  formatDate,
  formatDuration,
  severityClass,
} from "../lib/format.js";

const scope = ref("all");
const pendingAction = ref(null);
const busy = ref(false);

watch(
  () => [state.report?.root, state.history.length],
  () => {
    if (!state.report && scope.value === "current") scope.value = "all";
  },
);

const currentRepoCount = computed(() =>
  state.report
    ? state.history.filter((entry) => entry.repoPath === state.report.root).length
    : 0,
);

const scoped = computed(() => {
  if (scope.value === "current" && state.report) {
    return state.history.filter((entry) => entry.repoPath === state.report.root);
  }
  return state.history;
});

const confirmModel = computed(() => {
  if (!pendingAction.value) return { open: false };
  if (pendingAction.value.type === "delete") {
    const entry = pendingAction.value.entry;
    return {
      open: true,
      title: "¿Eliminar este escaneo del historial?",
      message: `Se borrará el registro #${entry.id} del ${formatDate(entry.scannedAt)} de ${basename(entry.repoPath)}. El checklist y los archivos de tu repositorio no se modifican.`,
      confirmLabel: "Eliminar escaneo",
      danger: true,
    };
  }
  const count = scoped.value.length;
  const repoOnly = scope.value === "current" && state.report;
  return {
    open: true,
    title: "¿Limpiar el historial?",
    message: repoOnly
      ? `Se eliminarán ${count} ${count === 1 ? "escaneo" : "escaneos"} de ${basename(state.report.root)}. Los archivos del repositorio y el checklist no se tocan.`
      : `Se eliminarán los ${count} escaneos guardados en este equipo. Los archivos de tus repositorios y el checklist no se tocan.`,
    confirmLabel: "Limpiar historial",
    danger: true,
  };
});

function severityText(severity, count) {
  const words = {
    CRITICAL: ["crítica", "críticas"],
    HIGH: ["alta", "altas"],
    MEDIUM: ["media", "medias"],
    LOW: ["baja", "bajas"],
  };
  const pair = words[severity] || ["info", "info"];
  return `${count} ${count === 1 ? pair[0] : pair[1]}`;
}

const severityChips = (entry) =>
  [
    ["CRITICAL", entry.criticalCount],
    ["HIGH", entry.highCount],
    ["MEDIUM", entry.mediumCount],
    ["LOW", entry.lowCount],
  ]
    .filter(([, count]) => count > 0)
    .map(([severity, count]) => ({ severity, count, label: severityText(severity, count) }));

function askDelete(entry) {
  pendingAction.value = { type: "delete", entry };
}

function askClear() {
  pendingAction.value = { type: "clear" };
}

function cancelConfirm() {
  if (busy.value) return;
  pendingAction.value = null;
}

async function confirmAction() {
  if (!pendingAction.value || busy.value) return;
  busy.value = true;
  const action = pendingAction.value;
  try {
    if (action.type === "delete") {
      await actions.deleteHistory(action.entry.id);
    } else {
      const repoOnly = scope.value === "current" && state.report;
      await actions.clearHistory(repoOnly ? state.report.root : null);
    }
  } finally {
    busy.value = false;
    pendingAction.value = null;
  }
}

function openScan(entry) {
  actions.openScan(entry.id);
}
</script>

<template>
  <div class="history-view">
    <section class="card list-head">
      <div>
        <span class="eyebrow">Trazabilidad local</span>
        <h2>Historial de escaneos</h2>
        <p class="muted">
          Cada escaneo guarda su reporte completo en SQLite local para que puedas volver a abrirlo,
          compararlo con el anterior y exportarlo cuando lo necesites.
        </p>
      </div>
      <button
        v-if="state.history.length"
        type="button"
        class="btn btn-danger-ghost"
        @click="askClear"
      >
        <Icon name="trash" :size="15" />
        Limpiar historial
      </button>
    </section>

    <div v-if="state.historyError" class="banner banner-danger">
      <Icon name="alert" :size="16" />
      <span>{{ state.historyError }}</span>
    </div>

    <div v-if="state.history.length" class="filter-bar card">
      <div class="mode-tabs" role="tablist" aria-label="Filtrar historial por repositorio">
        <button
          type="button"
          class="mode-tab"
          :class="{ active: scope === 'all' }"
          @click="scope = 'all'"
        >
          Todos <b>{{ state.history.length }}</b>
        </button>
        <button
          v-if="state.report"
          type="button"
          class="mode-tab"
          :class="{ active: scope === 'current' }"
          @click="scope = 'current'"
        >
          Este repositorio <b>{{ currentRepoCount }}</b>
        </button>
      </div>
      <span class="muted small">
        <Icon name="git-compare" :size="13" /> Al abrir un escaneo verás sus cambios frente al anterior.
      </span>
    </div>

    <div v-if="!state.history.length" class="card empty-state">
      <div class="empty-icon neutral"><Icon name="history" :size="28" /></div>
      <h2>Aún no hay escaneos guardados</h2>
      <p>
        Cuando escanees un repositorio, el reporte quedará aquí con su fecha, hallazgos por severidad y
        checklist asociado.
      </p>
      <button type="button" class="btn btn-primary" @click="actions.setView('overview')">
        <Icon name="scan" :size="15" /> Ir a escanear
      </button>
    </div>

    <div v-else-if="!scoped.length" class="card empty-state compact">
      <div class="empty-icon neutral"><Icon name="history" :size="24" /></div>
      <h3>No hay escaneos de este repositorio</h3>
      <p>Prueba con “Todos” o escanea este repositorio para crear su primer registro.</p>
      <button type="button" class="btn btn-secondary" @click="scope = 'all'">Ver todos</button>
    </div>

    <div v-else class="history-list">
      <article
        v-for="entry in scoped"
        :key="entry.id"
        class="history-row card"
        :class="{ current: entry.id === state.scanId }"
      >
        <div class="date-box" aria-hidden="true">
          <span>{{ dateParts(entry.scannedAt).month }}</span>
          <strong>{{ dateParts(entry.scannedAt).day }}</strong>
          <small>{{ dateParts(entry.scannedAt).year }}</small>
        </div>

        <div class="history-main">
          <div class="history-title">
            <strong>{{ basename(entry.repoPath) }}</strong>
            <span v-if="entry.id === state.scanId" class="pill pill-accent sm">Actual</span>
            <span class="history-id">#{{ entry.id }}</span>
          </div>
          <span class="mono history-path" :title="entry.repoPath">{{ entry.repoPath }}</span>
          <div class="history-meta">
            <span class="meta-chip"><Icon name="clock" :size="12" /> {{ formatDate(entry.scannedAt) }}</span>
            <span class="meta-chip"><Icon name="file" :size="12" /> {{ entry.filesScanned }} archivos</span>
            <span class="meta-chip"><Icon name="activity" :size="12" /> {{ formatDuration(entry.durationMs) }}</span>
            <span class="meta-chip"><Icon name="shield" :size="12" /> {{ entry.controlsAffected }} controles con hallazgos</span>
          </div>
        </div>

        <div class="history-counts">
          <div class="history-total">
            <strong>{{ entry.findingsCount }}</strong>
            <span>{{ entry.findingsCount === 1 ? "hallazgo" : "hallazgos" }}</span>
          </div>
          <div class="history-sev">
            <span
              v-for="chip in severityChips(entry)"
              :key="chip.severity"
              class="sev-pill sm"
              :class="severityClass(chip.severity)"
            >
              {{ chip.label }}
            </span>
            <span v-if="!entry.findingsCount" class="soft-pill success">Sin hallazgos</span>
          </div>
        </div>

        <div class="history-actions">
          <button type="button" class="btn btn-secondary btn-sm" @click="openScan(entry)">
            <Icon name="folder-open" :size="14" /> Abrir
          </button>
          <button type="button" class="icon-btn danger" title="Eliminar del historial" aria-label="Eliminar del historial" @click="askDelete(entry)">
            <Icon name="trash" :size="15" />
          </button>
        </div>
      </article>
    </div>

    <ConfirmDialog
      :open="confirmModel.open"
      :title="confirmModel.title"
      :message="confirmModel.message"
      :confirm-label="confirmModel.confirmLabel"
      :danger="confirmModel.danger"
      :busy="busy"
      @cancel="cancelConfirm"
      @confirm="confirmAction"
    />
  </div>
</template>
