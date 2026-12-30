<script setup>
import { computed, ref, watch } from "vue";
import Icon from "./Icon.vue";
import WelcomeView from "./WelcomeView.vue";
import { actions, state } from "../store.js";
import {
  MODE_LABEL,
  MODE_ORDER,
  checklistStats,
  controlModeCounts,
  modeLabel,
  severityClass,
  severityLabel,
  truncate,
  validationModeLabel,
} from "../lib/format.js";

const modeFilter = ref("all");
const statusFilter = ref("all");

watch(
  () => [state.report?.root, state.scanId],
  () => {
    modeFilter.value = "all";
    statusFilter.value = "all";
  },
);

const stats = computed(() => checklistStats(state.controls));
const modeCounts = computed(() => controlModeCounts(state.controls));

const filtered = computed(() =>
  state.controls.filter((control) => {
    const byMode = modeFilter.value === "all" || control.mode === modeFilter.value;
    const byStatus = statusFilter.value === "all" || control.status === statusFilter.value;
    return byMode && byStatus;
  }),
);

const ringRadius = 34;
const ringCircumference = 2 * Math.PI * ringRadius;
const ringOffset = computed(() => ringCircumference * (1 - stats.value.pct / 100));

const statusCounts = computed(() => ({
  all: state.controls.length,
  pending: state.controls.filter((control) => control.status === "pending").length,
  ready: state.controls.filter((control) => control.status === "ready").length,
  not_applicable: state.controls.filter((control) => control.status === "not_applicable").length,
}));

function summaryFor(controlId) {
  return state.report?.controls?.find((item) => item.id === controlId) || null;
}

const modeFilters = computed(() => [
  { key: "all", label: "Todos", count: state.controls.length },
  ...MODE_ORDER.map((mode) => ({
    key: mode,
    label: MODE_LABEL[mode],
    count: modeCounts.value[mode] || 0,
  })).filter((item) => item.count > 0),
]);

function clearFilters() {
  modeFilter.value = "all";
  statusFilter.value = "all";
}
</script>

<template>
  <WelcomeView v-if="!state.report" />
  <div v-else class="controls-view">
    <section class="card checklist-hero">
      <div class="checklist-hero-copy">
        <span class="eyebrow">Checklist de controles</span>
        <h2>Acredita lo que el código no puede probar</h2>
        <p>
          Marca cada control como <strong>Pendiente</strong>, <strong>Listo</strong> o <strong>No aplica</strong>,
          deja una nota y, si quieres, adjunta una ruta local como evidencia. Adjuntar es opcional: un control
          puede quedar listo sin archivo.
        </p>
        <div class="checklist-tips">
          <span><Icon name="check-circle" :size="14" /> El estado se guarda por repositorio en SQLite local.</span>
          <span><Icon name="info" :size="14" /> Los hallazgos automáticos no cambian el estado del checklist.</span>
        </div>
      </div>
      <div class="checklist-ring-wrap">
        <div class="checklist-ring">
          <svg viewBox="0 0 84 84" aria-hidden="true">
            <circle cx="42" cy="42" :r="ringRadius" class="gauge-track" />
            <circle
              cx="42"
              cy="42"
              :r="ringRadius"
              class="gauge-value success"
              :stroke-dasharray="ringCircumference"
              :stroke-dashoffset="ringOffset"
            />
          </svg>
          <div class="checklist-ring-number">
            <strong>{{ stats.pct }}%</strong>
            <span>{{ stats.ready }}/{{ stats.applicable }}</span>
          </div>
        </div>
        <div class="checklist-ring-legend">
          <span><i class="dot dot-success"></i> Listos: <b>{{ statusCounts.ready }}</b></span>
          <span><i class="dot dot-warning"></i> Pendientes: <b>{{ statusCounts.pending }}</b></span>
          <span><i class="dot dot-muted"></i> No aplica: <b>{{ statusCounts.not_applicable }}</b></span>
        </div>
      </div>
    </section>

    <div v-if="state.controlsError" class="banner banner-danger">
      <Icon name="alert" :size="16" />
      <span>{{ state.controlsError }}</span>
    </div>

    <section class="filter-bar card">
      <div class="mode-tabs" role="tablist" aria-label="Filtrar controles por modo">
        <button
          v-for="item in modeFilters"
          :key="item.key"
          type="button"
          class="mode-tab"
          :class="{ active: modeFilter === item.key }"
          @click="modeFilter = item.key"
        >
          {{ item.label }} <b>{{ item.count }}</b>
        </button>
      </div>
      <div class="filter-right">
        <label class="select-wrap">
          <Icon name="filter" :size="15" />
          <select v-model="statusFilter" aria-label="Filtrar por estado del checklist">
            <option value="all">Todos los estados</option>
            <option value="pending">Pendientes ({{ statusCounts.pending }})</option>
            <option value="ready">Listos ({{ statusCounts.ready }})</option>
            <option value="not_applicable">No aplica ({{ statusCounts.not_applicable }})</option>
          </select>
        </label>
      </div>
    </section>

    <p v-if="state.controlsLoading" class="muted">Cargando controles…</p>

    <div v-else-if="filtered.length" class="control-cards">
      <article
        v-for="control in filtered"
        :key="control.id"
        class="control-card"
        :class="{ 'has-findings': summaryFor(control.id)?.findings > 0 }"
        tabindex="0"
        role="button"
        :aria-label="`Abrir ficha de ${control.id}`"
        @click="actions.openControl(control.id)"
        @keydown.enter.prevent="actions.openControl(control.id)"
        @keydown.space.prevent="actions.openControl(control.id)"
      >
        <div class="control-card-head">
          <div class="control-card-tags">
            <span class="mode-badge" :class="`mode-${control.mode}`">{{ modeLabel(control.mode) }}</span>
            <code class="control-id">{{ control.id }}</code>
            <span class="sev-pill sm" :class="severityClass(control.severity)">{{ severityLabel(control.severity) }}</span>
            <span v-if="summaryFor(control.id)?.findings" class="stat-chip danger">
              <Icon name="alert" :size="12" />
              {{ summaryFor(control.id).findings }}
              {{ summaryFor(control.id).findings === 1 ? "hallazgo" : "hallazgos" }}
            </span>
            <span v-else-if="control.implemented" class="stat-chip success">
              <Icon name="check-circle" :size="12" /> Sin hallazgos
            </span>
            <span v-if="summaryFor(control.id)?.signals" class="stat-chip accent">
              <Icon name="code" :size="12" /> {{ summaryFor(control.id).signals }} señales
            </span>
          </div>
          <div class="control-card-status" @click.stop>
            <select
              class="status-select"
              :class="`status-${control.status}`"
              :value="control.status"
              :disabled="state.savingControls[control.id]"
              :aria-label="`Estado del checklist para ${control.id}`"
              @change="actions.setControlStatus(control, $event.target.value)"
            >
              <option value="pending">Pendiente</option>
              <option value="ready">Listo</option>
              <option value="not_applicable">No aplica</option>
            </select>
            <span v-if="state.savingControls[control.id]" class="save-hint">Guardando…</span>
            <span v-else-if="control.savedAt" class="save-hint saved"><Icon name="check" :size="12" /> Guardado</span>
          </div>
        </div>

        <h3 class="control-card-title">{{ control.title }}</h3>
        <p class="control-card-desc">{{ truncate(control.description, 200) }}</p>

        <div class="control-card-foot">
          <span class="control-meta">
            {{ validationModeLabel(control.validationMode) }}
            <template v-if="control.legalSources?.[0]"> · {{ control.legalSources[0].article }}</template>
          </span>
          <span class="open-link">Abrir control <Icon name="arrow-right" :size="14" /></span>
        </div>
      </article>
    </div>

    <div v-else class="card empty-state compact">
      <div class="empty-icon neutral"><Icon name="filter" :size="24" /></div>
      <h3>No hay controles con esos filtros</h3>
      <p>Cambia el modo o el estado para ver otros controles del checklist.</p>
      <button type="button" class="btn btn-secondary" @click="clearFilters">Limpiar filtros</button>
    </div>
  </div>
</template>
