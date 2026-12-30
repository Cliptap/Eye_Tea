<script setup>
import { computed, ref, watch } from "vue";
import Icon from "./Icon.vue";
import WelcomeView from "./WelcomeView.vue";
import { actions, state } from "../store.js";
import {
  SEVERITY_ORDER,
  countBySeverity,
  outcomeLabel,
  severityClass,
  severityLabel,
  truncate,
} from "../lib/format.js";

const search = ref("");
const severities = ref([]);
const controlFilter = ref("all");
const outcomeFilter = ref("all");
const sortBy = ref("severity");

watch(
  () => [state.report?.root, state.scanId, state.report?.generated_at],
  () => {
    search.value = "";
    severities.value = [];
    controlFilter.value = "all";
    outcomeFilter.value = "all";
    sortBy.value = "severity";
  },
);

const findings = computed(() => state.report?.findings || []);
const severityCounts = computed(() => countBySeverity(findings.value));
const controlOptions = computed(() =>
  (state.report?.controls || []).filter((control) => control.findings > 0),
);

function controlTitle(controlId) {
  return (
    state.pack?.controls?.find((control) => control.id === controlId)?.title ||
    state.report?.controls?.find((control) => control.id === controlId)?.title ||
    controlId
  );
}

const filtered = computed(() => {
  let items = findings.value;
  const query = search.value.trim().toLowerCase();
  if (query) {
    items = items.filter((finding) => {
      const haystack = [
        finding.message,
        finding.file,
        finding.evidence || "",
        finding.policy_id,
        finding.control_id,
        controlTitle(finding.control_id),
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(query);
    });
  }
  if (severities.value.length) {
    items = items.filter((finding) => severities.value.includes(finding.severity));
  }
  if (controlFilter.value !== "all") {
    items = items.filter((finding) => finding.control_id === controlFilter.value);
  }
  if (outcomeFilter.value !== "all") {
    items = items.filter((finding) => finding.outcome === outcomeFilter.value);
  }

  const sorted = [...items];
  if (sortBy.value === "severity") {
    sorted.sort((a, b) => {
      const sev = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);
      if (sev !== 0) return sev;
      return a.file.localeCompare(b.file) || a.line - b.line;
    });
  } else if (sortBy.value === "file") {
    sorted.sort((a, b) => {
      const file = a.file.localeCompare(b.file);
      if (file !== 0) return file;
      const line = a.line - b.line;
      if (line !== 0) return line;
      return SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);
    });
  } else if (sortBy.value === "control") {
    sorted.sort((a, b) => {
      const control = a.control_id.localeCompare(b.control_id);
      if (control !== 0) return control;
      const sev = SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity);
      if (sev !== 0) return sev;
      return a.file.localeCompare(b.file) || a.line - b.line;
    });
  }
  return sorted;
});

const hasActiveFilters = computed(
  () =>
    Boolean(search.value.trim()) ||
    severities.value.length > 0 ||
    controlFilter.value !== "all" ||
    outcomeFilter.value !== "all",
);

const outcomeOptions = computed(() => {
  const present = new Set(findings.value.map((finding) => finding.outcome));
  return [...present];
});

const sortLabel = computed(
  () => ({ severity: "Severidad", file: "Archivo y línea", control: "Control" })[sortBy.value] || "Severidad",
);

function toggleSeverity(severity) {
  if (!severityCounts.value[severity]) return;
  if (severities.value.includes(severity)) {
    severities.value = severities.value.filter((item) => item !== severity);
  } else {
    severities.value = [...severities.value, severity];
  }
}

function clearFilters() {
  search.value = "";
  severities.value = [];
  controlFilter.value = "all";
  outcomeFilter.value = "all";
}
</script>

<template>
  <WelcomeView v-if="!state.report" />
  <div v-else class="findings-view">
    <div v-if="!findings.length" class="card empty-state">
      <div class="empty-icon success"><Icon name="shield-check" :size="28" /></div>
      <h2>Sin hallazgos automáticos</h2>
      <p>
        Las políticas de esta versión no detectaron patrones de riesgo en los archivos compatibles del
        repositorio. Esto no equivale a cumplimiento: completa el checklist de los controles documentales,
        manuales y de indicador.
      </p>
      <div class="empty-actions">
        <button type="button" class="btn btn-primary" @click="actions.setView('controls')">
          <Icon name="clipboard" :size="15" /> Revisar checklist
        </button>
        <button type="button" class="btn btn-secondary" @click="actions.setView('overview')">
          Volver al resumen
        </button>
      </div>
    </div>

    <template v-else>
      <section class="card toolbar-card">
        <div class="toolbar-top">
          <div class="search-field">
            <Icon name="search" :size="17" />
            <input
              v-model="search"
              type="search"
              placeholder="Buscar por archivo, mensaje, política o control…"
              aria-label="Buscar hallazgos"
            />
            <button v-if="search" type="button" class="search-clear" aria-label="Limpiar búsqueda" @click="search = ''">
              <Icon name="x" :size="14" />
            </button>
          </div>
          <div class="toolbar-selects">
            <label class="select-wrap">
              <Icon name="layers" :size="15" />
              <select v-model="controlFilter" aria-label="Filtrar por control">
                <option value="all">Todos los controles</option>
                <option v-for="control in controlOptions" :key="control.id" :value="control.id">
                  {{ control.id }} · {{ control.findings }}
                </option>
              </select>
            </label>
            <label class="select-wrap">
              <Icon name="filter" :size="15" />
              <select v-model="outcomeFilter" aria-label="Filtrar por resultado">
                <option value="all">Todos los resultados</option>
                <option v-for="outcome in outcomeOptions" :key="outcome" :value="outcome">
                  {{ outcomeLabel(outcome) }}
                </option>
              </select>
            </label>
            <label class="select-wrap">
              <Icon name="list" :size="15" />
              <select v-model="sortBy" aria-label="Ordenar hallazgos">
                <option value="severity">Severidad</option>
                <option value="file">Archivo y línea</option>
                <option value="control">Control</option>
              </select>
            </label>
          </div>
        </div>
        <div class="filter-row">
          <div class="sev-chips" role="group" aria-label="Filtrar por severidad">
            <button
              v-for="severity in SEVERITY_ORDER"
              :key="severity"
              type="button"
              class="sev-chip"
              :class="[severityClass(severity), { active: severities.includes(severity) }]"
              :disabled="!severityCounts[severity]"
              :aria-pressed="severities.includes(severity)"
              @click="toggleSeverity(severity)"
            >
              <span class="dot"></span>
              {{ severityLabel(severity) }}
              <b>{{ severityCounts[severity] || 0 }}</b>
            </button>
          </div>
          <button v-if="hasActiveFilters" type="button" class="btn btn-ghost btn-sm" @click="clearFilters">
            <Icon name="x" :size="14" /> Limpiar filtros
          </button>
        </div>
      </section>

      <div class="results-bar">
        <span>
          Mostrando <b>{{ filtered.length }}</b> de <b>{{ findings.length }}</b> hallazgos
        </span>
        <span class="muted small">Orden: {{ sortLabel }}</span>
      </div>

      <div v-if="filtered.length" class="finding-list">
        <article
          v-for="finding in filtered"
          :key="finding.id"
          class="finding-card"
          tabindex="0"
          role="button"
          :aria-label="`Abrir hallazgo ${finding.control_id} en ${finding.file}:${finding.line}`"
          @click="actions.openFinding(finding.id)"
          @keydown.enter.prevent="actions.openFinding(finding.id)"
          @keydown.space.prevent="actions.openFinding(finding.id)"
        >
          <div class="finding-card-head">
            <div class="finding-tags">
              <span class="sev-pill" :class="severityClass(finding.severity)">{{ severityLabel(finding.severity) }}</span>
              <code class="control-id">{{ finding.control_id }}</code>
              <span class="outcome-pill" :class="`outcome-${finding.outcome}`">{{ outcomeLabel(finding.outcome) }}</span>
            </div>
            <span class="finding-loc mono" :title="`${finding.file}:${finding.line}`">
              <Icon name="file" :size="13" />
              {{ truncate(finding.file, 48) }}:{{ finding.line }}
            </span>
          </div>
          <h3 class="finding-title">{{ finding.message }}</h3>
          <p v-if="finding.evidence" class="finding-evidence">
            <code>{{ truncate(finding.evidence, 190) }}</code>
          </p>
          <div class="finding-card-foot">
            <span class="finding-control-title">{{ controlTitle(finding.control_id) }}</span>
            <span class="finding-policy mono">{{ finding.policy_id }}</span>
            <span class="finding-open">Ver detalle <Icon name="arrow-right" :size="14" /></span>
          </div>
        </article>
      </div>

      <div v-else class="card empty-state compact">
        <div class="empty-icon neutral"><Icon name="filter" :size="24" /></div>
        <h3>Ningún hallazgo coincide con los filtros</h3>
        <p>Prueba con otra búsqueda o limpia los filtros para ver todos los hallazgos del escaneo.</p>
        <button type="button" class="btn btn-secondary" @click="clearFilters">Limpiar filtros</button>
      </div>
    </template>
  </div>
</template>
