<script setup>
import { computed, onBeforeUnmount, ref, watch } from "vue";
import Icon from "./Icon.vue";
import { actions, currentControl, state } from "../store.js";
import {
  basename,
  evidenceExpectation,
  evidenceKindLabel,
  gapReasonEs,
  mitigationParts,
  modeLabel,
  outcomeLabel,
  requirementLabel,
  severityClass,
  severityLabel,
  truncate,
  validationModeLabel,
} from "../lib/format.js";

const control = computed(() => currentControl.value);
const noteDraft = ref("");
let pendingSave = null;

const hasChecklist = computed(() => Boolean(state.report && control.value && control.value.status));

/** Guarda ya una nota pendiente (aunque la ficha se haya cerrado o cambiado). */
function flushPendingSave() {
  if (!pendingSave) return;
  const { timer, target, draft, repo } = pendingSave;
  clearTimeout(timer);
  pendingSave = null;
  if (repo && target && (draft || "") !== (target.note || "")) {
    actions.updateControl(target, { note: draft }, repo);
  }
}

watch(
  () => control.value?.id,
  () => {
    flushPendingSave();
    noteDraft.value = control.value?.note || "";
  },
  { immediate: true },
);

// Si la ficha se abrió desde el resumen antes de que terminara de cargar el
// checklist, al llegar los datos reales recuperamos la nota guardada.
watch(
  () => Boolean(control.value?.status),
  (isLive, wasLive) => {
    if (isLive && !wasLive) noteDraft.value = control.value?.note || "";
  },
);

// Autoguardado de la nota: evita perder texto si se cierra la ficha con Esc
// antes de que el campo pierda el foco. La nota captura su repositorio y su
// control para que el guardado diferido no termine en otro escaneo.
watch(noteDraft, (value) => {
  if (!hasChecklist.value || !control.value) return;
  const target = control.value;
  const repo = state.report?.root;
  if ((value || "") === (target.note || "")) {
    if (pendingSave) {
      clearTimeout(pendingSave.timer);
      pendingSave = null;
    }
    return;
  }
  if (pendingSave) clearTimeout(pendingSave.timer);
  const timer = window.setTimeout(() => {
    pendingSave = null;
    if (repo && target) actions.updateControl(target, { note: value }, repo);
  }, 700);
  pendingSave = { timer, target, draft: value, repo };
});

onBeforeUnmount(flushPendingSave);
const isSaving = computed(() => Boolean(control.value && state.savingControls[control.value.id]));

const summary = computed(() => {
  if (!control.value || !state.report) return null;
  return state.report.controls.find((item) => item.id === control.value.id) || null;
});

const findings = computed(() => {
  if (!control.value || !state.report) return [];
  return state.report.findings.filter((finding) => finding.control_id === control.value.id);
});

const signals = computed(() => {
  if (!control.value || !state.report) return [];
  return (state.report.signals || []).filter((signal) => signal.control_id === control.value.id);
});

const signalGroups = computed(() => {
  const groups = new Map();
  for (const signal of signals.value) {
    if (!groups.has(signal.indicator)) groups.set(signal.indicator, []);
    groups.get(signal.indicator).push(signal);
  }
  return [...groups.entries()].map(([indicator, items]) => ({ indicator, items }));
});

const mitigations = computed(() => (control.value?.mitigations || []).map(mitigationParts));

const statusOptions = [
  { value: "pending", label: "Pendiente", icon: "clock" },
  { value: "ready", label: "Listo", icon: "check-circle" },
  { value: "not_applicable", label: "No aplica", icon: "minus-circle" },
];

async function saveNote() {
  if (pendingSave) {
    clearTimeout(pendingSave.timer);
    pendingSave = null;
  }
  if (!control.value || !hasChecklist.value) return;
  const value = noteDraft.value;
  if ((value || "") === (control.value.note || "")) return;
  await actions.updateControl(control.value, { note: value });
}

function modeExplanation(mode) {
  if (mode === "indicator") {
    return "Este control es un indicador: las señales en código orientan la revisión, pero no prueban cumplimiento por sí solas.";
  }
  if (mode === "documentary" || mode === "manual") {
    return "Este control es documental o manual: se acredita con el checklist y evidencia, no con un detector automático.";
  }
  if (mode === "no_detector") {
    return "Esta versión no incluye un detector automático para este control. Úsalo como guía de revisión y acredítalo en el checklist.";
  }
  return "El detector automático no encontró patrones de riesgo para este control en los archivos compatibles.";
}
</script>

<template>
  <div v-if="control" class="drawer-overlay" @mousedown.self="actions.closeDrawers()">
    <aside class="drawer" role="dialog" aria-modal="true" :aria-label="`Ficha del control ${control.id}`">
      <header class="drawer-head">
        <div class="drawer-head-top">
          <span class="eyebrow">Ficha del control</span>
          <button type="button" class="icon-btn" aria-label="Cerrar ficha" @click="actions.closeDrawers()">
            <Icon name="x" :size="18" />
          </button>
        </div>
        <div class="drawer-title-row">
          <code class="control-id big">{{ control.id }}</code>
          <span class="mode-badge" :class="`mode-${control.mode}`">{{ modeLabel(control.mode) }}</span>
          <span class="sev-pill sm" :class="severityClass(control.severity)">{{ severityLabel(control.severity) }}</span>
        </div>
        <h2>{{ control.title }}</h2>
        <div class="drawer-badges">
          <span class="soft-pill">{{ requirementLabel(control.requirementType) }}</span>
          <span class="soft-pill">{{ validationModeLabel(control.validationMode) }}</span>
          <span v-if="summary?.findings" class="soft-pill danger">{{ summary.findings }} hallazgos</span>
          <span v-if="summary?.signals" class="soft-pill accent">{{ summary.signals }} señales</span>
        </div>
      </header>

      <div class="drawer-body">
        <section class="drawer-section">
          <p class="control-description">{{ control.description }}</p>
          <div v-if="control.gapReason" class="callout callout-warning">
            <Icon name="info" :size="16" />
            <div>
              <strong>Cobertura de esta versión</strong>
              <p>{{ gapReasonEs(control.id, control.gapReason) }}</p>
            </div>
          </div>
        </section>

        <section class="drawer-section">
          <h3 class="section-title"><Icon name="clipboard" :size="16" /> Checklist del control</h3>
          <template v-if="hasChecklist">
            <div class="status-options" role="group" aria-label="Estado del checklist">
              <button
                v-for="option in statusOptions"
                :key="option.value"
                type="button"
                class="status-option"
                :class="[`opt-${option.value}`, { active: control.status === option.value }]"
                :disabled="isSaving"
                :aria-pressed="control.status === option.value"
                @click="actions.setControlStatus(control, option.value)"
              >
                <Icon :name="option.icon" :size="17" />
                {{ option.label }}
              </button>
            </div>
            <p v-if="isSaving" class="save-hint"><Icon name="refresh" :size="12" /> Guardando…</p>
            <p v-else-if="control.savedAt" class="save-hint saved"><Icon name="check" :size="12" /> Guardado en la base local</p>

            <label class="field-label" :for="`note-${control.id}`">Nota (opcional)</label>
            <textarea
              :id="`note-${control.id}`"
              v-model="noteDraft"
              class="drawer-textarea"
              rows="3"
              placeholder="Responsable, decisión, enlace interno o cualquier contexto útil para la auditoría…"
              @blur="saveNote"
            ></textarea>
            <p class="field-hint">La nota se guarda al salir del campo.</p>

            <div class="field-label">Evidencia (opcional)</div>
            <div v-if="control.evidencePath" class="evidence-card">
              <div class="evidence-card-icon"><Icon name="file-check" :size="20" /></div>
              <div class="evidence-card-body">
                <strong :title="control.evidencePath">{{ basename(control.evidencePath) }}</strong>
                <small class="mono" :title="control.evidencePath">{{ control.evidencePath }}</small>
              </div>
              <div class="evidence-card-actions">
                <button type="button" class="icon-btn" title="Abrir archivo" :disabled="isSaving" @click="actions.openPath(control.evidencePath)">
                  <Icon name="external" :size="15" />
                </button>
                <button type="button" class="icon-btn" title="Mostrar en la carpeta" :disabled="isSaving" @click="actions.revealPath(control.evidencePath)">
                  <Icon name="folder-open" :size="15" />
                </button>
                <button type="button" class="icon-btn danger" title="Quitar evidencia" :disabled="isSaving" @click="actions.clearEvidence(control)">
                  <Icon name="trash" :size="15" />
                </button>
              </div>
            </div>
            <button
              v-else
              type="button"
              class="evidence-drop"
              :disabled="isSaving"
              @click="actions.attachEvidence(control)"
            >
              <Icon name="plus" :size="17" />
              <span>
                <strong>Adjuntar evidencia</strong>
                <small>Ruta local a un documento, captura o ticket. No se copia el archivo.</small>
              </span>
            </button>
            <p class="field-hint">
              Adjuntar es opcional: puedes marcar el control como <strong>Listo</strong> sin archivo.
            </p>
          </template>
          <div v-else class="callout callout-neutral">
            <Icon name="info" :size="16" />
            <p>
              El checklist se habilita después de escanear un repositorio, porque el estado se guarda por
              repositorio. Esta ficha muestra solo la información normativa del pack.
            </p>
          </div>
        </section>

        <section class="drawer-section">
          <h3 class="section-title">
            <Icon name="alert" :size="16" /> Hallazgos de este control
            <span class="section-count">{{ findings.length }}</span>
          </h3>
          <div v-if="findings.length" class="drawer-findings">
            <button
              v-for="finding in findings"
              :key="finding.id"
              type="button"
              class="drawer-finding"
              @click="actions.openFinding(finding.id)"
            >
              <span class="sev-pill sm" :class="severityClass(finding.severity)">{{ severityLabel(finding.severity) }}</span>
              <span class="drawer-finding-main">
                <strong>{{ finding.message }}</strong>
                <small class="mono">{{ finding.file }}:{{ finding.line }}</small>
              </span>
              <span class="outcome-pill" :class="`outcome-${finding.outcome}`">{{ outcomeLabel(finding.outcome) }}</span>
            </button>
          </div>
          <p v-else class="muted small" :class="{ 'success-text': control.implemented }">
            <Icon v-if="control.implemented" name="check-circle" :size="15" />
            {{ modeExplanation(control.mode) }}
          </p>
        </section>

        <section v-if="signals.length" class="drawer-section">
          <h3 class="section-title">
            <Icon name="code" :size="16" /> Señales en código
            <span class="section-count">{{ signals.length }}</span>
          </h3>
          <p class="field-hint">
            Palabras clave relacionadas con el control. Son pistas para la revisión humana, no evidencia de cumplimiento.
          </p>
          <div class="signal-groups">
            <div v-for="group in signalGroups" :key="group.indicator" class="signal-group">
              <div class="signal-group-head">
                <code>{{ group.indicator }}</code>
                <span>{{ group.items.length }} {{ group.items.length === 1 ? "señal" : "señales" }}</span>
              </div>
              <div v-for="item in group.items.slice(0, 3)" :key="`${item.file}-${item.line}`" class="signal-item">
                <span class="mono signal-loc">{{ truncate(item.file, 34) }}:{{ item.line }}</span>
                <code class="signal-code">{{ truncate(item.evidence, 110) }}</code>
              </div>
              <span v-if="group.items.length > 3" class="muted small">y {{ group.items.length - 3 }} más</span>
            </div>
          </div>
        </section>

        <section class="drawer-section">
          <h3 class="section-title"><Icon name="check-circle" :size="16" /> Cómo cumplir</h3>
          <ul class="mitigation-list">
            <li v-for="(item, index) in mitigations" :key="index">
              <span class="mitigation-verb">{{ item.verb }}</span>
              <span>{{ item.text }}</span>
            </li>
          </ul>
        </section>

        <section class="drawer-section">
          <h3 class="section-title"><Icon name="file-check" :size="16" /> Evidencia esperada</h3>
          <p class="evidence-expectation">{{ evidenceExpectation(control.id) }}</p>
          <span v-if="control.evidenceKind" class="soft-pill">{{ evidenceKindLabel(control.evidenceKind) }}</span>
        </section>

        <section v-if="control.legalSources?.length" class="drawer-section">
          <h3 class="section-title"><Icon name="book" :size="16" /> Fuentes legales</h3>
          <ul class="legal-list">
            <li v-for="(source, index) in control.legalSources" :key="index">
              <div class="legal-item-head">
                <strong>{{ source.lawName || source.law }}</strong>
                <span>{{ source.article }}</span>
                <button
                  v-if="source.url"
                  type="button"
                  class="icon-btn tiny"
                  title="Abrir fuente en el navegador"
                  @click="actions.openUrl(source.url)"
                >
                  <Icon name="external" :size="13" />
                </button>
              </div>
              <small>{{ source.citation }}</small>
            </li>
          </ul>
        </section>

        <p class="drawer-footnote">
          Esta ficha resume el pack normativo embebido y no reemplaza la lectura de la ley ni la asesoría legal.
        </p>
      </div>
    </aside>
  </div>
</template>
