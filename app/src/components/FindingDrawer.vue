<script setup>
import { computed } from "vue";
import Icon from "./Icon.vue";
import { actions, currentFinding, state } from "../store.js";
import {
  modeLabel,
  outcomeLabel,
  severityClass,
  severityLabel,
  truncate,
} from "../lib/format.js";

const finding = computed(() => currentFinding.value);

const controlInfo = computed(() => {
  if (!finding.value) return null;
  return (
    state.controls.find((control) => control.id === finding.value.control_id) ||
    state.pack?.controls?.find((control) => control.id === finding.value.control_id) ||
    null
  );
});

const policyInfo = computed(() => {
  if (!finding.value) return null;
  return state.pack?.policies?.find((policy) => policy.id === finding.value.policy_id) || null;
});

const absolutePath = computed(() => {
  if (!finding.value || !state.report) return "";
  const root = String(state.report.root).replace(/[\\/]+$/, "");
  const separator = root.includes("\\") ? "\\" : "/";
  return `${root}${separator}${finding.value.file.split("/").join(separator)}`;
});

const POLICY_EXPLANATION = {
  "v2.log_pii":
    "La regla busca datos personales (RUT, contacto, credenciales o salud) en llamadas de logging o consola, ya sea en la misma línea o a través de variables contaminadas.",
  "v2.admin_exposure":
    "En una ruta, clase o función de administración se devuelven datos personales sin un enmascarado visible.",
  "v2.credential_response":
    "Una respuesta HTTP devuelve un campo o variable de credencial (contraseña, hash, token o secreto) sin protección.",
  "v2.reset_token":
    "Un token de restablecimiento de contraseña aparece en una respuesta, redirección o log.",
  "v2.api_key":
    "Se detectó un secreto hardcodeado o una clave API expuesta en una respuesta, redirección o log.",
  "v2.customer_hard_delete":
    "Se detectó un borrado físico sobre la tabla o modelo de clientes, que tiene un plazo de retención configurado de 730 días.",
  "v2.billing_retention":
    "Se detectó un borrado físico sobre tablas de facturación (orders/invoices), con un plazo de retención configurado de 6 años.",
};

const OUTCOME_HELP = {
  confirmed_violation:
    "La regla encontró el patrón en el código. Revisa el contexto para confirmar el riesgo y descartar un falso positivo.",
  potential_risk:
    "La regla detectó una señal compatible con el riesgo, pero no puede confirmarlo: revisa el código, la configuración y el plazo real.",
};

const explanation = computed(() => POLICY_EXPLANATION[finding.value?.policy_id] || policyInfo.value?.title || "");
const outcomeHelp = computed(() => OUTCOME_HELP[finding.value?.outcome] || "");
const frameworks = computed(() => policyInfo.value?.frameworks || []);

function copyLocation() {
  if (!finding.value) return;
  actions.copyText(`${finding.value.file}:${finding.value.line}`, "Ubicación copiada");
}

function copyAbsolutePath() {
  if (!absolutePath.value) return;
  actions.copyText(absolutePath.value, "Ruta absoluta copiada");
}

function copyEvidence() {
  if (!finding.value?.evidence) return;
  actions.copyText(finding.value.evidence, "Evidencia copiada");
}

function openControl() {
  if (finding.value) actions.openControl(finding.value.control_id);
}
</script>

<template>
  <div v-if="finding" class="drawer-overlay" @mousedown.self="actions.closeDrawers()">
    <aside class="drawer" role="dialog" aria-modal="true" :aria-label="`Detalle del hallazgo ${finding.id}`">
      <header class="drawer-head">
        <div class="drawer-head-top">
          <span class="eyebrow">Hallazgo {{ finding.id }}</span>
          <button type="button" class="icon-btn" aria-label="Cerrar hallazgo" @click="actions.closeDrawers()">
            <Icon name="x" :size="18" />
          </button>
        </div>
        <div class="drawer-title-row">
          <span class="sev-pill" :class="severityClass(finding.severity)">{{ severityLabel(finding.severity) }}</span>
          <code class="control-id">{{ finding.control_id }}</code>
          <span class="outcome-pill" :class="`outcome-${finding.outcome}`">{{ outcomeLabel(finding.outcome) }}</span>
        </div>
        <h2>{{ finding.message }}</h2>
        <p v-if="controlInfo" class="drawer-subtitle">{{ controlInfo.title }}</p>
      </header>

      <div class="drawer-body">
        <section class="drawer-section">
          <div class="location-card">
            <div class="location-main">
              <Icon name="file" :size="17" />
              <div>
                <strong class="mono">{{ finding.file }}:{{ finding.line }}</strong>
                <small class="mono" :title="absolutePath">{{ truncate(absolutePath, 72) }}</small>
              </div>
            </div>
            <div class="location-actions">
              <button type="button" class="btn btn-secondary btn-sm" @click="actions.openPath(absolutePath)">
                <Icon name="external" :size="14" /> Abrir
              </button>
              <button type="button" class="btn btn-secondary btn-sm" @click="actions.revealPath(absolutePath)">
                <Icon name="folder-open" :size="14" /> Mostrar en carpeta
              </button>
              <button type="button" class="icon-btn" title="Copiar ubicación (archivo:línea)" @click="copyLocation">
                <Icon name="copy" :size="15" />
              </button>
              <button type="button" class="icon-btn" title="Copiar ruta absoluta" @click="copyAbsolutePath">
                <Icon name="folder" :size="15" />
              </button>
            </div>
          </div>
        </section>

        <section v-if="finding.evidence" class="drawer-section">
          <div class="section-head">
            <h3 class="section-title"><Icon name="code" :size="16" /> Evidencia</h3>
            <button type="button" class="btn btn-ghost btn-sm" @click="copyEvidence">
              <Icon name="copy" :size="13" /> Copiar
            </button>
          </div>
          <div class="evidence-block">
            <code>{{ finding.evidence }}</code>
          </div>
        </section>

        <section v-if="finding.context?.length" class="drawer-section">
          <h3 class="section-title"><Icon name="file" :size="16" /> Contexto en el código</h3>
          <div class="code-block" role="group" aria-label="Líneas de código alrededor del hallazgo">
            <div
              v-for="line in finding.context"
              :key="line.line"
              class="code-line"
              :class="{ focus: line.focus }"
            >
              <span class="code-ln">{{ line.line }}</span>
              <code class="code-text">{{ line.text || " " }}</code>
            </div>
          </div>
        </section>

        <section class="drawer-section">
          <h3 class="section-title"><Icon name="check-circle" :size="16" /> Remediación sugerida</h3>
          <div class="callout callout-success">
            <Icon name="check-circle" :size="17" />
            <p>{{ finding.remediation || "Revisa la ficha del control asociado para las acciones de remediación." }}</p>
          </div>
        </section>

        <section class="drawer-section">
          <h3 class="section-title"><Icon name="info" :size="16" /> Por qué aparece</h3>
          <p class="body-text">{{ explanation }}</p>
          <p v-if="outcomeHelp" class="body-text muted">{{ outcomeHelp }}</p>
          <div v-if="frameworks.length" class="framework-list">
            <span v-for="item in frameworks" :key="`${item.framework}-${item.reference}`" class="framework-badge" :title="item.title || item.framework">
              {{ item.framework }} <b>{{ item.reference }}</b>
            </span>
          </div>
        </section>

        <section v-if="controlInfo" class="drawer-section">
          <h3 class="section-title"><Icon name="shield" :size="16" /> Control asociado</h3>
          <button type="button" class="linked-control" @click="openControl">
            <div class="linked-control-body">
              <div class="linked-control-top">
                <code class="control-id">{{ controlInfo.id }}</code>
                <span class="mode-badge" :class="`mode-${controlInfo.mode}`">{{ modeLabel(controlInfo.mode) }}</span>
              </div>
              <strong>{{ controlInfo.title }}</strong>
              <small v-if="controlInfo.legalSources?.length">
                {{ controlInfo.legalSources[0].lawName }} · {{ controlInfo.legalSources[0].article }}
              </small>
            </div>
            <span class="open-link">Ver ficha <Icon name="arrow-right" :size="14" /></span>
          </button>
        </section>

        <p class="drawer-footnote">
          Los hallazgos automáticos son heurísticos: verifica siempre el contexto antes de concluir una
          infracción. Esta herramienta no constituye asesoría legal.
        </p>
      </div>
    </aside>
  </div>
</template>
