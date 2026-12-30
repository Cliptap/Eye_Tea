<script setup>
import { computed, ref } from "vue";
import Icon from "./Icon.vue";
import { actions, errorMessage, state } from "../store.js";
import { EXPORT_DISCLAIMER, buildExport } from "../lib/export.js";
import { ensureExtension, suggestedExportName } from "../lib/format.js";
import { api } from "../api.js";

const exporting = ref("");

const formats = computed(() => [
  {
    id: "md",
    ext: "md",
    title: "Markdown",
    icon: "file",
    recommended: true,
    description:
      "Reporte legible: resumen, hallazgos con contexto de código, checklist y señales. Ideal para compartir o adjuntar a un ticket.",
  },
  {
    id: "json",
    ext: "json",
    title: "JSON",
    icon: "code",
    description:
      "Reporte completo y estructurado (hallazgos, contexto, señales y checklist) para integraciones o respaldo.",
  },
  {
    id: "csv",
    ext: "csv",
    title: "CSV",
    icon: "list",
    description:
      "Una fila por hallazgo, con severidad, ubicación, evidencia y remediación. Compatible con hojas de cálculo.",
  },
]);

const findingsCount = computed(() => state.report?.findings?.length || 0);
const repoName = computed(() => state.report?.root || "");

async function exportFormat(format) {
  if (!state.report || exporting.value) return;
  exporting.value = format.id;
  try {
    const contents = buildExport(format.id, {
      report: state.report,
      controls: state.controls,
      scanId: state.scanId,
    });
    const target = await api.saveFile({
      defaultPath: suggestedExportName(state.report, format.ext),
      filters: [{ name: `Reporte ${format.title}`, extensions: [format.ext] }],
    });
    if (!target) return;
    const finalPath = ensureExtension(target, format.ext);
    await api.writeTextFile(finalPath, contents);
    actions.pushToast({
      kind: "success",
      title: `Reporte ${format.title} exportado`,
      message: finalPath,
    });
    actions.closeExport();
  } catch (error) {
    actions.pushToast({
      kind: "error",
      title: "No se pudo exportar el reporte",
      message: errorMessage(error),
    });
  } finally {
    exporting.value = "";
  }
}
</script>

<template>
  <div class="modal-overlay" @mousedown.self="actions.closeExport()">
    <div class="modal export-modal" role="dialog" aria-modal="true" aria-label="Exportar reporte">
      <header class="modal-head">
        <div>
          <span class="eyebrow">Exportar reporte</span>
          <h2>Elige el formato</h2>
          <p class="muted">
            {{ findingsCount }} hallazgos del repositorio <code>{{ repoName }}</code> y el estado actual del checklist.
          </p>
        </div>
        <button type="button" class="icon-btn" aria-label="Cerrar exportación" @click="actions.closeExport()">
          <Icon name="x" :size="18" />
        </button>
      </header>

      <div class="export-grid">
        <button
          v-for="format in formats"
          :key="format.id"
          type="button"
          class="export-card"
          :disabled="Boolean(exporting)"
          @click="exportFormat(format)"
        >
          <div class="export-card-top">
            <span class="export-icon"><Icon :name="format.icon" :size="22" /></span>
            <span v-if="format.recommended" class="pill pill-accent sm">Recomendado</span>
          </div>
          <strong class="export-title">{{ format.title }}</strong>
          <p>{{ format.description }}</p>
          <span class="export-action">
            <template v-if="exporting === format.id">
              <Icon name="refresh" :size="15" class="spin" /> Generando…
            </template>
            <template v-else>
              <Icon name="download" :size="15" /> Exportar .{{ format.ext }}
            </template>
          </span>
        </button>
      </div>

      <footer class="modal-foot">
        <p><Icon name="lock" :size="14" /> El archivo se guarda donde tú elijas. Nada se sube a la nube.</p>
        <p class="muted small">{{ EXPORT_DISCLAIMER }}</p>
      </footer>
    </div>
  </div>
</template>
