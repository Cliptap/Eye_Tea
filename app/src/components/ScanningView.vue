<script setup>
import { computed } from "vue";
import Icon from "./Icon.vue";
import { actions, state } from "../store.js";
import { formatBytes, formatNumber, truncate } from "../lib/format.js";

const progress = computed(() => state.progress || { filesScanned: 0, bytesScanned: 0, findings: 0, currentFile: "" });
const currentFile = computed(() => {
  const file = progress.value.currentFile || "";
  return file ? truncate(file, 70) : "";
});
</script>

<template>
  <section class="scanning-view">
    <div class="radar" aria-hidden="true">
      <span class="radar-ring ring-1"></span>
      <span class="radar-ring ring-2"></span>
      <span class="radar-ring ring-3"></span>
      <span class="radar-sweep"></span>
      <div class="radar-core">
        <Icon name="scan" :size="30" :stroke-width="1.9" />
      </div>
    </div>

    <div class="scanning-copy">
      <span class="eyebrow">Análisis en curso</span>
      <h1>Analizando tu código…</h1>
      <p>
        Buscando datos personales en logs, respuestas, credenciales y borrados de retención.
        Todo ocurre en tu equipo.
      </p>
    </div>

    <div class="scan-stats">
      <div class="scan-stat">
        <span>Archivos evaluados</span>
        <strong>{{ formatNumber(progress.filesScanned) }}</strong>
      </div>
      <div class="scan-stat">
        <span>Hallazgos preliminares</span>
        <strong>{{ formatNumber(progress.findings) }}</strong>
      </div>
      <div class="scan-stat">
        <span>Datos leídos</span>
        <strong>{{ formatBytes(progress.bytesScanned) }}</strong>
      </div>
    </div>

    <div class="scan-progress" role="progressbar" aria-label="Escaneo en curso">
      <div class="scan-progress-bar"></div>
    </div>

    <div class="scan-file">
      <Icon name="file" :size="14" />
      <code>{{ currentFile || "Preparando archivos…" }}</code>
    </div>

    <button type="button" class="btn btn-secondary" @click="actions.cancelScan()">
      <Icon name="x" :size="15" />
      Cancelar escaneo
    </button>
  </section>
</template>
