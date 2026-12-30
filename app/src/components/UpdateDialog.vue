<script setup>
import { computed } from "vue";
import Icon from "./Icon.vue";
import { actions, state } from "../store.js";

const info = computed(() => state.update.result);
const progress = computed(() => state.update.progress || null);
const percent = computed(() => {
  const current = progress.value;
  if (!current?.total) return null;
  return Math.max(0, Math.min(100, Math.round((current.downloaded / current.total) * 100)));
});
const downloadedLabel = computed(() => {
  const current = progress.value;
  if (!current) return "";
  const mb = (bytes) => `${(Number(bytes || 0) / (1024 * 1024)).toFixed(1)} MB`;
  if (current.phase === "finished") return "Descarga completada; instalando…";
  if (current.phase === "started") return "Iniciando descarga…";
  return current.total
    ? `Descargando ${mb(current.downloaded)} de ${mb(current.total)} (${percent.value}%)`
    : `Descargando ${mb(current.downloaded)}…`;
});
</script>

<template>
  <div class="modal-overlay" @mousedown.self="actions.closeUpdateDialog()">
    <div class="modal update-modal" role="dialog" aria-modal="true" aria-label="Actualizaciones">
      <header class="modal-head">
        <div>
          <span class="eyebrow">Distribución y actualizaciones</span>
          <h2>Actualizaciones de la aplicación y packs</h2>
          <p class="muted">
            Versión instalada: <strong>v{{ state.appVersion || "—" }}</strong>.
            Cada actualización reemplaza la app y, con ella, los packs legales, avisos SCA,
            avisos WordPress y bases EOL embebidas.
          </p>
        </div>
        <button
          type="button"
          class="icon-btn"
          aria-label="Cerrar actualizaciones"
          @click="actions.closeUpdateDialog()"
        >
          <Icon name="x" :size="18" />
        </button>
      </header>

      <div class="update-body">
        <div class="update-note">
          <Icon name="lock" :size="15" />
          <div>
            <strong>Feed HTTPS firmado y opt-in.</strong>
            <p>
              El actualizador solo consulta el feed configurado al pulsar «Buscar actualizaciones» y
              verifica la firma miniSign antes de instalar. Esta compilación usa un feed de ejemplo no
              configurado (<code>updates.compliance-harness.invalid</code>): en producción debes publicar
              tu propio feed y clave pública (ver <code>docs/distribution.md</code>). No hay telemetría
              ni consultas automáticas en segundo plano.
            </p>
          </div>
        </div>

        <div v-if="state.update.error" class="form-error update-error">
          <Icon name="alert" :size="14" />
          <span>{{ state.update.error }}</span>
        </div>

        <div v-if="info && !info.available" class="update-current">
          <div class="update-current-icon"><Icon name="check-circle" :size="20" /></div>
          <div>
            <strong>Sin actualizaciones pendientes</strong>
            <p class="muted small">
              {{ info.configured === false
                ? "Vista previa en navegador: el actualizador solo funciona en la app de escritorio."
                : `Estás ejecutando la última versión disponible (v${info.currentVersion}).` }}
            </p>
          </div>
        </div>

        <div v-if="info?.available" class="update-available">
          <div class="update-available-head">
            <span class="pill pill-accent"><Icon name="download" :size="13" /> Nueva versión</span>
            <strong>v{{ info.version }}</strong>
            <span class="muted small">actual v{{ info.currentVersion }}</span>
          </div>
          <p v-if="info.date" class="muted small">
            <Icon name="clock" :size="12" /> Publicada: {{ info.date }}
          </p>
          <p v-if="info.body" class="update-notes">{{ info.body }}</p>
          <div v-if="state.update.installing || progress" class="update-progress">
            <span class="muted small">{{ downloadedLabel }}</span>
            <div class="progress-track thin">
              <div
                class="progress-fill success"
                :style="{ width: percent === null ? '100%' : `${percent}%` }"
              ></div>
            </div>
          </div>
          <button
            type="button"
            class="btn btn-primary"
            :disabled="state.update.installing"
            @click="actions.installUpdate()"
          >
            <Icon
              :name="state.update.installing ? 'refresh' : 'download'"
              :size="15"
              :class="{ spin: state.update.installing }"
            />
            {{ state.update.installing ? "Descargando e instalando…" : "Descargar e instalar actualización" }}
          </button>
        </div>

        <p class="muted small">
          La instalación puede reiniciar la aplicación al finalizar. Tus repositorios no se modifican;
          el historial y checklist viven en SQLite local y se conservan entre versiones.
        </p>
      </div>

      <footer class="modal-foot update-foot">
        <button
          type="button"
          class="btn btn-secondary"
          :disabled="state.update.checking || state.update.installing"
          @click="actions.checkForUpdates()"
        >
          <Icon name="refresh" :size="15" :class="{ spin: state.update.checking }" />
          {{ state.update.checking ? "Consultando…" : "Buscar actualizaciones" }}
        </button>
        <button type="button" class="btn btn-ghost" @click="actions.closeUpdateDialog()">Cerrar</button>
      </footer>
    </div>
  </div>
</template>
