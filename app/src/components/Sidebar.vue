<script setup>
import { computed } from "vue";
import Icon from "./Icon.vue";
import { actions, state } from "../store.js";
import { basename, checklistStats, formatRelative } from "../lib/format.js";

const stats = computed(() => checklistStats(state.controls));

const pentestStats = computed(() => {
  const items = state.pentestPack?.phases?.flatMap((phase) => phase.items) || [];
  let resolved = 0;
  let issues = 0;
  for (const item of items) {
    const status = state.pentestStates[item.id]?.status;
    if (status === "done" || status === "na" || status === "issue") resolved += 1;
    if (status === "issue") issues += 1;
  }
  return { resolved, total: items.length, issues };
});

const sections = computed(() => [
  {
    label: "Análisis",
    items: [
      { id: "overview", label: "Resumen", icon: "grid", enabled: true },
      {
        id: "findings",
        label: "Hallazgos",
        icon: "alert",
        enabled: Boolean(state.report),
        badge: state.report ? String(state.report.findings.length) : "",
        tone: "danger",
      },
      {
        id: "controls",
        label: "Controles",
        icon: "clipboard",
        enabled: Boolean(state.report),
        badge: state.controls.length ? `${stats.value.ready}/${stats.value.total}` : "",
        tone: "success",
      },
      {
        id: "graph",
        label: "Arquitectura",
        icon: "network",
        enabled: Boolean(state.report),
        badge: "",
        tone: "neutral",
      },
    ],
  },
  {
    label: "Seguridad",
    items: [
      {
        id: "pentest",
        label: "Pentesting",
        icon: "crosshair",
        enabled: true,
        badge: pentestStats.value.total ? `${pentestStats.value.resolved}/${pentestStats.value.total}` : "",
        tone: pentestStats.value.issues ? "danger" : "neutral",
      },
    ],
  },
  {
    label: "Biblioteca",
    items: [
      {
        id: "history",
        label: "Historial",
        icon: "history",
        enabled: true,
        badge: state.history.length ? String(state.history.length) : "",
        tone: "neutral",
      },
      { id: "policy", label: "Marco normativo", icon: "book", enabled: true },
    ],
  },
]);
</script>

<template>
  <aside class="sidebar">
    <div class="brand">
      <div class="brand-mark">
        <Icon name="shield-check" :size="22" :stroke-width="2" />
      </div>
      <div class="brand-text">
        <strong>Compliance Harness</strong>
        <span>Ley 21.719 · Chile</span>
      </div>
    </div>

    <div v-if="state.report" class="repo-card" @click="actions.setView('overview')">
      <div class="repo-card-icon"><Icon name="folder" :size="16" /></div>
      <div class="repo-card-body">
        <span class="eyebrow">Repositorio actual</span>
        <strong :title="state.report.root">{{ basename(state.report.root) }}</strong>
        <small>
          {{ state.scanId ? `Escaneo #${state.scanId} · ` : "" }}{{ formatRelative(state.report.generated_at) }}
        </small>
      </div>
    </div>
    <div v-else class="repo-card repo-card-empty">
      <div class="repo-card-icon"><Icon name="folder" :size="16" /></div>
      <div class="repo-card-body">
        <span class="eyebrow">Sin repositorio</span>
        <small>Elige una carpeta para comenzar.</small>
      </div>
    </div>

    <nav class="nav" aria-label="Navegación principal">
      <div v-for="section in sections" :key="section.label" class="nav-section">
        <span class="nav-label">{{ section.label }}</span>
        <button
          v-for="item in section.items"
          :key="item.id"
          type="button"
          class="nav-item"
          :class="{ active: state.view === item.id && !state.scanning, disabled: !item.enabled }"
          :disabled="!item.enabled || state.scanning"
          :title="item.enabled ? item.label : 'Escanea un repositorio primero'"
          @click="actions.setView(item.id)"
        >
          <Icon :name="item.icon" :size="17" />
          <span class="nav-item-label">{{ item.label }}</span>
          <span v-if="item.badge" class="nav-badge" :class="`tone-${item.tone}`">{{ item.badge }}</span>
        </button>
      </div>
    </nav>

    <div class="sidebar-footer">
      <div class="privacy-note">
        <Icon name="lock" :size="15" />
        <div>
          <strong>100% local y offline</strong>
          <span>Tu código no sale de este equipo.</span>
        </div>
      </div>
      <button type="button" class="theme-toggle sidebar-update-btn" @click="actions.openUpdateDialog()">
        <Icon name="download" :size="16" />
        <span>Actualizaciones</span>
      </button>
      <button type="button" class="theme-toggle" @click="actions.toggleTheme()">
        <Icon :name="state.theme === 'dark' ? 'sun' : 'moon'" :size="16" />
        <span>{{ state.theme === "dark" ? "Tema claro" : "Tema oscuro" }}</span>
      </button>
    </div>
  </aside>
</template>
