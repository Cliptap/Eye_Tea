<script setup>
import { computed, onBeforeUnmount, onMounted } from "vue";
import Sidebar from "./components/Sidebar.vue";
import OverviewView from "./components/OverviewView.vue";
import FindingsView from "./components/FindingsView.vue";
import ControlsView from "./components/ControlsView.vue";
import HistoryView from "./components/HistoryView.vue";
import PolicyView from "./components/PolicyView.vue";
import GraphView from "./components/GraphView.vue";
import PentestView from "./components/PentestView.vue";
import ScanningView from "./components/ScanningView.vue";
import FindingDrawer from "./components/FindingDrawer.vue";
import ControlDrawer from "./components/ControlDrawer.vue";
import ExportDialog from "./components/ExportDialog.vue";
import UpdateDialog from "./components/UpdateDialog.vue";
import ToastHost from "./components/ToastHost.vue";
import Icon from "./components/Icon.vue";
import { actions, state } from "./store.js";
import { basename, formatRelative } from "./lib/format.js";

const VIEWS = {
  overview: OverviewView,
  findings: FindingsView,
  controls: ControlsView,
  history: HistoryView,
  policy: PolicyView,
  graph: GraphView,
  pentest: PentestView,
};

const viewComponent = computed(() => VIEWS[state.view] || OverviewView);

const header = computed(() => {
  switch (state.view) {
    case "findings":
      return {
        title: "Hallazgos",
        subtitle: state.report
          ? `${state.report.findings.length} hallazgos · ${basename(state.report.root)}`
          : "Evidencia trazable por control",
      };
    case "controls":
      return {
        title: "Controles y checklist",
        subtitle: "Acredita el cumplimiento control por control",
      };
    case "history":
      return { title: "Historial", subtitle: "Escaneos guardados en este equipo" };
    case "policy":
      return { title: "Marco normativo", subtitle: "Ley 21.719 · catálogo embebido" };
    case "graph":
      return {
        title: "Arquitectura del repositorio",
        subtitle: state.report
          ? `Grafo de archivos, capas y alcance de flujos · ${basename(state.report.root)}`
          : "Grafo de archivos y capas",
      };
    case "pentest":
      return {
        title: "Pentesting ético",
        subtitle: "Suite nativa Rust: HTTP/sesiones, WordPress, red/TLS, diff Git, whitebox, secretos/Git, SCA, navegador y SARIF para CI",
      };
    default:
      return state.report
        ? {
            title: "Resumen del escaneo",
            subtitle: `${basename(state.report.root)} · ${formatRelative(state.report.generated_at)}`,
          }
        : { title: "Nuevo escaneo", subtitle: "Elige un repositorio local para analizar" };
  }
});

function onKeydown(event) {
  if (event.key !== "Escape") return;
  if (state.showUpdate) {
    actions.closeUpdateDialog();
  } else if (state.showExport) {
    actions.closeExport();
  } else {
    actions.closeDrawers();
  }
}

onMounted(() => {
  actions.init();
  window.addEventListener("keydown", onKeydown);
});

onBeforeUnmount(() => {
  window.removeEventListener("keydown", onKeydown);
});
</script>

<template>
  <div class="app-shell">
    <Sidebar />

    <div id="main-scroll" class="main-area">
      <header class="topbar">
        <div class="topbar-title">
          <h1>{{ header.title }}</h1>
          <p>{{ header.subtitle }}</p>
        </div>
        <div class="topbar-actions">
          <button
            v-if="state.report && !state.scanning && state.view !== 'overview'"
            type="button"
            class="btn btn-primary btn-sm top-export"
            @click="actions.openExport()"
          >
            <Icon name="download" :size="15" />
            Exportar reporte
          </button>
        </div>
      </header>

      <main class="content">
        <div v-if="!state.ready" class="boot-screen">
          <div class="spinner"></div>
          <span>Cargando Compliance Harness…</span>
        </div>

        <ScanningView v-else-if="state.scanning" />

        <template v-else>
          <div v-if="state.bootError" class="banner banner-danger">
            <Icon name="alert" :size="16" />
            <span>{{ state.bootError }}</span>
          </div>
          <component :is="viewComponent" />
        </template>
      </main>
    </div>

    <FindingDrawer />
    <ControlDrawer />
    <ExportDialog v-if="state.showExport" />
    <UpdateDialog v-if="state.showUpdate" />
    <ToastHost />
  </div>
</template>
