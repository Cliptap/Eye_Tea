import { computed, reactive } from "vue";
import { api } from "./api.js";
import { basename, ensureExtension, formatDate } from "./lib/format.js";
import { buildNativeExport, nativeExportName } from "./lib/native.js";

const THEME_KEY = "chd-theme";
let toastSeq = 0;

export const state = reactive({
  ready: false,
  bootError: "",
  view: "overview",
  pack: null,
  repoPath: "",
  scanning: false,
  progress: null,
  scanError: "",
  scanWarning: "",
  report: null,
  scanId: 0,
  persisted: false,
  controls: [],
  controlsLoading: false,
  controlsError: "",
  history: [],
  historyLoading: false,
  historyError: "",
  previousReport: null,
  previousSummary: null,
  previousLoading: false,
  selectedFindingId: null,
  selectedControlId: null,
  showExport: false,
  showUpdate: false,
  appVersion: "",
  update: {
    checking: false,
    installing: false,
    result: null,
    error: "",
    progress: null,
  },
  theme: "dark",
  toasts: [],
  savingControls: {},

  // Arquitectura (grafo de archivos)
  graph: null,
  graphScanKey: "",
  graphLoading: false,
  graphError: "",
  selectedGraphNodeId: null,

  // Modo pentesting ético (suite nativa Rust)
  pentestPack: null,
  pentestDataLoading: false,
  pentestError: "",
  pentestStates: {},
  hypotheses: {},
  pentestTarget: "",
  pentestAuthorized: false,
  pentestScopeKey: "",
  nativeOptions: { web: true, wordpress: true, whitebox: true, secrets: true, sca: true, network: false, gitDiff: false, authz: false, browser: false },
  nativeReport: null,
  nativeRunning: false,
  nativeCancelRequested: false,
  nativeError: "",
  nativeHistory: [],
  nativeHistoryLoading: false,
  nativeHistoryError: "",
  nativeCurrentHistoryId: null,
  nativePrevious: null,
  nativePreviousSummary: null,
  nativeBaselineId: null,
  nativePreviousLoading: false,
  nativeRetestRepo: null,
  nativeExporting: "",
  scaAdvisories: null,
  scaAdvisoryBusy: false,
  scaAdvisoryError: "",
  // Configuración del módulo F1 (sesiones A/B, matriz, IDOR, CSRF, etc.)
  advanced: {
    sessionARole: "viewer",
    sessionAText: "",
    sessionBRole: "admin",
    sessionBText: "",
    endpointsText: "",
    csrfPathsText: "",
    redirectPathsText: "",
    maxRequests: 150,
    delayMs: 60,
    rateLimitRequests: 12,
    rateLimitPath: "",
    xffBypass: true,
    checks: { matrix: true, idor: true, csrf: true, redirect: true, methods: true, rateLimit: true },
    massAssignmentText: "",
    racesText: "",
    flowsText: "",
  },
  // Configuración del módulo F7 (red/TLS/contenedores)
  network: {
    host: "",
    portsText: "21,22,25,80,443,2375,3000,3306,5432,6379,8080,8443,9200,27017",
    timeoutMs: 600,
  },
  // Configuración del módulo F9 (diff Git local entre refs)
  git: {
    base: "",
    head: "",
  },
  // Configuración del módulo F5 (ventana WebView aislada para XSS)
  browser: {
    sessionText: "",
    paramsText: "q,search,query,redirect",
    hashProbe: true,
    postMessageProbe: true,
    storedSubmitUrl: "",
    storedViewUrl: "",
    storedFieldsText: '{"comment":"{{payload}}"}',
    storedCleanupUrl: "",
    maxProbes: 24,
  },
});

export const currentFinding = computed(() => {
  if (!state.selectedFindingId || !state.report) return null;
  return state.report.findings.find((finding) => finding.id === state.selectedFindingId) || null;
});

export const currentControl = computed(() => {
  if (!state.selectedControlId) return null;
  const live = state.controls.find((control) => control.id === state.selectedControlId);
  if (live) return live;
  const info = state.pack?.controls?.find((control) => control.id === state.selectedControlId);
  return info ? { ...info, status: null, note: null, evidencePath: null, updatedAt: null } : null;
});

export function errorMessage(error) {
  if (!error) return "Error desconocido.";
  if (typeof error === "string") return error;
  if (error instanceof Error) return error.message;
  return String(error);
}

function pushToast({ kind = "info", title = "", message = "", timeout = 4600 }) {
  const id = ++toastSeq;
  state.toasts.push({ id, kind, title, message });
  if (timeout > 0) {
    window.setTimeout(() => dismissToast(id), timeout);
  }
  return id;
}

function dismissToast(id) {
  const index = state.toasts.findIndex((toast) => toast.id === id);
  if (index !== -1) state.toasts.splice(index, 1);
}

function applyTheme(theme) {
  state.theme = theme;
  document.documentElement.dataset.theme = theme;
  try {
    window.localStorage.setItem(THEME_KEY, theme);
  } catch {
    /* almacenamiento no disponible */
  }
}

function toggleTheme() {
  applyTheme(state.theme === "dark" ? "light" : "dark");
}

function scrollToTop(smooth = false) {
  const scroller = document.getElementById("main-scroll");
  if (scroller) scroller.scrollTo({ top: 0, behavior: smooth ? "smooth" : "auto" });
}

function setView(view) {
  if ((view === "findings" || view === "controls" || view === "graph") && !state.report) {
    state.view = "overview";
  } else {
    state.view = view;
  }
  closeDrawers();
  scrollToTop(true);
}

function closeDrawers() {
  state.selectedFindingId = null;
  state.selectedControlId = null;
}

function openFinding(id) {
  state.selectedControlId = null;
  state.selectedFindingId = id;
}

function openControl(id) {
  state.selectedFindingId = null;
  state.selectedControlId = id;
}

function openExport() {
  if (state.report) state.showExport = true;
}

function closeExport() {
  state.showExport = false;
}

function openUpdateDialog() {
  state.showUpdate = true;
}

function closeUpdateDialog() {
  state.showUpdate = false;
}

async function checkForUpdates() {
  if (state.update.checking || state.update.installing) return null;
  state.update.checking = true;
  state.update.error = "";
  state.update.result = null;
  state.update.progress = null;
  try {
    const result = await api.checkAppUpdate();
    state.update.result = result;
    if (result.available) {
      pushToast({
        kind: "info",
        title: "Actualización disponible",
        message: `Nueva versión ${result.version} (actual ${result.currentVersion}).`,
      });
    } else {
      pushToast({
        kind: "success",
        title: "Aplicación actualizada",
        message: result.configured === false
          ? "Modo demo sin actualizador real."
          : `No hay actualizaciones disponibles (v${result.currentVersion}).`,
      });
    }
    return result;
  } catch (error) {
    const message = errorMessage(error);
    state.update.error = message;
    pushToast({
      kind: "warning",
      title: "No se pudo consultar actualizaciones",
      message: "Revisa tu conexión o la configuración del feed HTTPS del actualizador.",
    });
    return null;
  } finally {
    state.update.checking = false;
  }
}

async function installUpdate() {
  if (state.update.installing) return;
  if (!state.update.result?.available) return;
  state.update.installing = true;
  state.update.error = "";
  state.update.progress = { phase: "started", downloaded: 0, total: 0 };
  try {
    await api.downloadAndInstallAppUpdate((progress) => {
      state.update.progress = progress;
    });
    pushToast({
      kind: "success",
      title: "Actualización instalada",
      message: "La aplicación se reiniciará para aplicar la nueva versión.",
    });
    await api.relaunchApp();
  } catch (error) {
    const message = errorMessage(error);
    state.update.error = message;
    pushToast({
      kind: "error",
      title: "No se pudo instalar la actualización",
      message,
    });
  } finally {
    state.update.installing = false;
  }
}

async function init() {
  let savedTheme = null;
  try {
    savedTheme = window.localStorage.getItem(THEME_KEY);
  } catch {
    savedTheme = null;
  }
  applyTheme(savedTheme === "light" ? "light" : "dark");

  try {
    await api.onScanProgress((progress) => {
      if (state.scanning) state.progress = progress;
    });
  } catch {
    /* el progreso es opcional */
  }

  const [packResult, historyResult] = await Promise.allSettled([
    api.getPackInfo(),
    api.listHistory(),
  ]);
  if (packResult.status === "fulfilled") {
    state.pack = packResult.value;
  } else {
    state.bootError = `No se pudo cargar el catálogo normativo: ${errorMessage(packResult.reason)}`;
  }
  if (historyResult.status === "fulfilled") {
    state.history = historyResult.value;
  } else {
    state.historyError = errorMessage(historyResult.reason);
  }
  state.ready = true;
  api
    .getAppVersion()
    .then((version) => {
      state.appVersion = version;
    })
    .catch(() => {});
  loadPentestData();
  loadPentestStates();
  loadHypotheses();
  loadNativeHistory();
  loadAdvisoriesStatus();
}

async function pickRepo() {
  try {
    const selected = await api.pickRepo();
    if (selected) state.repoPath = selected;
  } catch (error) {
    pushToast({ kind: "error", title: "No se pudo abrir el selector de carpeta", message: errorMessage(error) });
  }
}

async function refreshHistory() {
  state.historyLoading = true;
  state.historyError = "";
  try {
    state.history = await api.listHistory();
  } catch (error) {
    state.historyError = errorMessage(error);
  } finally {
    state.historyLoading = false;
  }
}

async function loadControls(repo) {
  state.controlsLoading = true;
  state.controlsError = "";
  try {
    state.controls = await api.listControls(repo);
  } catch (error) {
    state.controlsError = errorMessage(error);
    state.controls = [];
  } finally {
    state.controlsLoading = false;
  }
}

async function loadPreviousFor(report, scanId) {
  state.previousLoading = true;
  state.previousReport = null;
  state.previousSummary = null;
  try {
    const referenceTime = report.generated_at || Math.floor(Date.now() / 1000);
    const candidates = state.history.filter((entry) => {
      if (entry.repoPath !== report.root) return false;
      if (scanId > 0) return entry.id < scanId;
      return entry.id !== scanId && entry.scannedAt <= referenceTime;
    });
    const previous = candidates[0];
    if (!previous) return;
    const stored = await api.getScan(previous.id);
    if (state.report && state.report.root === report.root && state.report.generated_at === report.generated_at) {
      state.previousReport = stored.report;
      state.previousSummary = stored.summary;
    }
  } catch (error) {
    console.warn("No se pudo cargar el escaneo anterior", error);
  } finally {
    state.previousLoading = false;
  }
}

function resetReportDependentViews() {
  state.graph = null;
  state.graphScanKey = "";
  state.graphError = "";
  state.selectedGraphNodeId = null;
  state.nativeReport = null;
  state.nativeError = "";
  state.nativeCurrentHistoryId = null;
  state.nativePrevious = null;
  state.nativePreviousSummary = null;
  state.nativeBaselineId = null;
  state.nativeRetestRepo = null;
}

async function applyScanResult(result) {
  state.report = result.report;
  state.scanId = result.scanId || 0;
  state.persisted = Boolean(result.persisted);
  state.repoPath = result.report.root;
  state.scanWarning = result.warning || "";
  state.view = "overview";
  closeDrawers();
  resetReportDependentViews();
  await Promise.all([loadControls(result.report.root), refreshHistory()]);
  await loadPreviousFor(state.report, state.scanId);
  loadPentestStates();
  loadHypotheses();
}

async function scan(pathArg) {
  const path = String(pathArg ?? state.repoPath ?? "").trim();
  state.scanError = "";
  state.scanWarning = "";
  if (!path) {
    state.scanError = "Indica la ruta de una carpeta para escanear.";
    return false;
  }
  if (state.scanning) return false;

  state.repoPath = path;
  state.scanning = true;
  scrollToTop();
  state.progress = {
    filesScanned: 0,
    bytesScanned: 0,
    findings: 0,
    currentFile: "",
  };
  closeDrawers();
  state.showExport = false;

  try {
    const result = await api.runScan(path);
    await applyScanResult(result);
    pushToast({
      kind: "success",
      title: "Escaneo completado",
      message: `${result.report.findings.length} hallazgos en ${result.report.files_scanned} archivos evaluados.`,
    });
    if (result.warning) {
      pushToast({ kind: "warning", title: "Historial no actualizado", message: result.warning });
    }
    return true;
  } catch (error) {
    const message = errorMessage(error);
    if (message === "cancelado" || message.toLowerCase().includes("cancelado")) {
      pushToast({ kind: "info", title: "Escaneo cancelado" });
    } else {
      state.scanError = message;
      pushToast({ kind: "error", title: "No se pudo completar el escaneo", message });
    }
    return false;
  } finally {
    state.scanning = false;
    state.progress = null;
  }
}

async function cancelScan() {
  try {
    await api.cancelScan();
  } catch (error) {
    pushToast({ kind: "error", title: "No se pudo cancelar el escaneo", message: errorMessage(error) });
  }
}

async function rescan() {
  if (!state.report) return;
  await scan(state.report.root);
}

async function openScan(id) {
  try {
    const stored = await api.getScan(id);
    state.report = stored.report;
    state.scanId = stored.summary.id;
    state.persisted = true;
    state.repoPath = stored.report.root;
    state.scanWarning = "";
    state.scanError = "";
    state.view = "overview";
    closeDrawers();
    scrollToTop();
    resetReportDependentViews();
    await Promise.all([loadControls(stored.report.root), refreshHistory()]);
    await loadPreviousFor(state.report, state.scanId);
    loadPentestStates();
  loadHypotheses();
    pushToast({
      kind: "info",
      title: "Escaneo cargado",
      message: `${basename(stored.report.root)} · ${formatDate(stored.report.generated_at)}`,
    });
  } catch (error) {
    pushToast({ kind: "error", title: "No se pudo abrir el escaneo", message: errorMessage(error) });
  }
}

async function deleteHistory(id) {
  try {
    await api.deleteScan(id);
    if (state.scanId === id) {
      state.scanId = 0;
      state.persisted = false;
    }
    await refreshHistory();
    if (state.report) await loadPreviousFor(state.report, state.scanId);
    pushToast({ kind: "info", title: "Escaneo eliminado del historial" });
  } catch (error) {
    pushToast({ kind: "error", title: "No se pudo eliminar el escaneo", message: errorMessage(error) });
  }
}

async function clearHistory(repo = null) {
  try {
    const removed = await api.clearHistory(repo);
    if (!repo || (state.report && state.report.root === repo)) {
      if (!repo || state.report?.root === repo) {
        state.scanId = 0;
        state.persisted = false;
      }
      state.previousReport = null;
      state.previousSummary = null;
    }
    await refreshHistory();
    pushToast({
      kind: "info",
      title: "Historial depurado",
      message: removed === 1 ? "Se eliminó 1 escaneo." : `Se eliminaron ${removed} escaneos.`,
    });
  } catch (error) {
    pushToast({ kind: "error", title: "No se pudo limpiar el historial", message: errorMessage(error) });
  }
}

async function updateControl(control, patch = {}, repoOverride = null) {
  const repo = repoOverride || state.report?.root;
  if (!repo || !control) return false;
  const before = {
    status: control.status,
    note: control.note,
    evidencePath: control.evidencePath,
    updatedAt: control.updatedAt,
  };
  Object.assign(control, patch);
  state.savingControls[control.id] = true;
  try {
    const updatedAt = await api.saveControlStatus({
      repo,
      control: control.id,
      status: control.status,
      note: control.note ?? null,
      evidence: control.evidencePath ?? null,
    });
    control.updatedAt = updatedAt;
    const stamp = Date.now();
    control.savedAt = stamp;
    window.setTimeout(() => {
      if (control.savedAt === stamp) control.savedAt = null;
    }, 2400);
    return true;
  } catch (error) {
    Object.assign(control, before);
    pushToast({
      kind: "error",
      title: `No se pudo guardar ${control.id}`,
      message: errorMessage(error),
    });
    return false;
  } finally {
    state.savingControls[control.id] = false;
  }
}

async function setControlStatus(control, status) {
  if (!control || control.status === status) return;
  await updateControl(control, { status });
}

async function saveControlNote(control) {
  await updateControl(control, {});
}

async function attachEvidence(control) {
  try {
    const selected = await api.pickEvidence(`Evidencia para ${control.id}`);
    if (!selected) return;
    const saved = await updateControl(control, { evidencePath: selected });
    if (saved) {
      pushToast({ kind: "success", title: "Evidencia adjuntada", message: basename(selected) });
    }
  } catch (error) {
    pushToast({ kind: "error", title: "No se pudo adjuntar la evidencia", message: errorMessage(error) });
  }
}

async function clearEvidence(control) {
  const saved = await updateControl(control, { evidencePath: null });
  if (saved) pushToast({ kind: "info", title: "Evidencia quitada" });
}

async function openPath(path) {
  try {
    await api.openPath(path);
  } catch (error) {
    pushToast({ kind: "error", title: "No se pudo abrir la ruta", message: errorMessage(error) });
  }
}

async function revealPath(path) {
  try {
    await api.revealPath(path);
  } catch (error) {
    pushToast({ kind: "error", title: "No se pudo mostrar en la carpeta", message: errorMessage(error) });
  }
}

async function openUrl(url) {
  try {
    await api.openUrl(url);
  } catch (error) {
    pushToast({ kind: "error", title: "No se pudo abrir el enlace", message: errorMessage(error) });
  }
}

async function copyText(text, title = "Copiado al portapapeles") {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.select();
    try {
      document.execCommand("copy");
    } catch {
      /* sin portapapeles disponible */
    }
    textarea.remove();
  }
  pushToast({ kind: "success", title });
}

// ---------------------------------------------------------------------------
// Arquitectura (grafo)
// ---------------------------------------------------------------------------

async function loadGraph(force = false) {
  if (!state.report) return;
  const report = state.report;
  const key = `${report.root}|${state.scanId}|${report.generated_at}|${report.findings.length}`;
  if (!force && state.graph && state.graphScanKey === key) return;
  state.graphLoading = true;
  state.graphError = "";
  try {
    const findings = report.findings.map((finding) => ({
      file: finding.file,
      control_id: finding.control_id,
      policy_id: finding.policy_id,
      severity: finding.severity,
    }));
    const graph = await api.getRepoGraph(report.root, findings);
    if (state.report === report) {
      state.graph = graph;
      state.graphScanKey = key;
      state.selectedGraphNodeId = null;
    }
  } catch (error) {
    state.graphError = errorMessage(error);
    state.graph = null;
  } finally {
    state.graphLoading = false;
  }
}

function selectGraphNode(id) {
  state.selectedGraphNodeId = state.selectedGraphNodeId === id ? null : id;
}

// ---------------------------------------------------------------------------
// Modo pentesting ético
// ---------------------------------------------------------------------------

function pentestScope() {
  return state.report?.root || "general";
}

async function loadPentestData() {
  state.pentestDataLoading = true;
  state.pentestError = "";
  try {
    state.pentestPack = await api.getPentestPack();
  } catch (error) {
    state.pentestError = errorMessage(error);
  } finally {
    state.pentestDataLoading = false;
  }
  loadAdvisoriesStatus();
}

async function loadAdvisoriesStatus() {
  try {
    state.scaAdvisories = await api.getAdvisoriesStatus();
    state.scaAdvisoryError = "";
  } catch (error) {
    console.warn("No se pudo cargar el estado de avisos SCA", error);
  }
}

function advisorySummaryMessage(summary) {
  const ecosystems = (summary.ecosystems || []).join(", ") || "sin ecosistemas";
  return `${summary.count} aviso(s) · ${ecosystems}${summary.version ? ` · versión ${summary.version}` : ""}`;
}

async function importAdvisories() {
  if (state.scaAdvisoryBusy) return;
  try {
    const path = await api.pickEvidence("Elegir base de avisos SCA (JSON u OSV)");
    if (!path) return;
    state.scaAdvisoryBusy = true;
    state.scaAdvisoryError = "";
    const summary = await api.importAdvisoriesFile(path);
    await loadAdvisoriesStatus();
    pushToast({
      kind: "success",
      title: "Base de avisos importada",
      message: `${advisorySummaryMessage(summary)}. Se aplicará en el próximo análisis SCA.`,
    });
  } catch (error) {
    state.scaAdvisoryError = errorMessage(error);
    pushToast({
      kind: "error",
      title: "No se pudo importar la base de avisos",
      message: state.scaAdvisoryError,
    });
  } finally {
    state.scaAdvisoryBusy = false;
  }
}

async function updateAdvisoriesFromUrl(url) {
  const clean = String(url || "").trim();
  if (state.scaAdvisoryBusy || !clean) return;
  state.scaAdvisoryBusy = true;
  state.scaAdvisoryError = "";
  try {
    const summary = await api.updateAdvisoriesFromUrl(clean);
    await loadAdvisoriesStatus();
    pushToast({
      kind: "success",
      title: "Avisos actualizados desde URL",
      message: `${advisorySummaryMessage(summary)}. Se aplicará en el próximo análisis SCA.`,
    });
  } catch (error) {
    state.scaAdvisoryError = errorMessage(error);
    pushToast({
      kind: "error",
      title: "No se pudo actualizar la base de avisos",
      message: state.scaAdvisoryError,
    });
  } finally {
    state.scaAdvisoryBusy = false;
  }
}

async function clearImportedAdvisories() {
  if (state.scaAdvisoryBusy) return;
  state.scaAdvisoryBusy = true;
  state.scaAdvisoryError = "";
  try {
    await api.clearImportedAdvisories();
    await loadAdvisoriesStatus();
    pushToast({
      kind: "info",
      title: "Base de avisos importada eliminada",
      message: "El próximo análisis SCA usará solo la base embebida y la del proyecto.",
    });
  } catch (error) {
    state.scaAdvisoryError = errorMessage(error);
    pushToast({
      kind: "error",
      title: "No se pudo quitar la base importada",
      message: state.scaAdvisoryError,
    });
  } finally {
    state.scaAdvisoryBusy = false;
  }
}

async function loadPentestStates() {
  const scope = pentestScope();
  state.pentestScopeKey = scope;
  try {
    const list = await api.getPentestStates(scope);
    if (pentestScope() !== scope) return;
    const map = {};
    for (const item of list || []) {
      map[item.itemId] = {
        status: item.status,
        note: item.note || "",
        updatedAt: item.updatedAt,
      };
    }
    state.pentestStates = map;
  } catch (error) {
    console.warn("No se pudo cargar el checklist de pentesting", error);
  }
}

function setPentestTarget(value) {
  if (value !== state.pentestTarget) {
    state.pentestTarget = value;
    state.pentestAuthorized = false;
    state.nativeRetestRepo = null;
  }
}

function setPentestAuthorized(value) {
  state.pentestAuthorized = Boolean(value);
}

function setNativeOption(key, value) {
  if (key in state.nativeOptions) {
    state.nativeOptions[key] = Boolean(value);
  }
}

function clearNativeReport() {
  state.nativeReport = null;
  state.nativeError = "";
  state.nativeCurrentHistoryId = null;
  state.nativePrevious = null;
  state.nativePreviousSummary = null;
  state.nativeBaselineId = null;
  state.nativeRetestRepo = null;
}

function setAdvancedField(key, value) {
  if (key in state.advanced) {
    state.advanced[key] = value;
  }
}

function setAdvancedCheck(key, value) {
  if (key in state.advanced.checks) {
    state.advanced.checks[key] = Boolean(value);
  }
}

function setNetworkField(key, value) {
  if (key in state.network) {
    state.network[key] = value;
  }
}

function buildNetworkOptions() {
  const net = state.network;
  const ports = [];
  for (const part of String(net.portsText || "").split(/[,\s]+/)) {
    const value = Number(part.trim());
    if (Number.isInteger(value) && value > 0 && value <= 65535 && !ports.includes(value)) {
      ports.push(value);
    }
  }
  const timeout = Number(net.timeoutMs);
  return {
    host: String(net.host || "").trim() || null,
    ports,
    timeoutMs: Number.isFinite(timeout) ? Math.max(200, Math.min(3000, Math.round(timeout))) : 600,
  };
}

function setGitField(key, value) {
  if (key in state.git) {
    state.git[key] = value;
  }
}

function buildGitOptions() {
  return {
    base: String(state.git.base || "").trim() || null,
    head: String(state.git.head || "").trim() || null,
  };
}

function setBrowserField(key, value) {
  if (key in state.browser) {
    state.browser[key] = value;
  }
}

function setBrowserCheck(key, value) {
  if (key in state.browser) {
    state.browser[key] = Boolean(value);
  }
}

function buildBrowserOptions() {
  const br = state.browser;
  let fields = {};
  const rawFields = String(br.storedFieldsText || "").trim();
  if (rawFields) {
    let parsed;
    try {
      parsed = JSON.parse(rawFields);
    } catch (error) {
      throw new Error(`Campos almacenados: JSON inválido (${error.message}).`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Campos almacenados debe ser un objeto JSON de clave → valor.");
    }
    for (const [key, value] of Object.entries(parsed)) {
      fields[key] = String(value);
    }
  }
  const submitUrl = String(br.storedSubmitUrl || "").trim();
  const viewUrl = String(br.storedViewUrl || "").trim();
  let stored = null;
  if (submitUrl && viewUrl) {
    stored = {
      submitUrl,
      viewUrl,
      method: "POST",
      fields: Object.keys(fields).length ? fields : { comment: "{{payload}}" },
      cleanupUrl: String(br.storedCleanupUrl || "").trim() || null,
      cleanupMethod: "DELETE",
    };
  } else if (submitUrl || viewUrl) {
    throw new Error("XSS almacenado requiere tanto la URL de envío como la URL de vista.");
  }
  const params = String(br.paramsText || "")
    .split(/[,\s]+/)
    .map((part) => part.trim())
    .filter(Boolean);
  const maxProbes = Number(br.maxProbes);
  return {
    params,
    hashProbe: Boolean(br.hashProbe),
    postMessageProbe: Boolean(br.postMessageProbe),
    sessionText: String(br.sessionText || "").trim(),
    stored,
    maxProbes: Number.isFinite(maxProbes) ? Math.max(1, Math.min(40, Math.round(maxProbes))) : 24,
  };
}

function splitLines(text) {
  return String(text || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function buildAdvancedConfig() {
  const adv = state.advanced;
  const parseJson = (text, label) => {
    const trimmed = String(text || "").trim();
    if (!trimmed) return null;
    try {
      return JSON.parse(trimmed);
    } catch (error) {
      throw new Error(`${label}: JSON inválido (${error.message}).`);
    }
  };
  const toNumber = (value, fallback, min, max) => {
    const number = Number(value);
    if (!Number.isFinite(number)) return fallback;
    return Math.max(min, Math.min(max, Math.round(number)));
  };
  const session = (roleKey, textKey, label) => {
    const raw = String(adv[textKey] || "").trim();
    if (!raw) return null;
    return { label, role: String(adv[roleKey] || "").trim(), raw };
  };
  const checks = adv.checks || {};
  const asList = (value, label) => {
    if (value == null) return [];
    if (Array.isArray(value)) return value;
    return [value];
  };
  return {
    sessionA: session("sessionARole", "sessionAText", "A"),
    sessionB: session("sessionBRole", "sessionBText", "B"),
    endpoints: splitLines(adv.endpointsText),
    checkMatrix: Boolean(checks.matrix),
    checkIdor: Boolean(checks.idor),
    checkCsrf: Boolean(checks.csrf),
    checkRedirect: Boolean(checks.redirect),
    checkMethods: Boolean(checks.methods),
    checkRateLimit: Boolean(checks.rateLimit),
    csrfPaths: splitLines(adv.csrfPathsText),
    redirectPaths: splitLines(adv.redirectPathsText),
    maxRequests: toNumber(adv.maxRequests, 200, 1, 1000),
    delayMs: toNumber(adv.delayMs, 60, 0, 5000),
    rateLimitRequests: toNumber(adv.rateLimitRequests, 15, 3, 60),
    rateLimitPath: String(adv.rateLimitPath || "").trim() || null,
    xffBypass: Boolean(adv.xffBypass),
    massAssignment: parseJson(adv.massAssignmentText, "Mass assignment"),
    races: asList(parseJson(adv.racesText, "Carreras"), "Carreras"),
    flows: asList(parseJson(adv.flowsText, "Flujos"), "Flujos"),
  };
}

function nativeScopeMatches(summary, target, repo) {
  return (summary?.target || "") === (target || "") && (summary?.repo || "") === (repo || "");
}

async function loadNativeHistory() {
  state.nativeHistoryLoading = true;
  state.nativeHistoryError = "";
  try {
    state.nativeHistory = await api.listNativeAssessments(null);
  } catch (error) {
    state.nativeHistoryError = errorMessage(error);
  } finally {
    state.nativeHistoryLoading = false;
  }
}

function baselineIdFor(excludeId, summary) {
  if (!summary) return null;
  return (
    state.nativeHistory.find(
      (entry) =>
        entry.id !== excludeId &&
        nativeScopeMatches(entry, summary.target, summary.repo),
    )?.id || null
  );
}

async function loadNativeBaseline(id) {
  if (!id) {
    state.nativeBaselineId = null;
    state.nativePrevious = null;
    state.nativePreviousSummary = null;
    return null;
  }
  state.nativePreviousLoading = true;
  try {
    const stored = await api.getNativeAssessment(id);
    state.nativeBaselineId = id;
    state.nativePrevious = stored.assessment;
    state.nativePreviousSummary = stored.summary;
    return stored;
  } catch (error) {
    state.nativeBaselineId = null;
    state.nativePrevious = null;
    state.nativePreviousSummary = null;
    console.warn("No se pudo cargar la línea base del assessment", error);
    return null;
  } finally {
    state.nativePreviousLoading = false;
  }
}

async function openNativeAssessment(id) {
  try {
    const stored = await api.getNativeAssessment(id);
    state.nativeReport = stored.assessment;
    state.nativeError = "";
    state.nativeCurrentHistoryId = id;
    state.nativeRetestRepo = null;
    await loadNativeHistory();
    const baselineId = baselineIdFor(id, stored.summary);
    await loadNativeBaseline(baselineId);
    pushToast({
      kind: "info",
      title: "Assessment nativo cargado",
      message: `#${id} · ${formatDate(stored.summary.createdAt)} · ${stored.summary.findingsCount} hallazgo(s).`,
    });
  } catch (error) {
    pushToast({
      kind: "error",
      title: "No se pudo abrir el assessment nativo",
      message: errorMessage(error),
    });
  }
}

async function deleteNativeAssessment(id) {
  try {
    await api.deleteNativeAssessment(id);
    if (state.nativeCurrentHistoryId === id) state.nativeCurrentHistoryId = null;
    if (state.nativeBaselineId === id) {
      state.nativeBaselineId = null;
      state.nativePrevious = null;
      state.nativePreviousSummary = null;
    }
    await loadNativeHistory();
    pushToast({ kind: "info", title: "Assessment nativo eliminado del historial" });
  } catch (error) {
    pushToast({
      kind: "error",
      title: "No se pudo eliminar el assessment nativo",
      message: errorMessage(error),
    });
  }
}

async function clearNativeHistory() {
  try {
    const removed = await api.clearNativeAssessments(null);
    state.nativeHistory = [];
    state.nativeCurrentHistoryId = null;
    state.nativeBaselineId = null;
    state.nativePrevious = null;
    state.nativePreviousSummary = null;
    pushToast({
      kind: "info",
      title: "Historial nativo depurado",
      message: removed === 1 ? "Se eliminó 1 assessment." : `Se eliminaron ${removed} assessments.`,
    });
  } catch (error) {
    pushToast({
      kind: "error",
      title: "No se pudo limpiar el historial nativo",
      message: errorMessage(error),
    });
  }
}

async function retestNativeAssessment(id) {
  try {
    const stored = await api.getNativeAssessment(id);
    const storedOptions = stored.options || {};
    for (const key of Object.keys(state.nativeOptions)) {
      if (key in storedOptions) state.nativeOptions[key] = Boolean(storedOptions[key]);
    }
    if (storedOptions.networkOptions) {
      const network = storedOptions.networkOptions;
      state.network.host = network.host || "";
      state.network.portsText = Array.isArray(network.ports) ? network.ports.join(",") : "";
      state.network.timeoutMs = network.timeoutMs ?? 600;
    }
    if (storedOptions.browserOptions) {
      const browser = storedOptions.browserOptions;
      if (Array.isArray(browser.params)) state.browser.paramsText = browser.params.join(",");
      if (typeof browser.hashProbe === "boolean") state.browser.hashProbe = browser.hashProbe;
      if (typeof browser.postMessageProbe === "boolean") state.browser.postMessageProbe = browser.postMessageProbe;
      if (browser.maxProbes != null) state.browser.maxProbes = browser.maxProbes;
    }
    if (storedOptions.gitOptions) {
      state.git.base = storedOptions.gitOptions.base || "";
      state.git.head = storedOptions.gitOptions.head || "";
    }
    const target = stored.summary.target || "";
    const repo = stored.summary.repo || null;
    const targetChanged = target !== String(state.pentestTarget || "").trim();
    state.pentestTarget = target;
    if (targetChanged) state.pentestAuthorized = false;
    state.nativeRetestRepo = repo;
    await loadNativeHistory();
    if (!state.pentestAuthorized) {
      pushToast({
        kind: "warning",
        title: "Retest dirigido preparado",
        message: `Se cargaron el objetivo, los módulos y la configuración del assessment #${id}. Confirma la autorización y pulsa «Ejecutar análisis nativo» para comparar contra esa línea base.`,
      });
      return null;
    }
    return await runNativeScan({ target: target || null, repo, baselineId: id });
  } catch (error) {
    pushToast({
      kind: "error",
      title: "No se pudo preparar el retest dirigido",
      message: errorMessage(error),
    });
    return null;
  }
}

async function runNativeScan(overrides = {}) {
  if (state.nativeRunning) return null;
  const safeOverrides = overrides && typeof overrides === "object" ? overrides : {};
  const target = String(
    safeOverrides.target !== undefined ? safeOverrides.target ?? "" : state.pentestTarget || "",
  ).trim();
  const defaultRepo = (state.report?.root || state.repoPath || "").trim();
  const repo =
    (safeOverrides.repo !== undefined
      ? String(safeOverrides.repo || "")
      : state.nativeRetestRepo || defaultRepo
    ).trim() || null;
  const options = { ...state.nativeOptions };
  const anyOption = Object.values(options).some(Boolean);
  if (!anyOption) {
    pushToast({
      kind: "warning",
      title: "Activa al menos un módulo",
      message: "Selecciona al menos un módulo nativo (HTTP, WordPress, red/TLS/contenedores, whitebox, secretos/Git, SCA, navegador o autorización).",
    });
    return null;
  }
  if (!target && !repo) {
    pushToast({
      kind: "warning",
      title: "Indica un objetivo",
      message: "Escribe una URL http(s) o escanea/abre un repositorio para usar los módulos de código.",
    });
    return null;
  }
  if (!state.pentestAuthorized) {
    pushToast({
      kind: "warning",
      title: "Confirma la autorización",
      message: "Marca la casilla de autorización para ejecutar el análisis nativo sobre este objetivo.",
    });
    return null;
  }
  if (options.authz) {
    try {
      options.advanced = buildAdvancedConfig();
    } catch (error) {
      pushToast({
        kind: "warning",
        title: "Configuración avanzada inválida",
        message: errorMessage(error),
      });
      return null;
    }
  }
  if (options.network) {
    options.networkOptions = buildNetworkOptions();
  }
  if (options.gitDiff) {
    options.gitOptions = buildGitOptions();
  }
  if (options.browser) {
    try {
      options.browserOptions = buildBrowserOptions();
    } catch (error) {
      pushToast({
        kind: "warning",
        title: "Configuración de navegador inválida",
        message: errorMessage(error),
      });
      return null;
    }
  }
  state.nativeRunning = true;
  state.nativeCancelRequested = false;
  state.nativeError = "";
  try {
    const report = await api.runNativeScan({
      target: target || null,
      repo,
      options,
      authorized: state.pentestAuthorized,
    });
    const wasCancelled = state.nativeCancelRequested;
    state.nativeReport = report;
    state.nativeCurrentHistoryId = null;
    await loadNativeHistory();
    const reportTarget = report.target || null;
    const reportRepo = report.repo || null;
    const currentEntry =
      state.nativeHistory.find(
        (entry) =>
          nativeScopeMatches(entry, reportTarget, reportRepo) &&
          entry.createdAt === report.generatedAt,
      ) ||
      state.nativeHistory.find((entry) => nativeScopeMatches(entry, reportTarget, reportRepo));
    if (currentEntry) state.nativeCurrentHistoryId = currentEntry.id;
    let baselineId = safeOverrides.baselineId || null;
    if (!baselineId && currentEntry) baselineId = baselineIdFor(currentEntry.id, currentEntry);
    if (!baselineId && !currentEntry) {
      baselineId =
        state.nativeHistory.find((entry) => nativeScopeMatches(entry, reportTarget, reportRepo))?.id || null;
    }
    if (baselineId) {
      await loadNativeBaseline(baselineId);
    } else {
      state.nativeBaselineId = null;
      state.nativePrevious = null;
      state.nativePreviousSummary = null;
    }
    state.nativeRetestRepo = null;
    pushToast({
      kind: report.findings.length ? "warning" : "success",
      title: wasCancelled ? "Análisis nativo detenido" : "Análisis nativo completado",
      message: `${report.findings.length} hallazgo(s) en ${report.durationMs} ms · ${report.modules.length} módulo(s).${wasCancelled ? " Se conservaron los resultados parciales." : ""}`,
    });
    return report;
  } catch (error) {
    state.nativeError = errorMessage(error);
    pushToast({
      kind: "error",
      title: "No se pudo completar el análisis nativo",
      message: state.nativeError,
    });
    return null;
  } finally {
    state.nativeRunning = false;
    state.nativeCancelRequested = false;
  }
}

async function exportNativeReport(format) {
  if (!state.nativeReport || state.nativeExporting) return;
  const extension = ["json", "md", "html", "sarif"].includes(format) ? format : "json";
  const label =
    extension === "md" ? "Markdown" : extension === "html" ? "HTML" : extension === "sarif" ? "SARIF" : "JSON";
  state.nativeExporting = format;
  try {
    const contents = buildNativeExport(format, {
      assessment: state.nativeReport,
      controls: state.pack?.controls || [],
      historyId: state.nativeCurrentHistoryId,
      hypothesisLedger: state.hypotheses,
    });
    const target = await api.saveFile({
      defaultPath: nativeExportName(state.nativeReport, extension),
      filters: [{ name: `Assessment nativo ${label}`, extensions: [extension] }],
    });
    if (!target) return;
    const finalPath = ensureExtension(target, extension);
    await api.writeTextFile(finalPath, contents);
    pushToast({
      kind: "success",
      title: `Assessment nativo ${label} exportado`,
      message: finalPath,
    });
  } catch (error) {
    pushToast({
      kind: "error",
      title: "No se pudo exportar el assessment nativo",
      message: errorMessage(error),
    });
  } finally {
    state.nativeExporting = "";
  }
}

async function cancelNativeScan() {
  if (!state.nativeRunning) return;
  state.nativeCancelRequested = true;
  try {
    await api.cancelNativeScan();
  } catch {
    /* si el backend no está disponible el análisis terminará por sí solo */
  }
  pushToast({
    kind: "info",
    title: "Cancelación solicitada",
    message: "El análisis avanzado se detendrá tras la solicitud en curso y devolverá resultados parciales.",
  });
}

function applyRoutesAsEndpoints() {
  const routes = state.nativeReport?.routes || [];
  if (!routes.length) {
    pushToast({
      kind: "info",
      title: "Sin rutas del análisis",
      message: "Activa Whitebox multi-stack y analiza un repositorio para obtener rutas del código.",
    });
    return;
  }
  const lines = [];
  for (const route of routes.slice(0, 60)) {
    const routePath = String(route.path || "").trim();
    if (!routePath.startsWith("/")) continue;
    const method = String(route.method || "GET").toUpperCase();
    if (method === "RESOURCES") {
      lines.push(`GET ${routePath}`);
      lines.push(`GET ${routePath}/:id`);
    } else if (method === "RESOURCE" || method === "GET" || method === "HEAD") {
      lines.push(`GET ${routePath}`);
    }
    // Los verbos de escritura se omiten a propósito: el usuario los agrega manualmente.
  }
  const unique = [...new Set(lines)];
  if (!unique.length) {
    pushToast({
      kind: "info",
      title: "Sin rutas GET",
      message: "El análisis no devolvió rutas GET; agrega los endpoints manualmente.",
    });
    return;
  }
  state.advanced.endpointsText = unique.join("\n");
  pushToast({
    kind: "success",
    title: "Rutas cargadas",
    message: `${unique.length} endpoint(s) GET aproximados. Revisa la lista y agrega manualmente los métodos de escritura que quieras probar.`,
  });
}

async function importSession(slot) {
  const label = slot === "B" ? "B" : "A";
  try {
    const path = await api.pickEvidence(`Elegir sesión JSON para la sesión ${label}`);
    if (!path) return;
    const content = await api.readTextFile(path);
    if (label === "B") state.advanced.sessionBText = content;
    else state.advanced.sessionAText = content;
    pushToast({
      kind: "success",
      title: `Sesión ${label} importada`,
      message: "Revisa el contenido y la autorización antes de ejecutar el módulo.",
    });
  } catch (error) {
    pushToast({
      kind: "error",
      title: "No se pudo importar la sesión",
      message: errorMessage(error),
    });
  }
}

function pentestItemState(itemId) {
  const current = state.pentestStates[itemId];
  return {
    status: current?.status || "pending",
    note: current?.note || "",
    savedAt: current?.savedAt || null,
  };
}

async function updatePentestState(itemId, patch) {
  const scope = pentestScope();
  const previous = state.pentestStates[itemId] ? { ...state.pentestStates[itemId] } : null;
  const next = {
    status: previous?.status || "pending",
    note: previous?.note || "",
    updatedAt: previous?.updatedAt || null,
    ...patch,
  };
  state.pentestStates[itemId] = next;
  try {
    const updatedAt = await api.savePentestState({
      repo: scope,
      item: itemId,
      status: next.status,
      note: next.note || null,
    });
    const stamp = Date.now();
    const live = state.pentestStates[itemId];
    if (live && live.status === next.status && live.note === next.note) {
      state.pentestStates[itemId] = { ...live, updatedAt, savedAt: stamp };
    }
    window.setTimeout(() => {
      const current = state.pentestStates[itemId];
      if (current && current.savedAt === stamp) {
        state.pentestStates[itemId] = { ...current, savedAt: null };
      }
    }, 2200);
  } catch (error) {
    if (previous) {
      state.pentestStates[itemId] = previous;
    } else {
      delete state.pentestStates[itemId];
    }
    pushToast({
      kind: "error",
      title: "No se pudo guardar el checklist de pentesting",
      message: errorMessage(error),
    });
  }
}

async function setPentestStatus(itemId, status) {
  await updatePentestState(itemId, { status });
}

async function savePentestNote(itemId, note) {
  if (pentestItemState(itemId).note === note) return;
  await updatePentestState(itemId, { note });
}

// ---------------------------------------------------------------------------
// Ledger de hipotesis ruta -> controlador -> sink (F2), persistido por repo.
// ---------------------------------------------------------------------------

function hypothesisState(key) {
  const current = state.hypotheses[key];
  return {
    status: current?.status || "open",
    note: current?.note || "",
    savedAt: current?.savedAt || null,
  };
}

async function loadHypotheses() {
  const scope = pentestScope();
  try {
    const list = await api.listHypotheses(scope);
    if (pentestScope() !== scope) return;
    const map = {};
    for (const item of list || []) {
      map[item.hypothesisKey] = {
        status: item.status,
        note: item.note || "",
        updatedAt: item.updatedAt,
      };
    }
    state.hypotheses = map;
  } catch (error) {
    console.warn("No se pudo cargar el ledger de hipótesis", error);
  }
}

async function updateHypothesisState(key, patch) {
  const scope = pentestScope();
  const previous = state.hypotheses[key] ? { ...state.hypotheses[key] } : null;
  const next = {
    status: previous?.status || "open",
    note: previous?.note || "",
    updatedAt: previous?.updatedAt || null,
    ...patch,
  };
  state.hypotheses[key] = next;
  try {
    const updatedAt = await api.saveHypothesisState({
      repo: scope,
      key,
      status: next.status,
      note: next.note || null,
    });
    const stamp = Date.now();
    const live = state.hypotheses[key];
    if (live && live.status === next.status && live.note === next.note) {
      state.hypotheses[key] = { ...live, updatedAt, savedAt: stamp };
    }
    window.setTimeout(() => {
      const current = state.hypotheses[key];
      if (current && current.savedAt === stamp) {
        state.hypotheses[key] = { ...current, savedAt: null };
      }
    }, 2200);
  } catch (error) {
    if (previous) {
      state.hypotheses[key] = previous;
    } else {
      delete state.hypotheses[key];
    }
    pushToast({
      kind: "error",
      title: "No se pudo guardar la hipótesis",
      message: errorMessage(error),
    });
  }
}

async function setHypothesisStatus(key, status) {
  await updateHypothesisState(key, { status });
}

async function saveHypothesisNote(key, note) {
  if (hypothesisState(key).note === note) return;
  await updateHypothesisState(key, { note });
}

export const actions = {
  init,
  pushToast,
  dismissToast,
  toggleTheme,
  setView,
  closeDrawers,
  openFinding,
  openControl,
  openExport,
  closeExport,
  openUpdateDialog,
  closeUpdateDialog,
  checkForUpdates,
  installUpdate,
  pickRepo,
  scan,
  cancelScan,
  rescan,
  openScan,
  refreshHistory,
  deleteHistory,
  clearHistory,
  updateControl,
  setControlStatus,
  saveControlNote,
  attachEvidence,
  clearEvidence,
  openPath,
  revealPath,
  openUrl,
  copyText,
  loadGraph,
  selectGraphNode,
  loadPentestData,
  loadPentestStates,
  loadAdvisoriesStatus,
  importAdvisories,
  updateAdvisoriesFromUrl,
  clearImportedAdvisories,
  runNativeScan,
  cancelNativeScan,
  exportNativeReport,
  loadNativeHistory,
  loadNativeBaseline,
  openNativeAssessment,
  deleteNativeAssessment,
  clearNativeHistory,
  retestNativeAssessment,
  clearNativeReport,
  setNativeOption,
  setAdvancedField,
  setAdvancedCheck,
  setNetworkField,
  setGitField,
  setBrowserField,
  setBrowserCheck,
  applyRoutesAsEndpoints,
  importSession,
  setPentestTarget,
  setPentestAuthorized,
  setPentestStatus,
  savePentestNote,
  loadHypotheses,
  hypothesisState,
  setHypothesisStatus,
  saveHypothesisNote,
  pentestItemState,
};
