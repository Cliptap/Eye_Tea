import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";

export const isTauri =
  typeof window !== "undefined" && typeof window.__TAURI_INTERNALS__ !== "undefined";

let mockPromise = null;
let pendingUpdate = null;

async function getMock() {
  if (!mockPromise) {
    mockPromise = import("./mock/backend.js").then((module) => module.createMockBackend());
  }
  return mockPromise;
}

async function call(command, args = {}) {
  if (!isTauri) {
    // En desarrollo, sin Tauri, se usa un backend simulado para previsualizar la UI.
    if (import.meta.env.DEV) {
      const mock = await getMock();
      return mock.invoke(command, args);
    }
  }
  return invoke(command, args);
}

export const api = {
  isTauri,

  runScan: (path) => call("run_scan", { path }),
  cancelScan: () => call("cancel_scan"),

  getPackInfo: () => call("get_pack_info"),
  listControls: (repo) => call("list_controls", { repo }),
  saveControlStatus: ({ repo, control, status, note, evidence }) =>
    call("save_control_status", { repo, control, status, note: note ?? null, evidence: evidence ?? null }),

  listHistory: (repo = null) => call("list_history", { repo }),
  getScan: (id) => call("get_scan", { id }),
  deleteScan: (id) => call("delete_scan", { id }),
  clearHistory: (repo = null) => call("clear_history", { repo }),

  writeTextFile: (path, contents) => call("write_text_file", { path, contents }),
  openPath: (path) => call("open_path", { path }),
  revealPath: (path) => call("reveal_path", { path }),
  openUrl: (url) => call("open_url", { url }),

  getRepoGraph: (root, findings) => call("get_repo_graph", { root, findings }),
  getPentestPack: () => call("get_pentest_pack"),
  runNativeScan: ({ target, repo, options, authorized }) =>
    call("run_native_scan", {
      target: target ?? null,
      repo: repo ?? null,
      options,
      authorized: Boolean(authorized),
    }),
  cancelNativeScan: () => call("cancel_native_scan"),
  listNativeAssessments: (repo = null) => call("list_native_assessments", { repo }),
  getNativeAssessment: (id) => call("get_native_assessment", { id }),
  deleteNativeAssessment: (id) => call("delete_native_assessment", { id }),
  clearNativeAssessments: (repo = null) => call("clear_native_assessments", { repo }),
  readTextFile: (path) => call("read_text_file", { path }),
  getPentestStates: (repo) => call("get_pentest_states", { repo: repo ?? null }),
  savePentestState: ({ repo, item, status, note }) =>
    call("save_pentest_state", { repo: repo ?? null, item, status, note: note ?? null }),
  listHypotheses: (repo) => call("list_hypotheses", { repo: repo ?? null }),
  saveHypothesisState: ({ repo, key, status, note }) =>
    call("save_hypothesis_state", { repo: repo ?? null, key, status, note: note ?? null }),
  async getAppVersion() {
    if (!isTauri) return "0.13.0";
    const { getVersion } = await import("@tauri-apps/api/app");
    return getVersion();
  },
  async checkAppUpdate() {
    if (!isTauri) {
      return {
        available: false,
        configured: false,
        currentVersion: "0.13.0",
        version: "0.13.0",
        date: null,
        body: "",
      };
    }
    const { check } = await import("@tauri-apps/plugin-updater");
    const currentVersion = await this.getAppVersion();
    const update = await check();
    pendingUpdate = update || null;
    if (!update) {
      return {
        available: false,
        configured: true,
        currentVersion,
        version: currentVersion,
        date: null,
        body: "",
      };
    }
    return {
      available: true,
      configured: true,
      currentVersion,
      version: update.version,
      date: update.date || null,
      body: update.body || "",
    };
  },
  async downloadAndInstallAppUpdate(onProgress) {
    if (!isTauri) throw new Error("El actualizador solo está disponible en la app de escritorio.");
    if (!pendingUpdate) throw new Error("No hay una actualización pendiente; busca actualizaciones nuevamente.");
    let downloaded = 0;
    let total = 0;
    await pendingUpdate.downloadAndInstall((event) => {
      if (event.event === "Started") {
        total = Number(event.data?.contentLength) || 0;
        onProgress?.({ phase: "started", downloaded, total });
      } else if (event.event === "Progress") {
        downloaded += Number(event.data?.chunkLength) || 0;
        onProgress?.({ phase: "progress", downloaded, total });
      } else if (event.event === "Finished") {
        onProgress?.({ phase: "finished", downloaded, total });
      }
    });
  },
  async relaunchApp() {
    if (!isTauri) return;
    const { relaunch } = await import("@tauri-apps/plugin-process");
    await relaunch();
  },
  getAdvisoriesStatus: () => call("get_advisories_status"),
  importAdvisoriesFile: (path) => call("import_advisories_file", { path }),
  updateAdvisoriesFromUrl: (url) => call("update_advisories_from_url", { url }),
  clearImportedAdvisories: () => call("clear_imported_advisories"),

  async pickRepo() {
    if (!isTauri) {
      const mock = await getMock();
      return mock.pickRepo();
    }
    const selected = await open({
      directory: true,
      multiple: false,
      title: "Elegir repositorio para escanear",
    });
    return typeof selected === "string" && selected ? selected : null;
  },

  async pickEvidence(title = "Elegir archivo de evidencia") {
    if (!isTauri) {
      const mock = await getMock();
      return mock.pickEvidence(title);
    }
    const selected = await open({ multiple: false, title });
    return typeof selected === "string" && selected ? selected : null;
  },

  async saveFile({ defaultPath, filters }) {
    if (!isTauri) {
      const mock = await getMock();
      return mock.saveFile({ defaultPath, filters });
    }
    const target = await save({ defaultPath, filters });
    return typeof target === "string" && target ? target : null;
  },

  async onScanProgress(handler) {
    if (!isTauri) {
      const mock = await getMock();
      return mock.onScanProgress(handler);
    }
    return listen("scan-progress", (event) => handler(event.payload));
  },
};
