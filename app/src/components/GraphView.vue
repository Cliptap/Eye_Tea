<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from "vue";
import Icon from "./Icon.vue";
import WelcomeView from "./WelcomeView.vue";
import { actions, state } from "../store.js";
import {
  basename,
  formatBytes,
  formatNumber,
  severityClass,
  severityLabel,
  truncate,
} from "../lib/format.js";

const WORLD_WIDTH = 1000;
const WORLD_HEIGHT = 620;
const MAX_NODES = 240;

const ANCHORS = {
  frontend: [200, 250],
  backend: [590, 235],
  data: [820, 430],
  shared: [450, 470],
  tests: [230, 500],
  infra: [810, 105],
  other: [450, 90],
};

const CONTROL_GUIDANCE = {
  "CORE-CHECK-001": "Aplica medidas técnicas y organizativas adecuadas al riesgo: minimización, enmascarado, seudonimización o cifrado según corresponda.",
  "CORE-CHECK-002": "Evita exponer datos personales en logs, respuestas, caché o archivos; enmascara o hashea, cifra en tránsito/reposo y rota los secretos comprometidos.",
  "CORE-CHECK-003": "Restringe respuestas de administración y verifica autenticación y autorización; devuelve solo los campos estrictamente necesarios.",
  "CORE-CHECK-004": "Define intervención humana, explicación y revisión de decisiones automatizadas con efectos significativos.",
  "CORE-CHECK-005": "Documenta la base de licitud por finalidad y registra consentimientos con versión, fecha y revocación.",
  "CORE-CHECK-006": "Atiende solicitudes de derechos en plazo (30 + 30 días; 2 días hábiles para bloqueo), conserva prueba de la respuesta y no borres físicamente dentro de la retención.",
  "CORE-CHECK-007": "Publica y versiona la política de tratamiento con todos los contenidos del Art. 14° ter.",
  "CORE-CHECK-008": "Mantén registro de incidentes y procedimiento de notificación a la Agencia y a los titulares cuando corresponda.",
  "CORE-CHECK-009": "Realiza la evaluación de impacto antes de iniciar tratamientos de alto riesgo.",
  "CORE-CHECK-010": "Documenta el encargo o cesión (Art. 15° bis), minimiza los datos enviados y verifica subencargos.",
  "CORE-CHECK-011": "Registra cada transferencia internacional con país de destino y base de adecuación o garantía contractual.",
  "CORE-CHECK-012": "Implementa control de edad (14 y 16), consentimiento parental y análisis del interés superior.",
  "CORE-CHECK-013": "Define un calendario de retención por finalidad (6 años para facturación) y purga o anonimiza solo al vencer el plazo.",
};

const svgRef = ref(null);
const graph = computed(() => state.graph);
const layerFilter = ref("all");
const onlyFlow = ref(false);
const search = ref("");
const zoom = ref(1);
const pan = ref({ x: 0, y: 0 });
const hoveredId = ref(null);
const layoutPositions = ref({});
let drag = null;

const selectedNode = computed(() => {
  if (!state.selectedGraphNodeId || !graph.value) return null;
  return graph.value.nodes.find((node) => node.id === state.selectedGraphNodeId) || null;
});

const baseNodes = computed(() => {
  const nodes = graph.value?.nodes || [];
  if (nodes.length <= MAX_NODES) return nodes;
  const priority = [...nodes].sort((a, b) => {
    const prime = (b.findings > 0 ? 1 : 0) - (a.findings > 0 ? 1 : 0);
    if (prime !== 0) return prime;
    const flowA = a.flowDepth === null ? 9 : a.flowDepth;
    const flowB = b.flowDepth === null ? 9 : b.flowDepth;
    if (flowA !== flowB) return flowA - flowB;
    const degreeDiff = b.imports + b.importedBy - (a.imports + a.importedBy);
    if (degreeDiff !== 0) return degreeDiff;
    return a.id.localeCompare(b.id);
  });
  return priority.slice(0, MAX_NODES);
});

const locallyTruncated = computed(() => (graph.value?.nodes?.length || 0) > baseNodes.value.length);

const filteredNodes = computed(() => {
  let nodes = baseNodes.value;
  if (layerFilter.value !== "all") {
    nodes = nodes.filter((node) => node.layer === layerFilter.value);
  }
  if (onlyFlow.value) {
    nodes = nodes.filter((node) => node.flowDepth !== null);
  }
  const query = search.value.trim().toLowerCase();
  if (query) {
    const pool = nodes;
    const ids = new Set();
    for (const node of pool) {
      const haystack = [node.id, node.label, ...(node.controls || []), ...(node.flowControls || [])]
        .join(" ")
        .toLowerCase();
      if (haystack.includes(query)) ids.add(node.id);
    }
    if (ids.size) {
      const poolIds = new Set(pool.map((node) => node.id));
      for (const edge of graph.value?.edges || []) {
        if (ids.has(edge.source) && poolIds.has(edge.target)) ids.add(edge.target);
        if (ids.has(edge.target) && poolIds.has(edge.source)) ids.add(edge.source);
      }
    }
    nodes = pool.filter((node) => ids.has(node.id));
  }
  return nodes;
});

const filteredEdges = computed(() => {
  const ids = new Set(filteredNodes.value.map((node) => node.id));
  return (graph.value?.edges || []).filter((edge) => ids.has(edge.source) && ids.has(edge.target));
});

const layerFilters = computed(() => {
  const layers = graph.value?.layers || [];
  return [
    { layer: "all", label: "Todas", count: graph.value?.nodes?.length || 0 },
    ...layers.map((item) => ({ layer: item.layer, label: item.label, count: item.files })),
  ];
});

const stats = computed(() => {
  const nodes = graph.value?.nodes || [];
  const edges = graph.value?.edges || [];
  return {
    files: nodes.length,
    edges: edges.length,
    primary: nodes.filter((node) => node.findings > 0).length,
    flow: nodes.filter((node) => node.flowDepth !== null && node.flowDepth > 0).length,
    isolated: nodes.filter((node) => node.imports === 0 && node.importedBy === 0).length,
  };
});

const focusId = computed(() => hoveredId.value || state.selectedGraphNodeId || null);

const focusSet = computed(() => {
  const id = focusId.value;
  if (!id || !graph.value) return null;
  const set = new Set([id]);
  for (const edge of graph.value.edges) {
    if (edge.source === id) set.add(edge.target);
    if (edge.target === id) set.add(edge.source);
  }
  return set;
});

function hashString(value) {
  let hash = 2166136261;
  for (let index = 0; index < value.length; index += 1) {
    hash ^= value.charCodeAt(index);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

function seeded(id, salt) {
  return (hashString(`${id}#${salt}`) % 10000) / 10000;
}

function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

function radiusFor(node) {
  const degree = (node.imports || 0) + (node.importedBy || 0);
  return 11 + Math.min(5, degree * 1.1) + Math.min(10, (node.findings || 0) * 1.6);
}

function computeLayout(nodes, edges) {
  const positions = {};
  const velocities = {};
  const ids = nodes.map((node) => node.id);
  const idSet = new Set(ids);
  const sorted = [...nodes].sort((a, b) => a.id.localeCompare(b.id));

  for (const node of sorted) {
    const anchor = ANCHORS[node.layer] || ANCHORS.other;
    const angle = seeded(node.id, 1) * Math.PI * 2;
    const radius = 24 + seeded(node.id, 2) * 105;
    positions[node.id] = {
      x: clamp(anchor[0] + Math.cos(angle) * radius * 1.2, 58, WORLD_WIDTH - 58),
      y: clamp(anchor[1] + Math.sin(angle) * radius * 0.8, 50, WORLD_HEIGHT - 50),
    };
    velocities[node.id] = { x: 0, y: 0 };
  }

  const pairs = edges.filter((edge) => idSet.has(edge.source) && idSet.has(edge.target));
  const iterations = nodes.length <= 60 ? 360 : nodes.length <= 140 ? 240 : 170;

  for (let iteration = 0; iteration < iterations; iteration += 1) {
    for (const id of ids) {
      velocities[id].x = 0;
      velocities[id].y = 0;
    }
    for (let i = 0; i < sorted.length; i += 1) {
      const a = sorted[i];
      const pa = positions[a.id];
      for (let j = i + 1; j < sorted.length; j += 1) {
        const b = sorted[j];
        const pb = positions[b.id];
        let dx = pb.x - pa.x;
        let dy = pb.y - pa.y;
        let dist2 = dx * dx + dy * dy;
        if (dist2 < 1) {
          dx = (seeded(a.id, j) - 0.5) * 2;
          dy = (seeded(b.id, i) - 0.5) * 2;
          dist2 = 1;
        }
        const dist = Math.sqrt(dist2);
        const force = 6500 / Math.max(dist2, 260);
        const fx = (dx / dist) * force;
        const fy = (dy / dist) * force;
        velocities[a.id].x -= fx;
        velocities[a.id].y -= fy;
        velocities[b.id].x += fx;
        velocities[b.id].y += fy;
        if (dist < 46) {
          const push = (46 - dist) * 0.14;
          velocities[a.id].x -= (dx / dist) * push;
          velocities[a.id].y -= (dy / dist) * push;
          velocities[b.id].x += (dx / dist) * push;
          velocities[b.id].y += (dy / dist) * push;
        }
      }
    }
    for (const edge of pairs) {
      const pa = positions[edge.source];
      const pb = positions[edge.target];
      const dx = pb.x - pa.x;
      const dy = pb.y - pa.y;
      const dist = Math.max(1, Math.hypot(dx, dy));
      const desired = edge.flow ? 86 : 104;
      const force = (dist - desired) * 0.0085;
      const fx = (dx / dist) * force;
      const fy = (dy / dist) * force;
      velocities[edge.source].x += fx;
      velocities[edge.source].y += fy;
      velocities[edge.target].x -= fx;
      velocities[edge.target].y -= fy;
    }
    for (const node of sorted) {
      const anchor = ANCHORS[node.layer] || ANCHORS.other;
      const pos = positions[node.id];
      const vel = velocities[node.id];
      vel.x += (anchor[0] - pos.x) * 0.007;
      vel.y += (anchor[1] - pos.y) * 0.007;
      vel.x *= 0.8;
      vel.y *= 0.8;
      pos.x = clamp(pos.x + vel.x, 54, WORLD_WIDTH - 54);
      pos.y = clamp(pos.y + vel.y, 46, WORLD_HEIGHT - 46);
    }
  }

  const rounded = {};
  for (const id of ids) {
    rounded[id] = { x: Math.round(positions[id].x * 10) / 10, y: Math.round(positions[id].y * 10) / 10 };
  }
  return rounded;
}

watch(
  [filteredNodes, filteredEdges],
  () => {
    layoutPositions.value = computeLayout(filteredNodes.value, filteredEdges.value);
    zoom.value = 1;
    pan.value = { x: 0, y: 0 };
  },
  { immediate: true },
);

const renderedNodes = computed(() => {
  const positions = layoutPositions.value;
  const focus = focusSet.value;
  const focusOn = Boolean(focusId.value);
  return filteredNodes.value
    .filter((node) => positions[node.id])
    .map((node) => {
      const pos = positions[node.id];
      const isSelected = state.selectedGraphNodeId === node.id;
      const inFocus = focus ? focus.has(node.id) : true;
      return {
        ...node,
        x: pos.x,
        y: pos.y,
        r: radiusFor(node),
        isSelected,
        isHovered: hoveredId.value === node.id,
        dimmed: focusOn && !inFocus,
      };
    });
});

const renderedEdges = computed(() => {
  const ids = new Set(filteredNodes.value.map((node) => node.id));
  const positions = layoutPositions.value;
  const focus = focusId.value;
  return (graph.value?.edges || [])
    .filter((edge) => ids.has(edge.source) && ids.has(edge.target))
    .map((edge) => {
      const source = positions[edge.source];
      const target = positions[edge.target];
      if (!source || !target) return null;
      const highlighted = focus && (edge.source === focus || edge.target === focus);
      const dimmed = focus && !highlighted;
      return { ...edge, key: `${edge.source}->${edge.target}`, x1: source.x, y1: source.y, x2: target.x, y2: target.y, highlighted, dimmed };
    })
    .filter(Boolean);
});

function showLabel(node) {
  if (filteredNodes.value.length <= 36) return true;
  if (node.findings > 0 || node.flowDepth !== null) return true;
  if (zoom.value >= 1.25) return true;
  const focus = focusSet.value;
  return focus ? focus.has(node.id) : false;
}

const selectedFindings = computed(() => {
  if (!selectedNode.value || !state.report) return [];
  return state.report.findings.filter((finding) => finding.file === selectedNode.value.id);
});

const selectedNeighbors = computed(() => {
  const id = selectedNode.value?.id;
  if (!id || !graph.value) return { outgoing: [], incoming: [] };
  const byId = new Map(graph.value.nodes.map((node) => [node.id, node]));
  const outgoing = [];
  const incoming = [];
  for (const edge of graph.value.edges) {
    if (edge.source === id && byId.has(edge.target)) outgoing.push(byId.get(edge.target));
    if (edge.target === id && byId.has(edge.source)) incoming.push(byId.get(edge.source));
  }
  return { outgoing, incoming };
});

function controlInfo(controlId) {
  return (
    state.pack?.controls?.find((control) => control.id === controlId) ||
    state.controls.find((control) => control.id === controlId) ||
    null
  );
}

const selectedControls = computed(() => {
  const node = selectedNode.value;
  if (!node) return [];
  const ids = node.findings > 0 ? node.controls || [] : node.flowControls || [];
  return ids.map((controlId) => {
    const info = controlInfo(controlId);
    const summary = state.report?.controls?.find((control) => control.id === controlId);
    const findings =
      node.findings > 0
        ? state.report.findings.filter(
            (finding) => finding.file === node.id && finding.control_id === controlId,
          )
        : [];
    const source = info?.legalSources?.[0];
    return {
      id: controlId,
      title: info?.title || summary?.title || controlId,
      severity: info?.severity || summary?.severity || "INFO",
      mode: info?.mode || summary?.mode || "automatic",
      reference: source ? `${source.lawName || source.law} · ${source.article}` : "Ley 21.719",
      guidance: CONTROL_GUIDANCE[controlId] || "Revisa la ficha del control para las acciones de remediación.",
      findings,
    };
  });
});

function nodeReason(node) {
  if (node.findings > 0) {
    return `Archivo con ${node.findings} ${node.findings === 1 ? "hallazgo" : "hallazgos"}; severidad máxima ${severityLabel(node.maxSeverity)}.`;
  }
  if (node.flowDepth === 1) {
    return "Alcance de flujo (profundidad 1): importa o es importado directamente por un archivo con hallazgos.";
  }
  if (node.flowDepth === 2) {
    return "Alcance de flujo (profundidad 2): está a dos saltos de importación de un archivo con hallazgos.";
  }
  return "Sin hallazgos propios ni relación de importación cercana con un archivo con hallazgos.";
}

function absolutePath(node) {
  if (!node || !state.report) return "";
  const root = String(state.report.root).replace(/[\\/]+$/, "");
  const separator = root.includes("\\") ? "\\" : "/";
  return `${root}${separator}${node.id.split("/").join(separator)}`;
}

function selectNode(id) {
  actions.selectGraphNode(id);
}

function resetView() {
  zoom.value = 1;
  pan.value = { x: 0, y: 0 };
}

function viewBoxPoint(event) {
  const svg = svgRef.value;
  if (!svg) return { x: 0, y: 0 };
  const point = svg.createSVGPoint();
  point.x = event.clientX;
  point.y = event.clientY;
  const matrix = svg.getScreenCTM();
  if (!matrix) return { x: 0, y: 0 };
  const mapped = point.matrixTransform(matrix.inverse());
  return { x: mapped.x, y: mapped.y };
}

function onBackgroundPointerDown(event) {
  if (event.button !== 0) return;
  const point = viewBoxPoint(event);
  drag = {
    type: "pan",
    startVb: point,
    startPan: { ...pan.value },
    startClient: { x: event.clientX, y: event.clientY },
    moved: false,
  };
}

function onNodePointerDown(event, node) {
  if (event.button !== 0) return;
  const point = viewBoxPoint(event);
  const worldX = (point.x - pan.value.x) / zoom.value;
  const worldY = (point.y - pan.value.y) / zoom.value;
  const pos = layoutPositions.value[node.id];
  if (!pos) return;
  drag = {
    type: "node",
    id: node.id,
    offsetX: worldX - pos.x,
    offsetY: worldY - pos.y,
    startClient: { x: event.clientX, y: event.clientY },
    moved: false,
  };
}

function onWindowPointerMove(event) {
  if (!drag) return;
  if (Math.hypot(event.clientX - drag.startClient.x, event.clientY - drag.startClient.y) > 4) {
    drag.moved = true;
  }
  if (drag.type === "pan") {
    const point = viewBoxPoint(event);
    pan.value = {
      x: drag.startPan.x + (point.x - drag.startVb.x),
      y: drag.startPan.y + (point.y - drag.startVb.y),
    };
  } else if (drag.type === "node" && drag.moved) {
    const point = viewBoxPoint(event);
    const x = clamp((point.x - pan.value.x) / zoom.value - drag.offsetX, 50, WORLD_WIDTH - 50);
    const y = clamp((point.y - pan.value.y) / zoom.value - drag.offsetY, 42, WORLD_HEIGHT - 42);
    layoutPositions.value[drag.id] = { x, y };
  }
}

function onWindowPointerUp() {
  if (!drag) return;
  const finished = drag;
  drag = null;
  if (finished.type === "node" && !finished.moved) {
    actions.selectGraphNode(finished.id);
  }
}

function onWheel(event) {
  const point = viewBoxPoint(event);
  const factor = event.deltaY < 0 ? 1.12 : 0.89;
  const nextZoom = clamp(zoom.value * factor, 0.45, 2.8);
  const worldX = (point.x - pan.value.x) / zoom.value;
  const worldY = (point.y - pan.value.y) / zoom.value;
  zoom.value = nextZoom;
  pan.value = {
    x: point.x - worldX * nextZoom,
    y: point.y - worldY * nextZoom,
  };
}

function zoomBy(factor) {
  const nextZoom = clamp(zoom.value * factor, 0.45, 2.8);
  const centerX = WORLD_WIDTH / 2;
  const centerY = WORLD_HEIGHT / 2;
  const worldX = (centerX - pan.value.x) / zoom.value;
  const worldY = (centerY - pan.value.y) / zoom.value;
  zoom.value = nextZoom;
  pan.value = { x: centerX - worldX * nextZoom, y: centerY - worldY * nextZoom };
}

function nodeTitle(node) {
  const parts = [`${node.id}`, `Capa: ${node.layer}`];
  if (node.findings) parts.push(`${node.findings} hallazgo(s) · ${severityLabel(node.maxSeverity)}`);
  if (node.flowDepth) parts.push(`Alcance de flujo (profundidad ${node.flowDepth})`);
  return parts.join(" · ");
}

onMounted(() => {
  actions.loadGraph();
  window.addEventListener("pointermove", onWindowPointerMove);
  window.addEventListener("pointerup", onWindowPointerUp);
});

onBeforeUnmount(() => {
  window.removeEventListener("pointermove", onWindowPointerMove);
  window.removeEventListener("pointerup", onWindowPointerUp);
});
</script>

<template>
  <WelcomeView v-if="!state.report" />
  <div v-else class="graph-view">
    <section class="card graph-head">
      <div class="report-identity">
        <div class="report-icon"><Icon name="network" :size="24" /></div>
        <div class="report-title">
          <h2>{{ basename(state.report.root) }} · arquitectura</h2>
          <p class="mono path-line" :title="state.report.root">{{ state.report.root }}</p>
          <div class="meta-row">
            <span class="meta-chip"><Icon name="file" :size="12" /> {{ formatNumber(stats.files) }} archivos</span>
            <span class="meta-chip"><Icon name="link" :size="12" /> {{ formatNumber(stats.edges) }} conexiones</span>
            <span v-if="stats.primary" class="meta-chip danger-chip"><Icon name="alert" :size="12" /> {{ stats.primary }} con hallazgos</span>
            <span v-if="stats.flow" class="meta-chip flow-chip"><Icon name="git-compare" :size="12" /> {{ stats.flow }} en alcance de flujo</span>
            <span v-if="graph?.truncated" class="meta-chip">Grafo truncado a 5000 archivos</span>
          </div>
        </div>
      </div>
      <div class="report-actions">
        <button type="button" class="btn btn-secondary" :disabled="state.graphLoading" @click="actions.loadGraph(true)">
          <Icon name="refresh" :size="15" :class="{ spin: state.graphLoading }" /> Recalcular grafo
        </button>
      </div>
    </section>

    <div v-if="state.graphError" class="banner banner-danger">
      <Icon name="alert" :size="16" />
      <span>No se pudo construir el grafo: {{ state.graphError }}</span>
    </div>

    <div v-if="!graph && state.graphLoading" class="card graph-loading">
      <div class="spinner"></div>
      <div>
        <strong>Construyendo el mapa de arquitectura…</strong>
        <p>Leyendo imports y clasificando archivos por capa. Todo ocurre en tu equipo.</p>
      </div>
    </div>

    <div v-else-if="graph" class="graph-layout">
      <section class="card graph-card">
        <div class="graph-toolbar">
          <div class="graph-search search-field">
            <Icon name="search" :size="16" />
            <input v-model="search" type="search" placeholder="Buscar archivo, control o ruta…" aria-label="Buscar en el grafo" />
          </div>
          <div class="graph-toolbar-right">
            <label class="graph-check">
              <input v-model="onlyFlow" type="checkbox" />
              <span>Solo hallazgos y flujo</span>
            </label>
            <div class="graph-zoom-buttons">
              <button type="button" class="icon-btn" title="Acercar" @click="zoomBy(1.2)"><Icon name="plus" :size="15" /></button>
              <button type="button" class="icon-btn" title="Alejar" @click="zoomBy(0.84)"><Icon name="minus-circle" :size="15" /></button>
              <button type="button" class="icon-btn" title="Restablecer vista" @click="resetView"><Icon name="scan" :size="15" /></button>
            </div>
          </div>
        </div>

        <div class="layer-tabs" role="tablist" aria-label="Filtrar por capa">
          <button
            v-for="item in layerFilters"
            :key="item.layer"
            type="button"
            class="mode-tab layer-tab"
            :class="{ active: layerFilter === item.layer }"
            @click="layerFilter = item.layer"
          >
            <span v-if="item.layer !== 'all'" class="legend-dot" :class="`layer-${item.layer}`"></span>
            {{ item.label }} <b>{{ item.count }}</b>
          </button>
        </div>

        <div class="graph-stage" :class="{ empty: !renderedNodes.length }">
          <svg
            v-if="renderedNodes.length"
            ref="svgRef"
            class="graph-svg"
            :viewBox="`0 0 ${WORLD_WIDTH} ${WORLD_HEIGHT}`"
            preserveAspectRatio="xMidYMid meet"
            role="img"
            aria-label="Grafo de archivos del repositorio"
            @pointerdown="onBackgroundPointerDown"
            @wheel.prevent="onWheel"
            @dblclick="resetView"
          >
            <defs>
              <marker id="graph-arrow" viewBox="0 0 10 10" refX="16" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                <path d="M 0 0 L 10 5 L 0 10 z" fill="currentColor" />
              </marker>
            </defs>
            <g :transform="`translate(${pan.x} ${pan.y}) scale(${zoom})`">
              <g class="graph-edges">
                <line
                  v-for="edge in renderedEdges"
                  :key="edge.key"
                  :x1="edge.x1"
                  :y1="edge.y1"
                  :x2="edge.x2"
                  :y2="edge.y2"
                  class="graph-edge"
                  :class="{ flow: edge.flow, highlighted: edge.highlighted, dimmed: edge.dimmed }"
                  marker-end="url(#graph-arrow)"
                />
              </g>
              <g class="graph-nodes">
                <g
                  v-for="node in renderedNodes"
                  :key="node.id"
                  class="graph-node"
                  :class="[
                    `layer-${node.layer}`,
                    severityClass(node.maxSeverity),
                    {
                      'has-finding': node.findings > 0,
                      'is-flow': node.flowDepth > 0,
                      'flow-deep': node.flowDepth === 2,
                      selected: node.isSelected,
                      hovered: node.isHovered,
                      dimmed: node.dimmed,
                    },
                  ]"
                  :transform="`translate(${node.x} ${node.y})`"
                  tabindex="0"
                  role="button"
                  :aria-label="nodeTitle(node)"
                  @pointerdown.stop="onNodePointerDown($event, node)"
                  @pointerenter="hoveredId = node.id"
                  @pointerleave="hoveredId = null"
                  @keydown.enter.prevent="selectNode(node.id)"
                >
                  <title>{{ nodeTitle(node) }}</title>
                  <circle v-if="node.flowDepth > 0" :r="node.r + 8" class="flow-halo" />
                  <circle v-if="node.findings > 0" :r="node.r + 6" class="finding-halo" />
                  <circle :r="node.r" class="node-core" />
                  <circle v-if="node.findings > 0" :r="node.r" class="node-finding-ring" />
                  <text v-if="node.findings > 0" class="node-count" :y="-(node.r + 12)" text-anchor="middle">
                    {{ node.findings }}
                  </text>
                  <text v-if="showLabel(node)" class="node-label" :y="node.r + 16" text-anchor="middle">
                    {{ truncate(node.label, 24) }}
                  </text>
                </g>
              </g>
            </g>
          </svg>

          <div v-else class="graph-empty">
            <div class="empty-icon neutral"><Icon name="filter" :size="24" /></div>
            <h3>Sin archivos para mostrar</h3>
            <p>Ajusta la búsqueda, la capa o el filtro de flujo para ver nodos del grafo.</p>
            <button type="button" class="btn btn-secondary btn-sm" @click="search = ''; layerFilter = 'all'; onlyFlow = false">
              Limpiar filtros
            </button>
          </div>

          <div class="graph-legend">
            <div class="legend-block">
              <span class="legend-title">Capas</span>
              <span class="legend-item"><i class="legend-dot layer-frontend"></i>Frontend</span>
              <span class="legend-item"><i class="legend-dot layer-backend"></i>Backend</span>
              <span class="legend-item"><i class="legend-dot layer-data"></i>Datos</span>
              <span class="legend-item"><i class="legend-dot layer-shared"></i>Compartido</span>
              <span class="legend-item"><i class="legend-dot layer-tests"></i>Pruebas</span>
            </div>
            <div class="legend-block">
              <span class="legend-title">Estado</span>
              <span class="legend-item"><i class="legend-dot legend-finding"></i>Con hallazgo (color por severidad)</span>
              <span class="legend-item"><i class="legend-dot legend-flow"></i>Alcance de flujo (anillo discontinuo)</span>
            </div>
          </div>

          <div v-if="locallyTruncated || search" class="graph-note">
            <Icon name="info" :size="13" />
            <span v-if="locallyTruncated">
              Mostrando {{ baseNodes.length }} de {{ graph.nodes.length }} archivos (priorizando hallazgos, flujo y conexiones).
            </span>
            <span v-else>Mostrando {{ filteredNodes.length }} de {{ graph.nodes.length }} archivos con el filtro actual.</span>
          </div>
        </div>

        <p class="graph-help">
          Arrastra el fondo para moverte, usa la rueda para acercar y haz clic en un nodo para ver su ficha.
          Las flechas van del archivo que importa al archivo importado.
        </p>
      </section>

      <aside class="card graph-detail">
        <template v-if="selectedNode">
          <div class="graph-detail-head">
            <div>
              <span class="eyebrow">Archivo seleccionado</span>
              <h3 :title="selectedNode.id">{{ selectedNode.label }}</h3>
              <p class="mono graph-detail-path">{{ selectedNode.id }}</p>
            </div>
            <button type="button" class="icon-btn" aria-label="Cerrar detalle" @click="actions.selectGraphNode(selectedNode.id)">
              <Icon name="x" :size="16" />
            </button>
          </div>

          <div class="graph-detail-tags">
            <span class="layer-pill" :class="`layer-${selectedNode.layer}`">{{ selectedNode.layer }}</span>
            <span class="soft-pill">{{ selectedNode.language }}</span>
            <span class="soft-pill">{{ formatNumber(selectedNode.lines) }} líneas</span>
            <span class="soft-pill">{{ formatBytes(selectedNode.bytes) }}</span>
            <span class="sev-pill sm" v-if="selectedNode.findings" :class="severityClass(selectedNode.maxSeverity)">
              {{ severityLabel(selectedNode.maxSeverity) }}
            </span>
          </div>

          <div
            class="callout graph-status"
            :class="selectedNode.findings ? 'callout-warning' : selectedNode.flowDepth !== null ? 'callout-flow' : 'callout-neutral'"
          >
            <Icon
              :name="selectedNode.findings ? 'alert' : selectedNode.flowDepth !== null ? 'git-compare' : 'info'"
              :size="16"
            />
            <div>
              <strong>Estado del nodo</strong>
              <p>{{ nodeReason(selectedNode) }}</p>
            </div>
          </div>

          <div class="graph-actions-row">
            <button type="button" class="btn btn-secondary btn-sm" @click="actions.openPath(absolutePath(selectedNode))">
              <Icon name="external" :size="14" /> Abrir archivo
            </button>
            <button type="button" class="btn btn-secondary btn-sm" @click="actions.revealPath(absolutePath(selectedNode))">
              <Icon name="folder-open" :size="14" /> Mostrar en carpeta
            </button>
            <button type="button" class="icon-btn" title="Copiar ruta" @click="actions.copyText(absolutePath(selectedNode), 'Ruta copiada')">
              <Icon name="copy" :size="15" />
            </button>
          </div>

          <section v-if="selectedControls.length" class="graph-detail-section">
            <h4 class="section-title"><Icon name="shield" :size="15" /> Qué hacer según la ley</h4>
            <div v-for="control in selectedControls" :key="control.id" class="graph-control-card">
              <div class="graph-control-head">
                <code class="control-id">{{ control.id }}</code>
                <span class="sev-pill sm" :class="severityClass(control.severity)">{{ severityLabel(control.severity) }}</span>
              </div>
              <strong>{{ control.title }}</strong>
              <p class="graph-control-ref">{{ control.reference }}</p>
              <p class="graph-control-guidance">{{ control.guidance }}</p>
              <ul v-if="control.findings.length" class="graph-finding-remediation">
                <li v-for="finding in control.findings.slice(0, 3)" :key="finding.id">
                  {{ finding.remediation || finding.message }}
                </li>
              </ul>
              <button type="button" class="btn btn-ghost btn-sm" @click="actions.openControl(control.id)">
                Ver ficha y checklist <Icon name="arrow-right" :size="13" />
              </button>
            </div>
          </section>

          <section v-if="selectedFindings.length" class="graph-detail-section">
            <h4 class="section-title">
              <Icon name="alert" :size="15" /> Hallazgos en este archivo
              <span class="section-count">{{ selectedFindings.length }}</span>
            </h4>
            <div class="graph-findings">
              <button
                v-for="finding in selectedFindings"
                :key="finding.id"
                type="button"
                class="drawer-finding"
                @click="actions.openFinding(finding.id)"
              >
                <span class="sev-pill sm" :class="severityClass(finding.severity)">{{ severityLabel(finding.severity) }}</span>
                <span class="drawer-finding-main">
                  <strong>{{ truncate(finding.message, 88) }}</strong>
                  <small class="mono">línea {{ finding.line }} · {{ finding.policy_id }}</small>
                </span>
                <Icon name="chevron-right" :size="15" />
              </button>
            </div>
          </section>

          <section class="graph-detail-section">
            <h4 class="section-title"><Icon name="link" :size="15" /> Conexiones del archivo</h4>
            <div class="graph-neighbors">
              <span class="neighbor-label">Importa ({{ selectedNeighbors.outgoing.length }})</span>
              <div class="neighbor-list">
                <button
                  v-for="neighbor in selectedNeighbors.outgoing"
                  :key="`out-${neighbor.id}`"
                  type="button"
                  class="neighbor-chip"
                  :title="neighbor.id"
                  @click="selectNode(neighbor.id)"
                >
                  <i class="legend-dot" :class="neighbor.findings ? 'legend-finding' : `layer-${neighbor.layer}`"></i>
                  {{ truncate(basename(neighbor.id), 24) }}
                </button>
                <span v-if="!selectedNeighbors.outgoing.length" class="muted small">Ninguno dentro del proyecto</span>
              </div>
              <span class="neighbor-label">Importado por ({{ selectedNeighbors.incoming.length }})</span>
              <div class="neighbor-list">
                <button
                  v-for="neighbor in selectedNeighbors.incoming"
                  :key="`in-${neighbor.id}`"
                  type="button"
                  class="neighbor-chip"
                  :title="neighbor.id"
                  @click="selectNode(neighbor.id)"
                >
                  <i class="legend-dot" :class="neighbor.findings ? 'legend-finding' : `layer-${neighbor.layer}`"></i>
                  {{ truncate(basename(neighbor.id), 24) }}
                </button>
                <span v-if="!selectedNeighbors.incoming.length" class="muted small">Ninguno dentro del proyecto</span>
              </div>
            </div>
          </section>
        </template>

        <template v-else>
          <span class="eyebrow">Lectura de arquitectura</span>
          <h3>Mapa del repositorio</h3>
          <p class="graph-detail-intro">
            Cada nodo es un archivo analizable y cada flecha un import o require resuelto dentro del proyecto.
            La posición y el color base indican la capa detectada por rutas y tipo de archivo.
          </p>

          <div class="graph-summary-list">
            <div class="graph-summary-item">
              <span class="summary-dot finding"></span>
              <div>
                <strong>{{ stats.primary }} archivos con hallazgos</strong>
                <p>Se pintan con el color de su severidad máxima y muestran el número de hallazgos.</p>
              </div>
            </div>
            <div class="graph-summary-item">
              <span class="summary-dot flow"></span>
              <div>
                <strong>{{ stats.flow }} archivos en alcance de flujo</strong>
                <p>Importan o son importados (hasta 2 saltos) por un archivo con hallazgos: revisa si propagan el dato o la exposición.</p>
              </div>
            </div>
            <div class="graph-summary-item">
              <span class="summary-dot layer"></span>
              <div>
                <strong>Capas detectadas</strong>
                <p>
                  <template v-for="(layer, index) in graph.layers" :key="layer.layer">
                    {{ layer.label }} {{ layer.files }}<template v-if="index < graph.layers.length - 1"> · </template>
                  </template>
                </p>
              </div>
            </div>
          </div>

          <div class="callout callout-neutral graph-method-note">
            <Icon name="info" :size="16" />
            <p>
              La separación frontend/backend y el alcance de flujo son heurísticos: se basan en rutas, extensiones
              e imports estáticos. No prueban por sí solos una infracción; sirven para priorizar la revisión.
            </p>
          </div>

          <div v-if="!stats.edges" class="callout callout-warning graph-method-note">
            <Icon name="info" :size="16" />
            <p>
              No se detectaron imports internos entre archivos del proyecto. Los nodos se agrupan por capa;
              añade o revisa imports relativos para ver conexiones.
            </p>
          </div>

          <p class="graph-detail-hint">
            <Icon name="info" :size="13" /> Selecciona un nodo para ver su estado, los controles legales
            relacionados y qué hacer para resolverlos.
          </p>
        </template>
      </aside>
    </div>
  </div>
</template>
