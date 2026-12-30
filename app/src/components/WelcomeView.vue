<script setup>
import { computed } from "vue";
import Icon from "./Icon.vue";
import { actions, state } from "../store.js";
import { basename, formatRelative, severityClass, severityLabel } from "../lib/format.js";

const controlsCount = computed(() => state.pack?.controls?.length || 13);
const policiesCount = computed(() => state.pack?.policies?.length || 7);
const recentScans = computed(() => state.history.slice(0, 3));

function scanFromInput() {
  actions.scan();
}

function openRecent(id) {
  actions.openScan(id);
}

function severityCounts(summary) {
  return [
    { sev: "CRITICAL", count: summary.criticalCount },
    { sev: "HIGH", count: summary.highCount },
    { sev: "MEDIUM", count: summary.mediumCount },
    { sev: "LOW", count: summary.lowCount },
  ].filter((item) => item.count > 0);
}
</script>

<template>
  <div class="welcome">
    <section class="hero-panel">
      <div class="hero-copy">
        <span class="pill pill-accent"><Icon name="shield-check" :size="14" /> Detector local · Ley 21.719</span>
        <h1>Privacidad desde el código.</h1>
        <p class="hero-lead">
          Elige una carpeta y obtén en segundos un mapa de posibles infracciones de la
          Ley 21.719, con evidencia, remediación y checklist de controles.
          <strong>Todo local, sin enviar tu código a ninguna parte.</strong>
        </p>

        <form class="scan-box" @submit.prevent="scanFromInput">
          <label for="repo-path" class="sr-only">Ruta del repositorio</label>
          <div class="scan-input-row">
            <div class="scan-input">
              <Icon name="folder" :size="18" />
              <input
                id="repo-path"
                v-model="state.repoPath"
                type="text"
                spellcheck="false"
                autocomplete="off"
                placeholder="C:\ruta\al\repositorio o /ruta/al/repositorio"
              />
            </div>
            <button type="button" class="btn btn-secondary" @click="actions.pickRepo()">
              <Icon name="folder-open" :size="16" />
              Examinar
            </button>
            <button type="submit" class="btn btn-primary">
              <Icon name="scan" :size="16" />
              Escanear
            </button>
          </div>
          <p v-if="state.scanError" class="form-error">
            <Icon name="alert" :size="14" />
            {{ state.scanError }}
          </p>
          <p class="scan-hint">
            <Icon name="lock" :size="13" />
            El código no se ejecuta ni se envía a internet. Solo se leen archivos de texto compatibles.
          </p>
        </form>
      </div>

      <div class="hero-visual" aria-hidden="true">
        <div class="hero-orbit orbit-1"></div>
        <div class="hero-orbit orbit-2"></div>
        <div class="hero-shield">
          <Icon name="shield-check" :size="58" :stroke-width="1.4" />
        </div>
        <div class="hero-chip chip-a">
          <span class="dot dot-danger"></span> PII en logs
        </div>
        <div class="hero-chip chip-b">
          <span class="dot dot-warning"></span> Respuestas admin
        </div>
        <div class="hero-chip chip-c">
          <span class="dot dot-accent"></span> Retención
        </div>
        <div class="hero-chip chip-d">
          <span class="dot dot-success"></span> 100% local
        </div>
      </div>
    </section>

    <section class="welcome-stats">
      <article class="mini-stat">
        <div class="mini-stat-icon accent"><Icon name="clipboard" :size="18" /></div>
        <div>
          <strong>{{ controlsCount }} controles CORE</strong>
          <span>Con cobertura declarada: automática, indicador, manual o documental.</span>
        </div>
      </article>
      <article class="mini-stat">
        <div class="mini-stat-icon purple"><Icon name="code" :size="18" /></div>
        <div>
          <strong>{{ policiesCount }} políticas de detección</strong>
          <span>Logs, respuestas, credenciales, tokens y retención en Python, JS/TS y Ruby.</span>
        </div>
      </article>
      <article class="mini-stat">
        <div class="mini-stat-icon success"><Icon name="lock" :size="18" /></div>
        <div>
          <strong>Privado por diseño</strong>
          <span>Sin nube, sin telemetría y sin ejecutar el código analizado.</span>
        </div>
      </article>
    </section>

    <div class="welcome-grid" :class="{ single: !recentScans.length }">
      <section v-if="recentScans.length" class="card recent-card">
        <div class="card-head">
          <div>
            <span class="eyebrow">Continuar</span>
            <h2>Escaneos recientes</h2>
          </div>
          <button type="button" class="btn btn-ghost btn-sm" @click="actions.setView('history')">
            Ver historial <Icon name="arrow-right" :size="14" />
          </button>
        </div>
        <div class="recent-list">
          <button
            v-for="scan in recentScans"
            :key="scan.id"
            type="button"
            class="recent-item"
            @click="openRecent(scan.id)"
          >
            <div class="recent-icon"><Icon name="file-check" :size="18" /></div>
            <div class="recent-body">
              <strong>{{ basename(scan.repoPath) }}</strong>
              <span class="recent-path">{{ scan.repoPath }}</span>
              <div class="recent-meta">
                <span>{{ formatRelative(scan.scannedAt) }}</span>
                <span>·</span>
                <span>{{ scan.findingsCount }} hallazgos</span>
                <span v-for="item in severityCounts(scan)" :key="item.sev" class="sev-dot" :class="severityClass(item.sev)" :title="severityLabel(item.sev)">
                  {{ item.count }}
                </span>
              </div>
            </div>
            <Icon name="chevron-right" :size="17" class="recent-arrow" />
          </button>
        </div>
      </section>

      <section class="card steps-card">
        <span class="eyebrow">Cómo funciona</span>
        <h2>Tres pasos, cero fricción</h2>
        <ol class="steps">
          <li>
            <span class="step-num">1</span>
            <div>
              <strong>Elige la carpeta</strong>
              <p>El motor recorre el repositorio y aplica el catálogo de políticas embebido.</p>
            </div>
          </li>
          <li>
            <span class="step-num">2</span>
            <div>
              <strong>Revisa los hallazgos</strong>
              <p>Cada uno indica control, severidad, archivo/línea, evidencia y cómo corregirlo.</p>
            </div>
          </li>
          <li>
            <span class="step-num">3</span>
            <div>
              <strong>Completa el checklist y exporta</strong>
              <p>Marca controles como listos o no aplica, adjunta evidencia opcional y genera el reporte.</p>
            </div>
          </li>
        </ol>
      </section>
    </div>

    <p class="disclaimer">
      <Icon name="info" :size="14" />
      Compliance Harness Desktop entrega apoyo técnico y no constituye asesoría legal ni certificación de
      cumplimiento. Los hallazgos automáticos son heurísticos y requieren revisión.
    </p>
  </div>
</template>
