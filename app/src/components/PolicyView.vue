<script setup>
import { computed } from "vue";
import Icon from "./Icon.vue";
import { actions, state } from "../store.js";
import {
  modeLabel,
  severityClass,
  severityLabel,
  truncate,
} from "../lib/format.js";

const pack = computed(() => state.pack);
const controls = computed(() => pack.value?.controls || []);
const policies = computed(() => pack.value?.policies || []);

function formatIsoDate(value) {
  if (!value) return "—";
  const date = new Date(`${value}T00:00:00`);
  if (Number.isNaN(date.getTime())) return value;
  try {
    return new Intl.DateTimeFormat("es-CL", { day: "numeric", month: "long", year: "numeric" }).format(date);
  } catch {
    return value;
  }
}

const SINK_LABEL = {
  log: "Logs y consola",
  response: "Respuestas HTTP",
  redirect: "Redirecciones",
  csv: "Exportaciones CSV",
  http: "Salidas HTTP",
  db: "Base de datos",
  cache: "Caché",
  file: "Archivos",
};

const CATEGORY_LABEL = {
  IDENTIFIER_RUT: "RUT / RUN",
  PERSONAL_CONTACT: "Datos de contacto",
  CREDENTIAL: "Credenciales",
  PAYMENT: "Datos de pago",
  SENSITIVE_HEALTH: "Salud sensible",
};

const POLICY_KIND_LABEL = {
  sink_exposure: "Exposición en sumidero",
  credential_exposure: "Exposición de credenciales",
  retention_deletion: "Borrado y retención",
};

const SOURCE_TYPE_LABEL = {
  statute: "Ley",
  contract: "Contrato",
};

function sinkLabel(sink) {
  return SINK_LABEL[sink] || sink;
}

function categoryLabel(category) {
  return CATEGORY_LABEL[category] || category;
}
</script>

<template>
  <div class="policy-view">
    <div v-if="!pack" class="card empty-state">
      <div class="empty-icon neutral"><Icon name="book" :size="26" /></div>
      <h2>Catálogo normativo no disponible</h2>
      <p>{{ state.bootError || "El pack embebido aún no se ha cargado." }}</p>
    </div>

    <template v-else>
      <section class="card policy-hero">
        <div class="policy-hero-main">
          <span class="pill pill-accent"><Icon name="book" :size="14" /> Marco normativo embebido</span>
          <h1>Ley 21.719</h1>
          <p class="policy-subtitle">Protección de Datos Personales · {{ pack.jurisdiction }}</p>
          <p class="policy-description">{{ pack.classificationNote }}</p>
          <p class="policy-description">
            Esta biblioteca viaja dentro de la aplicación y funciona sin internet. Incluye los
            {{ controls.length }} controles CORE, sus fuentes legales, la evidencia esperada y las
            {{ policies.length }} políticas de detección que alimentan el escáner.
          </p>
        </div>
        <div class="policy-seal">
          <div class="seal-icon"><Icon name="shield-check" :size="30" :stroke-width="1.6" /></div>
          <span class="eyebrow">Pack</span>
          <strong>{{ pack.packId }}</strong>
          <span class="soft-pill accent">versión {{ pack.version }}</span>
          <span class="seal-date">Vigencia: {{ formatIsoDate(pack.enforcementDate) }}</span>
          <span v-if="pack.legalReview" class="seal-validation"><Icon name="check-circle" :size="13" /> Revisión legal: {{ pack.legalReview }}</span>
        </div>
      </section>

      <div class="policy-grid">
        <section class="card sanctions-card">
          <div class="card-head compact">
            <div>
              <span class="eyebrow">Régimen sancionatorio</span>
              <h2>Infracciones y multas</h2>
            </div>
            <span class="kpi-icon tone-warning"><Icon name="alert" :size="16" /></span>
          </div>
          <div class="sanction-list">
            <div class="sanction-row leve">
              <span class="sanction-badge">Leves</span>
              <p>{{ pack.sanctions.leve }}</p>
            </div>
            <div class="sanction-row grave">
              <span class="sanction-badge">Graves</span>
              <p>{{ pack.sanctions.grave }}</p>
            </div>
            <div class="sanction-row gravisima">
              <span class="sanction-badge">Gravísimas</span>
              <p>{{ pack.sanctions.gravisima }}</p>
            </div>
          </div>
          <p v-if="pack.sanctions.note" class="card-note">{{ pack.sanctions.note }}</p>
        </section>

        <section class="card laws-card">
          <div class="card-head compact">
            <div>
              <span class="eyebrow">Fuentes</span>
              <h2>Normas y referencias</h2>
            </div>
            <span class="kpi-icon tone-accent"><Icon name="book" :size="16" /></span>
          </div>
          <ul class="law-list">
            <li v-for="law in pack.laws" :key="law.id">
              <div class="law-main">
                <strong>{{ law.short || law.name }}</strong>
                <small>{{ law.name }}</small>
              </div>
              <span class="soft-pill">{{ SOURCE_TYPE_LABEL[law.sourceType] || law.sourceType || "Fuente" }}</span>
              <button
                v-if="law.url"
                type="button"
                class="icon-btn"
                title="Abrir fuente en el navegador"
                @click="actions.openUrl(law.url)"
              >
                <Icon name="external" :size="15" />
              </button>
            </li>
          </ul>
        </section>
      </div>

      <section class="card">
        <div class="card-head">
          <div>
            <span class="eyebrow">Controles CORE</span>
            <h2>{{ controls.length }} controles de la Ley 21.719</h2>
          </div>
          <span class="muted small">Haz clic en un control para ver su ficha completa</span>
        </div>
        <div class="policy-controls">
          <button
            v-for="control in controls"
            :key="control.id"
            type="button"
            class="policy-control"
            @click="actions.openControl(control.id)"
          >
            <div class="policy-control-main">
              <div class="policy-control-tags">
                <code class="control-id">{{ control.id }}</code>
                <span class="mode-badge" :class="`mode-${control.mode}`">{{ modeLabel(control.mode) }}</span>
                <span class="sev-pill sm" :class="severityClass(control.severity)">{{ severityLabel(control.severity) }}</span>
              </div>
              <strong>{{ control.title }}</strong>
              <p>{{ truncate(control.description, 170) }}</p>
              <div class="policy-control-refs">
                <span v-for="(source, index) in control.legalSources.slice(0, 2)" :key="index" class="soft-pill">
                  {{ source.article }}
                </span>
              </div>
            </div>
            <Icon name="chevron-right" :size="18" />
          </button>
        </div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <span class="eyebrow">Motor de detección</span>
            <h2>{{ policies.length }} políticas activas</h2>
          </div>
          <span class="muted small">El catálogo define sumideros, categorías y parámetros</span>
        </div>
        <div class="policy-list">
          <article v-for="policy in policies" :key="policy.id" class="detection-policy">
            <div class="detection-policy-head">
              <code class="policy-id">{{ policy.id }}</code>
              <span class="sev-pill sm" :class="severityClass(policy.severity)">{{ severityLabel(policy.severity) }}</span>
              <span class="soft-pill">{{ POLICY_KIND_LABEL[policy.policy] || policy.policy }}</span>
              <span v-if="policy.packControl" class="soft-pill accent">{{ policy.packControl }}</span>
            </div>
            <strong>{{ policy.title }}</strong>
            <div class="policy-chips">
              <span v-for="sink in policy.sinks" :key="sink" class="policy-chip">
                <Icon name="activity" :size="12" /> {{ sinkLabel(sink) }}
              </span>
              <span v-for="category in policy.dataCategories" :key="category" class="policy-chip">
                <Icon name="shield" :size="12" /> {{ categoryLabel(category) }}
              </span>
            </div>
            <p v-if="policy.frameworks.length" class="policy-frameworks">
              <span v-for="item in policy.frameworks" :key="`${item.framework}-${item.reference}`">
                {{ item.framework }} {{ item.reference }}
              </span>
            </p>
          </article>
        </div>
      </section>

      <p class="disclaimer">
        <Icon name="info" :size="14" />
        La información normativa resume el pack embebido con fines de apoyo técnico. No constituye asesoría
        legal ni certificación de cumplimiento. Verifica siempre el texto vigente de la ley.
      </p>
    </template>
  </div>
</template>
