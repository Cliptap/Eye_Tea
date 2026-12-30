export const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

export const SEVERITY_LABEL = {
  CRITICAL: "Crítica",
  HIGH: "Alta",
  MEDIUM: "Media",
  LOW: "Baja",
  INFO: "Informativa",
};

const SEVERITY_WEIGHT = { CRITICAL: 22, HIGH: 14, MEDIUM: 8, LOW: 3, INFO: 1 };

export const MODE_LABEL = {
  automatic: "Automático",
  indicator: "Indicador",
  documentary: "Documental",
  manual: "Manual",
  no_detector: "Sin detector",
};

export const MODE_ORDER = ["automatic", "indicator", "documentary", "manual", "no_detector"];

export const STATUS_LABEL = {
  pending: "Pendiente",
  ready: "Listo",
  not_applicable: "No aplica",
};

export const OUTCOME_LABEL = {
  confirmed_violation: "Confirmado",
  potential_risk: "Riesgo potencial",
  insufficient_evidence: "Evidencia insuficiente",
  not_applicable: "No aplica",
};

export const VALIDATION_MODE_LABEL = {
  static_analysis: "Análisis estático",
  integration_test: "Prueba de integración",
  manual_assessment: "Evaluación manual",
  document_review: "Revisión documental",
};

export const REQUIREMENT_LABEL = {
  legal_obligation: "Obligación legal",
  risk_based_measure: "Medida según el riesgo",
};

export const EVIDENCE_KIND_LABEL = {
  code_indicator_present: "Indicador en código",
  document_present: "Documento",
  procedure_documented: "Procedimiento documentado",
  pattern_absent: "Ausencia de patrón",
};

const MITIGATION_VERBS = {
  apply: "Aplicar",
  document: "Documentar",
  record: "Registrar",
  provide: "Habilitar",
  avoid: "Evitar",
  publish: "Publicar",
  expose: "Exponer",
  implement: "Implementar",
  gate: "Controlar",
  review: "Revisar",
  track: "Rastrear",
};

export function severityClass(severity) {
  return `sev-${String(severity || "INFO").toLowerCase()}`;
}

export function severityLabel(severity) {
  return SEVERITY_LABEL[String(severity || "").toUpperCase()] || severity || "—";
}

export function modeLabel(mode) {
  return MODE_LABEL[mode] || mode || "—";
}

export function severityCountLabel(count, severity) {
  const forms = {
    CRITICAL: ["crítica", "críticas"],
    HIGH: ["alta", "altas"],
    MEDIUM: ["media", "medias"],
    LOW: ["baja", "bajas"],
    INFO: ["informativa", "informativas"],
  };
  const pair = forms[String(severity || "").toUpperCase()] || ["informativa", "informativas"];
  return `${count} ${count === 1 ? pair[0] : pair[1]}`;
}

export function statusLabel(status) {
  return STATUS_LABEL[status] || status || "—";
}

export function outcomeLabel(outcome) {
  return OUTCOME_LABEL[outcome] || outcome || "—";
}

export function validationModeLabel(mode) {
  return VALIDATION_MODE_LABEL[mode] || mode || "—";
}

export function requirementLabel(type) {
  return REQUIREMENT_LABEL[type] || type || "—";
}

export function evidenceKindLabel(kind) {
  return EVIDENCE_KIND_LABEL[kind] || kind || "—";
}

const MITIGATION_TEXT_ES = {
  mask: "Enmascarar identificadores directos (por ejemplo, RUT).",
  redact: "Redactar u ocultar datos personales antes de exponerlos.",
  hash: "Hashear datos personales cuando no se necesite el valor original.",
  encrypt: "Cifrar campos sensibles en reposo y en tránsito.",
  identifier: "Revisar qué identificadores se almacenan y si son estrictamente necesarios.",
  rut: "Tratar el RUT/RUN como identificador sensible y protegerlo.",
  current_user: "Exigir usuario autenticado antes de acceder a datos personales.",
  rbac: "Aplicar control de acceso basado en roles.",
  role: "Revisar los roles y permisos que pueden ver datos personales.",
  scopes: "Limitar el alcance de tokens y permisos por operación.",
  security: "Revisar la configuración de seguridad del acceso a los datos.",
  permission: "Verificar permisos antes de cada acceso a datos personales.",
  human_review: "Definir revisión humana de las decisiones automatizadas.",
  physician_review: "Incorporar revisión profesional cuando corresponda.",
  pending_review: "Dejar las decisiones en estado pendiente hasta su revisión.",
  automated_gate: "Establecer controles y umbrales para las decisiones automatizadas.",
  lawful_basis_per_purpose: "Documentar la base de licitud para cada finalidad del tratamiento.",
  consent_with_purpose_and_version: "Registrar cada consentimiento con finalidad, versión y fecha.",
  withdrawal_path_equivalent_to_grant: "Habilitar la revocación por un medio equivalente al usado para otorgarlo.",
  bundled_consent: "Evitar el consentimiento atado a la contratación de un servicio no necesario.",
  rights_request_procedure: "Documentar el procedimiento para atender solicitudes de derechos.",
  request_deadlines: "Rastrear los plazos de respuesta (30 + 30 días corridos; 2 días hábiles para bloqueo).",
  reply_date_and_content: "Conservar la fecha y el contenido de cada respuesta al titular.",
  privacy_policy_with_version: "Publicar la política de privacidad con fecha y versión.",
  rights_contact_channel: "Publicar un canal de contacto para ejercer derechos.",
  security_incident_register: "Mantener un registro de incidentes de seguridad con su alcance y medidas.",
  breach_notification_procedure: "Documentar el procedimiento de notificación a la Agencia y a los titulares.",
  impact_assessment_before_processing: "Realizar la evaluación de impacto antes de iniciar el tratamiento.",
  processor_contract_clauses: "Incluir en los contratos con encargados las cláusulas del Art. 15° bis.",
  subprocessor_authorisation: "Obtener autorización escrita antes de subencargar el tratamiento.",
  data_cession: "Registrar por escrito cada cesión de datos y su base de licitud.",
  transfer_register: "Registrar cada transferencia internacional con país de destino y base legal.",
  transfer_safeguard: "Documentar la decisión de adecuación o el instrumento contractual aplicable.",
  age_thresholds_14_and_16: "Implementar control de edad con los umbrales de 14 y 16 años.",
  parental_consent: "Registrar el consentimiento del padre, madre o representante legal.",
  best_interest_analysis: "Documentar el análisis del interés superior del niño, niña o adolescente.",
  retention_schedule_per_purpose: "Definir un calendario de retención por finalidad con justificación legal.",
  purge_or_anonymisation: "Implementar la purga o anonimización al cumplirse el plazo de retención.",
  confidentiality_leak_prevention: "Revisar los canales de log, consola y caché para evitar fugas de datos personales.",
};

export function mitigationParts(raw) {
  const text = String(raw || "");
  const index = text.indexOf(":");
  if (index === -1) {
    return { verb: "Acción", text };
  }
  const key = text.slice(0, index).trim().toLowerCase();
  const verb = MITIGATION_VERBS[key] || key.charAt(0).toUpperCase() + key.slice(1);
  const token = text.slice(index + 1).trim();
  const translated = MITIGATION_TEXT_ES[token.toLowerCase()];
  if (translated) return { verb, text: translated };
  const humanized = token
    .replace(/[_-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  const withCapital = humanized ? humanized.charAt(0).toUpperCase() + humanized.slice(1) : token;
  return { verb, text: withCapital };
}

const EVIDENCE_EXPECTATION = {
  "CORE-CHECK-001": "Medidas técnicas aplicadas (enmascarado, seudonimización o cifrado) y registro de la minimización por defecto.",
  "CORE-CHECK-002": "Registro de la revisión de logs, consolas y cachés; evidencia de enmascaramiento o supresión de datos personales.",
  "CORE-CHECK-003": "Mecanismos para ejercer acceso, rectificación, supresión, oposición, portabilidad y bloqueo, con control de acceso.",
  "CORE-CHECK-004": "Procedimiento de intervención humana, explicación y revisión de las decisiones automatizadas.",
  "CORE-CHECK-005": "Registro de la base de licitud por finalidad y consentimientos con fecha, finalidad, versión y revocación.",
  "CORE-CHECK-006": "Procedimiento de solicitudes con fecha de ingreso, seguimiento de plazos (30 + 30 días; 2 días hábiles para bloqueo) y prueba de respuesta.",
  "CORE-CHECK-007": "Política de tratamiento publicada, con fecha y versión, que cubra los contenidos del Art. 14° ter.",
  "CORE-CHECK-008": "Registro de incidentes (naturaleza, efectos, categorías de datos, titulares afectados y medidas) y procedimiento de notificación.",
  "CORE-CHECK-009": "Evaluación de impacto (EIPD) previa al inicio del tratamiento.",
  "CORE-CHECK-010": "Contratos de encargados con las cláusulas del Art. 15° bis, autorizaciones de subencargo y registros de cesión.",
  "CORE-CHECK-011": "Registro de transferencias con país de destino y decisión de adecuación o instrumento contractual aplicable.",
  "CORE-CHECK-012": "Control de edad (umbrales 14 y 16), procedimiento de consentimiento parental y análisis del interés superior.",
  "CORE-CHECK-013": "Calendario de retención por finalidad con justificación legal y rutina de purga o anonimización.",
};

const GAP_REASON_ES = {
  "CORE-CHECK-001": "Solo existe una heurística legada que enmascara identificadores; no es un detector automático y no cuenta para los hallazgos.",
  "CORE-CHECK-003": "Solo hay indicadores de control de acceso (current_user, rbac, role, scopes, security, permission); el ejercicio de derechos se acredita en el checklist.",
  "CORE-CHECK-004": "La revisión humana es documental; la heurística legada no se considera un detector automático confiable.",
  "CORE-CHECK-008": "El registro de incidentes y la notificación de brechas son evidencia documental: no se pueden probar escaneando código.",
  "CORE-CHECK-009": "La evaluación de impacto (EIPD) es evidencia documental: no se puede probar escaneando código.",
};

export function evidenceExpectation(controlId) {
  return EVIDENCE_EXPECTATION[controlId] || "Evidencia documental o técnica que acredite la implementación del control.";
}

export function gapReasonEs(controlId, fallback = "") {
  return GAP_REASON_ES[controlId] || fallback;
}

export function formatDate(unix) {
  if (!unix) return "—";
  try {
    return new Intl.DateTimeFormat("es-CL", {
      day: "2-digit",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    }).format(new Date(unix * 1000));
  } catch {
    return "—";
  }
}

export function formatDateShort(unix) {
  if (!unix) return "—";
  try {
    return new Intl.DateTimeFormat("es-CL", {
      day: "2-digit",
      month: "short",
      year: "numeric",
    }).format(new Date(unix * 1000));
  } catch {
    return "—";
  }
}

export function dateParts(unix) {
  if (!unix) return { day: "--", month: "---", year: "----" };
  const date = new Date(unix * 1000);
  return {
    day: new Intl.DateTimeFormat("es-CL", { day: "2-digit" }).format(date),
    month: new Intl.DateTimeFormat("es-CL", { month: "short" }).format(date).replace(".", ""),
    year: new Intl.DateTimeFormat("es-CL", { year: "numeric" }).format(date),
  };
}

export function formatRelative(unix) {
  if (!unix) return "—";
  const seconds = Math.max(0, Math.floor(Date.now() / 1000) - unix);
  if (seconds < 60) return "hace instantes";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `hace ${minutes} min`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `hace ${hours} h`;
  const days = Math.floor(hours / 24);
  if (days < 7) return `hace ${days} d`;
  return formatDateShort(unix);
}

export function formatBytes(bytes) {
  const value = Number(bytes) || 0;
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatDuration(ms) {
  const value = Number(ms) || 0;
  if (value < 1000) return `${value} ms`;
  return `${(value / 1000).toFixed(1)} s`;
}

export function formatNumber(value) {
  return new Intl.NumberFormat("es-CL").format(Number(value) || 0);
}

export function basename(path) {
  if (!path) return "";
  const normalized = String(path).replace(/[\\/]+$/, "");
  const parts = normalized.split(/[\\/]/);
  return parts[parts.length - 1] || normalized;
}

export function truncate(text, max = 90) {
  const value = String(text || "");
  if (value.length <= max) return value;
  return `${value.slice(0, max - 1)}…`;
}

export function countBySeverity(findings) {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const finding of findings || []) {
    const key = String(finding.severity || "INFO").toUpperCase();
    counts[key] = (counts[key] || 0) + 1;
  }
  return counts;
}

/** Exposición orientativa 0-100 derivada solo de los hallazgos del escaneo. */
export function computeExposure(findings) {
  let points = 0;
  for (const finding of findings || []) {
    points += SEVERITY_WEIGHT[String(finding.severity || "INFO").toUpperCase()] || 0;
  }
  return Math.round(100 * (1 - Math.exp(-points / 70)));
}

export function exposureLevel(value) {
  if (value <= 20) return { label: "Baja", tone: "success" };
  if (value <= 50) return { label: "Media", tone: "warning" };
  return { label: "Alta", tone: "danger" };
}

export function checklistStats(controls) {
  const items = controls || [];
  const total = items.length;
  const ready = items.filter((item) => item.status === "ready").length;
  const notApplicable = items.filter((item) => item.status === "not_applicable").length;
  const pending = items.filter((item) => item.status === "pending").length;
  const applicable = total - notApplicable;
  const pct = applicable > 0 ? Math.round((ready / applicable) * 100) : total > 0 ? 100 : 0;
  return { total, ready, pending, notApplicable, applicable, pct };
}

export function controlModeCounts(controls) {
  const counts = { automatic: 0, indicator: 0, documentary: 0, manual: 0, no_detector: 0 };
  for (const control of controls || []) {
    const mode = typeof control === "string" ? control : control.mode;
    if (mode in counts) counts[mode] += 1;
  }
  return counts;
}

export function suggestedExportName(report, extension) {
  const repo = basename(report?.root || "repositorio")
    .replace(/[^a-zA-Z0-9-_]+/g, "-")
    .replace(/^-+|-+$/g, "") || "repositorio";
  const date = new Date((report?.generated_at || Math.floor(Date.now() / 1000)) * 1000);
  const stamp = `${date.getFullYear()}${String(date.getMonth() + 1).padStart(2, "0")}${String(
    date.getDate(),
  ).padStart(2, "0")}-${String(date.getHours()).padStart(2, "0")}${String(
    date.getMinutes(),
  ).padStart(2, "0")}`;
  return `reporte-compliance-${repo}-${stamp}.${extension}`;
}

export function ensureExtension(path, extension) {
  if (!path) return path;
  const suffix = `.${extension}`;
  return path.toLowerCase().endsWith(suffix.toLowerCase()) ? path : `${path}${suffix}`;
}
