/**
 * Diferencia dos reportes de escaneo del mismo repositorio.
 * La identidad de un hallazgo no depende de la linea (que se mueve al editar):
 * control + politica + archivo + evidencia/mensaje.
 */
export function findingKey(finding) {
  return [
    finding.control_id,
    finding.policy_id,
    finding.file,
    finding.evidence || finding.message || "",
  ].join("|");
}

export function diffReports(current, previous) {
  if (!current || !previous) return null;

  const remainingPrevious = new Map();
  for (const finding of previous.findings || []) {
    const key = findingKey(finding);
    remainingPrevious.set(key, (remainingPrevious.get(key) || 0) + 1);
  }

  const newFindings = [];
  let persistent = 0;
  for (const finding of current.findings || []) {
    const key = findingKey(finding);
    const count = remainingPrevious.get(key) || 0;
    if (count > 0) {
      remainingPrevious.set(key, count - 1);
      persistent += 1;
    } else {
      newFindings.push(finding);
    }
  }

  const resolved = [];
  for (const finding of previous.findings || []) {
    const key = findingKey(finding);
    const count = remainingPrevious.get(key) || 0;
    if (count > 0) {
      remainingPrevious.set(key, count - 1);
      resolved.push(finding);
    }
  }

  return {
    newFindings,
    resolved,
    persistent,
    previousTotal: (previous.findings || []).length,
    currentTotal: (current.findings || []).length,
  };
}
