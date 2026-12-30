const roles = ["admin", "support", "customer"];

export function maskEmail(email) {
  const [name, domain] = email.split("@");
  return `${name.slice(0, 2)}***@${domain}`;
}

export function canView(role, permission) {
  return roles.includes(role) && Boolean(permission);
}

export function redactRut(rut) {
  return `****${String(rut).slice(-3)}`;
}
