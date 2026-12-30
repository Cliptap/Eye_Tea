// Ejemplos de cliente web para el banco de pruebas del escáner.
import { maskEmail } from "./utils/users.js";

export function maskedEmail(user) {
  return maskEmail(user.email);
}

export async function getProfile(req, res) {
  const correo = req.user.email;
  console.log("perfil", correo);
  return res.json({ email: req.user.email, phone: req.user.phone });
}

export async function adminListUsers(req, res) {
  const users = await db.user.findMany();
  return res.json({ users: users.map((u) => ({ email: u.email, phone: u.phone })) });
}

export function resetPassword(user) {
  const resetToken = crypto.randomUUID();
  return redirect(`/reset?token=${resetToken}`);
}
