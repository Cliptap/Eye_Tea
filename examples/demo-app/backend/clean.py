"""Ejemplos que NO deberían generar hallazgos: sirven de control negativo."""

import logging

logger = logging.getLogger(__name__)


def audit_login(user, mask_email):
    masked = mask_email(user.email)
    logger.info("login correcto", masked)
    logger.info("correo de bienvenida enviado")
    return {"ok": True}
