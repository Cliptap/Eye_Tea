"""Formateo de nombres para notificaciones (ejemplo del banco de pruebas)."""


def display_name(user):
    return user.full_name or user.email
