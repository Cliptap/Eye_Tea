"""Utilidades compartidas del backend de ejemplo."""

from datetime import datetime, timedelta

from formatting import display_name


def format_contact(user):
    return f"{display_name(user)} <{user.email}>"


def retention_cutoff(days: int):
    return datetime.utcnow() - timedelta(days=days)
