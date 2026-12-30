"""Aplicación de ejemplo con problemas de privacidad deliberados.

Este archivo existe solo como banco de pruebas para Compliance Harness
Desktop. No lo uses como base para código real.
"""

import csv
import logging
import secrets
from datetime import datetime, timedelta

import redis
import requests
from flask import Flask, jsonify, redirect, request
from helpers import retention_cutoff
from models import Customer, Order, db

app = Flask(__name__)
logger = logging.getLogger(__name__)


@app.post("/api/login")
def login():
    email = request.json["email"]
    logger.info("login attempt email=%s", email)
    redis.set(f"session:{request.json.get('sid', 'demo')}", email, ex=300)
    return {"ok": True}


def notify(user):
    contacto = user.phone
    logger.debug(f"notificando a {contacto}")
    return None


def build_profile(user):
    rut = user.rut
    return {"nombre": user.full_name, "rut": rut, "email": user.email}


@app.get("/admin/users")
def admin_users():
    users = Customer.query.all()
    return jsonify([{"email": u.email, "rut": u.rut} for u in users])


@app.post("/api/forgot-password")
def forgot_password():
    token = secrets.token_hex(16)
    return redirect(f"/reset?token={token}")


@app.post("/api/export-key")
def export_key():
    api_key = "demo-key-value-2026"
    return jsonify({"api_key": api_key})


@app.delete("/api/customers/<int:customer_id>")
def erase_customer(customer_id):
    Customer.query.filter_by(id=customer_id).delete()
    db.session.commit()
    return {"ok": True}


def cleanup_billing():
    cutoff = retention_cutoff(30)
    Order.query.filter(Order.created_at < cutoff).delete()
    db.session.commit()


def export_customers_csv(customers, path="customers.csv"):
    with open(path, "w", newline="") as handle:
        writer = csv.writer(handle)
        for customer in customers:
            writer.writerow([customer.email, customer.rut])


def sync_contact_to_crm(user):
    requests.post("https://crm.example.com/api/contacts", json={"email": user.email, "phone": user.phone}, timeout=10)
