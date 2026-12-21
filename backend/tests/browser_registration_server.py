"""Local browser-test server. Never import this module from the production app.

Run with uvicorn tests.browser_registration_server:app and an isolated Docker
SQL Server connection. The mail transport is captured, never delivered.
"""
import os

connection = os.environ.get("AZURE_SQL_CONNECTION_STRING", "").lower()
if (
    os.environ.get("ENVIRONMENT") != "development"
    or "server=127.0.0.1,14331;" not in connection
    or "database=vault_registration_browser_test;" not in connection
):
    raise RuntimeError("Browser tests require the dedicated local Docker test database.")

import pyodbc

master_connection = os.environ["AZURE_SQL_CONNECTION_STRING"].replace(
    "Database=vault_registration_browser_test;", "Database=master;"
)
with pyodbc.connect(master_connection, autocommit=True) as db:
    db.execute("IF DB_ID('vault_registration_browser_test') IS NULL CREATE DATABASE [vault_registration_browser_test]")

from app import emailer
from app.main import app

outbox: list[dict] = []
fail_delivery = False


def capture_email(to, subject, body, html=None):
    if fail_delivery:
        raise emailer.EmailDeliveryError("Browser test: transport unavailable")
    outbox.append({"to": to, "subject": subject, "body": body, "html": html})


emailer._send = capture_email


@app.get("/__test__/outbox")
def captured_emails():
    return outbox


@app.post("/__test__/email-failure/{enabled}")
def email_failure(enabled: bool):
    global fail_delivery
    fail_delivery = enabled
    return {"failed": enabled}
