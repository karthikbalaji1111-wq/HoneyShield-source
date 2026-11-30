"""Weekly reports on real PostgreSQL, as the runtime role: migration 20261129_01, grants, the
SKIP LOCKED claim, and exactly-once sending when two workers run at the same time."""
from __future__ import annotations

import threading
from datetime import datetime, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.services import weekly_report

pytestmark = pytest.mark.postgres

NOW = datetime(2026, 11, 30, 8, tzinfo=timezone.utc)


def test_two_workers_send_each_report_once(app_engine, monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(s, "smtp_from", "honeyshield@example.com")
    monkeypatch.setattr(s, "weekly_report_enabled", True)
    mine, emails = [], []
    with app_engine.begin() as conn:
        for _ in range(3):
            tid = conn.execute(text("INSERT INTO tenants(name, slug, is_active) VALUES ('W', 'w-' || md5(random()::text), true) "
                                    "RETURNING id")).scalar_one()
            email = conn.execute(text("INSERT INTO users(email, hashed_password, role, is_active, tenant_id) "
                                      "VALUES (md5(random()::text) || '@example.com', 'x', 'TENANT_ADMIN', true, :t) "
                                      "RETURNING email"), {"t": tid}).scalar_one()
            mine.append(tid)
            emails.append(email)
    sent, lock = [], threading.Lock()

    def mailer(msg, recipients, timeout):
        with lock:
            sent.extend(recipients)

    def worker():
        # Like the worker loop: keep going until nothing is due. One call handles at most a batch,
        # and the shared test database holds other tests' tenants too.
        with Session(app_engine) as session:
            for _ in range(100):
                if not weekly_report.run_once(session, mailer=mailer, now=NOW):
                    break

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # Other tests' tenants may get reports too; nobody gets two, and each of ours got exactly one.
    assert len(sent) == len(set(sent))
    assert sorted(e for e in sent if e in emails) == sorted(emails)
    with app_engine.begin() as conn:
        rows = conn.execute(text("SELECT status, count(*) FROM weekly_reports WHERE week_start = '2026-11-23' "
                                 "AND tenant_id = ANY(:ids) GROUP BY status"), {"ids": mine}).all()
        assert dict(rows) == {"SENT": 3}


def test_users_default_to_receiving_it(app_engine):
    with app_engine.begin() as conn:
        tid = conn.execute(text("INSERT INTO tenants(name, slug, is_active) VALUES ('D', 'd-' || md5(random()::text), true) "
                                "RETURNING id")).scalar_one()
        uid = conn.execute(text("INSERT INTO users(email, hashed_password, role, is_active, tenant_id) VALUES "
                                "(md5(random()::text) || '@example.com', 'x', 'TENANT_USER', true, :t) RETURNING id"),
                           {"t": tid}).scalar_one()
        assert conn.execute(text("SELECT weekly_report FROM users WHERE id = :u"), {"u": uid}).scalar_one() is True
