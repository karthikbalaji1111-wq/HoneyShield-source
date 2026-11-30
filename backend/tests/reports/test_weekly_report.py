"""Weekly email report: weeks, content, exactly-once delivery, opt-out and the API."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

import pytest

from app.core.config import get_settings
from app.models.alerting import AlertDestination, AlertFormat, OutboxEvent, OutboxStatus
from app.models.audit_log import AuditLog
from app.models.enums import HoneyTokenType
from app.models.honey_token import HoneyToken
from app.models.weekly_report import WeeklyReport
from app.services import weekly_report
from app.services.alerting import channels
from tests.conftest import auth_headers

WEEK = date(2026, 11, 23)                                    # a Monday
SEND_TIME = datetime(2026, 11, 30, 8, 0, tzinfo=timezone.utc)  # the next Monday, after 07:00 UTC


class Mailer:
    def __init__(self, fail: Exception | None = None):
        self.fail, self.sent = fail, []

    def __call__(self, msg, recipients, timeout):
        if self.fail:
            raise self.fail
        self.sent.append((msg, list(recipients)))


@pytest.fixture
def smtp(monkeypatch):
    s = get_settings()
    monkeypatch.setattr(s, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(s, "smtp_from", "honeyshield@example.com")
    monkeypatch.setattr(s, "weekly_report_enabled", True)
    monkeypatch.setattr(s, "weekly_report_hour_utc", 7)
    monkeypatch.setattr(s, "control_plane_hostnames", ["app.example.com"])


def _hit(session, token, ip, when, severity=None):
    from app.api.dependencies import get_detection_event_service

    event = get_detection_event_service(session, None).record_public_hit(
        token=token, ip_address=ip, request_path=f"/t/{token.token_value}", http_method="GET", triggered_at=when)
    if severity is not None:  # severity comes from the decoy type; tests pick decoys for it
        assert event.severity.value == severity
    return event


def _key(session, project, label="Stripe key in legacy repo <b>", value="sk_live_report_test_1234567890"):
    t = HoneyToken(project_id=project.id, token_type=HoneyTokenType.API_KEY, token_value=value, label=label,
                   token_metadata={})
    session.add(t)
    session.commit()
    return t


@pytest.fixture
def busy_week(db_session, project_a, token_a):
    """Last week: 3 hits from one address and 1 from another; the week before: 1 hit."""
    key = _key(db_session, project_a)
    t0 = datetime(2026, 11, 24, 10, tzinfo=timezone.utc)
    _hit(db_session, key, "93.184.216.34", t0, "CRITICAL")
    _hit(db_session, key, "93.184.216.34", t0 + timedelta(hours=1), "CRITICAL")
    _hit(db_session, token_a, "93.184.216.34", t0 + timedelta(days=2), "HIGH")
    _hit(db_session, token_a, "81.2.69.7", t0 + timedelta(days=3), "HIGH")
    _hit(db_session, token_a, "81.2.69.7", t0 - timedelta(days=7), "HIGH")          # week before
    _hit(db_session, token_a, "81.2.69.7", t0 + timedelta(days=8), "HIGH")          # this week: not counted
    return key


# --------------------------------------------------------------------------------- weeks

def test_due_week():
    assert weekly_report.due_week(datetime(2026, 11, 30, 6, 59, tzinfo=timezone.utc), 7) == date(2026, 11, 16)
    assert weekly_report.due_week(datetime(2026, 11, 30, 7, 0, tzinfo=timezone.utc), 7) == date(2026, 11, 23)
    assert weekly_report.due_week(datetime(2026, 12, 3, 12, tzinfo=timezone.utc), 7) == date(2026, 11, 23)


def test_week_labels():
    assert weekly_report.week_label(date(2026, 11, 23)) == "23–29 Nov 2026"
    assert weekly_report.week_label(date(2026, 10, 26)) == "26 Oct – 1 Nov 2026"
    assert weekly_report.week_label(date(2025, 12, 29)) == "29 Dec 2025 – 4 Jan 2026"


# ------------------------------------------------------------------------------- content

def test_busy_week_report(db_session, tenant_a, busy_week, token_a):
    r = weekly_report.build(db_session, tenant_a, WEEK, "https://app.example.com/console/")
    assert r.subject == "HoneyShield weekly: 4 touches, 2 critical (23–29 Nov 2026)"
    assert "Your decoys were touched 4 times last week, 2 of them critical. That is 3 more than the week before." in r.text
    assert r.figures == {"total": 4, "critical": 2, "addresses": 2, "decoys_hit": 2, "active_decoys": 2,
                         "previous_total": 1, "failed_alerts": 0, "destinations": 0}
    who = r.text.split("Who came most")[1]
    assert who.index("93.184.216.34") < who.index("81.2.69.7") and "3 touches on 2 decoys" in who
    assert "Stripe key in legacy repo <b> (Fake API key): 2 touches" in r.text
    assert "No alert destination is set up" in r.text
    assert "Open the console: https://app.example.com/console/" in r.text
    # Never the decoy values or request paths; HTML is escaped.
    for body in (r.text, r.html):
        assert busy_week.token_value not in body and token_a.token_value not in body and "/t/" not in body
    assert "&lt;b&gt;" in r.html and "legacy repo <b>" not in r.html
    assert ">2 of them critical</strong>" in r.html


def test_quiet_week_and_no_decoys(db_session, tenant_a, tenant_b, token_a):
    quiet = weekly_report.build(db_session, tenant_a, WEEK)
    assert quiet.subject == "HoneyShield weekly: all quiet (23–29 Nov 2026)"
    assert "Nothing touched your decoys last week. Your decoy is still in place and watching." in quiet.text
    empty = weekly_report.build(db_session, tenant_b, WEEK)
    assert "no decoys yet" in empty.subject and "Add your first one" in empty.text


def test_failed_alerts_are_worth_checking(db_session, tenant_a, admin_a, token_a):
    dest = AlertDestination(tenant_id=tenant_a.id, url="https://hooks.example.com/x", format=AlertFormat.HONEYSHIELD)
    db_session.add(dest)
    db_session.commit()
    event = _hit(db_session, token_a, "81.2.69.7", datetime(2026, 11, 25, tzinfo=timezone.utc))
    row = db_session.query(OutboxEvent).filter_by(detection_event_id=event.id).one()   # queued with the event
    row.status, row.created_at = OutboxStatus.DEAD, datetime(2026, 11, 25, 1, tzinfo=timezone.utc)
    db_session.commit()
    r = weekly_report.build(db_session, tenant_a, WEEK)
    assert "1 alert could not be delivered last week" in r.text
    assert "No alert destination" not in r.text


# ------------------------------------------------------------------------------ delivery

def test_sent_once_to_subscribed_tenant_users(db_session, smtp, tenant_a, tenant_b, admin_a, user_a, admin_b,
                                              inactive_user, system_admin, busy_week):
    user_a.weekly_report = False
    db_session.commit()
    mailer = Mailer()
    assert weekly_report.run_once(db_session, mailer=mailer, now=SEND_TIME) == {"SENT": 2}
    by_to = {tuple(to): msg for msg, to in mailer.sent}
    assert set(by_to) == {("admin@tenant-a.com",), ("admin@tenant-b.com",)}
    msg = by_to[("admin@tenant-a.com",)]
    assert msg["Subject"].startswith("HoneyShield weekly: 4 touches")
    assert msg["From"] == "honeyshield@example.com" and msg["Auto-Submitted"] == "auto-generated"
    assert {p.get_content_type() for p in msg.iter_parts()} == {"text/plain", "text/html"}
    rows = db_session.query(WeeklyReport).order_by(WeeklyReport.tenant_id).all()
    assert [(r.week_start, r.status, r.recipients) for r in rows] == [(WEEK, "SENT", 1), (WEEK, "SENT", 1)]

    # A second worker, or the same one later that week: nothing new.
    assert weekly_report.run_once(db_session, mailer=mailer, now=SEND_TIME + timedelta(hours=5)) == {}
    assert len(mailer.sent) == 2


def test_nothing_before_the_hour_or_without_smtp(db_session, smtp, admin_a, monkeypatch):
    mailer = Mailer()
    weekly_report.run_once(db_session, mailer=mailer, now=datetime(2026, 11, 30, 6, tzinfo=timezone.utc))
    assert db_session.query(WeeklyReport).filter_by(week_start=WEEK).count() == 0
    monkeypatch.setattr(get_settings(), "smtp_host", None)
    assert weekly_report.run_once(db_session, mailer=mailer, now=SEND_TIME) == {}
    monkeypatch.setattr(get_settings(), "smtp_host", "smtp.example.com")
    monkeypatch.setattr(get_settings(), "weekly_report_enabled", False)
    assert weekly_report.run_once(db_session, mailer=mailer, now=SEND_TIME) == {}
    assert mailer.sent == []


def test_transient_failures_retry_and_rejections_are_final(db_session, smtp, admin_a):
    flaky = Mailer(fail=OSError("connection reset"))
    assert weekly_report.run_once(db_session, mailer=flaky, now=SEND_TIME) == {"PENDING": 1}
    row = db_session.query(WeeklyReport).one()
    assert row.attempts == 1 and row.last_error == "OSError"
    ok = Mailer()
    assert weekly_report.run_once(db_session, mailer=ok, now=SEND_TIME + timedelta(hours=2)) == {"SENT": 1}
    assert len(ok.sent) == 1

    db_session.query(WeeklyReport).delete()
    db_session.commit()
    refused = Mailer(fail=channels.PermanentDeliveryError("all recipients refused"))
    assert weekly_report.run_once(db_session, mailer=refused, now=SEND_TIME) == {"FAILED": 1}


def test_late_reports_expire_and_empty_tenants_are_skipped(db_session, smtp, tenant_a, tenant_b, admin_a):
    mailer = Mailer()
    # Worker down until Friday: still the latest week, but more than three days after it ended.
    assert weekly_report.run_once(db_session, mailer=mailer, now=datetime(2026, 12, 4, 9, tzinfo=timezone.utc)) == {
        "EXPIRED": 2}
    assert mailer.sent == []
    # Next Monday: tenant B has no users, tenant A gets its report.
    assert weekly_report.run_once(db_session, mailer=mailer, now=SEND_TIME + timedelta(days=7)) == {
        "SENT": 1, "SKIPPED": 1}


# ----------------------------------------------------------------------------------- API

def test_preview_subscription_and_history(client, db_session, smtp, admin_a, user_a, busy_week):
    r = client.get(f"/api/v1/reports/weekly/preview?week_start={WEEK}", headers=auth_headers(user_a))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["week_label"] == "23–29 Nov 2026" and body["figures"]["total"] == 4
    assert busy_week.token_value not in r.text
    assert client.get("/api/v1/reports/weekly/preview?week_start=2026-11-24",
                      headers=auth_headers(user_a)).status_code == 422

    sub = client.get("/api/v1/reports/weekly/subscription", headers=auth_headers(user_a)).json()
    assert sub["enabled"] is True and sub["delivery_on"] is True and "07:00 UTC" in sub["schedule"]
    off = client.put("/api/v1/reports/weekly/subscription", json={"enabled": False}, headers=auth_headers(user_a))
    assert off.status_code == 200 and off.json()["enabled"] is False
    db_session.expire_all()
    assert db_session.query(AuditLog).filter_by(event_type="WEEKLY_REPORT_PREFERENCE_CHANGED").count() == 1

    assert client.get("/api/v1/reports/weekly/history", headers=auth_headers(user_a)).status_code == 403
    weekly_report.run_once(db_session, mailer=Mailer(), now=SEND_TIME)
    hist = client.get("/api/v1/reports/weekly/history", headers=auth_headers(admin_a)).json()
    assert hist[0]["week_start"] == str(WEEK) and hist[0]["status"] == "SENT" and hist[0]["recipients"] == 1


def test_system_admin_names_the_tenant(client, system_admin, tenant_a):
    assert client.get("/api/v1/reports/weekly/preview", headers=auth_headers(system_admin)).status_code == 422
    r = client.get(f"/api/v1/reports/weekly/preview?tenant_slug={tenant_a.slug}", headers=auth_headers(system_admin))
    assert r.status_code == 200


def test_single_touch_reads_naturally(db_session, tenant_a, project_a):
    key = _key(db_session, project_a)
    _hit(db_session, key, "81.2.69.7", datetime(2026, 11, 25, 9, tzinfo=timezone.utc), "CRITICAL")
    r = weekly_report.build(db_session, tenant_a, WEEK)
    assert "Your decoys were touched once last week, and it was critical." in r.text
    assert r.html.startswith("<!doctype html>") and '<meta charset="utf-8">' in r.html
