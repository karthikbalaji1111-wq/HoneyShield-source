"""Weekly email report: what the decoys caught last week, in plain words.

Every Monday at WEEKLY_REPORT_HOUR_UTC (default 07:00 UTC) the alert worker prepares one report per
active tenant for the week just ended (Monday 00:00 to Monday 00:00 UTC) and sends it, through the
SMTP relay, to every active user of the tenant who has not turned it off (users.weekly_report).

* Exactly once: a ``weekly_reports`` row per tenant and week is created first (unique), and rows are
  claimed with a lease, so several workers never send the same report twice.
* Built at send time from the events, never stored. It contains no decoy values, request paths or
  headers: only counts, addresses (with country and network when IP data is loaded), decoy labels
  and types, and the health of alert delivery.
* No backfill: after an outage only the latest week is prepared. A report not sent within three
  days of its week ending is marked EXPIRED instead of arriving late.
"""
from __future__ import annotations

import html
import logging
import random
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from typing import Any

from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.alerting import AlertDestination, OutboxEvent, OutboxStatus
from app.models.detection_event import DetectionEvent
from app.models.enums import EventSeverity, HoneyTokenType, Role
from app.models.honey_token import HoneyToken
from app.models.project import Project
from app.models.tenant import Tenant
from app.models.user import User
from app.models.weekly_report import WeeklyReport

logger = logging.getLogger(__name__)

MAX_ATTEMPTS = 5
EXPIRE_AFTER = timedelta(days=3)
LEASE = timedelta(minutes=2)
TOP = 5
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
TYPE_NAMES = {
    HoneyTokenType.URL: "Hidden URL", HoneyTokenType.LINK: "Hidden link", HoneyTokenType.PIXEL: "Tracking pixel",
    HoneyTokenType.FORM_FIELD: "Form honeypot", HoneyTokenType.API_KEY: "Fake API key",
    HoneyTokenType.DNS: "DNS host name", HoneyTokenType.AWS_KEY: "AWS access key",
    HoneyTokenType.DOCUMENT: "Word document", HoneyTokenType.AD_ACCOUNT: "AD account",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


# ------------------------------------------------------------------------------------- weeks

def monday(d: date) -> date:
    return d - timedelta(days=d.weekday())


def due_week(now: datetime, hour_utc: int) -> date:
    """The latest week whose report is due at ``now``: last week once this Monday's hour has passed."""
    this_monday = monday(now.astimezone(timezone.utc).date())
    sends_at = datetime.combine(this_monday, time(hour_utc), tzinfo=timezone.utc)
    return this_monday - timedelta(days=7 if now >= sends_at else 14)


def week_range(week_start: date) -> tuple[datetime, datetime]:
    start = datetime.combine(week_start, time(0), tzinfo=timezone.utc)
    return start, start + timedelta(days=7)


def week_label(week_start: date) -> str:
    """'24-30 Nov 2026', '27 Oct - 2 Nov 2026', '29 Dec 2025 - 4 Jan 2026'."""
    end = week_start + timedelta(days=6)
    if week_start.year != end.year:
        return f"{week_start.day} {MONTHS[week_start.month - 1]} {week_start.year} – {end.day} {MONTHS[end.month - 1]} {end.year}"
    if week_start.month != end.month:
        return f"{week_start.day} {MONTHS[week_start.month - 1]} – {end.day} {MONTHS[end.month - 1]} {end.year}"
    return f"{week_start.day}–{end.day} {MONTHS[end.month - 1]} {end.year}"


# ----------------------------------------------------------------------------------- content

@dataclass
class Report:
    tenant: str
    week_start: date
    subject: str
    text: str
    html: str
    figures: dict[str, Any] = field(default_factory=dict)


def _plural(n: int, word: str, plural: str | None = None) -> str:
    return f"{n:,} {word if n == 1 else (plural or word + 's')}"


def _counts(session: Session, tenant_id: int, start: datetime, end: datetime) -> dict[str, Any]:
    in_week = (DetectionEvent.tenant_id == tenant_id, DetectionEvent.triggered_at >= start,
               DetectionEvent.triggered_at < end)
    total = session.scalar(select(func.count()).select_from(DetectionEvent).where(*in_week)) or 0
    critical = session.scalar(select(func.count()).select_from(DetectionEvent)
                              .where(*in_week, DetectionEvent.severity == EventSeverity.CRITICAL)) or 0
    addresses = session.scalar(select(func.count(func.distinct(DetectionEvent.ip_address))).where(*in_week)) or 0
    decoys_hit = session.scalar(select(func.count(func.distinct(DetectionEvent.honey_token_id))).where(*in_week)) or 0
    return {"total": total, "critical": critical, "addresses": addresses, "decoys_hit": decoys_hit}


def build(session: Session, tenant: Tenant, week_start: date, console_url: str | None = None) -> Report:
    """The report for one tenant and week (also used for the console preview)."""
    from app.services.ip_intel import INTEL, describe

    start, end = week_range(week_start)
    now = _counts(session, tenant.id, start, end)
    before = _counts(session, tenant.id, start - timedelta(days=7), start)
    in_week = (DetectionEvent.tenant_id == tenant.id, DetectionEvent.triggered_at >= start,
               DetectionEvent.triggered_at < end)
    active_decoys = session.scalar(
        select(func.count()).select_from(HoneyToken).join(Project, HoneyToken.project_id == Project.id)
        .where(Project.tenant_id == tenant.id, HoneyToken.is_active.is_(True))) or 0

    top_ips = session.execute(
        select(DetectionEvent.ip_address, func.count().label("n"),
               func.count(func.distinct(DetectionEvent.honey_token_id)).label("decoys"))
        .where(*in_week).group_by(DetectionEvent.ip_address)
        .order_by(func.count().desc(), DetectionEvent.ip_address).limit(TOP)).all()
    top_decoys = session.execute(
        select(HoneyToken.label, HoneyToken.token_type, HoneyToken.decoy_id, func.count().label("n"))
        .join(DetectionEvent, DetectionEvent.honey_token_id == HoneyToken.id)
        .where(*in_week).group_by(HoneyToken.id, HoneyToken.label, HoneyToken.token_type, HoneyToken.decoy_id)
        .order_by(func.count().desc(), HoneyToken.decoy_id).limit(TOP)).all()
    failed_alerts = session.scalar(
        select(func.count()).select_from(OutboxEvent)
        .where(OutboxEvent.tenant_id == tenant.id, OutboxEvent.status == OutboxStatus.DEAD,
               OutboxEvent.is_test.is_(False), OutboxEvent.created_at >= start, OutboxEvent.created_at < end)) or 0
    destinations = session.scalar(
        select(func.count()).select_from(AlertDestination)
        .where(AlertDestination.tenant_id == tenant.id, AlertDestination.is_active.is_(True))) or 0

    label = week_label(week_start)
    total, critical = now["total"], now["critical"]

    # --- the opening sentence
    if total:
        lead = "Your decoys were touched " + ("once" if total == 1 else f"{total:,} times") + " last week"
        if total == 1:
            lead += ", and it was critical." if critical else "."
        else:
            lead += f", {critical:,} of them critical." if critical else ", none of them critical."
        diff = total - before["total"]
        if before["total"] == 0:
            lead += " The week before was quiet."
        elif diff > 0:
            lead += f" That is {diff:,} more than the week before."
        elif diff < 0:
            lead += f" That is {-diff:,} fewer than the week before."
        else:
            lead += " The same as the week before."
        subject = f"HoneyShield weekly: {_plural(total, 'touch', 'touches')}, {critical:,} critical ({label})"
    elif active_decoys:
        lead = "Nothing touched your decoys last week. " + (
            "Your decoy is still in place and watching." if active_decoys == 1
            else f"All {active_decoys:,} decoys are still in place and watching.")
        subject = f"HoneyShield weekly: all quiet ({label})"
    else:
        lead = ("You have no active decoys yet, so there was nothing to touch. Add your first one under "
                "Projects & decoys.")
        subject = f"HoneyShield weekly: no decoys yet ({label})"

    figures = [
        (total, f"touches ({before['total']:,} the week before)"),
        (critical, "critical"),
        (now["addresses"], "different addresses"),
        (now["decoys_hit"], f"of your {_plural(active_decoys, 'active decoy')} touched"),
    ]
    ips = []
    for ip, n, decoys in top_ips:
        where = describe(INTEL.lookup(ip, session))
        ips.append((ip, f"{_plural(n, 'touch', 'touches')} on {_plural(decoys, 'decoy')}", where))
    baits = [(d_label or TYPE_NAMES.get(d_type, d_type.value), TYPE_NAMES.get(d_type, d_type.value),
              _plural(n, "touch", "touches")) for d_label, d_type, _, n in top_decoys]
    checks = []
    if failed_alerts:
        checks.append(f"{_plural(failed_alerts, 'alert')} could not be delivered last week. See Alerts in the console.")
    if not destinations:
        checks.append("No alert destination is set up, so nobody was told in real time. Add one under Alerts.")

    # --- plain text
    lines = [f"HoneyShield weekly report for {tenant.name}, {label}", "", lead, ""]
    lines += [f"  {v:>6,}  {what}" for v, what in figures]
    if ips:
        lines += ["", "Who came most"]
        lines += [f"  {ip:<40} {count}" + (f"\n  {'':<40} {where}" if where else "") for ip, count, where in ips]
    if baits:
        lines += ["", "Which bait they took"]
        lines += [f"  {name} ({kind}): {count}" for name, kind, count in baits]
    lines += ["", "Worth checking"]
    lines += [f"  - {c}" for c in checks] or ["  Nothing needs your attention."]
    if console_url:
        lines += ["", f"Open the console: {console_url}"]
    lines += ["", f"You get this weekly report because you can sign in to HoneyShield for {tenant.name}.",
              "Turn it off under Account in the console."]
    text_body = "\n".join(lines) + "\n"

    # --- HTML (escaped everywhere; inline styles because mail clients ignore style sheets)
    e = html.escape
    ink, muted, line, red = "#16171a", "#6b6c73", "#ececef", "#b4361c"
    font = "font-family:Aptos,'Segoe UI',-apple-system,BlinkMacSystemFont,Helvetica,Arial,sans-serif;"

    def section(title: str, rows: list[str]) -> str:
        return (f'<p style="{font}margin:28px 0 8px;font-size:12px;font-weight:600;letter-spacing:.08em;'
                f'text-transform:uppercase;color:{muted};">{e(title)}</p>'
                f'<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
                f'style="border-collapse:collapse;">{"".join(rows)}</table>')

    def row(left: str, right: str, sub: str = "") -> str:
        sub_html = f'<br><span style="color:{muted};font-size:13px;">{e(sub)}</span>' if sub else ""
        return (f'<tr><td style="{font}padding:10px 0;border-top:1px solid {line};font-size:14px;color:{ink};">'
                f'{left}{sub_html}</td><td style="{font}padding:10px 0;border-top:1px solid {line};font-size:14px;'
                f'color:{muted};text-align:right;vertical-align:top;">{e(right)}</td></tr>')

    lead_html = e(lead)
    if critical:
        crit_text = f"{critical:,} of them critical"
        lead_html = lead_html.replace(e(crit_text), f'<strong style="color:{red};">{e(crit_text)}</strong>', 1)
    fig_cells = "".join(
        f'<td style="{font}padding:0 24px 0 0;vertical-align:top;"><div style="font-size:34px;font-weight:300;'
        f'color:{ink};line-height:1;">{v:,}</div><div style="font-size:13px;color:{muted};margin-top:6px;">{e(w)}</div></td>'
        for v, w in figures)
    parts = [
        "<div style=\"background:#ffffff;padding:32px 24px;\"><div style=\"max-width:620px;margin:0 auto;\">",
        f'<p style="{font}margin:0 0 6px;font-size:12px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;'
        f'color:{muted};">HoneyShield · {e(tenant.name)} · {e(label)}</p>',
        f'<p style="{font}margin:0 0 28px;font-size:24px;line-height:1.3;font-weight:500;color:{ink};">{lead_html}</p>',
        f'<table role="presentation" cellspacing="0" cellpadding="0"><tr>{fig_cells}</tr></table>',
    ]
    if ips:
        parts.append(section("Who came most", [
            row(f'<span style="font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;">{e(ip)}</span>',
                count, where) for ip, count, where in ips]))
    if baits:
        parts.append(section("Which bait they took", [row(e(name), count, kind) for name, kind, count in baits]))
    parts.append(section("Worth checking", [row(e(c), "") for c in checks] or [row("Nothing needs your attention.", "")]))
    if console_url:
        parts.append(f'<p style="{font}margin:32px 0 0;"><a href="{e(console_url, quote=True)}" style="display:inline-block;'
                     f'background:{ink};color:#ffffff;text-decoration:none;font-size:14px;font-weight:600;padding:10px 18px;'
                     f'border-radius:6px;">Open the console</a></p>')
    parts.append(f'<p style="{font}margin:32px 0 0;font-size:12px;color:{muted};">You get this weekly report because you '
                 f'can sign in to HoneyShield for {e(tenant.name)}. Turn it off under Account in the console.</p>')
    parts.append("</div></div>")
    # A whole document that names its character set: some clients ignore the MIME charset when
    # forwarding or saving, and the report uses non-ASCII punctuation.
    html_body = ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
                 '<meta name="viewport" content="width=device-width, initial-scale=1">'
                 f"<title>{e(subject)}</title></head><body style=\"margin:0;background:#ffffff;\">"
                 + "".join(parts) + "</body></html>")
    return Report(tenant.name, week_start, subject, text_body, html_body,
                  {"total": total, "critical": critical, "addresses": now["addresses"], "decoys_hit": now["decoys_hit"],
                   "active_decoys": active_decoys, "previous_total": before["total"], "failed_alerts": failed_alerts,
                   "destinations": destinations})


def email_message(report: Report, sender: str, recipients: list[str]) -> EmailMessage:
    msg = EmailMessage()
    msg["Subject"] = report.subject.replace("\r", " ").replace("\n", " ")[:200]
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg["Date"] = format_datetime(_now())
    msg["Message-ID"] = make_msgid(domain=sender.rsplit("@", 1)[-1])
    msg["Auto-Submitted"] = "auto-generated"
    msg["X-HS-Report"] = f"weekly; week={report.week_start.isoformat()}"
    msg.set_content(report.text)
    msg.add_alternative(report.html, subtype="html")
    return msg


def recipients(session: Session, tenant_id: int) -> list[str]:
    stmt = (select(User.email).where(User.tenant_id == tenant_id, User.is_active.is_(True),
                                     User.weekly_report.is_(True),
                                     User.role.in_([Role.TENANT_ADMIN, Role.TENANT_USER]))
            .order_by(User.email))
    return list(session.scalars(stmt))


def console_url(settings) -> str | None:
    hosts = settings.control_plane_hostnames
    return f"https://{hosts[0]}/console/" if hosts else None


# --------------------------------------------------------------------------------- delivery

def schedule(session: Session, now: datetime, hour_utc: int) -> int:
    """Create the due week's row for every active tenant that has none. Returns how many were created."""
    week = due_week(now, hour_utc)
    have = set(session.scalars(select(WeeklyReport.tenant_id).where(WeeklyReport.week_start == week)))
    created = 0
    for tenant_id in session.scalars(select(Tenant.id).where(Tenant.is_active.is_(True)).order_by(Tenant.id)):
        if tenant_id in have:
            continue
        session.add(WeeklyReport(tenant_id=tenant_id, week_start=week, status="PENDING", next_attempt_at=now))
        try:
            session.commit()
            created += 1
        except IntegrityError:  # another worker created it first
            session.rollback()
    return created


def _claim(session: Session, now: datetime, batch: int) -> list[int]:
    if session.get_bind().dialect.name == "postgresql":
        ids = session.execute(text(
            "UPDATE weekly_reports SET next_attempt_at = :lease, updated_at = now() WHERE id IN ("
            " SELECT id FROM weekly_reports WHERE status = 'PENDING' AND next_attempt_at <= :now"
            " ORDER BY next_attempt_at, id LIMIT :n FOR UPDATE SKIP LOCKED) RETURNING id"),
            {"now": now, "lease": now + LEASE, "n": batch}).scalars().all()
    else:
        ids = session.scalars(select(WeeklyReport.id).where(WeeklyReport.status == "PENDING",
                                                            WeeklyReport.next_attempt_at <= now)
                              .order_by(WeeklyReport.next_attempt_at, WeeklyReport.id).limit(batch)).all()
        if ids:
            session.execute(update(WeeklyReport).where(WeeklyReport.id.in_(ids)).values(next_attempt_at=now + LEASE))
    session.commit()
    return list(ids)


def run_once(session: Session, *, mailer=None, now: datetime | None = None, batch: int = 10) -> dict[str, int]:
    """Prepare and send due weekly reports. ``mailer(msg, recipients, timeout)`` defaults to SMTP."""
    from app.core.config import get_settings
    from app.services.alerting import channels

    settings = get_settings()
    if not settings.weekly_report_enabled or not settings.smtp_host:
        return {}
    now = now or _now()
    schedule(session, now, settings.weekly_report_hour_utc)
    results: dict[str, int] = {}
    for row_id in _claim(session, now, batch):
        row = session.get(WeeklyReport, row_id)
        tenant = session.get(Tenant, row.tenant_id)
        to = recipients(session, row.tenant_id) if tenant is not None and tenant.is_active else []
        status = "SENT"
        if now - week_range(row.week_start)[1] > EXPIRE_AFTER:
            status = "EXPIRED"
        elif not to:
            status = "SKIPPED"
        else:
            row.attempts += 1
            row.recipients = len(to)
            try:
                report = build(session, tenant, row.week_start, console_url(settings))
                (mailer or channels.make_smtp_mailer(settings))(email_message(report, settings.smtp_from, to), to,
                                                               settings.alert_delivery_timeout_seconds)
                row.sent_at = now
            except channels.PermanentDeliveryError as exc:
                status, row.last_error = "FAILED", f"rejected: {exc}"[:300]
            except Exception as exc:  # noqa: BLE001 - transient: retry with backoff
                session.rollback()
                row = session.get(WeeklyReport, row_id)
                row.attempts = (row.attempts or 0) + 1
                row.last_error = type(exc).__name__
                logger.warning("Weekly report %s failed (%s); will retry", row_id, type(exc).__name__)
                if row.attempts >= MAX_ATTEMPTS:
                    status = "FAILED"
                else:
                    status = "PENDING"
                    row.next_attempt_at = now + timedelta(seconds=min(3600, 60 * 2 ** row.attempts)
                                                          * (0.8 + 0.4 * random.random()))
        row.status = status
        session.commit()
        results[status] = results.get(status, 0) + 1
    return results
