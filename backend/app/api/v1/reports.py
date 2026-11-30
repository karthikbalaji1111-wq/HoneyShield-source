"""Weekly email report: preview, each user's subscription, and the tenant's send history."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Query
from pydantic import Field
from sqlalchemy import select

from app.api.dependencies import CurrentUser, SessionDependency, TenantAdminRequired, get_audit_log_service
from app.core.config import get_settings
from app.core.exceptions import TenantNotFoundError, ValidationError
from app.models.enums import Role
from app.models.tenant import Tenant
from app.models.user import User
from app.models.weekly_report import WeeklyReport
from app.schemas.base import SchemaBase
from app.services import weekly_report

router = APIRouter(prefix="/reports/weekly", tags=["reports"])


class WeeklyPreview(SchemaBase):
    week_start: date
    week_label: str
    subject: str
    text: str
    html: str
    figures: dict


class Subscription(SchemaBase):
    enabled: bool = Field(description="Whether you receive the weekly report.")
    delivery_on: bool = Field(default=False, description="Whether this installation sends reports (SMTP set up "
                                                        "and WEEKLY_REPORT_ENABLED).")
    schedule: str = ""


class SubscriptionChange(SchemaBase):
    enabled: bool


class HistoryRow(SchemaBase):
    week_start: date
    status: str
    recipients: int
    attempts: int
    sent_at: datetime | None
    last_error: str | None


def _tenant(session, user: User, tenant_slug: str | None) -> Tenant:
    if user.role == Role.SYSTEM_ADMIN:
        if not tenant_slug:
            raise ValidationError("tenant_slug is required for SYSTEM_ADMIN")
        tenant = session.scalar(select(Tenant).where(Tenant.slug == tenant_slug))
    else:
        tenant = session.get(Tenant, user.tenant_id) if user.tenant_id else None
    if tenant is None:
        raise TenantNotFoundError("Tenant not found")
    return tenant


@router.get("/preview", response_model=WeeklyPreview, summary="This week's report, as it would be sent")
def preview(session: SessionDependency, user: CurrentUser,
            week_start: Annotated[date | None, Query(description="A Monday; default: the last full week.")] = None,
            tenant_slug: Annotated[str | None, Query(max_length=100, description="SYSTEM_ADMIN only.")] = None):
    settings = get_settings()
    tenant = _tenant(session, user, tenant_slug)
    if week_start is None:
        week_start = weekly_report.monday(datetime.now(timezone.utc).date()) - timedelta(days=7)
    elif week_start.weekday() != 0:
        raise ValidationError("week_start must be a Monday")
    r = weekly_report.build(session, tenant, week_start, weekly_report.console_url(settings))
    return WeeklyPreview(week_start=week_start, week_label=weekly_report.week_label(week_start), subject=r.subject,
                         text=r.text, html=r.html, figures=r.figures)


def _subscription(user: User) -> Subscription:
    settings = get_settings()
    return Subscription(enabled=bool(user.weekly_report),
                        delivery_on=bool(settings.weekly_report_enabled and settings.smtp_host),
                        schedule=f"Mondays at {settings.weekly_report_hour_utc:02d}:00 UTC, for the week just ended")


@router.get("/subscription", response_model=Subscription, summary="Whether you receive the weekly report")
def get_subscription(user: CurrentUser):
    return _subscription(user)


@router.put("/subscription", response_model=Subscription, summary="Turn your weekly report on or off")
def set_subscription(payload: SubscriptionChange, session: SessionDependency, user: CurrentUser):
    if bool(user.weekly_report) != payload.enabled:
        user.weekly_report = payload.enabled
        get_audit_log_service(session, user).record_action(
            event_type="WEEKLY_REPORT_PREFERENCE_CHANGED", severity="INFO",
            message=f"User ID {user.id} turned the weekly report {'on' if payload.enabled else 'off'}",
            actor_source="api", actor_user_id=user.id, target_entity="user", target_id=str(user.id),
            tenant_id=user.tenant_id, event_metadata={"enabled": payload.enabled})
        session.commit()
    return _subscription(user)


@router.get("/history", response_model=list[HistoryRow], summary="The last twelve weekly reports of a tenant")
def history(session: SessionDependency, user: TenantAdminRequired,
            tenant_slug: Annotated[str | None, Query(max_length=100, description="SYSTEM_ADMIN only.")] = None):
    tenant = _tenant(session, user, tenant_slug)
    rows = session.scalars(select(WeeklyReport).where(WeeklyReport.tenant_id == tenant.id)
                           .order_by(WeeklyReport.week_start.desc()).limit(12))
    return [HistoryRow(week_start=r.week_start, status=r.status, recipients=r.recipients, attempts=r.attempts,
                       sent_at=r.sent_at, last_error=r.last_error) for r in rows]
