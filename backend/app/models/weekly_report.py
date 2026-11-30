"""One weekly report per tenant per week (app/services/weekly_report.py).

The row is both the "already prepared" marker (unique tenant + week, so several workers never send it
twice) and the delivery record (attempts, status, error). No report content is stored: it is built
from the events at send time.
"""
from __future__ import annotations

from datetime import date, datetime
from typing import Optional

from sqlalchemy import CheckConstraint, Date, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import BaseModel


class WeeklyReport(BaseModel):
    __tablename__ = "weekly_reports"
    __table_args__ = (
        UniqueConstraint("tenant_id", "week_start", name="uq_weekly_reports_tenant_week"),
        CheckConstraint("status IN ('PENDING', 'SENT', 'SKIPPED', 'FAILED', 'EXPIRED')", name="status_valid"),
        Index("ix_weekly_reports_status_next_attempt_at", "status", "next_attempt_at"),
    )

    tenant_id: Mapped[int] = mapped_column(Integer, ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False)
    # Monday (UTC) the reported week starts; it ends the following Monday 00:00 UTC.
    week_start: Mapped[date] = mapped_column(Date, nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="PENDING")
    recipients: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    sent_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
