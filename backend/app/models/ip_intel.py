"""Reference data for describing source addresses: IP-to-country and IP-to-network databases and the
Tor exit list (app/services/ip_intel.py). Nothing here is evidence or tenant data: it is public
reference data, replaced in place when a newer copy is fetched."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import DateTime, LargeBinary, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class IpIntelDataset(Base):
    __tablename__ = "ip_intel_datasets"

    # "country", "asn" or "tor"
    name: Mapped[str] = mapped_column(String(16), primary_key=True)
    # What the publisher calls this copy: "2026-11" for DB-IP, the fetch date for the Tor list.
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    source: Mapped[str] = mapped_column(String(255), nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.now(timezone.utc), server_default=func.now())
