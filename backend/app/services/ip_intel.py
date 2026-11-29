"""Where a source address is: country, network (ASN and owner), hosting provider, Tor exit.

Looked up locally in reference data kept in the database (table ip_intel_datasets):

* ``country``: an IP-to-country database in MaxMind DB format. DB-IP's free "IP to Country Lite"
  (CC BY 4.0) by default; MaxMind GeoLite2-Country works too.
* ``asn``: an IP-to-ASN database in the same format (DB-IP "IP to ASN Lite", or GeoLite2-ASN).
* ``tor``: the Tor Project's list of exit addresses, one per line.

Nothing is sent anywhere to look an address up. The alert worker fetches the data when
IP_ENRICHMENT_DOWNLOAD is on (app/workers/ip_intel_update.py), or an operator loads files with
``python -m app.workers.ip_intel_update --from-dir DIR``. Without data, lookups return the scope
(public, private, ...) and nothing else.

Results describe the address *now*, with the data's version, not at the time of the event: an
address can change owner, and the Tor list changes daily. Each process keeps the databases in memory
(about 20 MB) and checks every few minutes whether a newer copy was stored.
"""
from __future__ import annotations

import hashlib
import io
import ipaddress
import logging
import re
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.ip_intel import IpIntelDataset

logger = logging.getLogger(__name__)

NAMES = ("country", "asn", "tor")
MAX_MMDB_BYTES = 64 * 1024 * 1024
MAX_TOR_BYTES = 2 * 1024 * 1024
MAX_TOR_ENTRIES = 50_000
REFRESH_SECONDS = 300
ATTRIBUTION = "IP data by DB-IP (https://db-ip.com), CC BY 4.0"

# Hosting, cloud and VPN-infrastructure networks (verified against DB-IP's ASN data, 2026-11).
HOSTING_ASNS = frozenset({
    16509, 14618,            # Amazon
    8075, 8068,              # Microsoft
    15169, 396982,           # Google
    14061,                   # DigitalOcean
    24940,                   # Hetzner
    16276,                   # OVH
    20473,                   # The Constant Company (Vultr)
    31898,                   # Oracle
    45102,                   # Alibaba
    132203,                  # Tencent
    51167,                   # Contabo
    12876,                   # Scaleway
    13335,                   # Cloudflare
    54113,                   # Fastly
    396190, 60781, 16265,    # Leaseweb
    9009,                    # M247
    60068,                   # Datacamp
    8560,                    # IONOS
    63949,                   # Akamai Connected Cloud (Linode)
})
HOSTING_WORDS = re.compile(r"\b(hosting|host|cloud|datacenter|data center|data-center|server|servers|vps|"
                           r"colocation|colo|dedicated)\b", re.I)


class InvalidDataset(ValueError):
    pass


# ------------------------------------------------------------------------------- validation

def open_mmdb(content: bytes):
    import maxminddb

    return maxminddb.open_database(io.BytesIO(content), maxminddb.MODE_FD)


def check_mmdb(name: str, content: bytes) -> str:
    """Opens the database and checks it is the expected kind. Returns its database_type."""
    if not content or len(content) > MAX_MMDB_BYTES:
        raise InvalidDataset(f"{name}: empty or larger than {MAX_MMDB_BYTES // (1024 * 1024)} MB")
    try:
        reader = open_mmdb(content)
        kind = str(reader.metadata().database_type)
    except Exception as exc:  # maxminddb raises InvalidDatabaseError, ValueError, ...
        raise InvalidDataset(f"{name}: not a MaxMind DB file ({type(exc).__name__})") from exc
    wanted = "country" if name == "country" else "asn"
    if wanted not in kind.lower():
        raise InvalidDataset(f"{name}: database type is {kind!r}")
    return kind


def parse_tor(content: bytes) -> frozenset[str]:
    if len(content) > MAX_TOR_BYTES:
        raise InvalidDataset("tor: list too large")
    try:
        text = content.decode("ascii")
    except UnicodeDecodeError as exc:
        raise InvalidDataset("tor: not a plain address list") from exc
    found: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            found.add(str(ipaddress.ip_address(line)))
        except ValueError as exc:
            raise InvalidDataset("tor: a line is not an address") from exc
    if not found or len(found) > MAX_TOR_ENTRIES:
        raise InvalidDataset(f"tor: {len(found)} addresses")
    return frozenset(found)


def store(session: Session, name: str, version: str, content: bytes, source: str,
          now: datetime | None = None) -> bool:
    """Validate and save a dataset. False when the same content was already stored (then only the
    version and fetch time are updated, so an unchanged list is not fetched again too soon)."""
    if name not in NAMES:
        raise InvalidDataset(f"unknown dataset {name!r}")
    if name == "tor":
        parse_tor(content)
    else:
        check_mmdb(name, content)
    digest = hashlib.sha256(content).hexdigest()
    row = session.get(IpIntelDataset, name)
    if row is not None and row.sha256 == digest:
        row.version, row.fetched_at = version[:64], now or datetime.now(timezone.utc)
        session.commit()
        return False
    if row is None:
        row = IpIntelDataset(name=name)
        session.add(row)
    row.version, row.sha256, row.content, row.source = version[:64], digest, content, source[:255]
    row.fetched_at = now or datetime.now(timezone.utc)
    session.commit()
    return True


def stored_versions(session: Session) -> dict[str, dict[str, Any]]:
    rows = session.execute(select(IpIntelDataset.name, IpIntelDataset.version, IpIntelDataset.fetched_at))
    return {name: {"version": version, "fetched_at": fetched_at} for name, version, fetched_at in rows}


# ----------------------------------------------------------------------------------- lookup

#: Addresses used inside networks (an internal machine). ipaddress's is_private is wider: it also
#: covers documentation and benchmarking ranges, which are not anyone's internal network.
INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
    "fc00::/7", "fe80::/10"))


def scope(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_unspecified:
        return "unknown"      # 0.0.0.0: the event had no address (e.g. an NTLM event)
    if address.is_loopback:
        return "loopback"
    if any(address.version == n.version and address in n for n in INTERNAL_NETWORKS):
        return "private"
    if not address.is_global or address.is_multicast or address.is_reserved:
        return "reserved"
    return "public"


def is_hosting(asn: int | None, org: str | None) -> bool:
    return (asn in HOSTING_ASNS) or bool(org and HOSTING_WORDS.search(org))


@dataclass
class _Loaded:
    sha: dict[str, str]
    versions: dict[str, str]
    country: Any = None
    asn: Any = None
    tor: frozenset[str] = frozenset()
    dbip: bool = False


class IpIntel:
    """Per-process lookup with the databases in memory, refreshed from the table every few minutes."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data = _Loaded({}, {})
        self._checked: float | None = None   # monotonic time of the last check; None: never

    def refresh(self, session: Session, force: bool = False) -> None:
        now = time.monotonic()
        if not force and self._checked is not None and now - self._checked < REFRESH_SECONDS:
            return
        self._checked = now
        try:
            current = dict(session.execute(select(IpIntelDataset.name, IpIntelDataset.sha256)).all())
        except Exception:
            logger.warning("Could not read IP reference data; lookups continue with what is loaded", exc_info=True)
            try:
                session.rollback()
            except Exception:
                pass
            return
        if current == self._data.sha:
            return
        loaded = _Loaded(dict(current), {})
        for row in session.scalars(select(IpIntelDataset)):
            try:
                if row.name == "tor":
                    loaded.tor = parse_tor(row.content)
                elif row.name in ("country", "asn"):
                    setattr(loaded, row.name, open_mmdb(row.content))
                loaded.versions[row.name] = row.version
                loaded.dbip = loaded.dbip or ("db-ip.com" in row.source or "dbip" in row.source.lower())
            except InvalidDataset:
                logger.warning("Stored IP reference data %r is invalid; ignored", row.name)
        with self._lock:
            self._data = loaded
        logger.info("IP reference data loaded: %s", loaded.versions)

    def lookup(self, ip: str | None, session: Session | None = None) -> dict[str, Any] | None:
        """Details for ``ip``, or None when it is not an address."""
        try:
            address = ipaddress.ip_address((ip or "").strip())
        except ValueError:
            return None
        if session is not None:
            self.refresh(session)
        data = self._data
        result: dict[str, Any] = {"scope": scope(address)}
        if result["scope"] != "public":
            return result
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        text = str(address)
        if data.country is not None:
            record = _get(data.country, text)
            country = (record or {}).get("country") or (record or {}).get("registered_country") or {}
            if country.get("iso_code"):
                result["country_code"] = country["iso_code"]
                result["country"] = (country.get("names") or {}).get("en") or country["iso_code"]
        if data.asn is not None:
            record = _get(data.asn, text) or {}
            if record.get("autonomous_system_number"):
                result["asn"] = int(record["autonomous_system_number"])
                result["as_org"] = str(record.get("autonomous_system_organization") or "")[:200] or None
        if data.asn is not None:
            result["hosting"] = is_hosting(result.get("asn"), result.get("as_org"))
        if "tor" in data.versions:
            result["tor"] = text in data.tor
        if data.versions:
            result["data"] = ", ".join(f"{k} {v}" for k, v in sorted(data.versions.items()))
        if data.dbip:
            result["attribution"] = ATTRIBUTION  # CC BY 4.0 requires it wherever the data is shown
        return result


def _get(reader, address: str) -> dict[str, Any] | None:
    try:
        record = reader.get(address)
    except ValueError:
        return None  # an IPv6 address against an IPv4-only database
    return record if isinstance(record, dict) else None


INTEL = IpIntel()


def describe(details: dict[str, Any] | None) -> str:
    """One short line for alert text: 'US, AS15169 Google LLC, hosting' or 'private network'."""
    if not details:
        return ""
    if details.get("scope") == "private":
        return "private network address"
    if details.get("scope") != "public":
        return ""
    parts = []
    if details.get("country_code"):
        parts.append(details["country_code"])
    if details.get("asn"):
        parts.append(f"AS{details['asn']} {details.get('as_org') or ''}".strip())
    if details.get("tor"):
        parts.append("Tor exit")
    elif details.get("hosting"):
        parts.append("hosting provider")
    return ", ".join(parts)
