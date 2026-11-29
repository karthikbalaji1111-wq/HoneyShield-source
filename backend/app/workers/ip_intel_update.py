"""Fetch the reference data for source-address details (app/services/ip_intel.py).

* DB-IP "IP to Country Lite" and "IP to ASN Lite" (CC BY 4.0), published monthly as
  https://download.db-ip.com/free/dbip-{country,asn}-lite-YYYY-MM.mmdb.gz
* the Tor Project's exit list, https://check.torproject.org/torbulkexitlist (every six hours)

Runs inside the alert worker, which already has outbound HTTPS, when IP_ENRICHMENT_DOWNLOAD=true.
Fixed hosts only, TLS verified, no redirects, size limits, and every file is opened and checked
before it replaces the stored copy. A failed fetch keeps the previous copy.

By hand (servers without internet access, or MaxMind GeoLite2 files instead of DB-IP):

    python -m app.workers.ip_intel_update --from-dir /path/to/files   # *country*.mmdb[.gz], *asn*.mmdb[.gz], *tor*.txt
    python -m app.workers.ip_intel_update --once                      # download now
"""
from __future__ import annotations

import argparse
import gzip
import http.client
import io
import logging
import sys
import threading
import urllib.parse
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from app.core import tls
from app.services import ip_intel

logger = logging.getLogger("honeyshield.ip_intel")

DBIP_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
TOR_URL = "https://check.torproject.org/torbulkexitlist"
MAX_DOWNLOAD_BYTES = 32 * 1024 * 1024
TOR_EVERY = timedelta(hours=6)
CHECK_EVERY_SECONDS = 3600

Fetch = Callable[[str, int], bytes]


class FetchError(Exception):
    pass


def fetch(url: str, max_bytes: int, timeout: float = 60.0) -> bytes:
    """GET a fixed https URL: verified TLS, no redirects, at most ``max_bytes``."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise FetchError("only https URLs")
    conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout,
                                       context=tls.client_context())
    try:
        conn.request("GET", parts.path + (f"?{parts.query}" if parts.query else ""),
                     headers={"User-Agent": "HoneyShield-IpIntel/1", "Accept-Encoding": "identity"})
        resp = conn.getresponse()
        if resp.status != 200:
            raise FetchError(f"HTTP {resp.status}")
        body = resp.read(max_bytes + 1)
        if len(body) > max_bytes:
            raise FetchError("too large")
        return body
    except OSError as exc:
        raise FetchError(type(exc).__name__) from exc
    finally:
        conn.close()


def gunzip(content: bytes, max_bytes: int = ip_intel.MAX_MMDB_BYTES) -> bytes:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(content)) as gz:
            data = gz.read(max_bytes + 1)
    except (OSError, EOFError) as exc:
        raise ip_intel.InvalidDataset("not a gzip file") from exc
    if len(data) > max_bytes:
        raise ip_intel.InvalidDataset("too large once decompressed")
    return data


def _months(now: datetime) -> list[str]:
    """This month, then last month (a new month's file appears a little after it starts)."""
    first = now.replace(day=1)
    return [first.strftime("%Y-%m"), (first - timedelta(days=1)).strftime("%Y-%m")]


def update_once(session: Session, now: datetime | None = None, get: Fetch = fetch) -> dict[str, str]:
    """Fetch whatever is out of date. Returns {dataset: outcome}; never raises for a fetch failure."""
    now = now or datetime.now(timezone.utc)
    stored = ip_intel.stored_versions(session)
    results: dict[str, str] = {}
    for kind, name in (("country", "country"), ("asn", "asn")):
        months = _months(now)
        if stored.get(name, {}).get("version") == months[0]:
            results[name] = "current"
            continue
        outcome = "unavailable"
        for month in months:
            if stored.get(name, {}).get("version") == month:
                outcome = "current"
                break
            url = DBIP_URL.format(kind=kind, month=month)
            try:
                content = gunzip(get(url, MAX_DOWNLOAD_BYTES))
                ip_intel.store(session, name, month, content, url, now)
                outcome = f"updated to {month}"
                break
            except (FetchError, ip_intel.InvalidDataset) as exc:
                logger.info("IP reference data %s %s: %s", name, month, exc)
                session.rollback()
        results[name] = outcome
    last_tor = stored.get("tor", {}).get("fetched_at")
    if last_tor is not None and last_tor.tzinfo is None:
        last_tor = last_tor.replace(tzinfo=timezone.utc)
    if last_tor is None or now - last_tor >= TOR_EVERY:
        try:
            changed = ip_intel.store(session, "tor", now.strftime("%Y-%m-%dT%H:%MZ"),
                                     get(TOR_URL, ip_intel.MAX_TOR_BYTES), TOR_URL, now)
            results["tor"] = "updated" if changed else "unchanged"
        except (FetchError, ip_intel.InvalidDataset) as exc:
            logger.info("Tor exit list: %s", exc)
            session.rollback()
            results["tor"] = "unavailable"
    else:
        results["tor"] = "current"
    return results


def load_dir(session: Session, directory: Path) -> dict[str, str]:
    """Load operator-supplied files: *country*.mmdb[.gz], *asn*.mmdb[.gz], *tor*.txt."""
    results: dict[str, str] = {}
    for path in sorted(directory.iterdir()):
        lower = path.name.lower()
        name = ("tor" if "tor" in lower and lower.endswith(".txt") else
                "country" if "country" in lower and ".mmdb" in lower else
                "asn" if "asn" in lower and ".mmdb" in lower else None)
        if name is None:
            continue
        content = path.read_bytes()
        if lower.endswith(".gz"):
            content = gunzip(content)
        version = datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).strftime("%Y-%m-%d")
        changed = ip_intel.store(session, name, f"{path.name[:40]} {version}", content, f"file:{path.name}"[:255])
        results[name] = "loaded" if changed else "unchanged"
    return results


def run_in_background(stop: threading.Event, session_factory: Callable[[], Session]) -> threading.Thread:
    """Check hourly in a daemon thread, so alert delivery never waits for a download."""

    def loop() -> None:
        while not stop.is_set():
            session = session_factory()
            try:
                results = update_once(session)
                if any(v.startswith("updated") for v in results.values()):
                    logger.info("IP reference data: %s", results)
            except Exception:
                logger.exception("IP reference data update failed")
                session.rollback()
            finally:
                session.close()
            stop.wait(CHECK_EVERY_SECONDS)

    thread = threading.Thread(target=loop, name="ip-intel-update", daemon=True)
    thread.start()
    return thread


def main(argv: list[str] | None = None) -> int:
    from app.core.config import get_settings
    from app.core.logging import configure_logging
    from app.db.session import SessionLocal

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--from-dir", type=Path, help="load files from this directory")
    group.add_argument("--once", action="store_true", help="download what is out of date now")
    args = parser.parse_args(argv)
    configure_logging(get_settings().log_level)
    session = SessionLocal()
    try:
        results = load_dir(session, args.from_dir) if args.from_dir else update_once(session)
    except ip_intel.InvalidDataset as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        session.close()
    for name, outcome in sorted(results.items()):
        print(f"{name}: {outcome}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
