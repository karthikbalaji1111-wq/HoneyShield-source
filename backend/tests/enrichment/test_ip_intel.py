"""Source address details: reference data, lookups, the updater, and where details appear."""
from __future__ import annotations

import csv
import gzip
import io
import json
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import get_settings
from app.models.ip_intel import IpIntelDataset
from app.services import alerting, ip_intel
from app.services.alerting import channels, siem, webhook
from app.workers import ip_intel_update
from tests.conftest import auth_headers
from tests.enrichment import mmdb

TOR = b"# exit list\n93.184.216.34\n185.220.101.1\n"


@pytest.fixture(autouse=True)
def fresh_intel():
    ip_intel.INTEL._data = ip_intel._Loaded({}, {})
    ip_intel.INTEL._checked = None
    yield
    ip_intel.INTEL._data = ip_intel._Loaded({}, {})
    ip_intel.INTEL._checked = None


@pytest.fixture
def loaded(db_session):
    ip_intel.store(db_session, "country", "2026-11", mmdb.country_db(), "https://download.db-ip.com/free/x")
    ip_intel.store(db_session, "asn", "2026-11", mmdb.asn_db(), "https://download.db-ip.com/free/y")
    ip_intel.store(db_session, "tor", "2026-11-28T12:00Z", TOR, ip_intel_update.TOR_URL)
    return db_session


def _hit(db_session, token, ip):
    from app.api.dependencies import get_detection_event_service

    return get_detection_event_service(db_session, None).record_public_hit(
        token=token, ip_address=ip, request_path=f"/t/{token.token_value}", http_method="GET")


# ------------------------------------------------------------------------------- lookups

def test_lookup_public_private_and_unknown(loaded):
    intel = ip_intel.INTEL
    assert intel.lookup("8.8.8.8", loaded) == {
        "scope": "public", "country_code": "US", "country": "United States", "asn": 15169,
        "as_org": "Google LLC", "hosting": True, "tor": False,
        "data": "asn 2026-11, country 2026-11, tor 2026-11-28T12:00Z", "attribution": ip_intel.ATTRIBUTION}
    hosting_by_name = intel.lookup("93.184.216.34", loaded)
    assert hosting_by_name["hosting"] is True and hosting_by_name["tor"] is True    # "Hosting" in the name
    home = intel.lookup("81.2.69.7", loaded)
    assert (home["country_code"], home["asn"], home["hosting"], home["tor"]) == ("IN", 64501, False, False)
    assert intel.lookup("::ffff:8.8.8.8", loaded)["asn"] == 15169
    assert intel.lookup("10.20.4.31", loaded) == {"scope": "private"}
    assert intel.lookup("100.64.1.1", loaded) == {"scope": "private"}
    assert intel.lookup("127.0.0.1", loaded) == {"scope": "loopback"}
    assert intel.lookup("0.0.0.0", loaded) == {"scope": "unknown"}
    assert intel.lookup("203.0.113.5", loaded) == {"scope": "reserved"}     # documentation range
    assert intel.lookup("fd00::1", loaded) == {"scope": "private"}
    assert intel.lookup("1.1.1.1", loaded)["scope"] == "public" and "asn" not in intel.lookup("1.1.1.1", loaded)
    # An IPv6 address against IPv4-only data: no crash, no details.
    v6 = intel.lookup("2a00:1450:4001:80b::200e", loaded)
    assert v6["scope"] == "public" and "country_code" not in v6
    assert intel.lookup("not an address", loaded) is None and intel.lookup(None) is None


def test_first_lookup_loads_data_even_right_after_boot(loaded, monkeypatch):
    """time.monotonic() starts near zero at boot: the first check must not look 'recent'."""
    monkeypatch.setattr(ip_intel.time, "monotonic", lambda: 5.0)
    assert ip_intel.INTEL.lookup("8.8.8.8", loaded)["asn"] == 15169


def test_without_data_only_the_scope_is_known(db_session):
    assert ip_intel.INTEL.lookup("8.8.8.8", db_session) == {"scope": "public"}


def test_describe():
    assert ip_intel.describe({"scope": "public", "country_code": "US", "asn": 15169, "as_org": "Google LLC",
                              "hosting": True}) == "US, AS15169 Google LLC, hosting provider"
    assert ip_intel.describe({"scope": "public", "country_code": "DE", "tor": True, "hosting": True}) == "DE, Tor exit"
    assert ip_intel.describe({"scope": "private"}) == "private network address"
    assert ip_intel.describe({"scope": "unknown"}) == "" and ip_intel.describe(None) == ""


def test_attribution_only_for_dbip_data(db_session):
    ip_intel.store(db_session, "asn", "GeoLite2-ASN.mmdb 2026-11-20", mmdb.asn_db(), "file:GeoLite2-ASN.mmdb")
    assert "attribution" not in ip_intel.INTEL.lookup("8.8.8.8", db_session)


def test_newer_data_is_picked_up(loaded):
    assert ip_intel.INTEL.lookup("81.2.69.7", loaded)["as_org"] == "Example Broadband Ltd"
    newer = mmdb.build("DBIP-ASN-Lite", {"81.2.69.0/24": {"autonomous_system_number": 64502,
                                                          "autonomous_system_organization": "Renamed Ltd"}})
    ip_intel.store(loaded, "asn", "2026-12", newer, "https://download.db-ip.com/free/z")
    assert ip_intel.INTEL.lookup("81.2.69.7", loaded)["asn"] == 64501           # within the refresh interval
    ip_intel.INTEL.refresh(loaded, force=True)
    assert ip_intel.INTEL.lookup("81.2.69.7", loaded)["as_org"] == "Renamed Ltd"


# ---------------------------------------------------------------------------- validation

@pytest.mark.parametrize("name,content", [
    ("country", b""), ("country", b"not a database"), ("asn", mmdb.country_db()), ("country", mmdb.asn_db()),
    ("tor", b"1.2.3.4\nnot-an-address\n"), ("tor", b"# nothing\n"), ("tor", "1.2.3.4é".encode()),
    ("city", mmdb.country_db()),
])
def test_invalid_data_is_refused(db_session, name, content):
    with pytest.raises(ip_intel.InvalidDataset):
        ip_intel.store(db_session, name, "v", content, "test")
    assert db_session.get(IpIntelDataset, name) is None


def test_same_content_is_not_stored_twice(db_session):
    assert ip_intel.store(db_session, "tor", "a", TOR, "t") is True
    before = db_session.get(IpIntelDataset, "tor").fetched_at
    assert ip_intel.store(db_session, "tor", "b", TOR, "t",
                          datetime(2030, 1, 1, tzinfo=timezone.utc)) is False
    row = db_session.get(IpIntelDataset, "tor")
    assert row.version == "b" and row.fetched_at != before   # checked again, content kept


# ------------------------------------------------------------------------------- updater

class Downloads:
    def __init__(self, files: dict[str, bytes], fail: set[str] = frozenset()):
        self.files, self.fail, self.calls = files, fail, []

    def __call__(self, url, max_bytes):
        self.calls.append(url)
        if url in self.fail or url not in self.files:
            raise ip_intel_update.FetchError("HTTP 404")
        return self.files[url]


def _dbip(kind, month):
    return ip_intel_update.DBIP_URL.format(kind=kind, month=month)


def test_update_downloads_and_falls_back_to_last_month(db_session):
    now = datetime(2026, 12, 1, 3, 0, tzinfo=timezone.utc)
    get = Downloads({_dbip("country", "2026-11"): gzip.compress(mmdb.country_db()),
                     _dbip("asn", "2026-11"): gzip.compress(mmdb.asn_db()),
                     ip_intel_update.TOR_URL: TOR})
    assert ip_intel_update.update_once(db_session, now, get) == {
        "country": "updated to 2026-11", "asn": "updated to 2026-11", "tor": "updated"}
    assert get.calls[0] == _dbip("country", "2026-12")       # this month first, not published yet
    assert db_session.get(IpIntelDataset, "country").source == _dbip("country", "2026-11")

    # An hour later: nothing new to fetch except trying this month's file again.
    get.calls.clear()
    results = ip_intel_update.update_once(db_session, now + timedelta(hours=1), get)
    assert results == {"country": "current", "asn": "current", "tor": "current"}
    assert ip_intel_update.TOR_URL not in get.calls


def test_failed_or_bad_downloads_keep_the_old_copy(loaded):
    now = datetime(2027, 1, 15, tzinfo=timezone.utc)
    bad = {_dbip("country", "2027-01"): b"not gzip", _dbip("country", "2026-12"): gzip.compress(b"junk"),
           _dbip("asn", "2027-01"): gzip.compress(mmdb.country_db()),       # the wrong kind of database
           ip_intel_update.TOR_URL: b"<html>blocked</html>"}
    results = ip_intel_update.update_once(loaded, now, Downloads(bad))
    assert results == {"country": "unavailable", "asn": "unavailable", "tor": "unavailable"}
    assert loaded.get(IpIntelDataset, "country").version == "2026-11"
    assert loaded.get(IpIntelDataset, "tor").content == TOR


def test_decompression_is_capped():
    with pytest.raises(ip_intel.InvalidDataset):
        ip_intel_update.gunzip(gzip.compress(b"\0" * 2048), max_bytes=1024)


def test_load_operator_files(db_session, tmp_path):
    (tmp_path / "GeoLite2-Country.mmdb").write_bytes(mmdb.country_db())
    (tmp_path / "dbip-asn-lite-2026-11.mmdb.gz").write_bytes(gzip.compress(mmdb.asn_db()))
    (tmp_path / "tor-exits.txt").write_bytes(TOR)
    (tmp_path / "notes.txt").write_text("ignored")
    assert ip_intel_update.load_dir(db_session, tmp_path) == {"country": "loaded", "asn": "loaded", "tor": "loaded"}
    assert ip_intel.INTEL.lookup("8.8.8.8", db_session)["asn"] == 15169


def test_fetch_refuses_plain_http():
    with pytest.raises(ip_intel_update.FetchError):
        ip_intel_update.fetch("http://download.db-ip.com/free/x", 10)


# --------------------------------------------------------------------------- where it shows

def test_events_api_and_export_carry_details(client, loaded, admin_a, token_a):
    _hit(loaded, token_a, "8.8.8.8")
    _hit(loaded, token_a, "10.1.2.3")
    events = client.get("/api/v1/detection-events", headers=auth_headers(admin_a)).json()
    by_ip = {e["ip_address"]: e["source_details"] for e in events}
    assert by_ip["8.8.8.8"]["as_org"] == "Google LLC" and by_ip["10.1.2.3"] == {"scope": "private"}

    resp = client.get("/api/v1/detection-events/export", headers=auth_headers(admin_a))
    rows = list(csv.DictReader(io.StringIO(resp.content.decode("utf-8-sig"))))
    google = next(r for r in rows if r["ip_address"] == "8.8.8.8")
    assert (google["source_country"], google["source_asn"], google["source_network"], google["source_hosting"],
            google["source_tor"]) == ("US", "15169", "Google LLC", "yes", "no")
    assert next(r for r in rows if r["ip_address"] == "10.1.2.3")["source_country"] == ""


class Recorder:
    def __init__(self, code=204):
        self.code, self.calls = code, []

    def __call__(self, target, headers, body, timeout):
        self.calls.append((target, headers, body))
        return self.code


def test_alerts_carry_details(client, loaded, admin_a, token_a, monkeypatch):
    monkeypatch.setattr(get_settings(), "integration_signing_key", "alerting-master-key-for-tests-0123456789abcdef")
    monkeypatch.setattr(webhook, "default_resolver", lambda host, port: ["93.184.216.34"])
    for kw in ({"url": "https://hooks.example.com/hs"}, {"format": "SLACK", "url": "https://hooks.example.com/s"}):
        assert client.post("/api/v1/alert-destinations", json=kw, headers=auth_headers(admin_a)).status_code == 201
    event = _hit(loaded, token_a, "8.8.8.8")
    sender = Recorder()
    alerting.run_once(loaded, sender=sender)
    bodies = [json.loads(c[2]) for c in sender.calls]
    [envelope] = [b for b in bodies if "data" in b]
    assert envelope["data"]["source_details"]["country_code"] == "US"
    [slack] = [b for b in bodies if "text" in b]
    assert "8.8.8.8 [US, AS15169 Google LLC, hosting provider]" in slack["text"]

    data = alerting.event_data(event, 1)
    cef = channels.cef_message(data)
    assert "flexString1Label=sourceCountry flexString1=US" in cef
    assert "flexString2Label=sourceNetwork flexString2=AS15169 Google LLC" in cef
    assert "Source network:  US, AS15169 Google LLC, hosting provider" in channels.email_body(data)
    record = siem.sentinel_record(data)
    assert (record["SourceCountry"], record["SourceAsn"], record["SourceAsOrg"], record["SourceHosting"],
            record["SourceTor"]) == ("US", 15169, "Google LLC", True, False)
