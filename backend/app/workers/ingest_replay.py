"""Replay decoy hits the edge captured while the backend could not record them.

The edge (nginx) appends one JSON line per such hit to the spool file. This worker follows that file
and sends complete lines, in signed batches, to the backend's internal replay endpoint. It moves its
saved position forward only after the backend has accepted a batch, so a hit is never dropped by the
worker: while the backend is down it waits and retries with backoff. Duplicates are harmless (the
backend stores one event per edge request id).

It needs no database access, only the backend's internal address, so it runs next to the edge: a
Compose service sharing the spool volume, or a sidecar in the edge pod on Kubernetes.

Environment: HS_INGEST_SPOOL (file), HS_REPLAY_URL (endpoint), INTEGRATION_SIGNING_KEY, and
HS_INGEST_SPOOL_ROTATE_BYTES (optional, see below).

Rotation. On Kubernetes the spool lives on a persistent volume, so it must not grow forever. With
HS_INGEST_SPOOL_ROTATE_BYTES set, a spool at least that large, fully replayed and untouched for
ROTATE_QUIET seconds is renamed to ``<spool>.replaying``. The worker reads that file to its end once
more after ROTATE_GRACE seconds (a write that opened it just before the rename lands there), then
deletes it. This is safe only when nginx opens the spool for every write instead of keeping it open
(HS_SPOOL_OPEN_PER_WRITE=true on the edge); otherwise nginx would keep writing to the renamed file.
The Helm chart sets both. Compose leaves rotation off.
"""
from __future__ import annotations

import json
import logging
import os
import signal
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from app.core.replay_signing import replay_key, sign

logger = logging.getLogger("honeyshield.ingest_replay")

FIELDS = ("request_id", "time", "remote_addr", "method", "uri", "user_agent", "referer", "accept", "accept_language")
BATCH = 500
MAX_BATCH_BYTES = 512 * 1024
ROTATED_SUFFIX = ".replaying"
ROTATE_QUIET = 30.0   # seconds without a write before a replayed spool is rotated
ROTATE_GRACE = 10.0   # seconds after the last write before a rotated spool is deleted
_stop = threading.Event()


def _on_signal(signum, _frame) -> None:  # pragma: no cover - process control
    logger.info("Replay worker received signal %s; stopping", signum)
    _stop.set()


def _load_state(path: str) -> tuple[int, int]:
    try:
        with open(path) as fh:
            state = json.load(fh)
        return int(state["inode"]), int(state["offset"])
    except (OSError, ValueError, KeyError):
        return 0, 0


def _save_state(path: str, inode: int, offset: int) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w") as fh:
        json.dump({"inode": inode, "offset": offset}, fh)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def read_batch(spool: str, offset: int) -> tuple[list[dict], int]:
    """Complete lines from ``offset``: (entries, bytes consumed). A line still being written (no
    trailing newline yet) is left for the next round; a malformed line is skipped and logged."""
    entries: list[dict] = []
    consumed = 0
    with open(spool, "rb") as fh:
        fh.seek(offset)
        while len(entries) < BATCH and consumed < MAX_BATCH_BYTES:
            line = fh.readline()
            if not line or not line.endswith(b"\n"):
                break
            consumed += len(line)
            try:
                raw = json.loads(line)
                entry = {k: raw.get(k) for k in FIELDS}
                entry = {k: (v if v not in ("", "-") else None) for k, v in entry.items()}
                entry["time"] = float(entry["time"])
                if not entry["request_id"] or not entry["uri"] or not entry["remote_addr"]:
                    raise ValueError("missing field")
                entries.append(entry)
            except (ValueError, TypeError):
                logger.error("Skipping malformed spool line at byte %d", offset + consumed - len(line))
    return entries, consumed


def send(url: str, key: bytes, entries: list[dict], timeout: float = 30.0) -> dict:
    body = json.dumps({"entries": entries}, separators=(",", ":")).encode()
    stamp = str(int(time.time()))
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("the replay URL must be http(s)")
    request = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json", "X-HS-Timestamp": stamp, "X-HS-Signature": sign(key, stamp, body)})
    # The scheme is checked above.
    with urllib.request.urlopen(request, timeout=timeout) as response:  # nosec B310
        return json.loads(response.read() or b"{}")


def _drain(spool: str, state_file: str, url: str, key: bytes) -> int:
    """Send the complete lines of ``spool`` after the saved position; returns how many were handed over."""
    st = os.stat(spool)
    inode, offset = _load_state(state_file)
    if inode != st.st_ino or offset > st.st_size:
        inode, offset = st.st_ino, 0      # new or rotated file: start from its beginning
    handed = 0
    while not _stop.is_set():
        entries, consumed = read_batch(spool, offset)
        if consumed == 0:
            break
        if entries:
            result = send(url, key, entries)
            logger.warning("Replayed %d captured hit(s): %s", len(entries), result)
        offset += consumed
        _save_state(state_file, inode, offset)
        handed += len(entries)
    return handed


def _finish_rotated(rotated: str, state_file: str, url: str, key: bytes, now: float) -> tuple[int, bool]:
    """Replay what is left in a rotated spool and delete it once no write can still reach it.
    Returns (lines handed over, whether the file is gone)."""
    handed = _drain(rotated, state_file, url, key)
    st = os.stat(rotated)
    if _stop.is_set() or now - st.st_mtime < ROTATE_GRACE:
        return handed, False
    inode, offset = _load_state(state_file)
    if inode == st.st_ino and offset < st.st_size:
        logger.error("Dropping %d byte(s) of an incomplete last line in %s", st.st_size - offset, rotated)
    # Forget the position before deleting: a new spool may reuse this inode number.
    _save_state(state_file, 0, 0)
    os.unlink(rotated)
    logger.info("Removed %s after replaying it", rotated)
    return handed, True


def run_once(spool: str, state_file: str, url: str, key: bytes, rotate_bytes: int = 0,
             now: float | None = None) -> int:
    """Send what is pending. Returns the number of lines handed over (0 when nothing to do).
    Raises when the backend did not accept a batch (the position is then not advanced).
    ``rotate_bytes`` > 0 turns rotation on (see the module docstring)."""
    now = time.time() if now is None else now
    handed = 0
    rotated = spool + ROTATED_SUFFIX
    if os.path.exists(rotated):
        sent, gone = _finish_rotated(rotated, state_file, url, key, now)
        handed += sent
        if not gone:
            return handed                 # the position still belongs to the rotated file
    if not os.path.exists(spool):
        return handed
    handed += _drain(spool, state_file, url, key)
    if rotate_bytes > 0 and not _stop.is_set():
        st = os.stat(spool)
        inode, offset = _load_state(state_file)
        if (inode == st.st_ino and offset == st.st_size and st.st_size >= rotate_bytes
                and now - st.st_mtime >= ROTATE_QUIET):
            os.rename(spool, rotated)     # the saved position follows the inode
            logger.info("Rotated the replayed spool (%d bytes) to %s", st.st_size, rotated)
    return handed


def main() -> None:  # pragma: no cover - long-running loop, exercised end to end
    from app.core.logging import configure_logging
    configure_logging(os.environ.get("LOG_LEVEL", "INFO"))
    spool = os.environ.get("HS_INGEST_SPOOL", "/var/spool/honeyshield/ingest.jsonl")
    url = os.environ.get("HS_REPLAY_URL", "http://backend:8000/internal/v1/ingest-replay")
    state_file = os.environ.get("HS_INGEST_SPOOL_STATE", f"{spool}.offset")
    rotate_bytes = int(os.environ.get("HS_INGEST_SPOOL_ROTATE_BYTES") or 0)
    secret = os.environ.get("INTEGRATION_SIGNING_KEY")
    if not secret:
        raise SystemExit("INTEGRATION_SIGNING_KEY is required")
    key = replay_key(secret)
    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    logger.info("Replay worker following %s%s", spool,
                f" (rotating at {rotate_bytes} bytes)" if rotate_bytes > 0 else "")
    backoff = 2.0
    while not _stop.is_set():
        try:
            run_once(spool, state_file, url, key, rotate_bytes)
            backoff = 2.0
            # Liveness marker on the container's private tmpfs.
            with open("/tmp/ingest-replay.alive", "w") as fh:  # nosec B108
                fh.write(str(int(time.time())))
            _stop.wait(2.0)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            logger.warning("Backend not accepting replays yet (%s); retrying in %.0fs", exc, backoff)
            _stop.wait(backoff)
            backoff = min(backoff * 2, 30.0)


if __name__ == "__main__":  # pragma: no cover
    main()
