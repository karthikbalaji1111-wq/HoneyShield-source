"""A minimal MaxMind DB writer for tests (IPv4 trees, 24-bit records).

Follows the MaxMind DB format spec (https://maxmind.github.io/MaxMind-DB/) closely enough for the
official reader to open the result: a binary search tree, 16 zero bytes, the data section, then
"\\xab\\xcd\\xefMaxMind.com" and the metadata map.
"""
from __future__ import annotations

import ipaddress
from typing import Any

MARKER = b"\xab\xcd\xefMaxMind.com"


def _control(kind: int, size: int) -> bytes:
    if size < 29:
        first, extra = size, b""
    elif size < 285:
        first, extra = 29, bytes([size - 29])
    elif size < 65821:
        first, extra = 30, (size - 285).to_bytes(2, "big")
    else:
        first, extra = 31, (size - 65821).to_bytes(3, "big")
    head = bytes([(kind << 5) | first]) if kind <= 7 else bytes([first, kind - 7])
    return head + extra


def encode(value: Any) -> bytes:
    if isinstance(value, bool):
        return _control(14, int(value))
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _control(2, len(raw)) + raw
    if isinstance(value, int):
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        return _control(6 if value < 2 ** 32 else 9, len(raw)) + raw
    if isinstance(value, dict):
        return _control(7, len(value)) + b"".join(encode(k) + encode(v) for k, v in value.items())
    if isinstance(value, list):
        return _control(11, len(value)) + b"".join(encode(v) for v in value)
    raise TypeError(type(value))


def build(database_type: str, records: dict[str, dict[str, Any]]) -> bytes:
    """``records``: {"93.184.216.0/24": {...}} (IPv4 networks that do not overlap)."""
    data = bytearray()
    nodes: list[list[Any]] = [[None, None]]
    for cidr, record in records.items():
        offset = len(data)
        data += encode(record)
        net = ipaddress.ip_network(cidr)
        bits, node = int(net.network_address), 0
        for i in range(net.prefixlen):
            bit = (bits >> (31 - i)) & 1
            if i == net.prefixlen - 1:
                nodes[node][bit] = ("data", offset)
                break
            nxt = nodes[node][bit]
            if nxt is None:
                nodes.append([None, None])
                nxt = nodes[node][bit] = len(nodes) - 1
            node = nxt
    count = len(nodes)

    def value(v: Any) -> int:
        if v is None:
            return count
        if isinstance(v, tuple):
            return count + 16 + v[1]
        return v

    tree = b"".join(value(left).to_bytes(3, "big") + value(right).to_bytes(3, "big") for left, right in nodes)
    metadata = {"node_count": count, "record_size": 24, "ip_version": 4, "database_type": database_type,
                "languages": ["en"], "binary_format_major_version": 2, "binary_format_minor_version": 0,
                "build_epoch": 1795000000, "description": {"en": "HoneyShield test data"}}
    return tree + b"\x00" * 16 + bytes(data) + MARKER + encode(metadata)


def country_db() -> bytes:
    return build("DBIP-Country-Lite", {
        "8.8.8.0/24": {"country": {"iso_code": "US", "names": {"en": "United States"}}},
        "93.184.216.0/24": {"country": {"iso_code": "DE", "names": {"en": "Germany"}}},
        "81.2.69.0/24": {"country": {"iso_code": "IN", "names": {"en": "India"}}},
    })


def asn_db() -> bytes:
    return build("DBIP-ASN-Lite (compat=GeoLite2-ASN)", {
        "8.8.8.0/24": {"autonomous_system_number": 15169, "autonomous_system_organization": "Google LLC"},
        "93.184.216.0/24": {"autonomous_system_number": 64500, "autonomous_system_organization": "Example Hosting GmbH"},
        "81.2.69.0/24": {"autonomous_system_number": 64501, "autonomous_system_organization": "Example Broadband Ltd"},
    })
