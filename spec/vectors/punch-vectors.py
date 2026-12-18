#!/usr/bin/env python3
"""Writes punch.json (wire.md 9.5 and 14) with the standard library only,
independently of the Rust code."""
import hashlib, hmac, json, os, struct

def cbor_head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 0x100: return bytes([major << 5 | 24, n])
    if n < 0x10000: return bytes([major << 5 | 25]) + struct.pack(">H", n)
    return bytes([major << 5 | 26]) + struct.pack(">I", n)

def cbor(v):
    if isinstance(v, int): return cbor_head(0, v)
    if isinstance(v, bytes): return cbor_head(2, len(v)) + v
    if isinstance(v, list): return cbor_head(4, len(v)) + b"".join(cbor(x) for x in v)
    if isinstance(v, dict):
        return cbor_head(5, len(v)) + b"".join(cbor(k) + cbor(v[k]) for k in sorted(v))
    raise TypeError(v)

def hkdf(salt, ikm, info):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()

ATTEMPT = bytes(range(0x10, 0x20))
SECRET = bytes(range(0x40, 0x60))
CALLER_KEY = hkdf(ATTEMPT, SECRET, b"mousse-punch-v1 caller")
HOST_KEY = hkdf(ATTEMPT, SECRET, b"mousse-punch-v1 host")

def packet(kind, role, nonce, key=None, attempt=ATTEMPT):
    head = b"\x02MNP" + bytes([1, kind, role, 0]) + nonce + attempt
    key = key or (CALLER_KEY if role == 1 else HOST_KEY)
    return head + hmac.new(key, b"mousse-punch-v1 packet" + head, hashlib.sha256).digest()[:16]

def flip(b, i, x=0x01):
    b = bytearray(b); b[i] ^= x; return bytes(b)

N1 = bytes.fromhex("a1b2c3d4e5f60718")
N2 = bytes.fromhex("0011223344556677")
ping = packet(1, 1, N1)
ack = packet(2, 1 + 1, N1)
packets = {
    "valid": [
        {"name": "caller_ping", "kind": "ping", "role": "caller", "nonce": N1.hex(), "hex": ping.hex()},
        {"name": "host_ack_echoes_the_ping", "kind": "ack", "role": "host", "nonce": N1.hex(), "hex": ack.hex()},
        {"name": "host_ping", "kind": "ping", "role": "host", "nonce": N2.hex(),
         "hex": packet(1, 2, N2).hex()},
    ],
    "rejected": [
        {"name": "short", "hex": ping[:47].hex(), "error": "length"},
        {"name": "long", "hex": (ping + b"\0").hex(), "error": "length"},
        {"name": "quic_fixed_bit", "hex": flip(ping, 0, 0x40).hex(), "error": "magic"},
        {"name": "version_2", "hex": flip(ping, 4, 0x03).hex(), "error": "version"},
        {"name": "kind_3", "hex": flip(ping, 5, 0x02).hex(), "error": "kind"},
        {"name": "role_3", "hex": flip(ping, 6, 0x02).hex(), "error": "role"},
        {"name": "reserved_byte_7", "hex": flip(ping, 7).hex(), "error": "reserved"},
        {"name": "mac_flipped", "hex": flip(ping, 47).hex(), "error": "mac"},
        {"name": "nonce_changed_after_mac", "hex": flip(ping, 9).hex(), "error": "mac"},
        {"name": "role_swapped_after_mac", "hex": flip(ping, 6, 0x03).hex(), "error": "mac"},
        {"name": "caller_role_with_host_key", "hex": packet(1, 1, N1, key=HOST_KEY).hex(), "error": "mac"},
        {"name": "other_attempt_secret", "hex": packet(1, 1, N1, key=hkdf(ATTEMPT, bytes(32), b"mousse-punch-v1 caller")).hex(), "error": "mac"},
    ],
}

def cand(ip, port):
    import ipaddress
    return {1: ipaddress.ip_address(ip).packed, 2: port}

PIN_C = bytes([0xc1]) * 32
PIN_H = bytes([0xd2]) * 32
offer = {1: ATTEMPT, 2: SECRET, 3: PIN_C, 4: [cand("192.168.1.20", 50000), cand("2a01:4f8::7", 50001)]}
def msg(name, kind, m, **extra):
    d = {"name": name, "kind": kind, "hex": cbor(m).hex()}; d.update(extra); return d

nine = [cand("8.8.8.%d" % i, 40000 + i) for i in range(9)]
messages = {
    "valid": [
        msg("offer", "offer", offer),
        msg("offer_no_candidates", "offer", {1: ATTEMPT, 2: SECRET, 3: PIN_C, 4: []}),
        msg("offer_eight_candidates", "offer", {1: ATTEMPT, 2: SECRET, 3: PIN_C, 4: nine[:8]}),
        msg("answer_go", "answer", {1: ATTEMPT, 2: 0, 3: PIN_H, 4: [cand("198.51.99.4", 61000)]}, status="go"),
        msg("answer_busy", "answer", {1: ATTEMPT, 2: 1, 5: 3}, status="busy", retry_after=3),
        msg("answer_disabled", "answer", {1: ATTEMPT, 2: 2}, status="disabled"),
        msg("answer_no_udp", "answer", {1: ATTEMPT, 2: 3}, status="no_udp"),
    ],
    "rejected": [
        msg("nine_candidates", "offer", {1: ATTEMPT, 2: SECRET, 3: PIN_C, 4: nine}, error="too_many_candidates"),
        msg("short_attempt_id", "offer", {**offer, 1: ATTEMPT[:15]}, error="invalid:1"),
        msg("short_secret", "offer", {**offer, 2: SECRET[:31]}, error="invalid:2"),
        msg("missing_pin", "offer", {1: ATTEMPT, 2: SECRET, 4: []}, error="missing:3"),
        msg("unknown_key", "offer", {**offer, 9: 0}, error="unknown:9"),
        msg("go_without_pin", "answer", {1: ATTEMPT, 2: 0, 4: []}, error="missing:3"),
        msg("busy_with_candidates", "answer", {1: ATTEMPT, 2: 1, 4: [], 5: 3}, error="unknown:4"),
        msg("busy_without_retry", "answer", {1: ATTEMPT, 2: 1}, error="missing:5"),
        msg("disabled_with_retry", "answer", {1: ATTEMPT, 2: 2, 5: 3}, error="unknown:5"),
        msg("unknown_status", "answer", {1: ATTEMPT, 2: 4}, error="invalid:2"),
        msg("address_5_bytes", "offer", {**offer, 4: [{1: bytes(5), 2: 40000}]}, error="invalid:1"),
        msg("port_too_big", "offer", {**offer, 4: [{1: bytes(4), 2: 65536}]}, error="invalid:2"),
        {"name": "too_long", "kind": "offer", "hex": (cbor(offer) + bytes(4097 - len(cbor(offer)))).hex(), "error": "too_long"},
    ],
}

filters = {
    "lan": {"lan_way": True, "interfaces": [{"addr": "192.168.1.2", "prefix": 24}, {"addr": "10.1.0.5", "prefix": 16}]},
    "cases": [
        ["192.168.1.20", 50000, "lan", None],
        ["10.1.2.3", 1024, "lan", None],
        ["10.2.0.1", 40000, None, "off_link"],
        ["192.168.2.20", 50000, None, "off_link"],
        ["fd00::5", 40000, None, "off_link"],
        ["8.8.8.8", 40000, "public", None],
        ["2a01:4f8::7", 50001, "public", None],
        ["::ffff:8.8.4.4", 40000, "public", None],
        ["8.8.4.4", 40000, None, "duplicate"],
        ["8.8.8.8", 40000, None, "duplicate"],
        ["100.100.1.1", 41641, None, "tailnet"],
        ["fd7a:115c:a1e0::1", 41641, None, "tailnet"],
        ["127.0.0.1", 40000, None, "forbidden"],
        ["203.0.113.9", 40000, None, "forbidden"],
        ["fe80::1", 40000, None, "forbidden"],
        ["::1", 40000, None, "forbidden"],
        ["2001:0:4136:e378::1", 40000, None, "forbidden"],
        ["2001:2::9", 40000, None, "forbidden"],
        ["224.0.0.251", 40000, None, "forbidden"],
        ["169.254.169.254", 40000, None, "link_local"],
        ["8.8.8.8", 1023, None, "low_port"],
        ["8.8.8.8", 0, None, "low_port"],
        ["8.8.8.8", 1900, None, "service_port"],
        ["8.8.8.8", 5353, None, "service_port"],
        ["8.8.8.8", 11211, None, "service_port"],
    ],
    "lan_way_off": [["192.168.1.20", 50000, None, "lan_off"], ["8.8.8.8", 40000, "public", None]],
}
filters["cases"] = [dict(zip(["ip", "port", "class", "drop"], c)) for c in filters["cases"]]
filters["lan_way_off"] = [dict(zip(["ip", "port", "class", "drop"], c)) for c in filters["lan_way_off"]]

doc = {
    "description": "Direct QUIC punch (wire.md 9.5 and 14): keys, 48-byte packets, mousse-punch messages and candidate filtering (the receiver's lan way and LAN interfaces are given). Written by punch-vectors.py.",
    "keys": {"attempt_id": ATTEMPT.hex(), "attempt_secret": SECRET.hex(),
             "caller_key": CALLER_KEY.hex(), "host_key": HOST_KEY.hex()},
    "initial_proof": {
        "host_nonce": N2.hex(),
        "destination_cid": hmac.new(CALLER_KEY, b"mousse-punch-v1 quic initial" + N2, hashlib.sha256).digest()[:16].hex(),
    },
    "packets": packets,
    "messages": messages,
    "filter": filters,
}
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "punch.json")
with open(out, "w") as f:
    json.dump(doc, f, indent=2); f.write("\n")
