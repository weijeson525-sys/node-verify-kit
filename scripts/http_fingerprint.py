#!/usr/bin/env python3
"""HTTP empty-service fingerprint.

Probes a listener with OPTIONS *, GET /, CONNECT and Host variants and
prints status, headers, body length and body md5 for each. A Go net/http
empty service answers OPTIONS * with 200, everything else with 404 and
an empty body, and CONNECT with 404; its 400 bytes match the Go source
byte for byte. The plaintext variant returns 404/19 bytes for a known
Host, 400/13 bytes (Invalid Host) for an unknown Host, 400 for an
IP-literal Host, and 400/45 bytes for a missing Host.

Usage: http_fingerprint.py <host> [port] [--plain]
"""
import hashlib
import http.client
import socket
import ssl
import sys


def md5(b: bytes) -> str:
    return hashlib.md5(b).hexdigest()


def request(conn, method, path, headers=None):
    try:
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, dict(resp.getheaders()), body
    except Exception as e:  # noqa: BLE001 - probe result, not a crash
        return None, {}, f"<error: {type(e).__name__}: {e}>".encode()


def main() -> int:
    host = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
    plain = "--plain" in sys.argv

    if plain:
        conn = http.client.HTTPConnection(host, port, timeout=10)
    else:
        ctx = ssl._create_unverified_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        conn = http.client.HTTPSConnection(host, port, timeout=10, context=ctx)

    probes = [
        ("OPTIONS", "*", {}),
        ("GET", "/", {}),
        ("GET", "/nonexistent", {}),
        ("CONNECT", "example.com:443", {}),
        ("GET", "/", {"Host": "invalid.invalid"}),
        ("GET", "/", {"Host": host}),
    ]
    for method, path, headers in probes:
        status, hdrs, body = request(conn, method, path, headers)
        print(f"{method} {path} host={headers.get('Host', '(default)')}")
        print(f"  status={status} body_len={len(body)} body_md5={md5(body)}")
        print(f"  server={hdrs.get('Server')} nosniff={hdrs.get('X-Content-Type-Options')}")
        if body[:80] and not body.startswith(b"<error"):
            print(f"  body={body[:80]!r}")
    try:
        conn.close()
    except Exception:
        pass
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        raise SystemExit(2)
    raise SystemExit(main())
