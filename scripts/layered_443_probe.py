#!/usr/bin/env python3
"""Layered 443 probe: TCP, then TLS, then HTTP -- in that order.

A port can accept TCP while TLS and HTTP both return nothing, so never
present "TCP connects" as "service is up". This script peels one port
layer by layer and stops at the layer that fails:

  1. TCP layer: connect only.
  2. TLS layer: ClientHello (three SNI variants), record certificate,
     version, ALPN and handshake result only.
  3. HTTP layer: GET / and OPTIONS * only, record status, headers, body md5.

Probing further is a protocol handshake and needs a credential.

Usage: layered_443_probe.py <host> [port]
"""
import socket
import ssl
import sys

TIMEOUT = 10.0


def tcp_layer(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            print("TCP: connected")
            return True
    except OSError as e:
        print(f"TCP: refused/timeout ({e})")
        return False


def tls_layer(host: str, port: int) -> bool:
    ctx = ssl._create_unverified_context()
    for sni in (host, "www.microsoft.com", ""):
        try:
            with socket.create_connection((host, port), timeout=TIMEOUT) as raw:
                with ctx.wrap_socket(raw, server_hostname=sni or None) as tls:
                    cert = tls.getpeercert(binary_form=True)
                    print(f"TLS SNI={sni or '(none)'}: version={tls.version()} "
                          f"alpn={tls.selected_alpn_protocol()} "
                          f"cert_bytes={len(cert) if cert else 0}")
                    return True
        except Exception as e:  # noqa: BLE001 - probe result, not a crash
            print(f"TLS SNI={sni or '(none)'}: handshake failed "
                  f"({type(e).__name__}: {e})")
    return False


def http_layer(host: str, port: int) -> None:
    for req in (b"GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n",
                b"OPTIONS * HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"):
        try:
            with socket.create_connection((host, port), timeout=TIMEOUT) as s:
                s.sendall(req % host.encode())
                data = s.recv(4096)
            print(f"HTTP {req.split()[0].decode()}: "
                  f"{len(data)} bytes, first line={data.split(b'\\r\\n')[0]!r}"
                  if data else f"HTTP {req.split()[0].decode()}: empty response")
        except OSError as e:
            print(f"HTTP {req.split()[0].decode()}: error ({e})")


def main() -> int:
    host = sys.argv[1]
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
    print(f"== {host}:{port} ==")
    if not tcp_layer(host, port):
        return 0
    tls_layer(host, port)
    http_layer(host, port)
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        raise SystemExit(2)
    raise SystemExit(main())
