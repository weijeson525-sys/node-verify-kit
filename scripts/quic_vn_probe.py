#!/usr/bin/env python3
"""QUIC Version Negotiation trigger probe.

Sends a VN trigger packet to UDP 443 and reports whether the listener
answers. Packet layout (field-tested):
  version field 0x12345678 (0x00000000 is invalid, the server ignores it),
  DCID 8 bytes, SCID 8 bytes, token length 0, total length 1200 bytes.

Always calibrate first: the same probe against Cloudflare (1.1.1.1) and
Google (8.8.8.8) must answer 2/2, or a negative result on the target is
void -- a failed leg means your own egress is blocked, not that the
server is dead.

Usage: quic_vn_probe.py [host ...]
  With no arguments, calibrates against 1.1.1.1 and 8.8.8.8 only.
"""
import os
import socket
import struct
import sys

CALIBRATION = ["1.1.1.1", "8.8.8.8"]
TIMEOUT = 5.0


def build_vn_packet() -> bytes:
    # Long header: 0xC0 flags | version 0x12345678 | DCID len 8 | DCID |
    # SCID len 8 | SCID | token len 0, padded to 1200 bytes.
    dcid = os.urandom(8)
    scid = os.urandom(8)
    pkt = struct.pack("!BI", 0xC0, 0x12345678)
    pkt += struct.pack("!B", 8) + dcid
    pkt += struct.pack("!B", 8) + scid
    pkt += struct.pack("!B", 0)
    return pkt.ljust(1200, b"\x00")


def probe(host: str) -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(TIMEOUT)
    try:
        sock.sendto(build_vn_packet(), (host, 443))
        data, _ = sock.recvfrom(2048)
        return f"answered {len(data)} bytes"
    except socket.timeout:
        return "no response"
    except OSError as e:
        return f"error {type(e).__name__}: {e}"
    finally:
        sock.close()


def main() -> int:
    targets = sys.argv[1:] or CALIBRATION
    for host in targets:
        print(f"{host}:443 -> {probe(host)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
