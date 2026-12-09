#!/bin/bash
# TLS certificate fingerprint: subject, issuer, validity, SHA-256
# fingerprint, TLS version, Verify result.
# Usage: tls_fingerprint.sh <host> [port] [servername]
# Compare the output verbatim across hosts and across periods (T1/T2,
# at least 30 minutes apart). Any change shortens the re-check interval.
set -u
HOST="${1:?usage: tls_fingerprint.sh <host> [port] [servername]}"
PORT="${2:-443}"
SNI="${3:-$HOST}"

TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT

openssl s_client -connect "${HOST}:${PORT}" -servername "$SNI" \
    -showcerts </dev/null >"$TMP" 2>&1

echo "=== handshake ==="
grep -E "^(Protocol|Cipher|Verify return code|Verify return code:|Server certificate)" "$TMP" | head -10
grep -E "Protocol  :|Cipher    :|Verify return code" "$TMP" | head -5

echo "=== certificate ==="
awk '/-----BEGIN CERTIFICATE-----/{f=1} f{print} /-----END CERTIFICATE-----/{exit}' "$TMP" \
    | openssl x509 -noout -subject -issuer -dates -fingerprint -sha256 2>/dev/null \
    || echo "no certificate presented"

echo "=== alpn ==="
grep -i "ALPN" "$TMP" | head -3
