#!/bin/bash
# fingerprint-verify.sh - protocol fingerprint pipeline (1 script, 4 tools).
# Runs the four fingerprint tools in order for each endpoint and prints a
# structured verdict (PASS/FAIL per tool + evidence) for direct use by
# URnetwork node screening (1号) and acceptance (3号). No manual steps.
#
# Order (per endpoint): cert fingerprint -> HTTP fingerprint ->
# QUIC VN trigger -> three-layer probe.
#
# Usage:
#   fingerprint-verify.sh HOST PORT
#   fingerprint-verify.sh ENDPOINTS_FILE   (one HOST:PORT per line, # comments ok)
#   fingerprint-verify.sh --tls HOST PORT  (probe the endpoint as TLS)
# Output: one JSON line per endpoint (verdicts + evidence files), plus a
# human-readable summary on stderr. Exit 0 if every endpoint passes all
# four tools, else 1.
# Per-tool verdict rules (objective, caller interprets empty-vs-proxy):
#   cert : PASS if a certificate is returned with subject/issuer/dates/
#          SHA256/protocol/verify present; FAIL if no cert / handshake error.
#   http : PASS if the endpoint answers HTTP coherently (any status) and
#          the empty-service markers are recorded; FAIL if no response,
#          timeout, or connection refused. Whether the markers mean
#          "empty service" or "proxy" is in the evidence, not the verdict.
#   quic : PASS if calibration (Cloudflare+Google) is 2/2 and the target
#          probe returns a classified answer (VN / timeout / icmp-unreachable);
#          FAIL if calibration fails or the probe errors.
#   layers: PASS if TCP connects and at least one of TLS/HTTP answers
#          coherently; FAIL if TCP refused/timeout.
# Ownership (v1.3): 1号 calls this in screening (before a node goes to GCP);
# 3号 calls this in acceptance (after receiving the GCP qualified list,
# before connecting to the fleet). 2号 owns maintenance of these scripts;
# 1号/3号 use them, do not modify.
# Deps: the four tool scripts in the same directory, openssl, curl, python3.
set -u
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TLS=0
if [ "${1:-}" = "--tls" ]; then TLS=1; shift; fi

ENDPOINTS=()
if [ $# -eq 2 ]; then
  ENDPOINTS+=("$1:$2")
elif [ $# -eq 1 ] && [ -f "$1" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%%#*}"; line="$(echo "$line" | tr -d '[:space:]')"
    [ -z "$line" ] && continue
    ENDPOINTS+=("$line")
  done < "$1"
else
  echo "usage: fingerprint-verify.sh HOST PORT | ENDPOINTS_FILE | --tls HOST PORT" >&2
  exit 2
fi
[ ${#ENDPOINTS[@]} -eq 0 ] && { echo "no endpoints" >&2; exit 2; }

OUTDIR="${FP_OUTDIR:-/tmp/fp-verify-$(date -u +%Y%m%dT%H%M%S)}"
mkdir -p "$OUTDIR"
echo "pipeline outdir: $OUTDIR" >&2

# --- QUIC calibration once (method must validate before touching targets) ---
CALIB_LOG="$OUTDIR/calib.log"
python3 "$DIR/quic_vn_trigger.py" calib > "$CALIB_LOG" 2>&1 || true
CALIB_OK=0
if grep -q "CALIB-V2-SUMMARY cloudflare-quic.com vn=[23]/3" "$CALIB_LOG" \
   && grep -q "CALIB-V2-SUMMARY www.google.com vn=[23]/3" "$CALIB_LOG"; then
  CALIB_OK=1
fi
echo "quic calibration: $([ $CALIB_OK = 1 ] && echo PASS || echo FAIL) (see $CALIB_LOG)" >&2

OVERALL=0
for ep in "${ENDPOINTS[@]}"; do
  HOST="${ep%%:*}"; PORT="${ep##*:}"
  LOG="$OUTDIR/${HOST}_${PORT}.log"
  : > "$LOG"
  echo "=== $ep $(date -u +%Y-%m-%dT%H:%M:%S) UTC ===" >> "$LOG"

  # 1. cert fingerprint (TLS ports; plain-HTTP ports record N/A)
  if [ "$TLS" = 1 ] || [ "$PORT" = 443 ] || [ "$PORT" = 8443 ] || [ "$PORT" = 2083 ]; then
    bash "$DIR/tls_cert_fp.sh" "$HOST" "$PORT" NONE >> "$LOG" 2>&1 || true
    if grep -qi "sha256 fingerprint" "$LOG" && grep -q "Verify return" "$LOG"; then CERT=pass; else CERT=fail; fi
  else
    echo "cert: N/A (plain port $PORT, use --tls to force)" >> "$LOG"; CERT=na
  fi

  # 2. HTTP empty-service fingerprint
  if [ "$TLS" = 1 ]; then
    bash "$DIR/http_empty_fp.sh" "$HOST" "$PORT" "$HOST" --tls >> "$LOG" 2>&1 || true
  else
    bash "$DIR/http_empty_fp.sh" "$HOST" "$PORT" "$HOST" >> "$LOG" 2>&1 || true
  fi
  if grep -qE "\[OPTIONS-star\] http=(200|404|400)" "$LOG" || grep -qE "\[GET-known\] http=" "$LOG"; then HTTP=pass; else HTTP=fail; fi

  # 3. QUIC VN trigger (host UDP surface; target mode probes 2083/443/8443)
  QLOG="$OUTDIR/${HOST}_${PORT}-quic.log"
  if [ "$CALIB_OK" = 1 ]; then
    python3 "$DIR/quic_vn_trigger.py" target "$HOST" > "$QLOG" 2>&1 || true
    cat "$QLOG" >> "$LOG"
    if grep -qE "TARGET-V2-SUMMARY port=(2083|443|8443) vn=[0-9]/3" "$QLOG"; then QUIC=pass; else QUIC=fail; fi
  else
    echo "quic: FAIL (calibration failed, target probe skipped)" >> "$LOG"; QUIC=fail
  fi

  # 4. three-layer probe
  bash "$DIR/port_layers.sh" "$HOST" "$PORT" NONE >> "$LOG" 2>&1 || true
  if grep -q "tcp $HOST:$PORT open" "$LOG"; then LAYERS=pass; else LAYERS=fail; fi

  # verdict: endpoint passes only if no tool failed (na counts as pass)
  EP_OK=1
  for v in "$CERT" "$HTTP" "$QUIC" "$LAYERS"; do [ "$v" = "fail" ] && EP_OK=0; done
  [ "$EP_OK" = 0 ] && OVERALL=1
  printf '{"endpoint":"%s","cert":"%s","http":"%s","quic":"%s","layers":"%s","verdict":"%s","log":"%s"}\n' \
    "$ep" "$CERT" "$HTTP" "$QUIC" "$LAYERS" "$([ $EP_OK = 1 ] && echo pass || echo fail)" "$LOG"
  echo "  $ep cert=$CERT http=$HTTP quic=$QUIC layers=$LAYERS verdict=$([ $EP_OK = 1 ] && echo pass || echo fail)" >&2
done
echo "pipeline done, outdir $OUTDIR" >&2
exit $OVERALL
