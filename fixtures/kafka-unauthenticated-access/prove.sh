#!/usr/bin/env bash
# Proof for both Kafka authentication checks in templates/messaging/kafka/.
#
# The regression this pins: a broker that requires a login still answers
# ApiVersions, and used to be reported as a critical "no login needed".
#
#   ./prove.sh     # exit 0 = every case holds
#
# The shell check needs kcat and jq; its cases are skipped, loudly, without them.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
PY="$REPO/templates/messaging/kafka/kafka-unauthenticated-access.py"
SH="$REPO/templates/messaging/kafka/kafka-unauthenticated.sh"
PORT=${PORT:-19092}
WORK="$(mktemp -d)"
FAILED=0
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null; rm -rf "$WORK"' EXIT
unset CERT_X_GEN_TARGET_HOST CERT_X_GEN_TARGET_PORT CERT_X_GEN_MODE

openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
    -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null || { echo "openssl failed"; exit 1; }

SHELL_CHECK=1
if ! command -v jq >/dev/null || ! { command -v kcat || command -v kafkacat; } >/dev/null; then
    SHELL_CHECK=0
    echo "SKIP  kafka-unauthenticated.sh: kcat or jq is not installed"
fi

verdict() {  # status and severity, from a template's JSON on stdin
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["metadata"]["status"], *[f["severity"] for f in d["findings"]])'
}

assert() {  # assert <label> <expected> <actual>
    if [ "$2" = "$3" ]; then
        printf 'ok    %-52s %s\n' "$1" "$3"
    else
        printf 'FAIL  %-52s expected "%s", got "%s"\n' "$1" "$2" "$3"
        FAILED=1
    fi
}

check() {  # check <label> <expected .py> <expected .sh> [fixture options | --none]
    local label=$1 want_py=$2 want_sh=$3; shift 3
    PORT=$((PORT + 1))
    if [ "${1:-}" != "--none" ]; then
        python3 "$HERE/kafka_fixture_broker.py" --port "$PORT" "$@" 2>/dev/null & PIDS+=($!)
        for _ in $(seq 50); do
            python3 -c "import socket; socket.create_connection(('127.0.0.1', $PORT), 1).close()" 2>/dev/null && break
            sleep 0.1
        done
    fi
    assert "$label (.py)" "$want_py" "$(python3 "$PY" 127.0.0.1 --port "$PORT" --json 2>/dev/null | verdict)"
    [ "$SHELL_CHECK" = 1 ] &&
        assert "$label (.sh)" "$want_sh" "$(bash "$SH" 127.0.0.1 "$PORT" 2>/dev/null | verdict)"
}

echo "--- login required: must NOT be reported ---"
check "SASL login"                       "refuted"            "refuted"          --login sasl
check "SASL login over TLS"              "refuted"            "refuted"          --login sasl --tls "$WORK/cert.pem" "$WORK/key.pem"

echo "--- no login: must be reported ---"
check "open broker"                      "confirmed critical" "confirmed high"
check "open broker over TLS"             "confirmed critical" "confirmed high"   --tls "$WORK/cert.pem" "$WORK/key.pem"
check "open broker, old protocol"        "confirmed critical" "confirmed high"   --max-metadata 1
check "no login, anonymous may describe" "confirmed low"      "confirmed high"   --allow describe
check "no login, anonymous may nothing"  "confirmed low"      "confirmed medium" --allow nothing

echo "--- no verdict: neither open nor safe ---"
check "Metadata refused, no reason given" "errored"           "refuted"          --login opaque
check "not Kafka"                        "errored"            "errored"          --banner
check "nothing listening"                "errored"            "errored"          --none

[ "$FAILED" = 0 ] && echo "all cases hold" || echo "FAILED"
exit "$FAILED"
