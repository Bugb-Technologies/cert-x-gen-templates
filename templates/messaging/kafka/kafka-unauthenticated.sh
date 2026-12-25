#!/bin/bash
# @id: kafka-unauthenticated
# @name: Apache Kafka Unauthenticated Access Detection
# @author: CERT-X-GEN Security Team
# @severity: high
# @description: Detects Apache Kafka brokers accessible without authentication, exposing message streams and topics
# @tags: kafka, apache, messaging, unauthenticated, streaming, cwe-306
# @cwe: CWE-306
# @cvss: 8.6
# @references: https://cwe.mitre.org/data/definitions/306.html, https://kafka.apache.org/documentation/#security
# @confidence: 90
# @version: 1.1.0
################################################################################
#
# Needs kcat (or its older name, kafkacat) and jq.
#
# A Kafka broker answers ApiVersions before login, by design, and an open port
# proves nothing about login either. So the verdict rests on one thing: did kcat,
# with no credentials, get the broker list (a Metadata answer)?
#
#   confirmed  It did. High when topics are visible, medium when none are: kcat
#              cannot tell an empty cluster from permissions that hide topics.
#   refuted    The broker spoke Kafka but closed the connection on Metadata, which
#              is what a listener that requires a SASL login does.
#   errored    No verdict: kcat or jq missing, unreachable, or not Kafka.
#
# kafka-unauthenticated-access.py makes the same check with no extra tools, and
# also reads which operations the broker allows an anonymous client.
#
# The script always exits 0: cxg discards a shell template's output otherwise.

TEMPLATE_ID="kafka-unauthenticated"
TEMPLATE_NAME="Apache Kafka Unauthenticated Access Detection"

# emit <status> <detail> [findings json]
emit() {
    jq -n --arg id "$TEMPLATE_ID" --arg name "$TEMPLATE_NAME" \
        --arg status "$1" --arg detail "$2" --argjson findings "${3:-[]}" \
        --arg host "$TARGET" --arg port "$PORT" \
        '{findings: $findings, metadata: {template_id: $id, template_name: $name,
          status: $status, detail: $detail, target_host: $host, target_port: $port,
          findings_count: ($findings | length)}}'
    exit 0
}

# query_metadata <plaintext|ssl>: kcat's listing on stdout, its protocol log in $LOG
query_metadata() {
    timeout 8 "$KCAT" -L -m 4 -b "${TARGET}:${PORT}" -d protocol \
        -X security.protocol="$1" -X enable.ssl.certificate.verification=false 2>"$LOG"
}

report_access() {  # report_access <plaintext|ssl> <kcat listing>
    local brokers topics topic_count severity cvss description finding
    brokers=$(grep -E '^ +broker -?[0-9]+ at ' <<<"$2" | head -20 | jq -R -s 'split("\n") | map(ltrimstr("  ") | select(. != ""))')
    topics=$(sed -n 's/^ *topic "\(.*\)" with [0-9]* partitions.*/\1/p' <<<"$2" | jq -R -s 'split("\n") | map(select(. != ""))')
    topic_count=$(jq 'length' <<<"$topics")

    description="Kafka broker at ${TARGET}:${PORT} returned its cluster metadata to a client that never logged in."
    if [ "$topic_count" -gt 0 ]; then
        severity="high" cvss=7.5
        description+=" ${topic_count} topic(s) are visible to anyone who can reach the port."
    else
        severity="medium" cvss=5.0
        description+=" No topics are visible: the cluster is empty, or its permissions hide them from anonymous clients."
    fi

    finding=$(jq -n --arg id "$TEMPLATE_ID" --arg severity "$severity" --argjson cvss "$cvss" \
        --arg description "$description" --arg host "$TARGET" --arg port "$PORT" --arg protocol "$1" \
        --argjson brokers "$brokers" --argjson topics "$topics" '
        [{template_id: $id, severity: $severity, confidence: 90,
          title: "Kafka Metadata Accessible Without Authentication",
          description: $description,
          evidence: {data: {host: $host, port: $port, security_protocol: $protocol,
            brokers: $brokers, topics: $topics[:20], topic_count: ($topics | length),
            has_sensitive_topics: ($topics | any(test("password|secret|credential|key|token|auth|admin|prod"; "i")))}},
          cwe: "CWE-306", cvss_score: $cvss,
          remediation: "Enable Kafka authentication and authorization",
          references: ["https://cwe.mitre.org/data/definitions/306.html",
                       "https://kafka.apache.org/documentation/#security"]}]')
    emit confirmed "Metadata was answered without a login" "$finding"
}

# Arguments win for the host; the engine's environment wins for the port.
TARGET="${1:-${CERT_X_GEN_TARGET_HOST:-}}"
PORT="${CERT_X_GEN_TARGET_PORT:-${2:-9092}}"

if ! command -v jq >/dev/null 2>&1; then
    echo '{"findings": [], "metadata": {"status": "errored", "detail": "jq is not installed"}}'
    exit 0
fi
[ -n "$TARGET" ] || emit errored "no target: pass a host or set CERT_X_GEN_TARGET_HOST"

KCAT=$(command -v kcat || command -v kafkacat) || emit errored "kcat is not installed"
LOG=$(mktemp) || emit errored "cannot create a temporary file"
trap 'rm -f "$LOG"' EXIT

for protocol in plaintext ssl; do
    if listing=$(query_metadata "$protocol") && grep -qE '^ +broker -?[0-9]+ at ' <<<"$listing"; then
        report_access "$protocol" "$listing"
    fi
    if grep -q 'Received ApiVersionResponse' "$LOG"; then
        # kcat retries when the broker hangs up on it, not when the broker is slow
        grep -q 'Retrying MetadataRequest' "$LOG" \
            && emit refuted "the broker closes the connection on Metadata without a login"
        emit errored "the broker answered, but kcat could not read its metadata"
    fi
done
emit errored "no Kafka broker answered on ${TARGET}:${PORT}"
