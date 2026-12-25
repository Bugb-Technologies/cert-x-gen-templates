#!/usr/bin/env python3
# CERT-X-GEN Kafka Unauthenticated Access Detection Template
#
# @id: kafka-unauthenticated-access
# @name: Kafka Unauthenticated Access Detection
# @author: CERT-X-GEN Security Team
# @severity: critical
# @description: Detects Apache Kafka brokers that serve cluster metadata to a client that never logged in. Kafka without proper authentication allows unauthorized clients to connect and manipulate topics, messages, and cluster configurations.
# @tags: kafka, authentication, message-broker, unauthenticated-access, critical
# @cwe: CWE-287
# @confidence: 95
# @references: https://cwe.mitre.org/data/definitions/287.html, https://kafka.apache.org/documentation/#security
# @version: 1.1.0
#
# Usage:
#   python3 kafka-unauthenticated-access.py <target> [--port 9092] [--json]
#   python3 kafka-unauthenticated-access.py example.com --port 9092 --json
#
# When run by CERT-X-GEN engine, environment variables are set:
#   CERT_X_GEN_TARGET_HOST - Target host/IP
#   CERT_X_GEN_TARGET_PORT - Target port (default 9092)
#   CERT_X_GEN_MODE=engine - Indicates engine mode (JSON output required)
#
# How the verdict is reached:
#   A broker answers ApiVersions BEFORE login, by design, so that answer only
#   proves the port speaks Kafka. The oracle is the next request, Metadata: a
#   listener that wants a login closes the connection instead of answering it.
#
#   confirmed  Metadata was answered with a well-formed broker list, no login.
#              Critical, or low when the broker reports that its permissions let
#              an anonymous client describe things at most, not read or change them.
#   refuted    Metadata was refused and the listener says it wants a SASL login
#              or a client certificate.
#   errored    Anything else (unreachable, not Kafka, timeout, unreadable answer).
#              No verdict: such a target is reported neither as open nor as safe.
#              Exits 1, because cxg up to 1.9.2 reads any Python template that
#              exits 0 with no findings as refuted, whatever status it declares.
#
#   Read-only: no credentials are sent, no topic is created, no message is read.
#   Only the target is contacted, never the addresses the broker advertises.
#

import json
import sys
import os
import argparse
import socket
import ssl
import struct
import time
from typing import Any, Dict, List, Optional, Tuple

CLIENT_ID = b"cert-x-gen"
TIMEOUT = 5            # seconds, per connection
MAX_RESPONSE = 32 * 1024 * 1024

# Kafka API keys
METADATA = 3
SASL_HANDSHAKE = 17
API_VERSIONS = 18

# Kafka error code: the listener does SASL, but not with the mechanism we named
UNSUPPORTED_SASL_MECHANISM = 33

# AclOperation codes, as they appear in the "authorized operations" bit field
OPERATIONS = {
    3: "read", 4: "write", 5: "create", 6: "delete", 7: "alter", 8: "describe",
    9: "cluster-action", 10: "describe-configs", 11: "alter-configs",
    12: "idempotent-write",
}
DESCRIBE_ONLY = {"describe", "describe-configs"}
OPERATIONS_NOT_REPORTED = -2147483648


class Undecided(Exception):
    """The probe could not reach a verdict."""


class Unreachable(Undecided):
    """No connection to the port."""


class ConnectionClosed(Exception):
    """The peer closed the connection instead of answering."""


class ClientCertificateRequired(Exception):
    """The TLS listener refused us for not presenting a certificate."""


class Reader:
    """Bounds-checked reader for Kafka's non-flexible wire types."""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def take(self, count: int) -> bytes:
        if count < 0 or self.pos + count > len(self.data):
            raise Undecided("the answer is not a well-formed Kafka response")
        chunk = self.data[self.pos:self.pos + count]
        self.pos += count
        return chunk

    def int16(self) -> int:
        return struct.unpack(">h", self.take(2))[0]

    def int32(self) -> int:
        return struct.unpack(">i", self.take(4))[0]

    def operations(self) -> Optional[List[str]]:
        """What this client may do; None if the broker does not say."""
        bits = self.int32()
        if bits == OPERATIONS_NOT_REPORTED:
            return None
        return [name for bit, name in OPERATIONS.items() if bits >> bit & 1]

    def string(self) -> Optional[str]:
        length = self.int16()
        return None if length == -1 else self.take(length).decode("utf-8", "replace")

    def count(self) -> int:
        """Array length; -1 is a null array."""
        length = self.int32()
        if length < -1 or length > len(self.data):
            raise Undecided("the answer is not a well-formed Kafka response")
        return max(length, 0)

    def skip_int32_array(self) -> None:
        self.take(4 * self.count())


class KafkaConnection:
    """One connection to the target, plaintext or TLS. Never logs in."""

    def __init__(self, host: str, port: int, tls: bool):
        self.correlation_id = 0
        self.deadline = time.monotonic() + TIMEOUT
        try:
            self.sock = socket.create_connection((host, port), timeout=TIMEOUT)
        except OSError as exc:
            raise Unreachable(f"cannot connect to {host}:{port}: {exc}") from exc
        if tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            try:
                self.sock = context.wrap_socket(self.sock, server_hostname=host)
            except OSError as exc:
                self.sock.close()
                self.raise_for(exc)

    def __enter__(self) -> "KafkaConnection":
        return self

    def __exit__(self, *_: Any) -> None:
        self.sock.close()

    @staticmethod
    def raise_for(exc: OSError) -> None:
        if isinstance(exc, ssl.SSLError):
            if "CERTIFICATE_REQUIRED" in str(exc).upper():
                raise ClientCertificateRequired() from exc
            raise Undecided(f"TLS failed: {exc}") from exc
        if isinstance(exc, socket.timeout):
            raise Undecided("no answer within the time limit") from exc
        raise ConnectionClosed(str(exc)) from exc

    def receive(self, count: int) -> bytes:
        data = bytearray()
        while len(data) < count:
            left = self.deadline - time.monotonic()
            if left <= 0:
                raise Undecided("no complete answer within the time limit")
            self.sock.settimeout(left)
            chunk = self.sock.recv(min(count - len(data), 65536))
            if not chunk:
                raise ConnectionClosed("connection closed")
            data += chunk
        return bytes(data)

    def request(self, api_key: int, api_version: int, body: bytes = b"") -> Reader:
        """Send one request and return its body, past the correlation id."""
        self.correlation_id += 1
        self.deadline = time.monotonic() + TIMEOUT
        payload = struct.pack(">hhih", api_key, api_version, self.correlation_id, len(CLIENT_ID))
        payload += CLIENT_ID + body
        try:
            self.sock.settimeout(TIMEOUT)
            self.sock.sendall(struct.pack(">i", len(payload)) + payload)
            size, correlation_id = struct.unpack(">ii", self.receive(8))
            if correlation_id != self.correlation_id or not 4 <= size <= MAX_RESPONSE:
                raise Undecided("the answer is not a Kafka response")
            return Reader(self.receive(size - 4))
        except OSError as exc:
            self.raise_for(exc)

    def api_versions(self) -> Dict[int, Tuple[int, int]]:
        """Which requests the broker supports. Answered before login."""
        reader = self.request(API_VERSIONS, 0)
        error = reader.int16()
        if error:
            raise Undecided(f"ApiVersions answered with Kafka error {error}")
        versions = {}
        for _ in range(reader.count()):
            key, low, high = reader.int16(), reader.int16(), reader.int16()
            versions[key] = (low, high)
        return versions

    def metadata(self, version: int, all_topics: bool) -> Dict[str, Any]:
        """Cluster metadata, in v1 (Kafka 0.10+) or v8 (Kafka 2.3+) form."""
        body = struct.pack(">i", -1 if all_topics else 0)
        if version == 8:
            # allow_auto_topic_creation=0, include_cluster_authorized_operations=1,
            # include_topic_authorized_operations=1
            body += b"\x00\x01\x01"
        reader = self.request(METADATA, version, body)

        if version == 8:
            reader.int32()  # throttle time
        brokers = []
        for _ in range(reader.count()):
            node_id, host, port = reader.int32(), reader.string(), reader.int32()
            reader.string()  # rack
            brokers.append({"node_id": node_id, "host": host, "port": port})
        cluster_id = reader.string() if version == 8 else None
        reader.int32()  # controller id
        topics = []
        for _ in range(reader.count()):
            error, name = reader.int16(), reader.string()
            reader.take(1)  # is_internal
            for _ in range(reader.count()):
                reader.take(10 if version == 1 else 14)
                for _ in range(2 if version == 1 else 3):
                    reader.skip_int32_array()
            allowed = reader.operations() if version == 8 else None
            if error == 0 and name:
                topics.append({"name": name, "anonymous_operations": allowed})
        cluster_operations = reader.operations() if version == 8 else None
        if reader.pos != len(reader.data) or not brokers:
            raise Undecided("Metadata was answered, but not with a readable broker list")
        return {
            "brokers": brokers,
            "cluster_id": cluster_id,
            "topics": topics,
            "cluster_operations": cluster_operations,
        }

    def sasl_mechanisms(self) -> Optional[List[str]]:
        """
        Mechanisms offered by a SASL listener, None if it is not one.

        Names a mechanism that does not exist, so no login is attempted: a SASL
        listener answers with the list it does support.
        """
        name = b"CERT-X-GEN-PROBE"
        reader = self.request(SASL_HANDSHAKE, 0, struct.pack(">h", len(name)) + name)
        if reader.int16() != UNSUPPORTED_SASL_MECHANISM:
            return None
        return [reader.string() or "" for _ in range(reader.count())]


class KafkaUnauthenticatedAccessTemplate:
    """Detects Kafka brokers that serve clients which never logged in."""

    def __init__(self):
        self.id = "kafka-unauthenticated-access"
        self.name = "Kafka Unauthenticated Access Detection"
        self.severity = "critical"
        self.confidence = 95
        self.cwe = "CWE-287"

    def execute(self, host: str, port: int = 9092) -> Dict[str, Any]:
        """Probe the target and return findings plus the declared verdict."""
        findings = []
        try:
            status, detail, findings = self.probe(host, port)
        except ClientCertificateRequired:
            status, detail = "refuted", "the TLS listener requires a client certificate"
        except ConnectionClosed:
            status, detail = "errored", "the connection was closed without an answer"
        except Undecided as exc:
            status, detail = "errored", str(exc)
        return {
            "findings": findings,
            "metadata": {"template_id": self.id, "status": status, "detail": detail},
        }

    def detect_transport(self, host: str, port: int) -> Tuple[bool, Dict[int, Tuple[int, int]]]:
        """Find out whether the port speaks Kafka in plaintext or inside TLS."""
        try:
            with KafkaConnection(host, port, tls=False) as conn:
                return False, conn.api_versions()
        except Unreachable:
            raise
        except (Undecided, ConnectionClosed) as exc:
            plaintext_error = exc
        try:
            with KafkaConnection(host, port, tls=True) as conn:
                return True, conn.api_versions()
        except (Undecided, ConnectionClosed) as exc:
            raise Undecided(
                f"no Kafka broker recognised on {host}:{port} "
                f"(plaintext: {plaintext_error}; TLS: {exc})"
            ) from exc

    def probe(self, host: str, port: int) -> Tuple[str, str, List[Dict[str, Any]]]:
        tls, versions = self.detect_transport(host, port)
        low, high = versions.get(METADATA, (0, -1))
        version = next((v for v in (8, 1) if low <= v <= high), None)
        if version is None:
            raise Undecided("this Kafka listener offers no Metadata version the check can read")

        try:
            # Broker list only: a small answer, however many topics there are.
            with KafkaConnection(host, port, tls) as conn:
                metadata = conn.metadata(version, all_topics=False)
        except ConnectionClosed:
            return self.explain_refusal(host, port, tls)

        try:
            with KafkaConnection(host, port, tls) as conn:
                topics = conn.metadata(version, all_topics=True)["topics"]
        except (Undecided, ConnectionClosed):
            topics = None  # the broker list already proves the access

        return self.report_access(host, port, tls, metadata, topics)

    def explain_refusal(
        self, host: str, port: int, tls: bool
    ) -> Tuple[str, str, List[Dict[str, Any]]]:
        """Metadata was refused. Only call that a login if the listener says so."""
        try:
            with KafkaConnection(host, port, tls) as conn:
                mechanisms = conn.sasl_mechanisms()
        except (Undecided, ConnectionClosed):
            mechanisms = None
        if mechanisms is None:
            raise Undecided(
                "the broker closed the connection on a Metadata request, "
                "but does not say it requires a login"
            )
        return "refuted", f"the broker requires a SASL login ({', '.join(mechanisms)})", []

    def report_access(
        self,
        host: str,
        port: int,
        tls: bool,
        metadata: Dict[str, Any],
        topics: Optional[List[Dict[str, Any]]],
    ) -> Tuple[str, str, List[Dict[str, Any]]]:
        operations = metadata["cluster_operations"]
        # Old brokers do not say what an anonymous client may do: no permissions
        # were seen to stop it, so that counts as access.
        granted = [operations] + [topic["anonymous_operations"] for topic in topics or []]
        may_act = any(ops is None or set(ops) - DESCRIBE_ONLY for ops in granted)
        if topics is None and not may_act:
            raise Undecided(
                "Metadata was answered without a login, "
                "but the check could not read what an anonymous client may do"
            )

        if not may_act:
            severity = "low"
            title = "Kafka Listener Accepts Clients Without Login (Permissions Applied)"
            description = (
                f"Kafka broker on {host}:{port} answers clients that never log in and shows them "
                "the broker addresses. Its permissions do not let an anonymous client read or change "
                "topics, messages, or cluster configuration."
            )
        else:
            severity = "critical"
            title = "Unauthenticated Kafka Access Detected"
            description = (
                f"Kafka broker on {host}:{port} returned cluster metadata to a client that never "
                "logged in. Unauthorized clients can connect to it and may be able to read or "
                "manipulate topics, messages, and cluster configuration."
            )

        evidence = {
            "host": host,
            "port": port,
            "protocol": "Kafka over TLS" if tls else "Kafka",
            "cluster_id": metadata["cluster_id"],
            "brokers": metadata["brokers"][:20],
            "broker_count": len(metadata["brokers"]),
            "topics": None if topics is None else topics[:20],
            "topic_count": None if topics is None else len(topics),
            "anonymous_cluster_operations": operations,
        }
        finding = {
            "template_id": self.id,
            "severity": severity,
            "confidence": self.confidence,
            "title": title,
            "description": description,
            # cxg carries only "data" (and request/response) into its report
            "evidence": {"data": evidence},
            "cwe": self.cwe,
            "cvss_score": {"critical": 9.8, "low": 3.0}[severity],
            "remediation": self.get_remediation(),
            "references": self.get_references(),
        }
        return "confirmed", "Metadata was answered without a login", [finding]

    def get_remediation(self) -> str:
        """
        Get remediation steps for Kafka unauthenticated access
        """
        return """
1. Enable SASL/SCRAM authentication on all Kafka brokers
2. Configure TLS/SSL for broker-to-broker and client-to-broker communication
3. Implement ACLs (Access Control Lists) to restrict client permissions
4. Set advertised.listeners to use only authenticated endpoints
5. Set security.inter.broker.protocol to SASL_SSL
6. Restrict network access to Kafka brokers using firewalls
7. Enable Kafka audit logging to monitor access attempts
8. Use Kafka Authorizer to enforce authorization policies
9. Regularly rotate credentials and update security configurations
10. Monitor for unauthorized connection attempts
"""

    def get_references(self) -> List[str]:
        """
        Get references for Kafka security
        """
        return [
            "https://kafka.apache.org/documentation/#security",
            "https://kafka.apache.org/documentation/#sasl",
            "https://cwe.mitre.org/data/definitions/287.html",
            "https://owasp.org/www-project-top-ten/"
        ]

    def parse_arguments(self) -> argparse.Namespace:
        """Parse command line arguments"""
        parser = argparse.ArgumentParser(
            description=self.name,
            formatter_class=argparse.RawDescriptionHelpFormatter
        )

        parser.add_argument(
            "target",
            nargs="?",
            help="Target host or IP address"
        )

        parser.add_argument(
            "--target",
            dest="target_flag",
            help="Target host (alternative)"
        )

        parser.add_argument(
            "--port",
            type=int,
            default=9092,
            help="Target port (default: 9092)"
        )

        parser.add_argument(
            "--json",
            action="store_true",
            help="Output findings as JSON"
        )

        parser.add_argument(
            "--verbose",
            action="store_true",
            help="Verbose output"
        )

        return parser.parse_args()

    def run(self):
        """Main entry point for the template"""
        args = self.parse_arguments()

        # Get target from arguments or environment
        target = args.target or args.target_flag
        if not target and "CERT_X_GEN_TARGET_HOST" in os.environ:
            target = os.environ["CERT_X_GEN_TARGET_HOST"]

        if not target:
            print("Error: No target specified", file=sys.stderr)
            sys.exit(1)

        # Get port
        port = args.port
        if "CERT_X_GEN_TARGET_PORT" in os.environ:
            port = int(os.environ["CERT_X_GEN_TARGET_PORT"])

        # Execute the template
        result = self.execute(target, port)

        # Output results
        json_output = args.json or os.environ.get("CERT_X_GEN_MODE") == "engine"
        if json_output:
            # JSON output for CERT-X-GEN engine integration
            print(json.dumps(result, indent=2))

        findings, metadata = result["findings"], result["metadata"]
        if metadata["status"] == "errored":
            # cxg reports stderr as the reason a run errored
            print(f"No verdict: {metadata['detail']}", file=sys.stderr)
            sys.exit(1)
        if json_output:
            return

        # Human-readable output
        if not findings:
            print(f"\n[-] No issues found: {metadata['detail']}")
        else:
            print(f"\n[+] Found {len(findings)} issue(s):\n")
            for finding in findings:
                print(f"[{finding['severity'].upper()}] {finding['title']}")
                print(f"    {finding['description']}")
                if args.verbose:
                    print(f"    Evidence: {json.dumps(finding['evidence'], indent=8)}")
                print()


if __name__ == "__main__":
    KafkaUnauthenticatedAccessTemplate().run()
