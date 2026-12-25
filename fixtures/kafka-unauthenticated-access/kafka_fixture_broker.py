#!/usr/bin/env python3
"""A minimal Kafka listener for proving the Kafka authentication checks.

It speaks just enough of the protocol (ApiVersions, Metadata v1-v8,
SaslHandshake) to reproduce how Apache Kafka behaves before login:

  * ApiVersions is ALWAYS answered, login or not. That is what the check used
    to mistake for access.
  * With --login sasl, any other request but SaslHandshake closes the connection.

Independent switches:
  --login    none | sasl | opaque (refuses Metadata without saying why)
  --allow    all | describe | nothing   what an anonymous client may do
  --max-metadata 8 | 1                  1 is a broker too old to report --allow
  --tls CERT KEY                        wrap the listener in TLS
  --banner                              not Kafka at all: greets, then closes
"""
import argparse
import socketserver
import ssl
import struct

METADATA, SASL_HANDSHAKE, API_VERSIONS = 3, 17, 18
ALL, DESCRIBE, NOT_REPORTED = 0b1111111111000, 1 << 8, -2147483648


def string(text):
    return struct.pack(">h", len(text)) + text.encode()


class Broker(socketserver.BaseRequestHandler):
    def read(self, count):
        data = b""
        while len(data) < count:
            chunk = self.request.recv(count - len(data))
            if not chunk:
                raise ConnectionError
            data += chunk
        return data

    def handle(self):
        opts = self.server.opts
        try:
            if opts.banner:
                self.request.sendall(b"220 mail.example.test ESMTP ready\r\n")
                return
            while True:
                request = self.read(struct.unpack(">i", self.read(4))[0])
                key, version, correlation_id, id_length = struct.unpack(">hhih", request[:10])
                body = request[10 + max(id_length, 0):]
                if key == API_VERSIONS:
                    answer = self.api_versions(version)
                elif key == SASL_HANDSHAKE and opts.login == "sasl":
                    answer = struct.pack(">hi", 33, 1) + string("SCRAM-SHA-512")
                elif key == METADATA and opts.login == "none":
                    answer = self.metadata(version, body)
                else:
                    return
                self.request.sendall(struct.pack(">ii", len(answer) + 4, correlation_id) + answer)
        except (ConnectionError, ssl.SSLError, struct.error):
            return

    def api_versions(self, version):
        keys = [(METADATA, 0, self.server.opts.max_metadata), (SASL_HANDSHAKE, 0, 1), (API_VERSIONS, 0, 0)]
        error = 35 if version > 0 else 0  # UNSUPPORTED_VERSION, answered in v0 form
        return struct.pack(">hi", error, len(keys)) + b"".join(struct.pack(">hhh", *k) for k in keys)

    def metadata(self, version, body):
        allow = self.server.opts.allow
        operations = {"all": ALL, "describe": DESCRIBE, "nothing": 0}[allow]
        # null means every topic; an empty list means none
        wants_topics = struct.unpack(">i", body[:4])[0] == -1
        out = struct.pack(">i", 0) if version >= 3 else b""
        out += struct.pack(">ii", 1, 1) + string("broker.example.test") + struct.pack(">ih", 9092, -1)
        out += string("fixture-cluster") if version >= 2 else b""
        out += struct.pack(">i", 1)
        topics = ["orders"] if wants_topics and allow != "nothing" else []
        out += struct.pack(">i", len(topics))
        for name in topics:
            out += struct.pack(">h", 0) + string(name) + b"\x00"
            out += struct.pack(">ihii", 1, 0, 0, 1)
            out += struct.pack(">i", 0) if version >= 7 else b""
            out += struct.pack(">iiii", 1, 1, 1, 1)
            out += struct.pack(">i", 0) if version >= 5 else b""
            out += struct.pack(">i", self.reported(body, -1, operations)) if version >= 8 else b""
        if version >= 8:
            cluster_operations = ALL if allow == "all" else 0
            out += struct.pack(">i", self.reported(body, -2, cluster_operations))
        return out

    @staticmethod
    def reported(body, flag, operations):
        """Kafka reports operations only when the request's flag asks for them."""
        return operations if body[flag] else NOT_REPORTED


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def get_request(self):
        sock, address = super().get_request()
        if self.opts.tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*self.opts.tls)
            sock = context.wrap_socket(sock, server_side=True)
        return sock, address


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--login", choices=["none", "sasl", "opaque"], default="none")
    parser.add_argument("--allow", choices=["all", "describe", "nothing"], default="all")
    parser.add_argument("--max-metadata", type=int, choices=[1, 8], default=8)
    parser.add_argument("--tls", nargs=2, metavar=("CERT", "KEY"))
    parser.add_argument("--banner", action="store_true")
    server = Server(("127.0.0.1", 0), Broker, bind_and_activate=False)
    server.opts = parser.parse_args()
    server.server_address = ("127.0.0.1", server.opts.port)
    server.server_bind()
    server.server_activate()
    server.serve_forever()
