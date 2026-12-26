#!/usr/bin/env python3
"""FX1 SHADOWCORE local status bridge.

Binds to loopback only. It exposes health/runtime metadata, not scan execution.
Set FX1_CORE_TOKEN to a random secret of at least 32 characters before starting.

The default port is intentionally separate from the Python engine (8765) so the
two loopback services never collide. Requests must originate from a loopback
client, carry a loopback Host header (guarding against DNS rebinding), and
present the mandatory bearer token.
"""
from __future__ import annotations

import hmac
import ipaddress
import json
import os
import platform
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

HOST = "127.0.0.1"
DEFAULT_PORT = 8790
LOOPBACK_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})


def parse_port(raw: str) -> int:
    try:
        port = int(raw)
    except (TypeError, ValueError) as error:
        raise SystemExit("FX1_CORE_PORT must be an integer between 1 and 65535.") from error
    if not 1 <= port <= 65535:
        raise SystemExit("FX1_CORE_PORT must be an integer between 1 and 65535.")
    return port


PORT = parse_port(os.environ.get("FX1_CORE_PORT", str(DEFAULT_PORT)))
TOKEN = os.environ.get("FX1_CORE_TOKEN", "")

if len(TOKEN) < 32:
    raise SystemExit("FX1_CORE_TOKEN must contain at least 32 characters; refusing to start.")


def normalize_host_header(value: object) -> str | None:
    """Returns the hostname portion of a valid Host header, or None."""
    if not isinstance(value, str):
        return None
    raw = value.strip().lower()
    if not raw or any(ch in raw for ch in "/\\@ \t\r\n"):
        return None
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return None
        host = raw[1:end]
        rest = raw[end + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return None
            port = int(rest[1:])
            if not 1 <= port <= 65535:
                return None
        return host
    if raw.count(":") > 1:
        return None
    host, separator, port_text = raw.partition(":")
    if separator:
        if not port_text.isdigit():
            return None
        port = int(port_text)
        if not 1 <= port <= 65535:
            return None
    return host


def is_loopback_host_header(value: object) -> bool:
    """Host header must name a loopback host, blocking DNS-rebinding requests."""
    return normalize_host_header(value) in LOOPBACK_HOSTNAMES


def is_loopback_client(address: object) -> bool:
    """Only connections originating from a loopback client address are served."""
    try:
        host = address[0]  # type: ignore[index]
        if not isinstance(host, str):
            return False
        parsed = ipaddress.ip_address(host)
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
            parsed = parsed.ipv4_mapped
        return parsed.is_loopback
    except (ValueError, TypeError, IndexError):
        return False


class Handler(BaseHTTPRequestHandler):
    server_version = "FX1CoreBridge/0.1"

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _reject_untrusted_request(self) -> bool:
        if not is_loopback_client(self.client_address):
            self._send(403, {"error": "Loopback clients only"})
            return True
        if not is_loopback_host_header(self.headers.get("Host")):
            self._send(403, {"error": "Loopback Host header required"})
            return True
        return False

    def do_GET(self) -> None:
        if self._reject_untrusted_request():
            return

        supplied = self.headers.get("Authorization", "")
        expected = f"Bearer {TOKEN}"
        if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
            self._send(401, {"error": "Unauthorized"})
            return

        if self.path == "/health":
            self._send(200, {"ok": True, "service": "fx1-core-bridge", "version": "0.1.0"})
            return

        if self.path == "/api/v1/status":
            self._send(200, {
                "state": "connected",
                "service": "FX1 Core Bridge",
                "version": "0.1.0",
                "runtime": {
                    "python": platform.python_version(),
                    "platform": platform.system(),
                    "architecture": platform.machine(),
                },
                "capabilities": ["health", "runtime-status"],
                "security": {
                    "bind": HOST,
                    "port": PORT,
                    "remote_execution": False,
                    "network_scanning": False,
                    "loopback_clients_only": True,
                    "loopback_host_header_required": True,
                    "bearer_token_required": True,
                },
            })
            return

        self._send(404, {"error": "Not found"})

    def log_message(self, _format: str, *_args: object) -> None:
        # Avoid writing request headers or credentials to logs.
        return


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    server.daemon_threads = True
    print(f"FX1 Core Bridge listening on http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
