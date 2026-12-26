import http.client
import json
import os
import socket
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

os.environ["FX1_CORE_TOKEN"] = "test-token-for-fx1-core-bridge-123456789"
sys.path.insert(0, str(Path(__file__).parent))
import server  # noqa: E402


class CoreBridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=2)

    def request(self, path, token=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(f"{self.base}{path}", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=2) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as error:
            return error.code, json.loads(error.read())

    def request_with_host(self, path, host, token=server.TOKEN):
        connection = http.client.HTTPConnection("127.0.0.1", self.httpd.server_port, timeout=2)
        try:
            headers = {}
            if host is not None:
                headers["Host"] = host
            if token is not None:
                headers["Authorization"] = f"Bearer {token}"
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    def test_default_port_is_separate_from_the_python_engine(self):
        self.assertNotEqual(server.DEFAULT_PORT, 8765)
        self.assertEqual(server.DEFAULT_PORT, 8790)
        self.assertEqual(
            server.PORT,
            server.parse_port(os.environ.get("FX1_CORE_PORT", str(server.DEFAULT_PORT))),
        )
        self.assertEqual(server.parse_port("9001"), 9001)
        for invalid in ("abc", "0", "65536", "-1"):
            with self.assertRaises(SystemExit):
                server.parse_port(invalid)

    def test_loopback_host_header_validation(self):
        for value in (
            "127.0.0.1",
            "127.0.0.1:8790",
            "localhost",
            "localhost:8790",
            "LOCALHOST:8790",
            "[::1]",
            "[::1]:8790",
        ):
            self.assertTrue(server.is_loopback_host_header(value), value)
        for value in (
            None,
            "",
            "evil.example",
            "evil.example:8790",
            "127.0.0.1.evil.example",
            "localhost.evil.example",
            "10.0.0.1:8790",
            "0.0.0.0",
            "127.0.0.1:abc",
            "127.0.0.1:65536",
            "127.0.0.1:",
            "[::1",
            "::1",
            "127.0.0.1@evil.example",
            "127.0.0.1/health",
        ):
            self.assertFalse(server.is_loopback_host_header(value), value)

    def test_loopback_client_validation(self):
        self.assertTrue(server.is_loopback_client(("127.0.0.1", 40000)))
        self.assertTrue(server.is_loopback_client(("::1", 40000)))
        self.assertTrue(server.is_loopback_client(("::ffff:127.0.0.1", 40000)))
        self.assertFalse(server.is_loopback_client(("192.168.1.20", 40000)))
        self.assertFalse(server.is_loopback_client(("2001:db8::1", 40000)))
        self.assertFalse(server.is_loopback_client(("", 0)))
        self.assertFalse(server.is_loopback_client(None))

    def test_rejects_missing_token(self):
        status, payload = self.request("/health")
        self.assertEqual(status, 401)
        self.assertEqual(payload["error"], "Unauthorized")

    def test_rejects_wrong_token(self):
        status, payload = self.request("/health", "wrong-token")
        self.assertEqual(status, 401)
        self.assertEqual(payload["error"], "Unauthorized")

    def test_loopback_host_still_requires_bearer_token(self):
        port = self.httpd.server_port
        status, payload = self.request_with_host("/health", f"localhost:{port}", token=None)
        self.assertEqual(status, 401)
        self.assertEqual(payload["error"], "Unauthorized")
        status, payload = self.request_with_host("/api/v1/status", f"localhost:{port}", token="not-the-token")
        self.assertEqual(status, 401)
        self.assertEqual(payload["error"], "Unauthorized")

    def test_accepts_loopback_host_headers(self):
        port = self.httpd.server_port
        for host in (f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"):
            status, payload = self.request_with_host("/health", host)
            self.assertEqual(status, 200, host)
            self.assertTrue(payload["ok"])

    def test_rejects_non_loopback_host_header(self):
        for host in ("evil.example", "127.0.0.1.evil.example", "10.0.0.1:8790", "localhost:notaport"):
            status, payload = self.request_with_host("/health", host)
            self.assertEqual(status, 403, host)
            self.assertEqual(payload["error"], "Loopback Host header required")

    def test_rejects_request_without_host_header(self):
        raw_request = (
            "GET /health HTTP/1.0\r\n"
            f"Authorization: Bearer {server.TOKEN}\r\n"
            "\r\n"
        )
        with socket.create_connection(("127.0.0.1", self.httpd.server_port), timeout=2) as connection:
            connection.sendall(raw_request.encode("ascii"))
            response = connection.recv(4096).decode("ascii", errors="replace")
        self.assertTrue(response.startswith("HTTP/1.0 403") or response.startswith("HTTP/1.1 403"), response)
        self.assertIn("Loopback Host header required", response)

    def test_handler_rejects_non_loopback_clients(self):
        port = self.httpd.server_port
        with mock.patch.object(server, "is_loopback_client", return_value=False):
            status, payload = self.request_with_host("/health", f"localhost:{port}")
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"], "Loopback clients only")

    def test_authenticated_health(self):
        status, payload = self.request("/health", server.TOKEN)
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])

    def test_status_disables_remote_execution_and_scanning(self):
        status, payload = self.request("/api/v1/status", server.TOKEN)
        self.assertEqual(status, 200)
        self.assertEqual(payload["state"], "connected")
        self.assertEqual(payload["security"]["bind"], "127.0.0.1")
        self.assertEqual(payload["security"]["port"], server.PORT)
        self.assertTrue(payload["security"]["loopback_clients_only"])
        self.assertTrue(payload["security"]["loopback_host_header_required"])
        self.assertTrue(payload["security"]["bearer_token_required"])
        self.assertFalse(payload["security"]["remote_execution"])
        self.assertFalse(payload["security"]["network_scanning"])

    def test_unknown_route_is_not_found(self):
        status, payload = self.request("/admin", server.TOKEN)
        self.assertEqual(status, 404)
        self.assertEqual(payload["error"], "Not found")


if __name__ == "__main__":
    unittest.main()
