import base64
import json
import os
import ssl
import subprocess
import tempfile
import threading
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from app import FeedStore, create_app, refresh_feed
from misp_feed import FeedConfig, FeedError, FeedSource


AUTHORIZATION = "test-key-not-a-real-credential"
EVENT_ID = "b713a42b-dd2c-46c2-91fe-8ca4fce4e5e5"
ADDRESS = {"type": "ip-src", "value": "192.0.2.1"}


class SourceHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))

    def respond(self, payload=None):
        request = (self.path, self.headers.get("Authorization"), payload)
        self.server.requests.append(request)
        if request[1] != AUTHORIZATION:
            self.send_error(401)
            return
        status, headers, body = self.server.response(self.path, payload)
        self.send_response(status)
        for key, value in headers.items():
            self.send_header(key, value)
        if "Content-Length" not in headers:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def log_message(self, *_args):
        pass


def json_response(data):
    return 200, {"Content-Type": "application/json"}, json.dumps(data).encode()


class FeedTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.cert = Path(temp.name) / "certificate.pem"
        key_file = Path(temp.name) / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", str(key_file), "-out", str(cls.cert),
        ], check=True, capture_output=True)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), SourceHandler)
        cls.addClassCleanup(cls.server.server_close)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, key_file)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        worker = threading.Thread(target=cls.server.serve_forever, daemon=True)
        worker.start()
        cls.addClassCleanup(worker.join)
        cls.addClassCleanup(cls.server.shutdown)
        cls.url = f"https://127.0.0.1:{cls.server.server_port}"

    def setUp(self):
        self.server.requests = []
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "test.sqlite3"
        self.store = FeedStore(self.path)
        self.client = create_app(self.store).test_client()
        self.config = FeedConfig(self.url + "/feed", "text", AUTHORIZATION, ca_file=str(self.cert))
        self.set_response(b"192.0.2.1\n")

    def set_response(self, body, status=200, **headers):
        self.server.response = lambda _path, _payload: (status, headers, body)

    def refresh(self):
        refresh_feed(FeedSource(self.config), self.store)

    def test_strict_filter_and_atomic_replacement(self):
        self.assertEqual(self.client.get("/health").status_code, 200)
        self.assertEqual(self.client.get("/").status_code, 503)
        self.assertEqual(self.client.get("/status").json["has_snapshot"], 0)
        self.set_response(
            b"# mixed feed\r\n198.51.100.10\r\n198.51.100.2\r\n198.51.100.2\r\n"
            b"::1\r\n::ffff:192.0.2.4\r\n::ffff:192.0.2.4/128\r\n2001:db8::/32\r\n"
            b"192.0.2.4/32\r\n192.0.2.1.777\r\nhttps://192.0.2.4/\r\n"
            b"192.0.2.4|443\r\n192.0.02.3\r\n300.0.0.1\r\n"
        )
        self.refresh()
        response = self.client.get("/")
        self.assertEqual(response.data, b"198.51.100.2\n198.51.100.10\n")
        self.assertEqual(response.mimetype, "text/plain")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        status = self.client.get("/status").json
        self.assertEqual((status["ipv4_count"], status["ignored_ipv6"], status["invalid"],
                          status["duplicates"]), (2, 4, 6, 1))
        self.set_response(b"203.0.113.1\n")
        self.refresh()
        self.assertEqual(self.client.get("/").data, b"203.0.113.1\n")

    def test_failures_preserve_snapshot_metadata_and_survive_restart(self):
        self.refresh()
        original = self.store.status()
        failures = [
            (401, {}, b"", "http_401"),
            (500, {}, b"", "http_500"),
            (200, {"Content-Type": "text/html"}, b"192.0.2.2\n", "unexpected_html"),
            (200, {"Content-Length": "50"}, b"192.0.2.2\n", "incomplete_download"),
            (200, {}, b"::ffff:192.0.2.4\n", "no_ipv4"),
        ]
        for count, (code, headers, body, error) in enumerate(failures, 1):
            with self.subTest(error=error):
                self.set_response(body, code, **headers)
                with self.assertLogs("app", level="WARNING") as logs:
                    self.refresh()
                self.assertNotIn(AUTHORIZATION, "\n".join(logs.output))
                self.store = FeedStore(self.path)
                self.client = create_app(self.store).test_client()
                self.assertEqual(self.client.get("/").data, b"192.0.2.1\n")
                status = self.client.get("/status").json
                self.assertEqual(status["last_error"], error)
                self.assertEqual(status["consecutive_errors"], count)
                self.assertEqual(status["last_success_at"], original["last_success_at"])
        self.set_response(b"192.0.2.2\n")
        self.refresh()
        self.assertEqual(self.store.status()["consecutive_errors"], 0)
        self.assertEqual(self.store.snapshot(), "192.0.2.2\n")

    def test_tls_and_auth_redirects_are_safe(self):
        with self.assertRaisesRegex(FeedError, "^tls_error$"):
            FeedSource(replace(self.config, ca_file=None)).fetch()
        self.assertEqual(self.server.requests, [])
        self.set_response(b"", 302, Location=self.url + "/unexpected")
        with self.assertRaisesRegex(FeedError, "^http_302$"):
            FeedSource(self.config).fetch()
        self.assertEqual(self.server.requests, [("/feed", AUTHORIZATION, None)])
        with self.assertRaisesRegex(FeedError, "^http_401$"):
            FeedSource(replace(self.config, authorization="incorrect")).fetch()

    def test_explicit_tls_opt_out_accepts_untrusted_misp_certificate(self):
        source = FeedSource(replace(self.config, ca_file=None, verify_tls=False))
        self.assertEqual(source.fetch().text(), "192.0.2.1\n")
        self.assertEqual(self.server.requests, [("/feed", AUTHORIZATION, None)])

        self.set_response(b"", 302, Location=self.url + "/unexpected")
        with self.assertRaisesRegex(FeedError, "^http_302$"):
            source.fetch()
        self.assertEqual([request[0] for request in self.server.requests], ["/feed", "/feed"])

    def test_input_and_gateway_limits(self):
        self.set_response(b"192.0.2.1\n198.51.100.1\n")
        with self.assertRaisesRegex(FeedError, "^checkpoint_address_limit$"):
            FeedSource(replace(self.config, max_ipv4=1)).fetch()
        with self.assertRaisesRegex(FeedError, "^download_size_limit$"):
            FeedSource(replace(self.config, max_bytes=11)).fetch()

    def test_csv_and_structured_misp_json(self):
        self.set_response(
            b'type,value,comment\r\n'
            b'ip-dst,198.51.100.2,"text 192.0.2.4, ignored"\r\n'
            b'domain,192.0.2.4,ignored\r\n'
        )
        self.assertEqual(FeedSource(replace(self.config, source_format="csv")).fetch().text(),
                         "198.51.100.2\n")
        self.set_response(b"type,value\nip-dst,198.51.100.2\nip-src\n")
        with self.assertRaisesRegex(FeedError, "^invalid_csv_row$"):
            FeedSource(replace(self.config, source_format="csv")).fetch()
        self.server.response = lambda _path, _payload: json_response({"response": [{"Event": {
            "Attribute": [ADDRESS, {"type": "ip-src", "value": "192.0.2.4", "deleted": True}],
            "Object": [{"Attribute": [
                {"type": "ip-dst", "value": "198.51.100.2"},
                {"type": "ip-dst|port", "value": "203.0.113.1|443"},
            ]}],
        }}]})
        self.assertEqual(FeedSource(replace(self.config, source_format="misp-json")).fetch().text(),
                         "192.0.2.1\n198.51.100.2\n")

    def test_native_feed_requires_matching_event(self):
        def respond(path, _payload):
            if path.endswith("/manifest.json"):
                return json_response({EVENT_ID: {}})
            return json_response({"Event": {"uuid": EVENT_ID, "Attribute": [ADDRESS]}})

        self.server.response = respond
        self.config = replace(self.config, url=self.url + "/native/manifest.json", source_format="misp-feed")
        self.refresh()
        self.assertEqual(self.store.snapshot(), "192.0.2.1\n")
        self.assertEqual([request[:2] for request in self.server.requests],
                         [("/native/manifest.json", AUTHORIZATION),
                          (f"/native/{EVENT_ID}.json", AUTHORIZATION)])
        self.server.response = lambda path, payload: (
            respond(path, payload) if path.endswith("/manifest.json") else (404, {}, b"")
        )
        with self.assertLogs("app", level="WARNING"):
            self.refresh()
        self.assertEqual(self.store.status()["last_error"], "http_404")
        self.assertEqual(self.store.snapshot(), "192.0.2.1\n")

    def test_api_downloads_all_pages_even_when_server_caps_page_size(self):
        def respond(_path, payload):
            attributes = {
                1: [ADDRESS], 2: [{"type": "ip-dst", "value": "198.51.100.5"}], 3: [],
            }
            return json_response({"response": {"Attribute": attributes[payload["page"]]}})

        self.server.response = respond
        self.config = replace(self.config, url=self.url + "/attributes/restSearch", source_format="misp-api")
        self.refresh()
        self.assertEqual(self.store.snapshot(), "192.0.2.1\n198.51.100.5\n")
        self.assertEqual([request[2]["page"] for request in self.server.requests], [1, 2, 3])
        self.assertEqual(self.server.requests[0][2]["type"], ["ip-src", "ip-dst"])
        self.assertEqual(self.server.requests[0][2]["order"], "Attribute.id ASC")
        self.server.response = lambda _path, _payload: json_response({"response": {"Attribute": [ADDRESS]}})
        with self.assertLogs("app", level="WARNING"):
            self.refresh()
        self.assertEqual(self.store.status()["last_error"], "repeated_api_page")
        self.assertEqual(self.store.snapshot(), "192.0.2.1\n198.51.100.5\n")


class ConfigTest(unittest.TestCase):
    def test_credential_modes_from_file_and_https_only(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "auth"
            path.write_text(AUTHORIZATION + "\n", encoding="utf-8")
            env = {
                "MISP_FEED_URL": "https://misp.example/attributes/restSearch",
                "MISP_AUTH_FILE": str(path),
                "MISP_AUTH_USERNAME": "misp-reader",
            }
            expected = {
                "api-key": AUTHORIZATION,
                "bearer": f"Bearer {AUTHORIZATION}",
                "basic": "Basic " + base64.b64encode(f"misp-reader:{AUTHORIZATION}".encode()).decode(),
            }
            for mode, value in expected.items():
                with self.subTest(mode=mode), patch.dict(os.environ, dict(env, MISP_AUTH_MODE=mode), clear=True):
                    config = FeedConfig.from_env()
                    self.assertEqual(config.authorization, value)
                    self.assertNotIn(AUTHORIZATION, repr(config))
            for invalid in ("http://misp.example/attributes/restSearch",
                            "https://user:pass@misp.example/attributes/restSearch"):
                with patch.dict(os.environ, dict(env, MISP_FEED_URL=invalid), clear=True):
                    with self.assertRaisesRegex(ValueError, "must be an HTTPS URL"):
                        FeedConfig.from_env()

    def test_misp_tls_verification_defaults_to_true_and_requires_explicit_opt_out(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "auth"
            path.write_text(AUTHORIZATION + "\n", encoding="utf-8")
            env = {
                "MISP_FEED_URL": "https://misp.example/attributes/restSearch",
                "MISP_AUTH_FILE": str(path),
            }
            with patch.dict(os.environ, env, clear=True):
                self.assertTrue(FeedConfig.from_env().verify_tls)
                os.environ["MISP_TLS_VERIFY"] = "false"
                self.assertFalse(FeedConfig.from_env().verify_tls)
                os.environ["MISP_TLS_VERIFY"] = "off"
                with self.assertRaisesRegex(ValueError, "MISP_TLS_VERIFY must be true or false"):
                    FeedConfig.from_env()


if __name__ == "__main__":
    unittest.main()
