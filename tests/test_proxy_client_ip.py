"""ProxyFix tests that distinguish trusted proxy hops from client headers."""

import unittest

from flask import Flask, jsonify, request

from modules.proxy import configure_client_ip_proxy


class TrustedClientIpProxyTests(unittest.TestCase):
    def _client(self, hops):
        app = Flask(f"proxy-test-{hops}")
        app.wsgi_app = configure_client_ip_proxy(app.wsgi_app, hops)

        @app.get("/test-only-client-address")
        def test_only_client_address():
            return jsonify(
                remote_addr=request.remote_addr,
                host=request.host,
                script_root=request.script_root,
                scheme=request.scheme,
            )

        return app.test_client()

    def test_direct_request_ignores_forwarded_headers_when_no_proxy_is_configured(self):
        response = self._client(0).get(
            "/test-only-client-address",
            environ_overrides={"REMOTE_ADDR": "192.0.2.40"},
            headers={
                "X-Forwarded-For": "203.0.113.90",
                "X-Forwarded-Host": "attacker.example",
                "X-Forwarded-Prefix": "/attacker",
                "X-Forwarded-Proto": "https",
            },
        )
        self.assertEqual(response.json["remote_addr"], "192.0.2.40")
        self.assertNotEqual(response.json["host"], "attacker.example")
        self.assertEqual(response.json["script_root"], "")
        self.assertEqual(response.json["scheme"], "http")

    def test_verified_hop_count_ignores_forged_leftmost_address(self):
        response = self._client(2).get(
            "/test-only-client-address",
            environ_overrides={"REMOTE_ADDR": "10.0.0.3"},
            headers={
                "X-Forwarded-For": (
                    "203.0.113.90, 198.51.100.40, 10.0.0.2"
                ),
                "X-Forwarded-Host": "attacker.example",
                "X-Forwarded-Prefix": "/attacker",
                "X-Forwarded-Proto": "https",
            },
        )
        self.assertEqual(response.json["remote_addr"], "198.51.100.40")
        self.assertNotEqual(response.json["host"], "attacker.example")
        self.assertEqual(response.json["script_root"], "")
        self.assertEqual(response.json["scheme"], "http")

    def test_incorrect_hop_count_can_select_proxy_or_forged_client_value(self):
        chain = "203.0.113.90, 198.51.100.40, 10.0.0.2"
        too_few = self._client(1).get(
            "/test-only-client-address",
            environ_overrides={"REMOTE_ADDR": "10.0.0.3"},
            headers={"X-Forwarded-For": chain},
        )
        too_many = self._client(3).get(
            "/test-only-client-address",
            environ_overrides={"REMOTE_ADDR": "10.0.0.3"},
            headers={"X-Forwarded-For": chain},
        )
        self.assertEqual(too_few.json["remote_addr"], "10.0.0.2")
        self.assertEqual(too_many.json["remote_addr"], "203.0.113.90")

    def test_invalid_hop_count_is_rejected(self):
        for hops in (-1, "2", None):
            with self.subTest(hops=hops), self.assertRaises(ValueError):
                configure_client_ip_proxy(lambda environ, start_response: [], hops)


if __name__ == "__main__":
    unittest.main()
