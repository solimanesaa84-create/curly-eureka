from __future__ import annotations

import io
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

from core.engine import BaseScannerModule, ScannerEngine
from core.executor import RequestBuilder, RequestExecutor, join_url
from main import run_scan
from core.models import build_evidence, create_finding_object, create_scan_result
from core.safety import local_api_origin, local_api_request
from core.swagger_parser import SwaggerParser
from modules.misconfiguration import check_missing_security_headers
from modules import ResourceConsumptionScannerModule, create_vampi_modules
from modules.vampi import _convert_result
from modules.resource_consumption import OVERSIZED_SECRET_LENGTH, check_no_size_limit


class _MockAPIHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        return  # Keep test output clean

    def _send_json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/api/v1/openapi.json":
            spec_path = Path(__file__).resolve().parent.parent / "swagger_sample.json"
            self._send_json(200, json.loads(spec_path.read_text(encoding="utf-8")))
            return

        if self.path == "/api/v1/redirect":
            self.send_response(302)
            self.send_header("Location", "/api/v1/health")
            self.end_headers()
            return

        if self.path == "/api/v1/health":
            self._send_json(200, {"status": "ok"})
            return

        if self.path.startswith("/api/v1/users?"):
            self._send_json(200, {"users": [{"id": 1, "username": "alice"}]})
            return

        if self.path == "/api/v1/users/42":
            auth = self.headers.get("Authorization", "")
            self._send_json(200, {"id": 42, "auth_seen": auth})
            return

        if self.path == "/api/v1/crash":
            self._send_json(500, {"error": "Internal Server Error"})
            return

        self._send_json(404, {"error": "Not Found", "path": self.path})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        data = json.loads(raw.decode("utf-8"))
        if self.path == "/api/v1/users":
            self._send_json(201, {"created": data})
            return
        self._send_json(404, {"error": "Not Found"})


class _DummyVulnModule(BaseScannerModule):
    name = "dummy_auth_check"
    owasp_category = "API2:2023"

    def scan(self, endpoints, executor, context):
        findings = []
        for ep in endpoints:
            if ep["requires_auth"]:
                res = executor.send_and_analyze(ep["method"], ep["path"].replace("{id}", "42"), isolated=True)
                if res["status_code"] == 200:
                    findings.append(
                        create_finding_object(
                            endpoint=ep["path"],
                            method=ep["method"],
                            vulnerability_type="Broken Authentication",
                            status="Vulnerable",
                            evidence=res["evidence"],
                            severity="HIGH",
                            owasp_category=self.owasp_category,
                        )
                    )
        return findings


class _LocalOnlyRecordingModule(BaseScannerModule):
    name = "local_only_recording"
    requires_local_target = True

    def scan(self, endpoints, executor, context):
        self.baseline_results = context["baseline_results"]
        return []


class TestCoreScannerEngine(unittest.TestCase):
    server: ThreadingHTTPServer
    server_thread: threading.Thread
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _MockAPIHandler)
        port = cls.server.server_port
        cls.base_url = f"http://127.0.0.1:{port}/api/v1"
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_join_url_preserves_base_path(self) -> None:
        self.assertEqual(join_url("http://localhost:5000/api/v1", "/users/1"), "http://localhost:5000/api/v1/users/1")
        self.assertEqual(join_url("http://localhost:5000/api/v1/", "users"), "http://localhost:5000/api/v1/users")
        self.assertEqual(join_url("http://localhost:5000", "https://other.test/x"), "https://other.test/x")

    def test_parser_openapi3_refs_and_file_stream(self) -> None:
        sample_path = Path(__file__).resolve().parent.parent / "swagger_sample.json"
        parser = SwaggerParser(sample_path)
        self.assertEqual(parser.get_base_url(), "http://localhost:5000/api/v1")
        self.assertIn("BearerAuth", parser.get_security_schemes())

        endpoints = parser.extract_endpoints()
        self.assertEqual(len(endpoints), 4)

        post_users = next(e for e in endpoints if e["path"] == "/users" and e["method"] == "POST")
        schema = post_users["request_body"]["content"]["application/json"]["schema"]
        self.assertEqual(schema["properties"]["username"]["example"], "alice")
        self.assertTrue(post_users["requires_auth"])

        health = next(e for e in endpoints if e["path"] == "/health")
        self.assertFalse(health["requires_auth"])

        get_user = next(e for e in endpoints if e["path"] == "/users/{id}")
        self.assertEqual(len(get_user["parameters"]), 1)
        self.assertEqual(get_user["parameters"][0]["name"], "id")

        # File-like object support (e.g., Streamlit UploadedFile)
        stream = io.BytesIO(sample_path.read_bytes())
        stream.name = "uploaded.json"
        stream_parser = SwaggerParser(stream)
        self.assertEqual(len(stream_parser.extract_endpoints()), 4)

    def test_parser_swagger2_yaml_and_circular_ref(self) -> None:
        yaml_spec = """
swagger: "2.0"
host: "api.example.com"
basePath: "/v2"
schemes:
  - "https"
securityDefinitions:
  ApiKeyAuth:
    type: apiKey
    in: header
    name: X-API-Key
definitions:
  Node:
    type: object
    properties:
      name:
        type: string
      child:
        $ref: "#/definitions/Node"
paths:
  /nodes:
    post:
      parameters:
        - in: body
          name: body
          required: true
          schema:
            $ref: "#/definitions/Node"
      responses:
        "200":
          description: ok
"""
        parser = SwaggerParser(yaml_spec)
        self.assertEqual(parser.get_base_url(), "https://api.example.com/v2")
        self.assertIn("ApiKeyAuth", parser.get_security_schemes())
        endpoints = parser.extract_endpoints()
        self.assertEqual(len(endpoints), 1)
        body_schema = endpoints[0]["request_body"]["content"]["application/json"]["schema"]
        self.assertIn("child", body_schema["properties"])
        self.assertEqual(body_schema["properties"]["child"]["_circular_ref"], "#/definitions/Node")

    def test_parser_url_loading(self) -> None:
        parser = SwaggerParser(f"{self.base_url}/openapi.json")
        self.assertEqual(len(parser.extract_endpoints()), 4)

    def test_request_builder_generates_path_query_and_json_body(self) -> None:
        sample_path = Path(__file__).resolve().parent.parent / "swagger_sample.json"
        endpoints = SwaggerParser(sample_path).extract_endpoints()

        get_user = next(e for e in endpoints if e["path"] == "/users/{id}")
        req_get_user = RequestBuilder.build_request(get_user)
        self.assertEqual(req_get_user["path"], "/users/42")

        post_users = next(e for e in endpoints if e["path"] == "/users" and e["method"] == "POST")
        req_post = RequestBuilder.build_request(post_users)
        self.assertEqual(req_post["json_data"], {"username": "alice", "email": "alice@example.com", "role": "user"})

        list_users = next(e for e in endpoints if e["path"] == "/users" and e["method"] == "GET")
        req_list = RequestBuilder.build_request(list_users)
        self.assertEqual(req_list["params"], {"limit": 10})

    def test_executor_send_and_analyze_and_error_handling(self) -> None:
        executor = RequestExecutor(self.base_url, default_headers={"Authorization": "Bearer token-A"})
        res = executor.send_and_analyze("GET", "/users/42")
        self.assertTrue(res["ok"])
        self.assertEqual(res["status_code"], 200)
        self.assertEqual(res["body_json"]["auth_seen"], "Bearer token-A")
        self.assertIsNotNone(res["response_time_ms"])
        self.assertGreater(res["response_size_bytes"], 0)
        self.assertEqual(res["evidence"]["status_code"], 200)

        # Isolated request with overridden header must not mutate session default headers
        res_b = executor.send_and_analyze(
            "GET", "/users/42", custom_headers={"Authorization": "Bearer token-B"}, isolated=True
        )
        self.assertEqual(res_b["body_json"]["auth_seen"], "Bearer token-B")
        res_a_again = executor.send_and_analyze("GET", "/users/42")
        self.assertEqual(res_a_again["body_json"]["auth_seen"], "Bearer token-A")

        # Unreachable host returns structured error analysis instead of crashing
        bad_executor = RequestExecutor("http://127.0.0.1:1", timeout=1)
        err_res = bad_executor.send_and_analyze("GET", "/health")
        self.assertFalse(err_res["ok"])
        self.assertIsNone(err_res["status_code"])
        self.assertIsNotNone(err_res["error"])

    def test_local_target_requests_do_not_follow_redirects(self) -> None:
        response = local_api_request("GET", f"{self.base_url}/redirect", timeout=2)
        self.assertEqual(response.status_code, 302)

        spec = {
            "openapi": "3.0.0",
            "servers": [{"url": self.base_url}],
            "paths": {
                "/redirect": {
                    "get": {"responses": {"302": {"description": "redirect"}}},
                },
            },
        }
        module = _LocalOnlyRecordingModule()
        engine = ScannerEngine(spec, modules=[module])
        engine.run()

        self.assertEqual(module.baseline_results["GET /redirect"]["status_code"], 302)
        self.assertFalse(engine.executor.session.trust_env)

    def test_models_safety_and_scan_result_summary(self) -> None:
        f1 = create_finding_object(
            "/users",
            "GET",
            "BOLA",
            "Vulnerable",
            evidence=None,
            severity="high",
            confidence="high",
            owasp_category="API1:2023",
            evidence_summary="A test user received another user's resource after changing object ID.",
        )
        f2 = create_finding_object(
            "/orders/{id}",
            "GET",
            "BOPLA",
            "Uncertain",
            evidence=None,
            severity="MEDIUM",
            confidence="LOW",
            owasp_category="API3:2023",
        )
        self.assertEqual(f1["severity"], "HIGH")
        self.assertEqual(f1["confidence"], "HIGH")
        self.assertFalse(f1["needs_manual_verification"])
        self.assertIn("another user's resource", f1["evidence_summary"])
        self.assertIsNone(f1["ai_analysis"])
        self.assertIsNone(f1["evidence"]["request_url"])
        self.assertTrue(f2["needs_manual_verification"])

        ev = build_evidence(request_url="http://test/api", req_body=b"raw-bytes", status_code=200)
        self.assertEqual(ev["req_body"], "raw-bytes")

        scan = create_scan_result("http://test", 3, [f1, f2])
        self.assertEqual(scan["summary"]["total_findings"], 2)
        self.assertEqual(scan["summary"]["vulnerable_count"], 1)
        self.assertEqual(scan["summary"]["uncertain_count"], 1)
        self.assertEqual(scan["summary"]["by_severity"]["HIGH"], 1)
        self.assertIsNone(scan["ai_executive_summary"])

    def test_finding_redacts_secrets_and_keeps_vampi_category(self) -> None:
        finding = create_finding_object(
            endpoint="/users",
            method="GET",
            vulnerability_type="Username Enumeration",
            status="Vulnerable",
            evidence={
                "request_url": "http://user:pass@localhost:5000/users?access_token=url-secret",
                "req_headers": {"Authorization": "Bearer header-secret"},
                "req_body": {"password": "body-secret", "username": "alice"},
                "res_body": {"api_key": "response-secret"},
            },
            owasp_category="API2:2023",
            title="Username Enumeration",
            description="Observed password=summary-secret",
            evidence_summary="Bearer evidence-secret",
        )

        serialized = json.dumps(finding)
        for secret in (
            "user:pass",
            "url-secret",
            "header-secret",
            "body-secret",
            "response-secret",
            "summary-secret",
            "evidence-secret",
        ):
            self.assertNotIn(secret, serialized)
        self.assertEqual(finding["category"], "API2:2023")
        self.assertEqual(finding["evidence"]["summary"], "Bearer [REDACTED]")

    def test_vampi_modules_reject_non_loopback_targets(self) -> None:
        spec = {
            "openapi": "3.0.0",
            "servers": [{"url": "https://api.example.test"}],
            "paths": {},
        }

        with self.assertRaisesRegex(ValueError, "loopback"):
            ScannerEngine(spec, modules=create_vampi_modules())

        spec["servers"] = [{"url": self.base_url}]
        spec["paths"] = {
            "https://api.example.test/users": {
                "get": {"responses": {"200": {"description": "ok"}}},
            },
        }
        with self.assertRaisesRegex(ValueError, "loopback"):
            ScannerEngine(spec, modules=create_vampi_modules())

        remote_spec = {
            "openapi": "3.0.0",
            "servers": [{"url": "https://api.example.test"}],
            "paths": {},
        }
        engine = ScannerEngine(remote_spec)
        with self.assertRaisesRegex(ValueError, "loopback"):
            engine.register_module(create_vampi_modules()[0])

    def test_vampi_checks_use_local_origin_without_openapi_base_path(self) -> None:
        expected_origin = f"http://127.0.0.1:{self.server.server_port}"
        self.assertEqual(local_api_origin(self.base_url), expected_origin)

    def test_vampi_factory_registers_all_five_local_only_modules(self) -> None:
        modules = create_vampi_modules()

        self.assertEqual(
            [module.name for module in modules],
            [
                "vampi_bola",
                "vampi_authentication",
                "vampi_property_authorization",
                "vampi_resource_consumption",
                "vampi_misconfiguration",
            ],
        )
        self.assertTrue(all(module.requires_local_target for module in modules))

    def test_api4_module_surfaces_test_data_warning(self) -> None:
        context: dict = {}
        with patch(
            "modules.vampi.resource_checks.run_resource_consumption_checks",
            return_value={
                "findings": [],
                "incomplete": [],
                "cleanup_candidates": ["sizeTestBook_123"],
            },
        ):
            findings = ResourceConsumptionScannerModule().scan(
                [],
                RequestExecutor(self.base_url),
                context,
            )

        self.assertEqual(findings, [])
        self.assertEqual(len(context["scan_warnings"]), 2)
        self.assertIn("does not delete them", context["scan_warnings"][0])
        self.assertIn("sizeTestBook_123", context["scan_warnings"][1])

    def test_api4_requires_readback_confirmation_and_reports_truncation_as_safe(self) -> None:
        post_response = Mock(status_code=201)

        with (
            patch("modules.resource_consumption.login", return_value="test-token"),
            patch("modules.resource_consumption.add_book", return_value=post_response),
            patch("modules.resource_consumption.get_book") as get_book,
            patch("builtins.print"),
        ):
            get_book.side_effect = lambda token, title, base_url: Mock(
                status_code=200,
                json=lambda: {
                    "book_title": title,
                    "secret": "A" * OVERSIZED_SECRET_LENGTH,
                },
            )
            full_value_result = check_no_size_limit(self.base_url)
            self.assertEqual(len(full_value_result["findings"]), 1)
            self.assertIn("follow-up GET confirmed", full_value_result["findings"][0]["evidence"])

            get_book.side_effect = lambda token, title, base_url: Mock(
                status_code=200,
                json=lambda: {
                    "book_title": title,
                    "secret": "A" * (OVERSIZED_SECRET_LENGTH - 1),
                },
            )
            truncated_result = check_no_size_limit(self.base_url)
            self.assertEqual(truncated_result["findings"], [])
            self.assertEqual(len(truncated_result["cleanup_candidates"]), 1)

    def test_engine_exports_api_map_and_optional_local_recon(self) -> None:
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/health": {
                    "get": {
                        "summary": "Health check",
                        "security": [],
                        "responses": {"200": {"description": "ok"}},
                    },
                },
            },
        }
        engine = ScannerEngine(spec, base_url=self.base_url)
        scan = engine.run(run_baseline=False)
        self.assertEqual(scan["api_map"]["discovery_mode"], "openapi_spec")
        self.assertEqual(scan["api_map"]["endpoints"][0]["methods"], ["GET"])
        self.assertEqual(scan["api_map"]["summary"]["http_operations_listed"], 1)

        recon_report = {"discovery_mode": "openapi", "endpoints": []}
        expected_origin = f"http://127.0.0.1:{self.server.server_port}"
        with patch("core.engine.run_local_recon", return_value=recon_report) as recon:
            scan = engine.run(run_baseline=False, include_recon=True)

        self.assertEqual(scan["api_map"], recon_report)
        recon.assert_called_once_with(expected_origin)

        remote_engine = ScannerEngine(
            {
                "openapi": "3.0.0",
                "servers": [{"url": "https://api.example.test"}],
                "paths": {},
            }
        )
        with patch("core.engine.run_local_recon") as recon:
            with self.assertRaisesRegex(ValueError, "loopback"):
                remote_engine.run(run_baseline=False, include_recon=True)
            recon.assert_not_called()

    def test_vampi_adapter_keeps_findings_and_incomplete_checks_separate(self) -> None:
        findings = _convert_result(
            {
                "findings": [
                    {
                        "endpoint": "/books/v1/secret",
                        "method": "GET",
                        "severity": "HIGH",
                        "confidence": "high",
                        "evidence": "Cross-user book access was confirmed.",
                    },
                    {
                        "endpoint": "/users/v1/victim/password",
                        "method": "PUT",
                        "severity": "CRITICAL",
                        "confidence": "high",
                        "evidence": "password=should-not-leak",
                    },
                ],
                "incomplete": [
                    {"check": "password_restore", "reason": "Manual cleanup verification is required."},
                ],
            },
            "API1:2023 - Broken Object Level Authorization",
        )

        self.assertEqual(len(findings), 3)
        self.assertEqual(
            [finding["endpoint"] for finding in findings],
            ["/books/v1/secret", "/users/v1/victim/password", "/"],
        )
        self.assertEqual(findings[0]["status"], "Vulnerable")
        self.assertEqual(findings[2]["status"], "Uncertain")
        self.assertTrue(findings[2]["needs_manual_verification"])
        self.assertNotIn("should-not-leak", json.dumps(findings[1]))

    def test_api4_and_api8_adapter_titles_each_finding(self) -> None:
        api4 = _convert_result(
            {
                "findings": [
                    {
                        "endpoint": "/books/v1",
                        "method": "POST",
                        "severity": "MEDIUM",
                        "evidence": "Accepted a 'secret' field of 5000 characters.",
                    },
                    {
                        "endpoint": "/books/v1",
                        "method": "POST",
                        "severity": "MEDIUM",
                        "evidence": "Created 8 books in quick succession.",
                    },
                ],
                "incomplete": [],
            },
            "API4:2023 - Unrestricted Resource Consumption",
        )
        api8 = _convert_result(
            {
                "findings": [
                    {
                        "endpoint": "/",
                        "method": "GET",
                        "severity": "LOW",
                        "evidence": "The Server response header discloses the technology version.",
                    },
                    {
                        "endpoint": "/",
                        "method": "GET",
                        "severity": "LOW",
                        "evidence": "The tested endpoint was missing security headers.",
                    },
                ],
                "incomplete": [],
            },
            "API8:2023 - Security Misconfiguration",
        )

        self.assertEqual(
            [finding["title"] for finding in api4],
            ["Oversized Input Accepted", "Unrestricted Resource Creation"],
        )
        self.assertEqual(
            [finding["title"] for finding in api8],
            ["Server Version Disclosure", "Missing Security Headers"],
        )

    def test_api8_does_not_flag_hsts_missing_on_plain_http(self) -> None:
        with patch("builtins.print"):
            http_result = check_missing_security_headers(
                {
                    "/": {
                        "status_code": 200,
                        "headers": {},
                        "is_https": False,
                    },
                }
            )
            https_result = check_missing_security_headers(
                {
                    "/": {
                        "status_code": 200,
                        "headers": {},
                        "is_https": True,
                    },
                }
            )

        self.assertNotIn("Strict-Transport-Security", http_result["findings"][0]["evidence"])
        self.assertIn("Strict-Transport-Security", https_result["findings"][0]["evidence"])

    def test_engine_baseline_and_custom_module_integration(self) -> None:
        spec = {
            "openapi": "3.0.0",
            "paths": {
                "/health": {"get": {"security": [], "responses": {"200": {"description": "ok"}}}},
                "/users/{id}": {
                    "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer", "example": 42}}],
                    "get": {"security": [{"BearerAuth": []}], "responses": {"200": {"description": "ok"}}},
                },
                "/crash": {"get": {"security": [], "responses": {"500": {"description": "err"}}}},
            },
        }
        result = run_scan(
            spec,
            base_url=self.base_url,
            modules=[_DummyVulnModule()],
        )
        self.assertEqual(result["endpoints_scanned"], 3)
        self.assertEqual(result["status"], "completed")

        vuln_types = {f["vulnerability_type"] for f in result["findings"]}
        self.assertIn("Unhandled Server Error", vuln_types)
        self.assertIn("Broken Authentication", vuln_types)

        # Ensure baseline telemetry and endpoint filtering work as expected
        filtered_result = run_scan(
            spec,
            base_url=self.base_url,
            selected_endpoints=["GET /health"],
            secondary_auth_headers={"Authorization": "Bearer user-b"},
        )
        self.assertEqual(filtered_result["endpoints_scanned"], 1)

        engine = ScannerEngine(spec, base_url=self.base_url)
        prepared = engine.build_all_requests()
        self.assertEqual(len(prepared), 3)


if __name__ == "__main__":
    unittest.main()
