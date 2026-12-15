from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any

from core.executor import RequestBuilder, RequestExecutor
from core.models import create_finding_object, create_scan_result, redact_sensitive_data
from core.recon import run_recon as run_local_recon
from core.safety import local_api_origin
from core.swagger_parser import SwaggerParser

logger = logging.getLogger(__name__)


class BaseScannerModule(ABC):
    """Interface that vulnerability detection modules (Members 2 & 3) implement to plug into ScannerEngine."""

    name: str = "base_module"
    owasp_category: str = ""
    description: str = ""
    requires_local_target: bool = False

    @abstractmethod
    def scan(
        self,
        endpoints: list[dict[str, Any]],
        executor: RequestExecutor,
        context: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """Run checks over parsed endpoints and return a list of Finding dicts from create_finding_object."""


class ScannerEngine:
    """Core orchestrator: parses OpenAPI/Swagger specs, generates/executes baseline requests, and runs modules."""

    def __init__(
        self,
        spec_source: Any,
        *,
        base_url: str | None = None,
        auth_headers: dict[str, str] | None = None,
        modules: list[BaseScannerModule] | None = None,
        timeout: int = 10,
        verify_ssl: bool = False,
    ):
        self.modules: list[BaseScannerModule] = list(modules or [])
        self.parser = SwaggerParser(spec_source, timeout=timeout, verify_ssl=verify_ssl)
        self.base_url = self.parser.get_base_url(override_base_url=base_url)
        self.security_schemes = self.parser.get_security_schemes()
        self.endpoints = self.parser.extract_endpoints()
        for module in self.modules:
            if module.requires_local_target:
                local_api_origin(self.base_url)
                self._validate_module_endpoints(module)

        self.executor = RequestExecutor(
            self.base_url,
            default_headers=auth_headers,
            timeout=timeout,
            verify_ssl=verify_ssl,
        )
        if any(module.requires_local_target for module in self.modules):
            self.executor.session.trust_env = False

    def _validate_module_endpoints(self, module: BaseScannerModule) -> None:
        if not module.requires_local_target:
            return
        for endpoint in self.endpoints:
            path = endpoint.get("path")
            if isinstance(path, str) and path.lower().startswith(("http://", "https://")):
                local_api_origin(path)

    def _build_api_map(self) -> dict[str, Any]:
        paths: dict[str, dict[str, Any]] = {}
        operation_count = 0
        for endpoint in self.endpoints:
            path = str(endpoint.get("path") or "/")
            method = str(endpoint.get("method") or "GET").upper()
            parameters = endpoint.get("parameters", [])
            request_body = endpoint.get("request_body", {})
            content = request_body.get("content", {}) if isinstance(request_body, dict) else {}
            body_properties: set[str] = set()
            if isinstance(content, dict):
                for media in content.values():
                    if not isinstance(media, dict):
                        continue
                    schema = media.get("schema", {})
                    properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
                    if isinstance(properties, dict):
                        body_properties.update(str(name) for name in properties)

            security = endpoint.get("security", [])
            security_schemes = sorted(
                {
                    str(scheme)
                    for requirement in security
                    if isinstance(requirement, dict)
                    for scheme in requirement
                }
            ) if isinstance(security, list) else []
            paths.setdefault(path, {})[method] = {
                "summary": endpoint.get("summary") or None,
                "operation_id": endpoint.get("operation_id") or None,
                "tags": endpoint.get("tags", []),
                "requires_auth": bool(endpoint.get("requires_auth")),
                "security_schemes": security_schemes,
                "parameters": [
                    {
                        "name": parameter.get("name"),
                        "in": parameter.get("in"),
                        "required": bool(parameter.get("required")),
                    }
                    for parameter in parameters
                    if isinstance(parameter, dict)
                ] if isinstance(parameters, list) else [],
                "request_body_properties": sorted(body_properties),
                "responses_documented": sorted(
                    str(status_code)
                    for status_code in (endpoint.get("responses") or {})
                ),
            }
            operation_count += 1

        return {
            "source": "openapi_spec",
            "target": self.base_url,
            "discovery_mode": "openapi_spec",
            "summary": {
                "endpoint_paths_listed": len(paths),
                "http_operations_listed": operation_count,
                "routes_confirmed_by_safe_probe": None,
                "operations_declaring_authentication": sum(
                    1
                    for operations in paths.values()
                    for operation in operations.values()
                    if operation["requires_auth"]
                ),
            },
            "endpoints": [
                {"path": path, "methods": sorted(operations), "operations": operations}
                for path, operations in sorted(paths.items())
            ],
        }

    def register_module(self, module: BaseScannerModule) -> None:
        """Register a vulnerability scanner module to run during scans."""
        if module.requires_local_target:
            local_api_origin(self.base_url)
            self._validate_module_endpoints(module)
            self.executor.session.trust_env = False
        self.modules.append(module)

    def build_all_requests(self, overrides_by_endpoint: dict[str, dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        """Generate ready-to-send request definitions for every parsed endpoint."""
        overrides_map = overrides_by_endpoint or {}
        prepared_list: list[dict[str, Any]] = []
        for ep in self.endpoints:
            key = f"{ep['method']} {ep['path']}"
            prepared = RequestBuilder.build_request(ep, overrides=overrides_map.get(key))
            prepared["endpoint_meta"] = ep
            prepared_list.append(prepared)
        return prepared_list

    def _run_baseline(
        self,
        endpoints: list[dict[str, Any]],
        overrides_by_endpoint: dict[str, dict[str, Any]] | None = None,
        *,
        allow_redirects: bool = True,
    ) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], list[str]]:
        """Execute generated baseline requests for all endpoints and collect telemetry + errors."""
        baseline_results: dict[str, dict[str, Any]] = {}
        findings: list[dict[str, Any]] = []
        errors: list[str] = []
        overrides_map = overrides_by_endpoint or {}

        for ep in endpoints:
            key = f"{ep['method']} {ep['path']}"
            logger.debug("Running baseline request for %s", key)
            analysis = self.executor.execute_endpoint(
                ep,
                overrides=overrides_map.get(key),
                allow_redirects=allow_redirects,
            )
            baseline_results[key] = analysis

            if not analysis["ok"]:
                err_msg = f"Baseline request failed for {key}: {analysis['error']}"
                errors.append(err_msg)
                findings.append(
                    create_finding_object(
                        endpoint=ep["path"],
                        method=ep["method"],
                        vulnerability_type="Connectivity / Request Error",
                        status="Error",
                        evidence=analysis["evidence"],
                        severity="INFO",
                        confidence="HIGH",
                        title=f"Request failed on {key}",
                        description=analysis["error"] or "Request failed",
                        evidence_summary=f"Baseline request to {key} failed: {analysis['error'] or 'connection error'}.",
                    )
                )
            elif analysis["status_code"] is not None and analysis["status_code"] >= 500:
                findings.append(
                    create_finding_object(
                        endpoint=ep["path"],
                        method=ep["method"],
                        vulnerability_type="Unhandled Server Error",
                        status="Vulnerable",
                        evidence=analysis["evidence"],
                        severity="MEDIUM",
                        confidence="HIGH",
                        owasp_category="API8:2023",
                        title=f"HTTP {analysis['status_code']} Server Error on {key}",
                        description="Endpoint returned a 5xx status code during baseline request execution.",
                        evidence_summary=f"Baseline request to {key} returned HTTP {analysis['status_code']}.",
                    )
                )

        return baseline_results, findings, errors

    def _filter_endpoints(self, selected_endpoints: list[str] | None) -> list[dict[str, Any]]:
        if not selected_endpoints:
            return self.endpoints
        selected_set = {item.strip() for item in selected_endpoints if item and item.strip()}
        return [
            ep
            for ep in self.endpoints
            if f"{ep['method']} {ep['path']}" in selected_set or ep["path"] in selected_set
        ]

    def run(
        self,
        *,
        context: dict[str, Any] | None = None,
        run_baseline: bool = True,
        include_recon: bool = False,
        overrides_by_endpoint: dict[str, dict[str, Any]] | None = None,
        selected_endpoints: list[str] | None = None,
        secondary_auth_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Run baseline probing and all registered scanner modules, returning a unified ScanResult."""
        started_at = datetime.now(timezone.utc).isoformat()
        target_endpoints = self._filter_endpoints(selected_endpoints)
        findings: list[dict[str, Any]] = []
        errors: list[str] = []
        scan_warnings: list[str] = []
        api_map = self._build_api_map()
        local_only_transport = include_recon or any(
            module.requires_local_target for module in self.modules
        )
        if local_only_transport:
            self.executor.session.trust_env = False

        if include_recon:
            recon_target = local_api_origin(self.base_url)
            try:
                api_map = run_local_recon(recon_target)
            except RuntimeError as exc:
                safe_error = str(redact_sensitive_data(str(exc)))
                errors.append(f"Reconnaissance failed: {safe_error}")

        logger.info("Starting scan (%d endpoints)", len(target_endpoints))

        scan_context: dict[str, Any] = {
            "base_url": self.base_url,
            "security_schemes": self.security_schemes,
            "spec": self.parser.spec,
            "primary_auth_headers": dict(self.executor.default_headers),
            "secondary_auth_headers": dict(secondary_auth_headers or {}),
            "baseline_results": {},
        }
        if context:
            scan_context.update(context)
        scan_context["scan_warnings"] = scan_warnings
        scan_context["api_map"] = api_map

        if run_baseline:
            baseline_results, baseline_findings, baseline_errors = self._run_baseline(
                target_endpoints,
                overrides_by_endpoint,
                allow_redirects=not local_only_transport,
            )
            scan_context["baseline_results"] = baseline_results
            findings.extend(baseline_findings)
            errors.extend(baseline_errors)

        for module in self.modules:
            mod_name = getattr(module, "name", type(module).__name__)
            try:
                logger.info("Running module: %s", mod_name)
                module_findings = module.scan(target_endpoints, self.executor, scan_context)
                if module_findings:
                    findings.extend(module_findings)
            except Exception as exc:
                safe_error = str(redact_sensitive_data(str(exc)))
                logger.error("Module '%s' failed (%s)", mod_name, type(exc).__name__)
                errors.append(f"Module '{mod_name}' failed: {safe_error}")

        finished_at = datetime.now(timezone.utc).isoformat()
        scan_status = "completed_with_errors" if errors else "completed"

        return create_scan_result(
            target_url=self.base_url,
            endpoints_scanned=len(target_endpoints),
            findings=findings,
            started_at=started_at,
            finished_at=finished_at,
            status=scan_status,
            errors=errors,
            api_map=api_map,
            warnings=scan_warnings,
        )
