from __future__ import annotations

from collections.abc import Mapping
from threading import RLock
from typing import Any

import modules.authentication as authentication_checks
import modules.bola as bola_checks
import modules.misconfiguration as misconfiguration_checks
import modules.property_authorization as property_checks
import modules.resource_consumption as resource_checks
from core.engine import BaseScannerModule
from core.executor import RequestExecutor
from core.models import create_finding_object, redact_sensitive_data
from core.safety import local_api_origin

_STATEFUL_CHECK_LOCK = RLock()

_API1_CATEGORY = "API1:2023 - Broken Object Level Authorization"
_API2_CATEGORY = "API2:2023 - Broken Authentication"
_API3_CATEGORY = "API3:2023 - Broken Object Property Level Authorization"
_API4_CATEGORY = "API4:2023 - Unrestricted Resource Consumption"
_API8_CATEGORY = "API8:2023 - Security Misconfiguration"


def _finding_title(endpoint: str, category: str, evidence: str = "") -> str:
    lowered_evidence = evidence.lower()
    if category.startswith("API4:"):
        if "accepted a 'secret' field" in lowered_evidence:
            return "Oversized Input Accepted"
        if "created " in lowered_evidence and "books" in lowered_evidence:
            return "Unrestricted Resource Creation"
    if category.startswith("API8:"):
        if "server" in lowered_evidence and "version" in lowered_evidence:
            return "Server Version Disclosure"
        if "missing" in lowered_evidence and "header" in lowered_evidence:
            return "Missing Security Headers"
    if endpoint.startswith("/books/v1/"):
        return "Unauthorized Book Access"
    if endpoint.endswith("/password"):
        return "Unauthorized Password Change"
    if endpoint.endswith("/login"):
        return "Username Enumeration"
    if endpoint.endswith("/_debug"):
        return "Sensitive Property Exposure"
    if endpoint.endswith("/register"):
        return "Mass Assignment / Privilege Escalation"
    _, separator, label = category.partition(" - ")
    return label if separator else category


def _to_core_finding(raw: dict[str, Any], default_category: str) -> dict[str, Any]:
    category = str(raw.get("category") or default_category)
    endpoint = str(raw.get("endpoint") or "/")
    method = str(raw.get("method") or "GET").upper()
    confidence = str(raw.get("confidence") or "MEDIUM").upper()
    evidence_value = redact_sensitive_data(raw.get("evidence") or "")
    evidence_summary = evidence_value if isinstance(evidence_value, str) else str(evidence_value)
    title = _finding_title(endpoint, category, evidence_summary)
    status = "Uncertain" if confidence == "LOW" else "Vulnerable"
    category_code, separator, _ = category.partition(" - ")
    if not separator:
        category_code = category

    finding = create_finding_object(
        endpoint=endpoint,
        method=method,
        vulnerability_type=title,
        status=status,
        evidence={"summary": evidence_summary},
        severity=str(raw.get("severity") or "MEDIUM"),
        owasp_category=category_code,
        title=title,
        description=evidence_summary,
        evidence_summary=evidence_summary,
        confidence=confidence,
        needs_manual_verification=status == "Uncertain",
    )
    finding["category"] = category
    return finding


def _incomplete_finding(item: dict[str, Any], category: str) -> dict[str, Any]:
    check = str(item.get("check") or "module")
    title = f"{check.replace('_', ' ').title()} check incomplete"
    endpoint = str(item.get("endpoint") or "/")
    reason_value = redact_sensitive_data(item.get("reason") or "The check did not complete.")
    reason = reason_value if isinstance(reason_value, str) else str(reason_value)
    category_code, separator, _ = category.partition(" - ")
    if not separator:
        category_code = category

    finding = create_finding_object(
        endpoint=endpoint,
        method=str(item.get("method") or "GET"),
        vulnerability_type=title,
        status="Uncertain",
        evidence={"summary": reason},
        severity="INFO",
        owasp_category=category_code,
        title=title,
        description=reason,
        evidence_summary=reason,
        confidence="LOW",
        needs_manual_verification=True,
    )
    finding["category"] = category
    return finding


def _convert_result(result: Mapping[str, Any], category: str) -> list[dict[str, Any]]:
    raw_findings = result.get("findings", [])
    incomplete = result.get("incomplete", [])
    if not isinstance(raw_findings, list) or not isinstance(incomplete, list):
        raise TypeError("VAmPI checks must return findings and incomplete lists.")

    findings: list[dict[str, Any]] = []
    for raw in raw_findings:
        if not isinstance(raw, dict):
            raise TypeError("Each VAmPI finding must be a dictionary.")
        findings.append(_to_core_finding(raw, category))

    for item in incomplete:
        if not isinstance(item, dict):
            raise TypeError("Each incomplete VAmPI check must be a dictionary.")
        findings.append(_incomplete_finding(item, category))
    return findings


class BolaScannerModule(BaseScannerModule):
    name = "vampi_bola"
    owasp_category = "API1:2023"
    description = "VAmPI-only BOLA checks, including a password-change check with restoration."
    requires_local_target = True

    def scan(
        self,
        endpoints: list[dict[str, Any]],
        executor: RequestExecutor,
        context: dict[str, Any],
    ) -> list[dict[str, Any]]:
        base_url = local_api_origin(executor.base_url)
        with _STATEFUL_CHECK_LOCK:
            book_result = bola_checks.detect_bola_book_access(bola_checks.TEST_USERS, base_url)
            password_result = bola_checks.check_unauthorized_password_change(base_url)
        return [
            *_convert_result(book_result, _API1_CATEGORY),
            *_convert_result(password_result, _API1_CATEGORY),
        ]


class AuthenticationScannerModule(BaseScannerModule):
    name = "vampi_authentication"
    owasp_category = "API2:2023"
    description = "VAmPI-only username-enumeration check."
    requires_local_target = True

    def scan(
        self,
        endpoints: list[dict[str, Any]],
        executor: RequestExecutor,
        context: dict[str, Any],
    ) -> list[dict[str, Any]]:
        base_url = local_api_origin(executor.base_url)
        with _STATEFUL_CHECK_LOCK:
            result = authentication_checks.check_user_enumeration(base_url)
        return _convert_result(result, _API2_CATEGORY)


class PropertyAuthorizationScannerModule(BaseScannerModule):
    name = "vampi_property_authorization"
    owasp_category = "API3:2023"
    description = "VAmPI-only property exposure and disposable-account authorization checks."
    requires_local_target = True

    def scan(
        self,
        endpoints: list[dict[str, Any]],
        executor: RequestExecutor,
        context: dict[str, Any],
    ) -> list[dict[str, Any]]:
        base_url = local_api_origin(executor.base_url)
        with _STATEFUL_CHECK_LOCK:
            result = property_checks.check_property_authorization(base_url)
        return _convert_result(result, _API3_CATEGORY)


class ResourceConsumptionScannerModule(BaseScannerModule):
    name = "vampi_resource_consumption"
    owasp_category = "API4:2023"
    description = "Bounded VAmPI input-size and resource-creation checks; may create local test books."
    requires_local_target = True

    def scan(
        self,
        endpoints: list[dict[str, Any]],
        executor: RequestExecutor,
        context: dict[str, Any],
    ) -> list[dict[str, Any]]:
        base_url = local_api_origin(executor.base_url)
        warnings = context.setdefault("scan_warnings", [])
        if not isinstance(warnings, list):
            raise TypeError("scan_warnings context value must be a list.")
        warnings.append(
            "API4 checks may leave one oversized-input test book and up to eight "
            "resource-limit test books in the local VAmPI database; the module "
            "does not delete them."
        )
        with _STATEFUL_CHECK_LOCK:
            result = resource_checks.run_resource_consumption_checks(base_url)
        cleanup_candidates = result.get("cleanup_candidates", [])
        if cleanup_candidates:
            warnings.append(
                "Possible API4 test-book titles to review for manual cleanup: "
                + ", ".join(str(title) for title in cleanup_candidates)
            )
        return _convert_result(result, _API4_CATEGORY)


class MisconfigurationScannerModule(BaseScannerModule):
    name = "vampi_misconfiguration"
    owasp_category = "API8:2023"
    description = "Read-only VAmPI checks for server-version disclosure and missing security headers."
    requires_local_target = True

    def scan(
        self,
        endpoints: list[dict[str, Any]],
        executor: RequestExecutor,
        context: dict[str, Any],
    ) -> list[dict[str, Any]]:
        base_url = local_api_origin(executor.base_url)
        result = misconfiguration_checks.run_misconfiguration_checks(base_url)
        return _convert_result(result, _API8_CATEGORY)
