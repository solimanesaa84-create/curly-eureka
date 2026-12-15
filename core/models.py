from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit
from uuid import uuid4

SEVERITY_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
CONFIDENCE_LEVELS = ("HIGH", "MEDIUM", "LOW")
FINDING_STATUSES = ("Vulnerable", "Safe", "Uncertain", "Error", "Info")
_REDACTED = "[REDACTED]"
_SENSITIVE_KEY_PATTERN = re.compile(
    r"password|passwd|passphrase|secret|token|jwt|authorization|cookie|api[_-]?key|client[_-]?secret",
    re.IGNORECASE,
)
_BEARER_TOKEN_PATTERN = re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/-]+=*")
_SENSITIVE_ASSIGNMENT_PATTERN = re.compile(
    r"""(?ix)
    (?P<prefix>["']?(?:password|passwd|passphrase|secret|access[_-]?token|refresh[_-]?token|
    auth[_-]?token|token|jwt|authorization|cookie|set-cookie|api[_-]?key|client[_-]?secret)
    ["']?\s*[:=]\s*)
    (?P<value>"[^"]*"|'[^']*'|[^\s,;&}\]]+)
    """
)
_URL_IN_TEXT_PATTERN = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact_url(url: str) -> str:
    try:
        parsed = urlsplit(url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return "[REDACTED URL]"

    if not parsed.scheme or not parsed.netloc or not hostname:
        return "[REDACTED URL]"

    authority = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None:
        authority = f"{authority}:{port}"
    query = urlencode(
        [
            (key, _REDACTED if _SENSITIVE_KEY_PATTERN.search(key) else value)
            for key, value in parse_qsl(parsed.query, keep_blank_values=True)
        ]
    )
    return urlunsplit((parsed.scheme, authority, parsed.path, query, ""))


def _redact_text(text: str) -> str:
    if text.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            pass
        else:
            if isinstance(parsed, (dict, list)):
                return json.dumps(redact_sensitive_data(parsed), ensure_ascii=False)

    stripped = text.strip()
    if stripped.lower().startswith(("http://", "https://")):
        return _redact_url(stripped)

    text = _URL_IN_TEXT_PATTERN.sub(lambda match: _redact_url(match.group(0)), text)
    text = _BEARER_TOKEN_PATTERN.sub(r"\1[REDACTED]", text)
    return _SENSITIVE_ASSIGNMENT_PATTERN.sub(r"\g<prefix>[REDACTED]", text)


def redact_sensitive_data(value: Any) -> Any:
    """Redact common credentials recursively before data is logged or reported."""
    if isinstance(value, dict):
        return {
            key: _REDACTED if _SENSITIVE_KEY_PATTERN.search(str(key)) else redact_sensitive_data(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact_sensitive_data(item) for item in value]
    if isinstance(value, bytes):
        return _redact_text(value.decode("utf-8", errors="replace"))
    if isinstance(value, str):
        return _redact_text(value)
    return value


def safe_serialize_body(body: Any, max_length: int = 10000, *, redact: bool = True) -> Any:
    """Convert a request/response body into a JSON-safe, length-bounded value."""
    if body is None:
        return None

    if isinstance(body, bytes):
        body = body.decode("utf-8", errors="replace")

    sanitized_body = redact_sensitive_data(body) if redact else body
    if isinstance(sanitized_body, (dict, list, int, float, bool)):
        try:
            serialized = json.dumps(sanitized_body, ensure_ascii=False)
            if len(serialized) <= max_length:
                return sanitized_body
            return serialized[:max_length] + "... [truncated]"
        except (TypeError, ValueError):
            text = str(sanitized_body)
    else:
        text = str(sanitized_body)

    if len(text) > max_length:
        return text[:max_length] + "... [truncated]"
    return text


def _extract_response_body(response: Any) -> Any:
    """Prefer parsed JSON when valid, otherwise return bounded text."""
    if response is None:
        return None
    try:
        return safe_serialize_body(response.json())
    except (ValueError, AttributeError):
        return safe_serialize_body(getattr(response, "text", None))


def build_evidence(
    response: Any = None,
    *,
    request_url: str | None = None,
    req_headers: dict[str, Any] | None = None,
    req_body: Any = None,
    status_code: int | None = None,
    res_headers: dict[str, Any] | None = None,
    res_body: Any = None,
    response_time_ms: float | None = None,
    response_size_bytes: int | None = None,
) -> dict[str, Any]:
    """Build a standardized evidence dictionary from a requests.Response or raw fields."""
    if response is not None:
        req = getattr(response, "request", None)
        if request_url is None:
            request_url = getattr(req, "url", None) or getattr(response, "url", None)
        if req_headers is None and req is not None:
            req_headers = dict(getattr(req, "headers", {}) or {})
        if req_body is None and req is not None:
            req_body = getattr(req, "body", None)
        if status_code is None:
            status_code = getattr(response, "status_code", None)
        if res_headers is None:
            res_headers = dict(getattr(response, "headers", {}) or {})
        if res_body is None:
            res_body = _extract_response_body(response)
        if response_time_ms is None:
            elapsed = getattr(response, "elapsed", None)
            if elapsed is not None:
                response_time_ms = round(elapsed.total_seconds() * 1000, 2)
        if response_size_bytes is None:
            content = getattr(response, "content", None)
            if content is not None:
                response_size_bytes = len(content)

    return {
        "url": redact_sensitive_data(request_url),
        "req_headers": redact_sensitive_data(dict(req_headers) if req_headers is not None else {}),
        "req_body": safe_serialize_body(req_body),
        "status_code": status_code,
        "res_headers": redact_sensitive_data(dict(res_headers) if res_headers is not None else {}),
        "res_body": safe_serialize_body(res_body),
        "response_time_ms": response_time_ms,
        "response_size_bytes": response_size_bytes,
    }


def create_finding_object(
    endpoint: str,
    method: str,
    vulnerability_type: str,
    status: str,
    evidence: dict[str, Any] | None = None,
    severity: str = "MEDIUM",
    *,
    owasp_category: str | None = None,
    title: str | None = None,
    description: str | None = None,
    evidence_summary: str | None = None,
    confidence: str = "MEDIUM",
    needs_manual_verification: bool | None = None,
    ai_analysis: dict[str, Any] | None = None,
    finding_id: str | None = None,
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Create a standardized finding dictionary shared across scanner, AI, DB, and UI layers."""
    ev = redact_sensitive_data(evidence or {})
    if not isinstance(ev, dict):
        ev = {}
    normalized_severity = (severity or "MEDIUM").upper()
    if normalized_severity not in SEVERITY_LEVELS:
        normalized_severity = "MEDIUM"

    normalized_confidence = (confidence or "MEDIUM").upper()
    if normalized_confidence not in CONFIDENCE_LEVELS:
        normalized_confidence = "MEDIUM"

    manual_check = (
        needs_manual_verification
        if needs_manual_verification is not None
        else (status == "Uncertain")
    )
    safe_title = redact_sensitive_data(title or f"{vulnerability_type} on {(method or 'GET').upper()} {endpoint}")
    safe_description = redact_sensitive_data(description or "")
    safe_evidence_summary = redact_sensitive_data(evidence_summary or "")
    safe_category = redact_sensitive_data(owasp_category or vulnerability_type)
    safe_endpoint = redact_sensitive_data(endpoint)
    safe_vulnerability_type = redact_sensitive_data(vulnerability_type)

    return {
        "finding_id": finding_id or uuid4().hex,
        "endpoint": safe_endpoint,
        "method": (method or "GET").upper(),
        "vulnerability_type": safe_vulnerability_type,
        "owasp_category": redact_sensitive_data(owasp_category),
        "category": safe_category,
        "title": safe_title,
        "description": safe_description,
        "status": status,
        "severity": normalized_severity,
        "confidence": normalized_confidence,
        "needs_manual_verification": manual_check,
        "evidence_summary": safe_evidence_summary,
        "timestamp": timestamp or _utc_now_iso(),
        "evidence": {
            "summary": safe_evidence_summary,
            "request_url": ev.get("request_url", ev.get("url")),
            "request_headers": ev.get("request_headers", ev.get("req_headers", {})),
            "request_body": ev.get("request_body", ev.get("req_body")),
            "response_status_code": ev.get("response_status_code", ev.get("status_code")),
            "response_headers": ev.get("response_headers", ev.get("res_headers", {})),
            "response_body": ev.get("response_body", ev.get("res_body")),
            "response_time_ms": ev.get("response_time_ms"),
            "response_size_bytes": ev.get("response_size_bytes"),
        },
        # Kept strictly separate from raw technical evidence for the AI layer (Member 4).
        "ai_analysis": redact_sensitive_data(ai_analysis),
    }


def create_scan_result(
    target_url: str,
    endpoints_scanned: int,
    findings: list[dict[str, Any]],
    *,
    scan_id: str | None = None,
    started_at: str | None = None,
    finished_at: str | None = None,
    status: str = "completed",
    errors: list[str] | None = None,
    ai_executive_summary: str | None = None,
    api_map: dict[str, Any] | None = None,
    warnings: list[str] | None = None,
) -> dict[str, Any]:
    """Aggregate findings and scan metadata into a single structure for DB, AI, and UI."""
    by_severity = {level: 0 for level in SEVERITY_LEVELS}
    by_category: dict[str, int] = {}
    vulnerable_count = 0
    uncertain_count = 0

    for finding in findings:
        sev = str(finding.get("severity", "INFO")).upper()
        if sev in by_severity:
            by_severity[sev] += 1
        if finding.get("status") == "Vulnerable":
            vulnerable_count += 1
        if finding.get("status") == "Uncertain" or finding.get("needs_manual_verification"):
            uncertain_count += 1
        cat = finding.get("owasp_category") or finding.get("vulnerability_type") or "Uncategorized"
        by_category[cat] = by_category.get(cat, 0) + 1

    return {
        "scan_id": scan_id or uuid4().hex,
        "target_url": redact_sensitive_data(target_url),
        "status": status,
        "started_at": started_at or _utc_now_iso(),
        "finished_at": finished_at or _utc_now_iso(),
        "endpoints_scanned": endpoints_scanned,
        "summary": {
            "total_findings": len(findings),
            "vulnerable_count": vulnerable_count,
            "uncertain_count": uncertain_count,
            "by_severity": by_severity,
            "by_category": by_category,
        },
        "findings": findings,
        "api_map": redact_sensitive_data(api_map) if api_map is not None else None,
        "ai_executive_summary": ai_executive_summary,
        "errors": [str(redact_sensitive_data(error)) for error in errors or []],
        "warnings": [str(redact_sensitive_data(warning)) for warning in warnings or []],
    }
