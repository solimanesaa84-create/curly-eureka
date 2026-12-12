from __future__ import annotations

import logging
import re
import time
from typing import Any

import requests
import urllib3

from core.models import build_evidence, redact_sensitive_data, safe_serialize_body

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)
_PATH_PARAM_PATTERN = re.compile(r"\{([^}]+)\}")


def join_url(base_url: str, endpoint_path: str) -> str:
    """Safely join a base URL (including any base path) with an endpoint path."""
    if endpoint_path.startswith(("http://", "https://")):
        return endpoint_path

    clean_base = (base_url or "").strip().rstrip("/")
    clean_path = (endpoint_path or "").strip().lstrip("/")
    if not clean_base:
        return f"/{clean_path}" if clean_path else "/"
    if not clean_path:
        return clean_base
    return f"{clean_base}/{clean_path}"


class RequestBuilder:
    """Generate ready-to-send HTTP request specs from parsed OpenAPI/Swagger endpoints."""

    @staticmethod
    def _sample_from_schema(schema: dict[str, Any] | None, field_name: str = "", _depth: int = 0) -> Any:
        if _depth > 5 or not isinstance(schema, dict):
            return "sample"

        if "example" in schema:
            return schema["example"]
        if "default" in schema:
            return schema["default"]
        if isinstance(schema.get("enum"), list) and schema["enum"]:
            return schema["enum"][0]

        for composite_key in ("allOf", "oneOf", "anyOf"):
            subschemas = schema.get(composite_key)
            if isinstance(subschemas, list) and subschemas:
                if composite_key == "allOf":
                    merged: dict[str, Any] = {}
                    for sub in subschemas:
                        val = RequestBuilder._sample_from_schema(sub, field_name, _depth + 1)
                        if isinstance(val, dict):
                            merged.update(val)
                    if merged:
                        return merged
                return RequestBuilder._sample_from_schema(subschemas[0], field_name, _depth + 1)

        schema_type = schema.get("type")
        schema_format = str(schema.get("format", "")).lower()
        lower_name = field_name.lower()

        if schema_type == "object" or "properties" in schema:
            props = schema.get("properties", {})
            if not isinstance(props, dict):
                return {}
            return {
                prop_name: RequestBuilder._sample_from_schema(prop_schema, prop_name, _depth + 1)
                for prop_name, prop_schema in props.items()
            }

        if schema_type == "array":
            items_schema = schema.get("items", {})
            return [RequestBuilder._sample_from_schema(items_schema, field_name, _depth + 1)]

        if schema_type == "integer":
            return 1
        if schema_type == "number":
            return 1.0
        if schema_type == "boolean":
            return True

        # String / unspecified type heuristics
        if schema_format == "email" or "email" in lower_name:
            return "test@example.com"
        if schema_format == "uuid" or lower_name.endswith("uuid"):
            return "00000000-0000-0000-0000-000000000001"
        if schema_format == "date-time":
            return "2026-01-01T00:00:00Z"
        if schema_format == "date":
            return "2026-01-01"
        if schema_format in ("uri", "url") or "url" in lower_name:
            return "https://example.com"
        if "password" in lower_name or "pass" in lower_name:
            return "TestPass123!"
        if lower_name == "id" or lower_name.endswith("_id") or lower_name.endswith("id"):
            return "1"
        if "name" in lower_name or "user" in lower_name:
            return "testuser"
        return "sample"

    @classmethod
    def _extract_param_value(cls, param: dict[str, Any]) -> Any:
        if "example" in param:
            return param["example"]
        if "default" in param:
            return param["default"]
        schema = param.get("schema")
        if isinstance(schema, dict):
            return cls._sample_from_schema(schema, str(param.get("name", "")))
        # Swagger 2.0 puts type/enum/default directly on the parameter object
        return cls._sample_from_schema(param, str(param.get("name", "")))

    @classmethod
    def build_request(
        cls,
        endpoint: dict[str, Any],
        overrides: dict[str, Any] | None = None,
        *,
        include_optional_query: bool = False,
    ) -> dict[str, Any]:
        """Build a concrete request payload (resolved path, query, headers, cookies, body) for an endpoint."""
        ov = overrides or {}
        raw_path = str(endpoint.get("path", "/"))
        method = str(endpoint.get("method", "GET")).upper()
        parameters = endpoint.get("parameters", []) or []

        path_values: dict[str, Any] = dict(ov.get("path_params", {}))
        query_params: dict[str, Any] = dict(ov.get("params", {}))
        headers: dict[str, str] = dict(ov.get("headers", {}))
        cookies: dict[str, str] = dict(ov.get("cookies", {}))

        for param in parameters:
            if not isinstance(param, dict):
                continue
            name = param.get("name")
            location = param.get("in")
            if not name:
                continue

            if location == "path":
                if name not in path_values:
                    path_values[name] = cls._extract_param_value(param)
            elif location == "query":
                schema = param.get("schema")
                if not isinstance(schema, dict):
                    schema = {}
                has_hint = any(k in param for k in ("example", "default")) or any(
                    k in schema for k in ("example", "default")
                )
                should_include = bool(param.get("required")) or include_optional_query or has_hint
                if should_include and name not in query_params:
                    query_params[name] = cls._extract_param_value(param)
            elif location == "header":
                if param.get("required") and name not in headers:
                    headers[name] = str(cls._extract_param_value(param))
            elif location == "cookie":
                if param.get("required") and name not in cookies:
                    cookies[name] = str(cls._extract_param_value(param))

        def _replace_placeholder(match: re.Match[str]) -> str:
            key = match.group(1)
            return str(path_values.get(key, "1"))

        resolved_path = _PATH_PARAM_PATTERN.sub(_replace_placeholder, raw_path)

        json_data: Any = ov.get("json_data")
        form_data: Any = ov.get("data")

        if json_data is None and form_data is None:
            request_body = endpoint.get("request_body") or {}
            content = request_body.get("content", {})
            if isinstance(content, dict) and content:
                if "application/json" in content:
                    media = content["application/json"]
                    if isinstance(media, dict):
                        if "example" in media:
                            json_data = media["example"]
                        elif "schema" in media:
                            json_data = cls._sample_from_schema(media["schema"])
                elif "application/x-www-form-urlencoded" in content:
                    media = content["application/x-www-form-urlencoded"]
                    if isinstance(media, dict) and "schema" in media:
                        form_data = cls._sample_from_schema(media["schema"])
                else:
                    first_media = next(iter(content.values()))
                    if isinstance(first_media, dict) and "schema" in first_media:
                        json_data = cls._sample_from_schema(first_media["schema"])

        return {
            "method": method,
            "raw_path": raw_path,
            "path": resolved_path,
            "params": query_params or None,
            "headers": headers or None,
            "cookies": cookies or None,
            "json_data": json_data,
            "data": form_data,
        }


class RequestExecutor:
    """Execute HTTP requests against a target API and analyze responses into structured evidence."""

    def __init__(
        self,
        base_url: str,
        default_headers: dict[str, str] | None = None,
        *,
        timeout: int = 10,
        verify_ssl: bool = False,
    ):
        self.base_url = (base_url or "").rstrip("/")
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.default_headers: dict[str, str] = dict(default_headers or {})
        self.session = requests.Session()
        if self.default_headers:
            self.session.headers.update(self.default_headers)
        self.last_error: str | None = None

    def send_request(
        self,
        method: str,
        endpoint_path: str,
        params: dict[str, Any] | None = None,
        json_data: Any = None,
        custom_headers: dict[str, str] | None = None,
        *,
        data: Any = None,
        cookies: dict[str, str] | None = None,
        isolated: bool = False,
        allow_redirects: bool = True,
    ) -> requests.Response | None:
        """Send an HTTP request and return the Response (or None on network error)."""
        url = join_url(self.base_url, endpoint_path)
        self.last_error = None

        try:
            if isolated:
                headers = dict(self.default_headers)
                if custom_headers:
                    headers.update(custom_headers)
                with requests.Session() as session:
                    session.trust_env = self.session.trust_env
                    return session.request(
                        method=method.upper(),
                        url=url,
                        params=params,
                        json=json_data,
                        data=data,
                        headers=headers or None,
                        cookies=cookies,
                        timeout=self.timeout,
                        verify=self.verify_ssl,
                        allow_redirects=allow_redirects,
                    )

            return self.session.request(
                method=method.upper(),
                url=url,
                params=params,
                json=json_data,
                data=data,
                headers=custom_headers or None,
                cookies=cookies,
                timeout=self.timeout,
                verify=self.verify_ssl,
                allow_redirects=allow_redirects,
            )
        except requests.RequestException as exc:
            self.last_error = str(redact_sensitive_data(str(exc)))
            logger.warning("Request failed for %s (%s)", method.upper(), type(exc).__name__)
            return None

    def analyze_response(
        self,
        response: requests.Response | None,
        *,
        method: str,
        endpoint_path: str,
        params: dict[str, Any] | None = None,
        json_data: Any = None,
        data: Any = None,
        custom_headers: dict[str, str] | None = None,
        elapsed_ms: float | None = None,
    ) -> dict[str, Any]:
        """Convert a Response (or failed request) into telemetry and standardized evidence."""
        url = join_url(self.base_url, endpoint_path)
        sent_headers = dict(self.default_headers)
        if custom_headers:
            sent_headers.update(custom_headers)
        sent_body = json_data if json_data is not None else data

        if response is None:
            safe_error = str(redact_sensitive_data(self.last_error or "Request failed"))
            evidence = build_evidence(
                request_url=url,
                req_headers=sent_headers,
                req_body=sent_body,
                status_code=None,
                res_headers={},
                res_body=safe_error,
                response_time_ms=elapsed_ms,
                response_size_bytes=0,
            )
            return {
                "ok": False,
                "error": safe_error,
                "status_code": None,
                "response_time_ms": elapsed_ms,
                "response_size_bytes": 0,
                "headers": {},
                "body_text": None,
                "body_json": None,
                "evidence": evidence,
                "response": None,
            }

        try:
            body_json = response.json()
        except ValueError:
            body_json = None

        resp_time = round(response.elapsed.total_seconds() * 1000, 2) if response.elapsed else elapsed_ms
        resp_size = len(response.content) if response.content is not None else 0
        evidence = build_evidence(
            response,
            req_body=sent_body,
            response_time_ms=resp_time,
            response_size_bytes=resp_size,
        )

        return {
            "ok": True,
            "error": None,
            "status_code": response.status_code,
            "response_time_ms": resp_time,
            "response_size_bytes": resp_size,
            "headers": dict(response.headers),
            "body_text": safe_serialize_body(response.text),
            "body_json": safe_serialize_body(body_json, redact=False) if body_json is not None else None,
            "evidence": evidence,
            "response": response,
        }

    def send_and_analyze(
        self,
        method: str,
        endpoint_path: str,
        params: dict[str, Any] | None = None,
        json_data: Any = None,
        custom_headers: dict[str, str] | None = None,
        *,
        data: Any = None,
        cookies: dict[str, str] | None = None,
        isolated: bool = False,
        allow_redirects: bool = True,
    ) -> dict[str, Any]:
        """Send a request and return a full response analysis + evidence dictionary."""
        start = time.perf_counter()
        response = self.send_request(
            method=method,
            endpoint_path=endpoint_path,
            params=params,
            json_data=json_data,
            custom_headers=custom_headers,
            data=data,
            cookies=cookies,
            isolated=isolated,
            allow_redirects=allow_redirects,
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return self.analyze_response(
            response,
            method=method,
            endpoint_path=endpoint_path,
            params=params,
            json_data=json_data,
            data=data,
            custom_headers=custom_headers,
            elapsed_ms=elapsed_ms,
        )

    def execute_endpoint(
        self,
        endpoint: dict[str, Any],
        overrides: dict[str, Any] | None = None,
        custom_headers: dict[str, str] | None = None,
        *,
        isolated: bool = False,
        allow_redirects: bool = True,
    ) -> dict[str, Any]:
        """Build a request from a Swagger endpoint definition, send it, and analyze the response."""
        prepared = RequestBuilder.build_request(endpoint, overrides=overrides)
        merged_headers = dict(prepared["headers"] or {})
        if custom_headers:
            merged_headers.update(custom_headers)

        analysis = self.send_and_analyze(
            method=prepared["method"],
            endpoint_path=prepared["path"],
            params=prepared["params"],
            json_data=prepared["json_data"],
            data=prepared["data"],
            custom_headers=merged_headers or None,
            cookies=prepared["cookies"],
            isolated=isolated,
            allow_redirects=allow_redirects,
        )
        analysis["prepared_request"] = prepared
        return analysis
