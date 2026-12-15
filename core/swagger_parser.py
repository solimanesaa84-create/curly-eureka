from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
import urllib3
import yaml

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

logger = logging.getLogger(__name__)
HTTP_METHODS = ("get", "post", "put", "delete", "patch", "options", "head")


class SwaggerParser:
    """Parse OpenAPI 3.x and Swagger 2.0 specs from files, URLs, strings, dicts, or streams."""

    def __init__(self, file_path_or_dict: Any, *, timeout: int = 15, verify_ssl: bool = False):
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.source_url: str | None = None
        self.spec: dict[str, Any] = self._load_spec(file_path_or_dict)

    def _parse_text(self, raw_text: str, hint_name: str = "") -> dict[str, Any]:
        lowered = hint_name.lower()
        if lowered.endswith((".yaml", ".yml")):
            data = yaml.safe_load(raw_text)
        elif lowered.endswith(".json"):
            data = json.loads(raw_text)
        else:
            try:
                data = json.loads(raw_text)
            except json.JSONDecodeError:
                data = yaml.safe_load(raw_text)

        if not isinstance(data, dict):
            raise ValueError("Invalid OpenAPI/Swagger specification: root must be a mapping/object.")
        return data

    def _load_spec(self, source: Any) -> dict[str, Any]:
        if isinstance(source, dict):
            return source

        # File-like objects (e.g. Streamlit UploadedFile or StringIO/BytesIO)
        if hasattr(source, "read"):
            raw = source.read()
            if isinstance(raw, bytes):
                raw = raw.decode("utf-8")
            name = getattr(source, "name", "")
            return self._parse_text(raw, hint_name=str(name))

        if isinstance(source, Path):
            raw = source.read_text(encoding="utf-8")
            return self._parse_text(raw, hint_name=source.name)

        if isinstance(source, str):
            stripped = source.strip()
            if stripped.startswith(("http://", "https://")):
                self.source_url = stripped
                logger.info("Fetching OpenAPI/Swagger spec from URL: %s", stripped)
                response = requests.get(stripped, timeout=self.timeout, verify=self.verify_ssl)
                response.raise_for_status()
                return self._parse_text(response.text, hint_name=urlparse(stripped).path)

            if stripped.startswith("{") or "\n" in stripped:
                return self._parse_text(stripped)

            path = Path(source)
            raw = path.read_text(encoding="utf-8")
            return self._parse_text(raw, hint_name=path.name)

        raise TypeError(f"Unsupported Swagger source type: {type(source).__name__}")

    def _lookup_json_pointer(self, ref: str) -> Any:
        if not ref.startswith("#/"):
            return None
        parts = [p.replace("~1", "/").replace("~0", "~") for p in ref[2:].split("/")]
        current: Any = self.spec
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return current

    def resolve_ref(self, obj: Any, _visited: frozenset[str] | None = None) -> Any:
        """Recursively resolve local JSON Pointer $ref references with cycle protection."""
        visited = _visited or frozenset()

        if isinstance(obj, list):
            return [self.resolve_ref(item, visited) for item in obj]

        if not isinstance(obj, dict):
            return obj

        if "$ref" in obj and isinstance(obj["$ref"], str):
            ref = obj["$ref"]
            if ref in visited:
                return {"_circular_ref": ref}
            target = self._lookup_json_pointer(ref)
            if target is None:
                return dict(obj)
            resolved_target = self.resolve_ref(target, visited | {ref})
            if isinstance(resolved_target, dict):
                merged = dict(resolved_target)
                for key, val in obj.items():
                    if key != "$ref":
                        merged[key] = self.resolve_ref(val, visited | {ref})
                return merged
            return resolved_target

        return {key: self.resolve_ref(val, visited) for key, val in obj.items()}

    def get_base_url(self, override_base_url: str | None = None) -> str:
        """Extract the Base URL from OpenAPI 3.x or Swagger 2.0, or apply an explicit override."""
        if override_base_url:
            return override_base_url.strip().rstrip("/")

        servers = self.spec.get("servers")
        if isinstance(servers, list) and servers:
            server = servers[0]
            url = str(server.get("url", "")).strip()
            variables = server.get("variables", {})
            if isinstance(variables, dict):
                for var_name, var_info in variables.items():
                    if isinstance(var_info, dict) and "default" in var_info:
                        url = url.replace(f"{{{var_name}}}", str(var_info["default"]))

            if url.startswith("/") and self.source_url:
                parsed = urlparse(self.source_url)
                return f"{parsed.scheme}://{parsed.netloc}{url}".rstrip("/")
            if url:
                return url.rstrip("/")

        host = self.spec.get("host")
        base_path = self.spec.get("basePath", "")
        schemes = self.spec.get("schemes") or []

        if not host and self.source_url:
            parsed = urlparse(self.source_url)
            host = parsed.netloc
            if not schemes:
                schemes = [parsed.scheme]

        host = host or "localhost"
        scheme = schemes[0] if schemes else "http"
        return f"{scheme}://{host}{base_path}".rstrip("/")

    def get_security_schemes(self) -> dict[str, Any]:
        """Return OpenAPI 3.x securitySchemes or Swagger 2.0 securityDefinitions."""
        components = self.spec.get("components", {})
        if isinstance(components, dict) and "securitySchemes" in components:
            return self.resolve_ref(components["securitySchemes"])
        if "securityDefinitions" in self.spec:
            return self.resolve_ref(self.spec["securityDefinitions"])
        return {}

    @staticmethod
    def _merge_parameters(path_params: list[dict[str, Any]], op_params: list[dict[str, Any]]) -> list[dict[str, Any]]:
        merged: dict[tuple[str, str], dict[str, Any]] = {}
        for param in path_params + op_params:
            if not isinstance(param, dict):
                continue
            key = (str(param.get("name", "")), str(param.get("in", "")))
            merged[key] = param
        return list(merged.values())

    @staticmethod
    def _normalize_request_body(details: dict[str, Any], parameters: list[dict[str, Any]]) -> dict[str, Any]:
        if details.get("requestBody"):
            return details["requestBody"]

        # Swagger 2.0 represents JSON/body payloads as a parameter with in="body"
        for param in parameters:
            if param.get("in") == "body" and "schema" in param:
                return {
                    "required": bool(param.get("required", False)),
                    "content": {
                        "application/json": {
                            "schema": param["schema"],
                        }
                    },
                }

        form_params = [p for p in parameters if p.get("in") == "formData"]
        if form_params:
            properties = {
                p["name"]: {k: v for k, v in p.items() if k not in ("name", "in", "required")}
                for p in form_params
                if "name" in p
            }
            required = [p["name"] for p in form_params if p.get("required") and "name" in p]
            return {
                "required": bool(required),
                "content": {
                    "application/x-www-form-urlencoded": {
                        "schema": {
                            "type": "object",
                            "properties": properties,
                            "required": required,
                        }
                    }
                },
            }

        return {}

    def extract_endpoints(self) -> list[dict[str, Any]]:
        """Extract normalized endpoint definitions with resolved references and auth metadata."""
        endpoints: list[dict[str, Any]] = []
        paths = self.spec.get("paths", {})
        global_security = self.spec.get("security", [])

        if not isinstance(paths, dict):
            return endpoints

        for path, path_item in paths.items():
            if not isinstance(path_item, dict):
                continue

            raw_path_params = path_item.get("parameters", [])
            resolved_path_params = self.resolve_ref(raw_path_params) if isinstance(raw_path_params, list) else []

            for method, details in path_item.items():
                if method.lower() not in HTTP_METHODS or not isinstance(details, dict):
                    continue

                resolved_details = self.resolve_ref(details)
                op_params = resolved_details.get("parameters", [])
                if not isinstance(op_params, list):
                    op_params = []

                merged_params = self._merge_parameters(resolved_path_params, op_params)
                request_body = self._normalize_request_body(resolved_details, merged_params)

                # Operation-level `security: []` explicitly disables global auth.
                security = resolved_details["security"] if "security" in resolved_details else global_security
                if not isinstance(security, list):
                    security = []

                endpoints.append(
                    {
                        "path": path,
                        "method": method.upper(),
                        "parameters": [p for p in merged_params if p.get("in") not in ("body", "formData")],
                        "request_body": request_body,
                        "security": security,
                        "requires_auth": len(security) > 0,
                        "summary": resolved_details.get("summary", ""),
                        "description": resolved_details.get("description", ""),
                        "operation_id": resolved_details.get("operationId", ""),
                        "tags": resolved_details.get("tags", []),
                        "responses": resolved_details.get("responses", {}),
                    }
                )

        return endpoints
