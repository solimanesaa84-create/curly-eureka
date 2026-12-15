"""
recon.py
========
Reconnaissance module for the local VAmPI API.

Collects:
  1. API endpoint paths and documented HTTP operations (OpenAPI/Swagger)
  2. Path, query, header, cookie, and JSON body parameters
  3. Authentication requirements declared by the API specification
  4. Safe, unauthenticated HTTP observations (OPTIONS and selected GETs)

Safety:
  - Restricted to localhost / loopback targets.
  - Does not send POST, PUT, PATCH, or DELETE requests.
  - Does not call VAmPI's GET /createdb endpoint because it changes data.
  - Does not save response bodies; only status codes and selected headers.

Usage:
  python recon.py
  python recon.py --base-url http://127.0.0.1:5000 --output recon_output.json

Optional dependency for YAML OpenAPI documents:
  pip install pyyaml
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import requests

from core.safety import local_api_origin

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None


DEFAULT_BASE_URL = "http://localhost:5000"
REQUEST_TIMEOUT = 8

HTTP_METHODS = {
    "get", "post", "put", "patch", "delete", "head", "options", "trace"
}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

# Common OpenAPI/Swagger locations, plus the Connexion/VAmPI UI locations.
SPEC_CANDIDATES = [
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/v3/api-docs",
    "/openapi.yaml",
    "/openapi.yml",
    "/swagger.yaml",
    "/swagger.yml",
    "/openapi_specs/openapi3.yml",
    "/static/openapi_specs/openapi3.yml",
    "/ui/openapi.json",
]

# Used only if a live OpenAPI document is not exposed by the local VAmPI build.
# Every route is still checked against the local target using OPTIONS. These
# candidates mirror the public VAmPI API surface; they are not reported as
# discovered unless the target responds in a way consistent with a route.
VAMPI_FALLBACK_ROUTES = [
    {"path": "/", "methods": ["GET"]},
    {"path": "/createdb", "methods": ["GET"], "skip_get": True},
    {"path": "/users/v1", "methods": ["GET"]},
    {"path": "/users/v1/_debug", "methods": ["GET"], "skip_get": True},
    {"path": "/users/v1/register", "methods": ["POST"]},
    {"path": "/users/v1/login", "methods": ["POST"]},
    {"path": "/me", "methods": ["GET"]},
    {"path": "/users/v1/{username}", "methods": ["GET", "DELETE"]},
    {"path": "/users/v1/{username}/email", "methods": ["PUT"]},
    {"path": "/users/v1/{username}/password", "methods": ["PUT"]},
    {"path": "/books/v1", "methods": ["GET", "POST"]},
    {"path": "/books/v1/{book_title}", "methods": ["GET"]},
]

PATH_SAMPLE_VALUES = {
    "username": "recon-user-not-real",
    "book": "recon-book-not-real",
    "book_title": "recon-book-not-real",
    "id": "recon-id-not-real",
}


def ensure_local_target(base_url: str) -> str:
    """Validate and normalize the target; this script is intentionally local-only."""
    return local_api_origin(base_url)


def _is_local_url(url: str) -> bool:
    try:
        local_api_origin(url)
    except ValueError:
        return False
    return True


def safe_request(
    session: requests.Session,
    method: str,
    url: str,
    *,
    allow_redirects: bool = False,
) -> requests.Response:
    """Send only a safe method and avoid reading/storing response bodies."""
    method = method.upper()
    if method not in SAFE_METHODS:
        raise ValueError(f"Blocked unsafe HTTP method: {method}")
    local_api_origin(url)
    response = session.request(
        method,
        url,
        timeout=REQUEST_TIMEOUT,
        allow_redirects=allow_redirects,
        stream=True,
        headers={"Accept": "application/json, */*", "User-Agent": "LocalAPIScanner-Recon/1.0"},
    )
    # Body is deliberately not read. Closing releases the connection.
    response.close()
    return response


def parse_document(content: bytes, content_type: str, source_url: str) -> dict[str, Any] | None:
    """Parse an OpenAPI JSON/YAML document."""
    text = content.decode("utf-8-sig", errors="replace")
    stripped = text.lstrip()

    # JSON first; OpenAPI JSON is also valid input regardless of content type.
    try:
        document = json.loads(text)
        if isinstance(document, dict) and isinstance(document.get("paths"), dict):
            return document
    except json.JSONDecodeError:
        pass

    looks_like_yaml = (
        "yaml" in content_type.lower()
        or "yml" in source_url.lower()
        or stripped.startswith("openapi:")
        or stripped.startswith("swagger:")
    )
    if looks_like_yaml:
        if yaml is None:
            raise RuntimeError(
                "A YAML OpenAPI document was found, but PyYAML is not installed. "
                "Run: py -m pip install pyyaml"
            )
        document = yaml.safe_load(text)
        if isinstance(document, dict) and isinstance(document.get("paths"), dict):
            return document
    return None


def find_spec(session: requests.Session, base_url: str) -> tuple[dict[str, Any] | None, str | None, list[dict[str, str]]]:
    """Try common spec endpoints and spec links exposed by Swagger UI."""
    errors: list[dict[str, str]] = []

    for path in SPEC_CANDIDATES:
        url = f"{base_url}{path}"
        try:
            response = safe_request(session, "GET", url)
            # Re-fetch a small document without stream so it can be parsed.
            # This remains a GET to a documentation resource, not an API action.
            if response.status_code != 200:
                continue
            full = session.get(
                url,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                headers={"Accept": "application/json, application/yaml, text/yaml, */*"},
            )
            if full.status_code != 200:
                continue
            doc = parse_document(full.content, full.headers.get("Content-Type", ""), url)
            if doc:
                return doc, url, errors
        except RuntimeError:
            raise
        except requests.RequestException as exc:
            errors.append({"url": url, "reason": str(exc)})

    # Swagger UI often contains its spec URL in a JavaScript config block.
    for ui_path in ("/ui/", "/ui", "/swagger/"):
        ui_url = f"{base_url}{ui_path}"
        try:
            ui_response = session.get(ui_url, timeout=REQUEST_TIMEOUT, allow_redirects=False)
            if ui_response.status_code != 200:
                continue
            html = ui_response.text
            matches = re.findall(
                r"(?:url|configUrl)\s*[:=]\s*[\"']([^\"']+)[\"']",
                html,
                flags=re.IGNORECASE,
            )
            for spec_ref in matches:
                if spec_ref.startswith("http://") or spec_ref.startswith("https://"):
                    if not _is_local_url(spec_ref):
                        continue
                    spec_url = spec_ref
                else:
                    spec_url = urljoin(ui_response.url, spec_ref)
                # Swagger UI configuration is untrusted input: keep every
                # follow-up specification request on loopback as well.
                if not _is_local_url(spec_url):
                    continue
                try:
                    spec_response = session.get(spec_url, timeout=REQUEST_TIMEOUT, allow_redirects=False)
                    if spec_response.status_code == 200:
                        doc = parse_document(
                            spec_response.content,
                            spec_response.headers.get("Content-Type", ""),
                            spec_url,
                        )
                        if doc:
                            return doc, spec_url, errors
                except requests.RequestException as exc:
                    errors.append({"url": spec_url, "reason": str(exc)})
        except requests.RequestException as exc:
            errors.append({"url": ui_url, "reason": str(exc)})

    return None, None, errors


def resolve_local_ref(document: dict[str, Any], value: Any) -> Any:
    """Resolve simple local OpenAPI $ref values (e.g. #/components/schemas/User)."""
    if not isinstance(value, dict) or "$ref" not in value:
        return value
    ref = value.get("$ref", "")
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return value
    current: Any = document
    try:
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            current = current[part]
        return current
    except (KeyError, TypeError):
        return value


def schema_properties(document: dict[str, Any], schema: Any) -> list[dict[str, Any]]:
    schema = resolve_local_ref(document, schema)
    if not isinstance(schema, dict):
        return []
    properties = schema.get("properties", {})
    required_names = set(schema.get("required", []) or [])
    output = []
    if isinstance(properties, dict):
        for name, prop_schema in properties.items():
            prop_schema = resolve_local_ref(document, prop_schema)
            prop_schema = prop_schema if isinstance(prop_schema, dict) else {}
            output.append({
                "name": name,
                "type": prop_schema.get("type", "unknown"),
                "format": prop_schema.get("format"),
                "required": name in required_names,
                "description": prop_schema.get("description"),
            })
    return output


def extract_parameters(document: dict[str, Any], path_item: dict[str, Any], operation: dict[str, Any]) -> list[dict[str, Any]]:
    """Combine path-level and operation-level parameters."""
    raw_params = []
    raw_params.extend(path_item.get("parameters", []) or [])
    raw_params.extend(operation.get("parameters", []) or [])
    merged: dict[tuple[str, str], dict[str, Any]] = {}

    for raw in raw_params:
        param = resolve_local_ref(document, raw)
        if not isinstance(param, dict):
            continue
        name = param.get("name")
        location = param.get("in", "unknown")
        if not name:
            continue
        schema = resolve_local_ref(document, param.get("schema", {}))
        schema = schema if isinstance(schema, dict) else {}
        merged[(str(location), str(name))] = {
            "name": name,
            "in": location,
            "type": schema.get("type", "unknown"),
            "format": schema.get("format"),
            "required": bool(param.get("required", False)),
            "description": param.get("description"),
        }
    return list(merged.values())


def extract_request_body(document: dict[str, Any], operation: dict[str, Any]) -> dict[str, Any] | None:
    body = resolve_local_ref(document, operation.get("requestBody"))
    if not isinstance(body, dict):
        return None
    content = body.get("content", {})
    if not isinstance(content, dict):
        return {"required": bool(body.get("required", False)), "content_types": [], "properties": []}

    content_types = list(content.keys())
    properties: list[dict[str, Any]] = []
    for media_type, media_data in content.items():
        if not isinstance(media_data, dict):
            continue
        schema = media_data.get("schema", {})
        props = schema_properties(document, schema)
        for prop in props:
            prop["content_type"] = media_type
        properties.extend(props)

    return {
        "required": bool(body.get("required", False)),
        "content_types": content_types,
        "properties": properties,
    }


def effective_security(document: dict[str, Any], operation: dict[str, Any]) -> dict[str, Any]:
    """Return declared OpenAPI security for this operation."""
    if "security" in operation:
        security = operation.get("security")
        source = "operation"
    else:
        security = document.get("security")
        source = "global"

    if security is None:
        return {"declared_required": None, "schemes": [], "source": "not_declared"}
    if security == []:
        return {"declared_required": False, "schemes": [], "source": source}

    scheme_names: list[str] = []
    if isinstance(security, list):
        for requirement in security:
            if isinstance(requirement, dict):
                scheme_names.extend(str(name) for name in requirement.keys())
    return {
        "declared_required": bool(scheme_names),
        "schemes": sorted(set(scheme_names)),
        "source": source,
    }


def replace_path_parameters(path: str) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        return PATH_SAMPLE_VALUES.get(name, "recon-probe-value")
    return re.sub(r"\{([^{}]+)\}", replace, path)


def route_is_recognized(status_code: int) -> bool | None:
    if status_code in {200, 201, 202, 204, 301, 302, 307, 308, 400, 401, 403, 405, 406, 415, 422}:
        return True
    if status_code == 404:
        return None  # could be an unknown path or a recognized path with absent object
    if status_code >= 500:
        return None
    return False


def parse_method_header(value: str) -> list[str]:
    """Parse one comma-separated HTTP method header without mixing semantics."""
    if not value:
        return []
    return sorted({part.strip().upper() for part in value.split(",") if part.strip()})


def openapi_path_matches_concrete_path(template: str, concrete_path: str) -> bool:
    """Return whether an OpenAPI path template can match a concrete URL path.

    For example, /users/v1/{username} matches /users/v1/login. This matters
    because Flask/Werkzeug can report the union of methods from overlapping
    static and parameterized routes in an OPTIONS Allow header.
    """
    template_parts = template.strip("/").split("/") if template != "/" else []
    concrete_parts = concrete_path.strip("/").split("/") if concrete_path != "/" else []
    if len(template_parts) != len(concrete_parts):
        return False
    for template_part, concrete_part in zip(template_parts, concrete_parts):
        if re.fullmatch(r"\{[^{}]+\}", template_part):
            if not concrete_part:
                return False
        elif template_part != concrete_part:
            return False
    return True


def observed_auth_requirement(status_code: int) -> bool | None:
    """Infer auth only from clear unauthenticated GET outcomes.

    401/403 indicate an auth/authorization gate; 2xx indicates that this
    particular GET request was served without credentials. Other statuses
    (especially 404 for a made-up object) are inconclusive.
    """
    if status_code in {401, 403}:
        return True
    if 200 <= status_code < 300:
        return False
    return None


def probe_operation(
    session: requests.Session,
    base_url: str,
    path: str,
    methods: list[str],
    skip_get: bool = False,
) -> dict[str, Any]:
    """Perform OPTIONS and, when appropriate, a metadata-only unauthenticated GET."""
    concrete_path = replace_path_parameters(path)
    url = f"{base_url}{concrete_path}"
    result: dict[str, Any] = {
        "concrete_path_used": concrete_path,
        "options": None,
        "unauthenticated_get": None,
        "allow_methods": [],
        "cors_allowed_methods": [],
        "allow_methods_covered_by_overlapping_paths": [],
        "allow_methods_not_in_openapi": [],
        "route_recognized": None,
    }

    try:
        response = safe_request(session, "OPTIONS", url)
        result["options"] = {"status_code": response.status_code}
        # Allow describes methods the resource says it supports. The CORS
        # header describes cross-origin methods and must not be merged with it.
        result["allow_methods"] = parse_method_header(response.headers.get("Allow", ""))
        result["cors_allowed_methods"] = parse_method_header(
            response.headers.get("Access-Control-Allow-Methods", "")
        )
        # The comparison with OpenAPI path templates is deferred until all
        # paths have been collected. Static paths can overlap parameterized
        # paths (e.g. /users/v1/login and /users/v1/{username}).
        result["route_recognized"] = route_is_recognized(response.status_code)
    except requests.RequestException as exc:
        result["options_error"] = str(exc)

    # Only GET routes are tested. Never GET known side-effect/debug routes.
    if "GET" in methods and not skip_get and "_debug" not in path.lower() and path != "/createdb":
        try:
            response = safe_request(session, "GET", url)
            result["unauthenticated_get"] = {
                "status_code": response.status_code,
                "authentication_observed": observed_auth_requirement(response.status_code),
            }
            if result["route_recognized"] is None:
                result["route_recognized"] = route_is_recognized(response.status_code)
        except requests.RequestException as exc:
            result["unauthenticated_get_error"] = str(exc)

    return result


def build_from_openapi(document: dict[str, Any]) -> list[dict[str, Any]]:
    endpoints = []
    paths = document.get("paths", {})
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        operations = {}
        for method, operation in path_item.items():
            method_lower = str(method).lower()
            if method_lower not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            params = extract_parameters(document, path_item, operation)
            operations[method_lower.upper()] = {
                "summary": operation.get("summary"),
                "operation_id": operation.get("operationId"),
                "tags": operation.get("tags", []),
                "parameters": params,
                "request_body": extract_request_body(document, operation),
                "authentication": effective_security(document, operation),
                "responses_documented": sorted(str(code) for code in (operation.get("responses", {}) or {}).keys()),
            }
        if operations:
            endpoints.append({
                "path": path,
                "discovery_source": "openapi",
                "methods": sorted(operations.keys()),
                "operations": operations,
            })
    return endpoints


def build_fallback_candidates() -> list[dict[str, Any]]:
    endpoints = []
    for route in VAMPI_FALLBACK_ROUTES:
        operations = {}
        for method in route["methods"]:
            operations[method] = {
                "summary": None,
                "operation_id": None,
                "tags": [],
                "parameters": [],
                "request_body": None,
                "authentication": {
                    "declared_required": None,
                    "schemes": [],
                    "source": "not_available_without_openapi",
                },
                "responses_documented": [],
            }
        endpoints.append({
            "path": route["path"],
            "discovery_source": "vampi_fallback_candidate",
            "methods": sorted(operations.keys()),
            "operations": operations,
            "skip_get": bool(route.get("skip_get", False)),
        })
    return endpoints


def run_recon(base_url: str) -> dict[str, Any]:
    base_url = ensure_local_target(base_url)
    session = requests.Session()
    session.trust_env = False
    session.headers.update({"User-Agent": "LocalAPIScanner-Recon/1.0"})

    spec, spec_url, spec_errors = find_spec(session, base_url)
    if spec:
        endpoints = build_from_openapi(spec)
        discovery_mode = "openapi"
        spec_info = {
            "found": True,
            "url": spec_url,
            "openapi_version": spec.get("openapi") or spec.get("swagger"),
            "title": (spec.get("info") or {}).get("title") if isinstance(spec.get("info"), dict) else None,
            "version": (spec.get("info") or {}).get("version") if isinstance(spec.get("info"), dict) else None,
        }
    else:
        endpoints = build_fallback_candidates()
        discovery_mode = "vampi_fallback_probe"
        spec_info = {"found": False, "url": None, "note": "No live OpenAPI document was exposed; VAmPI-specific route candidates will be checked."}

    incomplete: list[dict[str, str]] = []
    for endpoint in endpoints:
        probe = probe_operation(
            session,
            base_url,
            endpoint["path"],
            endpoint["methods"],
            bool(endpoint.get("skip_get", False)),
        )
        endpoint["probe"] = probe
        # Remove internal field from report.
        endpoint.pop("skip_get", None)
        if probe.get("options_error") and not probe.get("unauthenticated_get_error"):
            incomplete.append({"endpoint": endpoint["path"], "reason": probe["options_error"]})

        # Runtime authentication observations apply only to the exact GET
        # operation that was probed. Never copy a GET result onto POST/PUT/
        # DELETE operations sharing the same path. Non-2xx/non-auth statuses
        # (e.g. 404 for a synthetic username) remain inconclusive.
        unauth = probe.get("unauthenticated_get")
        for method, operation in endpoint["operations"].items():
            auth = operation["authentication"]
            if method == "GET" and unauth is not None:
                auth["unauthenticated_get_status"] = unauth["status_code"]
                auth["observed_required"] = unauth["authentication_observed"]
                auth["observation_scope"] = "this unauthenticated GET request only"
            else:
                auth["unauthenticated_get_status"] = None
                auth["observed_required"] = None
                auth["observation_scope"] = (
                    "not tested at runtime; only safe GET probes were performed"
                )

    # Compare each Allow header with every OpenAPI path template that can
    # match the concrete path. This avoids false positives for overlapping
    # routes such as /users/v1/login (POST) and /users/v1/{username} (GET,
    # DELETE): the Allow header can legitimately contain all three methods.
    for endpoint in endpoints:
        probe = endpoint["probe"]
        concrete_path = probe.get("concrete_path_used")
        if not concrete_path:
            continue
        documented_for_concrete_path: set[str] = set()
        matching_templates: list[str] = []
        for candidate in endpoints:
            if openapi_path_matches_concrete_path(candidate["path"], concrete_path):
                documented_for_concrete_path.update(candidate["methods"])
                if candidate["path"] != endpoint["path"]:
                    matching_templates.append(candidate["path"])
        probe["allow_methods_covered_by_overlapping_paths"] = sorted(
            method for method in probe.get("allow_methods", [])
            if method in documented_for_concrete_path
            and method not in endpoint["methods"]
            and method not in {"HEAD", "OPTIONS"}
        )
        probe["allow_methods_not_in_openapi"] = sorted(
            method for method in probe.get("allow_methods", [])
            if method not in documented_for_concrete_path
            and method not in {"HEAD", "OPTIONS"}
        )
        probe["matching_openapi_path_templates"] = sorted(set(matching_templates))

    # In fallback mode, only keep route candidates with an observed route-like
    # response. A 404 remains uncertain and is retained in the report as a
    # candidate with route_recognized=null, so the user can review it.
    confirmed_count = sum(1 for item in endpoints if item["probe"].get("route_recognized") is True)
    operations_count = sum(len(item["methods"]) for item in endpoints)
    auth_declared_count = sum(
        1 for item in endpoints for operation in item["operations"].values()
        if operation["authentication"].get("declared_required") is True
    )

    return {
        "schema_version": "1.0",
        "scanner": "Local API Reconnaissance Module",
        "target": base_url,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "discovery_mode": discovery_mode,
        "openapi": spec_info,
        "summary": {
            "endpoint_paths_listed": len(endpoints),
            "http_operations_listed": operations_count,
            "routes_confirmed_by_safe_probe": confirmed_count,
            "operations_declaring_authentication": auth_declared_count,
            "incomplete_checks": len(incomplete),
        },
        "endpoints": endpoints,
        "incomplete": incomplete,
        "spec_discovery_errors": spec_errors[:20],
        "safety_notes": [
            "Only OPTIONS and selected GET requests were sent during active probing.",
            "POST, PUT, PATCH, and DELETE were not sent.",
            "GET /createdb and GET /users/v1/_debug were intentionally skipped.",
            "Response bodies were not stored; only status codes and selected headers were retained.",
            "A declared OpenAPI method is documentation evidence, not proof that the method is correctly enforced at runtime.",
            "HTTP Allow and Access-Control-Allow-Methods are reported separately; advertised methods are not proof that an operation succeeds.",
            "Allow methods are compared against all matching OpenAPI path templates to account for overlapping static and parameterized routes.",
            "Runtime authentication observations apply only to the exact unauthenticated GET request tested; POST/PUT/PATCH/DELETE were not tested.",
            "A 404 for a parameterized path is inconclusive for authentication and may mean the placeholder object does not exist.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Safe local API reconnaissance for VAmPI.")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Local target URL (default: {DEFAULT_BASE_URL})")
    parser.add_argument("--output", default="recon_output.json", help="JSON output path (default: recon_output.json)")
    args = parser.parse_args()

    try:
        report = run_recon(args.base_url)
    except (ValueError, RuntimeError) as exc:
        print(f"[!] {exc}")
        return 2
    except requests.RequestException as exc:
        print(f"[!] Could not complete reconnaissance: {exc}")
        return 1

    output_path = Path(args.output).expanduser().resolve()
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    except OSError as exc:
        print(f"[!] Could not write JSON report to {output_path}: {exc}")
        return 1

    print(f"[*] Reconnaissance completed against {report['target']}")
    print(f"[*] Discovery mode: {report['discovery_mode']}")
    print(f"[*] Endpoint paths listed: {report['summary']['endpoint_paths_listed']}")
    print(f"[*] HTTP operations listed: {report['summary']['http_operations_listed']}")
    print(f"[*] Routes confirmed by safe probes: {report['summary']['routes_confirmed_by_safe_probe']}")
    print(f"[*] Operations declaring authentication: {report['summary']['operations_declaring_authentication']}")
    print(f"[*] Incomplete checks: {report['summary']['incomplete_checks']}")
    print(f"[+] JSON report saved to: {output_path}")

    if report["discovery_mode"] != "openapi":
        print("[!] Live OpenAPI was not found. VAmPI fallback candidates were probed; review route_recognized values in the JSON report.")
        if yaml is None:
            print("[i] If your VAmPI exposes a YAML OpenAPI file, install its parser with: py -m pip install pyyaml")
    return 0


if __name__ == "__main__":
    sys.exit(main())
