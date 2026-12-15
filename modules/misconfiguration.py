"""
misconfiguration.py
====================
Detector for Security Misconfiguration (API8:2023).

Covers two confirmed findings on VAmPI:

  1. Server Information Disclosure
     Responses include a 'Server' header revealing the exact web
     framework and Python version (Werkzeug/x.y.z Python/x.y.z). This
     helps an attacker find known vulnerabilities for that exact
     stack.

  2. Missing Security-Related Response Headers
     Responses do not include common hardening headers such as
     X-Content-Type-Options, X-Frame-Options, Content-Security-Policy,
     or Strict-Transport-Security, leaving the API more exposed to
     MIME-sniffing, clickjacking, and related client-side attacks.

Both checks run against a small set of representative endpoints
rather than a single page, and each Finding's endpoint field lists
exactly which endpoints were tested and found affected - never a
blanket "(all endpoints)" claim based on one response, since testing
one page does not prove every other endpoint behaves the same way.

Note on scope: a third issue (Flask running with debug mode enabled)
was confirmed manually from VAmPI's own startup logs ("Debug mode: on",
a visible Debugger PIN) rather than from an HTTP response - malformed
or incomplete requests consistently returned clean, handled 400
errors rather than a raw traceback, so there is no reliable HTTP-only
signal to automate for it in this VAmPI build. This finding is
recorded as a manually-confirmed item in the project report rather
than as an automated check here, to avoid the script making a claim
it cannot actually verify over HTTP.

Same approach as the other detectors in this project: standalone
script, same shared Finding shape, manual VAmPI testing done first
to confirm real behavior before writing this code.
"""

import re
from urllib.parse import urlsplit

import requests

from core.safety import local_api_origin

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_URL = "http://localhost:5000"
REQUEST_TIMEOUT = 10  # seconds

# A small set of representative, unauthenticated GET endpoints. Testing
# more than one page is what lets us say "these N endpoints showed
# this behavior" instead of generalizing from a single response.
ENDPOINTS_TO_CHECK = [
    "/",
    "/books/v1",
    "/users/v1",
]

# Headers considered standard hardening practice for an HTTP API.
# Presence is checked case-insensitively since HTTP header names are
# not case-sensitive.
EXPECTED_SECURITY_HEADERS = [
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Content-Security-Policy",
    "Strict-Transport-Security",
]

# Matches "Name/X.Y" or "Name/X.Y.Z" style version tokens (e.g.
# "Werkzeug/2.2.3", "Python/3.11.15", "nginx/1.18.0"), so a stray
# digit elsewhere in the header doesn't trigger a false positive.
VERSION_PATTERN = re.compile(r"[A-Za-z][\w.\-]*\/\d+(?:\.\d+){1,3}")


def ensure_local_target(base_url: str = BASE_URL) -> str:
    """Refuse to run against a non-local host."""
    return local_api_origin(base_url)


# ---------------------------------------------------------------------------
# Shared Finding shape
# ---------------------------------------------------------------------------

def make_finding(endpoint, method, severity, evidence, confidence="high") -> dict:
    return {
        "category": "API8:2023 - Security Misconfiguration",
        "endpoint": endpoint,
        "method": method,
        "severity": severity,
        "confidence": confidence,
        "evidence": evidence,
    }


# ---------------------------------------------------------------------------
# Helper: fetch all target endpoints up front
# ---------------------------------------------------------------------------

def fetch_endpoint_responses(
    base_url: str = BASE_URL,
    endpoints: list[str] | None = None,
) -> tuple[dict[str, dict], list[dict[str, str]]]:
    """
    GETs representative endpoints and retains only response headers/status.
    An endpoint that failed is reported separately rather than silently skipped.
    """
    base_url = ensure_local_target(base_url)
    is_https = urlsplit(base_url).scheme == "https"
    responses: dict[str, dict] = {}
    incomplete: list[dict[str, str]] = []
    session = requests.Session()
    session.trust_env = False

    for endpoint in endpoints if endpoints is not None else ENDPOINTS_TO_CHECK:
        url = f"{base_url}{endpoint}"
        response: requests.Response | None = None
        try:
            response = session.get(
                url,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                stream=True,
            )
            responses[endpoint] = {
                "status_code": response.status_code,
                "headers": dict(response.headers),
                "is_https": is_https,
            }
        except requests.exceptions.RequestException as exc:
            incomplete.append({
                "check": "misconfiguration",
                "endpoint": endpoint,
                "reason": f"request failed ({type(exc).__name__})",
            })
        finally:
            if response is not None:
                response.close()
    session.close()

    return responses, incomplete


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------

def check_server_disclosure(responses: dict[str, dict]) -> dict[str, list[dict]]:
    """
    Checks the 'Server' response header across all tested endpoints
    for a stack/version disclosure matching a real version pattern
    (e.g. 'Werkzeug/2.2.3'), rather than flagging any digit.
    """
    findings = []
    incomplete = []

    disclosing_endpoints = []
    server_header_seen = None

    for endpoint, response in responses.items():
        server_header = response["headers"].get("Server", "")
        if server_header and VERSION_PATTERN.search(server_header):
            disclosing_endpoints.append(endpoint)
            server_header_seen = server_header

    if disclosing_endpoints:
        evidence = (
            f"The 'Server' response header discloses the exact technology "
            f"stack and version ('{server_header_seen}') on the following "
            f"tested endpoint(s): {', '.join(disclosing_endpoints)} "
            f"(out of {len(responses)} endpoints checked). Revealing exact "
            f"version numbers lets an attacker look up known "
            f"vulnerabilities for that specific stack."
        )
        findings.append(
            make_finding(
                endpoint=", ".join(disclosing_endpoints),
                method="GET",
                severity="LOW",
                evidence=evidence,
            )
        )
        print(f"[FINDING] Server header discloses version on {len(disclosing_endpoints)}/{len(responses)} tested endpoint(s): '{server_header_seen}'.")
    else:
        print("[OK] No version-disclosing 'Server' header found on the tested endpoints.")

    return {"findings": findings, "incomplete": incomplete}


def check_missing_security_headers(responses: dict[str, dict]) -> dict[str, list[dict]]:
    """
    Checks each tested endpoint for the presence of common
    security-hardening headers, and reports exactly which endpoints
    were missing which headers (not a blanket claim for every
    endpoint in the API).
    """
    findings = []
    incomplete = []

    per_endpoint_missing = {}
    for endpoint, response in responses.items():
        present_header_names = {name.lower() for name in response["headers"].keys()}
        missing = [
            header for header in EXPECTED_SECURITY_HEADERS
            if (header != "Strict-Transport-Security" or response.get("is_https", False))
            if header.lower() not in present_header_names
        ]
        if missing:
            per_endpoint_missing[endpoint] = (response["status_code"], missing)

    if per_endpoint_missing:
        detail_lines = [
            f"{endpoint} (HTTP {status}): missing {', '.join(missing)}"
            for endpoint, (status, missing) in per_endpoint_missing.items()
        ]
        evidence = (
            f"{len(per_endpoint_missing)} of {len(responses)} tested endpoints "
            f"were missing one or more recommended security headers. Detail: "
            f"{'; '.join(detail_lines)}. Their absence leaves clients more "
            f"exposed to MIME-sniffing, clickjacking, and related attacks "
            f"that these headers are designed to mitigate."
        )
        findings.append(
            make_finding(
                endpoint=", ".join(per_endpoint_missing.keys()),
                method="GET",
                severity="LOW",
                evidence=evidence,
                confidence="medium",
            )
        )
        print(f"[FINDING] Missing security headers on {len(per_endpoint_missing)}/{len(responses)} tested endpoint(s).")
    else:
        print("[OK] All checked security headers were present on every tested endpoint.")

    return {"findings": findings, "incomplete": incomplete}


def run_misconfiguration_checks(
    base_url: str = BASE_URL,
    endpoints: list[str] | None = None,
) -> dict[str, list[dict]]:
    """Run the read-only API8 checks against local response headers."""
    responses, incomplete = fetch_endpoint_responses(base_url, endpoints)
    if not responses:
        incomplete.append({
            "check": "misconfiguration",
            "reason": "could not reach any tested endpoint",
        })
        return {"findings": [], "incomplete": incomplete}

    server_result = check_server_disclosure(responses)
    header_result = check_missing_security_headers(responses)
    return {
        "findings": server_result["findings"] + header_result["findings"],
        "incomplete": (
            incomplete
            + server_result["incomplete"]
            + header_result["incomplete"]
        ),
    }


# ---------------------------------------------------------------------------
# Direct execution
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    ensure_local_target(BASE_URL)
    print(f"[*] Starting API8 misconfiguration checks on {BASE_URL} ...")
    print(f"[*] Testing endpoints: {', '.join(ENDPOINTS_TO_CHECK)}\n")

    result = run_misconfiguration_checks(BASE_URL)
    all_findings = result["findings"]
    all_incomplete = result["incomplete"]

    print("\n" + "=" * 60)
    if all_findings:
        print(f"Detected {len(all_findings)} API8 finding(s):\n")
        for i, finding in enumerate(all_findings, start=1):
            print(f"{i}. [{finding['severity']}] {finding['method']} {finding['endpoint']}")
            print(f"   {finding['evidence']}\n")
    else:
        print("No API8 findings confirmed with the current checks.")

    if all_incomplete:
        print(f"\n{len(all_incomplete)} check(s) did NOT complete and were NOT evaluated as safe:\n")
        for i, item in enumerate(all_incomplete, start=1):
            print(f"{i}. {item}")

    print("=" * 60)
    print(
        "\nNOTE: Flask debug mode was manually confirmed from VAmPI's startup "
        "logs ('Debug mode: on', an active Debugger PIN) and should be listed "
        "as a manually-verified API8 finding in the project report. It is not "
        "re-checked here because this VAmPI build returns clean, handled 400 "
        "errors for malformed/incomplete requests rather than a raw traceback, "
        "so there is no reliable HTTP-only signal to automate for it."
    )