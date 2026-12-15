"""
resource_consumption.py
========================
Detector for Unrestricted Resource Consumption (API4:2023).

Covers two confirmed findings on VAmPI, both manually verified first:

  1. No Input Size Limit
     POST /books/v1 accepts a 'secret' field of unbounded length
     (tested with ~5000 characters) with no rejection, no truncation,
     and no HTTP 413/400. An attacker could submit very large payloads
     repeatedly to consume server memory, storage, or bandwidth.

  2. No Resource Creation Limit
     POST /books/v1 allows creating an arbitrary number of books in
     quick succession for the same user, with no HTTP 429, no quota
     error, and no slowdown. An attacker could exhaust storage or
     degrade the service by creating resources without limit.

Same approach as the other detectors in this project: standalone
script, same shared Finding shape, manual VAmPI testing done first in
Burp/Swagger to confirm real behavior before writing this code.
"""

import time
from typing import TypedDict
from urllib.parse import quote

import requests

from modules.bola import extract_book_object
from core.safety import local_api_origin, local_api_request

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_URL = "http://localhost:5000"
REQUEST_TIMEOUT = 10  # seconds

TEST_USER = {"username": "name1", "password": "pass1"}

# How large a 'secret' value to submit when testing for a size limit.
# Kept well short of anything that could cause real trouble (a few KB),
# but large enough that any reasonable API should reject or flag it.
OVERSIZED_SECRET_LENGTH = 5000

# How many books to create in a row when testing for a quantity/rate
# limit. Kept small so the test finishes quickly and doesn't flood a
# shared environment; it only proves the absence of a LOW threshold.
RESOURCE_CREATION_ATTEMPTS = 8
RESOURCE_CREATION_DELAY = 0.1  # seconds between creations


class ResourceCheckResult(TypedDict):
    findings: list[dict[str, str]]
    incomplete: list[dict[str, str]]
    cleanup_candidates: list[str]


def ensure_local_target(base_url: str = BASE_URL) -> str:
    """Refuse to run write operations against a non-local host."""
    return local_api_origin(base_url)


# ---------------------------------------------------------------------------
# Helper functions: talking to the API
# ---------------------------------------------------------------------------

def login(username: str, password: str, base_url: str = BASE_URL) -> str | None:
    """Logs in and returns auth_token, or None on any failure."""
    url = f"{ensure_local_target(base_url)}/users/v1/login"
    try:
        response = local_api_request(
            "POST",
            url,
            json={"username": username, "password": password},
            timeout=REQUEST_TIMEOUT,
        )
    except requests.exceptions.RequestException:
        print(f"[!] Could not reach the local server while logging in '{username}'.")
        return None

    if response.status_code != 200:
        return None

    try:
        data = response.json()
    except ValueError:
        return None

    if not isinstance(data, dict):
        return None

    return data.get("auth_token")


def add_book(
    token: str,
    book_title: str,
    secret: str,
    base_url: str = BASE_URL,
) -> requests.Response | None:
    """Attempts to create a book, returns the response or None on connection failure."""
    url = f"{ensure_local_target(base_url)}/books/v1"
    headers = {"Authorization": f"Bearer {token}"}
    body = {"book_title": book_title, "secret": secret}
    try:
        return local_api_request(
            "POST",
            url,
            json=body,
            headers=headers,
            timeout=REQUEST_TIMEOUT,
        )
    except requests.exceptions.RequestException:
        print(f"[!] Could not create local test book '{book_title}'.")
        return None


def get_book(token: str, book_title: str, base_url: str = BASE_URL) -> requests.Response | None:
    """Read back one generated book to verify the API accepted its full payload."""
    url = f"{ensure_local_target(base_url)}/books/v1/{quote(book_title, safe='')}"
    try:
        return local_api_request(
            "GET",
            url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=REQUEST_TIMEOUT,
        )
    except requests.exceptions.RequestException:
        return None


# ---------------------------------------------------------------------------
# Shared Finding shape
# ---------------------------------------------------------------------------

def make_finding(
    endpoint: str,
    method: str,
    severity: str,
    evidence: str,
    confidence: str = "high",
) -> dict[str, str]:
    return {
        "category": "API4:2023 - Unrestricted Resource Consumption",
        "endpoint": endpoint,
        "method": method,
        "severity": severity,
        "confidence": confidence,
        "evidence": evidence,
    }


# ---------------------------------------------------------------------------
# Check 1: No Input Size Limit
# ---------------------------------------------------------------------------

def check_no_size_limit(base_url: str = BASE_URL) -> ResourceCheckResult:
    """
    Submits a book with an oversized 'secret' field and checks whether
    the API accepted it as-is. A proper implementation should reject
    (HTTP 400/413) or truncate oversized input; silently accepting it
    is a resource-consumption risk.
    """
    findings: list[dict[str, str]] = []
    incomplete: list[dict[str, str]] = []
    cleanup_candidates: list[str] = []

    base_url = ensure_local_target(base_url)
    token = login(TEST_USER["username"], TEST_USER["password"], base_url)
    if not token:
        incomplete.append({"check": "no_size_limit", "reason": "login failed"})
        return {
            "findings": findings,
            "incomplete": incomplete,
            "cleanup_candidates": cleanup_candidates,
        }

    oversized_secret = "A" * OVERSIZED_SECRET_LENGTH
    book_title = f"sizeTestBook_{int(time.time())}"

    cleanup_candidates.append(book_title)
    response = add_book(token, book_title, oversized_secret, base_url)
    if response is None:
        incomplete.append({"check": "no_size_limit", "reason": "request did not complete"})
        return {
            "findings": findings,
            "incomplete": incomplete,
            "cleanup_candidates": cleanup_candidates,
        }

    if response.status_code in (200, 201):
        verification_response = get_book(token, book_title, base_url)
        if verification_response is None or verification_response.status_code != 200:
            incomplete.append({
                "check": "no_size_limit",
                "reason": "accepted input could not be verified by reading the created book",
            })
        else:
            try:
                verification_body = verification_response.json()
            except ValueError:
                verification_body = None

            book = extract_book_object(verification_body, book_title)
            stored_secret = book.get("secret") if book is not None else None
            if not isinstance(stored_secret, str):
                incomplete.append({
                    "check": "no_size_limit",
                    "reason": "created book response did not contain a verifiable secret field",
                })
            elif len(stored_secret) >= OVERSIZED_SECRET_LENGTH:
                evidence = (
                    f"POST /books/v1 accepted a 'secret' field of "
                    f"{OVERSIZED_SECRET_LENGTH} characters with HTTP "
                    f"{response.status_code}; a follow-up GET confirmed the full "
                    f"value was stored. There is no apparent limit on submitted "
                    f"field size, which could be used to consume server storage "
                    f"or bandwidth through repeated oversized submissions."
                )
                findings.append(
                    make_finding(
                        endpoint="/books/v1",
                        method="POST",
                        severity="MEDIUM",
                        evidence=evidence,
                    )
                )
                print(
                    f"[FINDING] No input size limit: a {OVERSIZED_SECRET_LENGTH}-char "
                    "secret was stored."
                )
            else:
                print("[SAFE] Oversized input was truncated before storage.")
    elif response.status_code in (400, 413, 429):
        cleanup_candidates.clear()
        if response.status_code == 429:
            print("[SAFE] Oversized input was throttled (HTTP 429).")
        else:
            print(f"[SAFE] Oversized input was rejected ({response.status_code}).")
    else:
        incomplete.append({
            "check": "no_size_limit",
            "reason": f"unexpected status code {response.status_code} - not evaluated as safe or vulnerable",
        })

    return {
        "findings": findings,
        "incomplete": incomplete,
        "cleanup_candidates": cleanup_candidates,
    }


# ---------------------------------------------------------------------------
# Check 2: No Resource Creation Limit
# ---------------------------------------------------------------------------

def check_no_creation_limit(base_url: str = BASE_URL) -> ResourceCheckResult:
    """
    Creates several books in quick succession for the same user and
    checks whether the API ever starts rejecting them (HTTP 429, a
    quota error, or similar). If every attempt succeeds with no
    throttling, that's a finding: an attacker could exhaust storage
    or degrade the service by creating resources without limit.

    Like the rate-limiting check in authentication.py, this only
    proves the ABSENCE of a limit within RESOURCE_CREATION_ATTEMPTS
    attempts - it does not prove there is no limit at all at a higher
    threshold. That nuance is stated directly in the evidence.
    """
    findings: list[dict[str, str]] = []
    incomplete: list[dict[str, str]] = []
    cleanup_candidates: list[str] = []

    base_url = ensure_local_target(base_url)
    token = login(TEST_USER["username"], TEST_USER["password"], base_url)
    if not token:
        incomplete.append({"check": "no_creation_limit", "reason": "login failed"})
        return {
            "findings": findings,
            "incomplete": incomplete,
            "cleanup_candidates": cleanup_candidates,
        }

    statuses = []
    book_titles: list[str] = []
    run_id = int(time.time())

    for i in range(1, RESOURCE_CREATION_ATTEMPTS + 1):
        book_title = f"spamTestBook_{run_id}_{i}"
        book_titles.append(book_title)
        cleanup_candidates.append(book_title)
        response = add_book(token, book_title, "resource-consumption-test", base_url)

        if response is None:
            incomplete.append({
                "check": "no_creation_limit",
                "reason": f"connection error on attempt {i}/{RESOURCE_CREATION_ATTEMPTS}",
            })
            return {
                "findings": findings,
                "incomplete": incomplete,
                "cleanup_candidates": cleanup_candidates,
            }

        statuses.append(response.status_code)

        if response.status_code == 429:
            cleanup_candidates.pop()
            print(f"[SAFE] Book creation was throttled after {i} attempt(s) (HTTP 429).")
            return {
                "findings": findings,
                "incomplete": incomplete,
                "cleanup_candidates": cleanup_candidates,
            }

        time.sleep(RESOURCE_CREATION_DELAY)

    if all(status in (200, 201) for status in statuses):
        all_books_verified = True
        for book_title in book_titles:
            verification_response = get_book(token, book_title, base_url)
            if verification_response is None or verification_response.status_code != 200:
                all_books_verified = False
                break
            try:
                verification_body = verification_response.json()
            except ValueError:
                verification_body = None
            if extract_book_object(verification_body, book_title) is None:
                all_books_verified = False
                break

        if all_books_verified:
            evidence = (
                f"Created and verified {RESOURCE_CREATION_ATTEMPTS} books in quick "
                f"succession for user '{TEST_USER['username']}' with no HTTP 429 "
                f"or quota error (all POST attempts returned "
                f"{sorted(set(statuses))}, and GET confirmed each record). This "
                f"test only confirms the absence of a limit within "
                f"{RESOURCE_CREATION_ATTEMPTS} attempts; it does not rule out a "
                f"limit with a higher threshold. As tested, this allows "
                f"unrestricted resource creation that could be used to exhaust "
                f"storage or degrade the service."
            )
            findings.append(
                make_finding(
                    endpoint="/books/v1",
                    method="POST",
                    severity="MEDIUM",
                    evidence=evidence,
                    confidence="medium",
                )
            )
            print(
                f"[FINDING] No resource creation limit detected after "
                f"{RESOURCE_CREATION_ATTEMPTS} verified book creations."
            )
        else:
            incomplete.append({
                "check": "no_creation_limit",
                "reason": "successful POST responses could not be verified by reading every created book",
            })
    else:
        incomplete.append({
            "check": "no_creation_limit",
            "reason": f"mixed/unexpected status codes observed: {sorted(set(statuses))}",
        })

    return {
        "findings": findings,
        "incomplete": incomplete,
        "cleanup_candidates": cleanup_candidates,
    }


def run_resource_consumption_checks(
    base_url: str = BASE_URL,
) -> ResourceCheckResult:
    """Run the bounded, state-changing API4 checks against a local VAmPI instance."""
    base_url = ensure_local_target(base_url)
    size_result = check_no_size_limit(base_url)
    creation_result = check_no_creation_limit(base_url)
    return {
        "findings": size_result["findings"] + creation_result["findings"],
        "incomplete": size_result["incomplete"] + creation_result["incomplete"],
        "cleanup_candidates": (
            size_result["cleanup_candidates"] + creation_result["cleanup_candidates"]
        ),
    }


# ---------------------------------------------------------------------------
# Direct execution
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    ensure_local_target()
    print(f"[*] Starting API4 resource-consumption checks on {BASE_URL} ...\n")

    result = run_resource_consumption_checks(BASE_URL)
    all_findings = result["findings"]
    all_incomplete = result["incomplete"]

    print("\n" + "=" * 60)
    if all_findings:
        print(f"Detected {len(all_findings)} API4 finding(s):\n")
        for i, finding in enumerate(all_findings, start=1):
            print(f"{i}. [{finding['severity']}] {finding['method']} {finding['endpoint']}")
            print(f"   {finding['evidence']}\n")
    else:
        print("No API4 vulnerabilities confirmed with the current data.")

    if all_incomplete:
        print(f"\n{len(all_incomplete)} check(s) did NOT complete and were NOT evaluated as safe:\n")
        for i, item in enumerate(all_incomplete, start=1):
            print(f"{i}. {item}")
    print("=" * 60)