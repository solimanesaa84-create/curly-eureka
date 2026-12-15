"""
bola.py
========
Detector for Broken Object Level Authorization (BOLA / API1:2023).

Covers two confirmed findings on VAmPI, both sharing the same root
cause: the server trusts an object identifier supplied by the caller
(a book title, or a username in a URL path) instead of verifying it
against the identity encoded in the caller's own token.

  1. Unauthorized Book Access
     GET /books/v1/{book_title} returns another user's book (with
     its secret) when requested with a different user's token.

  2. Unauthorized Password Change
     PUT /users/v1/{username}/password checks the username in the
     URL path instead of the identity encoded in the caller's token,
     so any authenticated user can change any other user's password.
     Classified here under API1 (not API2) because the flaw is an
     object-level authorization failure on the "user account" object,
     the same pattern as #1, just on a write operation instead of a
     read. (Re-classified after team review; originally drafted in
     authentication.py.)

Written to run standalone (run it and see the result in the
terminal). Every function here is meant to be moved later into the
shared scanner/api_client.py with minimal changes, without breaking
the rest of the team's integration.
"""

import time
import requests

from core.safety import local_api_origin, local_api_request

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_URL = "http://localhost:5000"

# Users to test with. They must already exist in the database
# (taken from VAmPI's /users/v1/_debug).
TEST_USERS = [
    {"username": "name1", "password": "pass1"},
    {"username": "name2", "password": "pass2"},
]

# Users used specifically for the password-change test. Their
# ORIGINAL passwords are needed so the script can restore them after
# the test (see check_unauthorized_password_change / restore logic).
ATTACKER_USER = {"username": "name1", "password": "pass1"}
VICTIM_USER = {"username": "name2", "password": "pass2"}
TEMP_PASSWORD = "scanner_temp_pw_1"

# VAmPI tokens have a very short lifetime (~60 seconds), so we log in
# again right before each sensitive request instead of reusing an
# old token that might have already expired.
REQUEST_TIMEOUT = 10  # seconds, so the tool doesn't hang if the server stalls


# ---------------------------------------------------------------------------
# Helper functions: talking to the API
# ---------------------------------------------------------------------------

def login(
    username: str,
    password: str,
    base_url: str = BASE_URL,
) -> tuple[str | None, requests.Response | None]:
    """
    Logs in a single user. Returns (auth_token, response).
    auth_token is None if login failed, if the response wasn't valid
    JSON, or if the JSON wasn't shaped like an object - callers that
    only need the token can ignore the response.
    """
    url = f"{local_api_origin(base_url)}/users/v1/login"
    body = {"username": username, "password": password}

    try:
        response = local_api_request("POST", url, json=body, timeout=REQUEST_TIMEOUT)
    except requests.exceptions.RequestException:
        print(f"[!] Could not reach the server while logging in '{username}'.")
        return None, None

    if response.status_code != 200:
        return None, response

    try:
        data = response.json()
    except ValueError:
        return None, response

    if not isinstance(data, dict):
        return None, response

    return data.get("auth_token"), response


def get_all_books(base_url: str = BASE_URL) -> list[dict]:
    """
    Returns the list of books in the app, each item shaped like
    {"book_title": "...", "user": "..."} (the book's owner).
    """
    url = f"{local_api_origin(base_url)}/books/v1"
    try:
        response = local_api_request("GET", url, timeout=REQUEST_TIMEOUT)
    except requests.exceptions.RequestException:
        print("[!] Could not fetch the book list.")
        return []

    if response.status_code != 200:
        print(f"[!] Failed to fetch books: {response.status_code}")
        return []

    return response.json().get("Books", [])


def get_book(token: str, book_title: str, base_url: str = BASE_URL) -> requests.Response | None:
    """
    Requests a specific book using a specific token, and returns the
    full response (we need both the status code and the body).
    Returns None on a connection failure, so one failed request
    doesn't stop the whole scan.
    """
    url = f"{local_api_origin(base_url)}/books/v1/{book_title}"
    headers = {"Authorization": f"Bearer {token}"}
    try:
        return local_api_request("GET", url, headers=headers, timeout=REQUEST_TIMEOUT)
    except requests.exceptions.RequestException:
        print(f"[!] Could not request book '{book_title}'.")
        return None


def extract_book_object(response_json, requested_title: str) -> dict | None:
    """
    The actual response from VAmPI (as observed during manual testing
    via Burp/Swagger) is a single direct object:
    {"book_title":..., "owner":..., "secret":...}.
    Some auto-generated Swagger doc examples incorrectly show this as
    an array, so this function safely handles either shape: a direct
    object, or a list of objects.

    It also verifies that the returned object's book_title actually
    matches the title we requested, instead of blindly trusting
    whatever comes first in a list. This guards against misreporting
    a finding if the API ever returns more than one item.
    """
    if isinstance(response_json, dict):
        if response_json.get("book_title") == requested_title:
            return response_json
        return None

    if isinstance(response_json, list):
        for item in response_json:
            if isinstance(item, dict) and item.get("book_title") == requested_title:
                return item

    return None


def change_password(
    token: str,
    target_username: str,
    new_password: str,
    base_url: str = BASE_URL,
) -> requests.Response | None:
    """
    Attempts to change target_username's password using the given
    token. In a correctly-implemented API this should only succeed
    when the token belongs to target_username.
    """
    url = f"{local_api_origin(base_url)}/users/v1/{target_username}/password"
    headers = {"Authorization": f"Bearer {token}"}
    body = {"password": new_password}
    try:
        return local_api_request("PUT", url, json=body, headers=headers, timeout=REQUEST_TIMEOUT)
    except requests.exceptions.RequestException:
        print(f"[!] Could not request password change for '{target_username}'.")
        return None


# ---------------------------------------------------------------------------
# Shared Finding shape
# ---------------------------------------------------------------------------

def make_finding(endpoint, method, severity, evidence, confidence="high") -> dict:
    """
    The shared Finding shape. This is the structure the rest of the
    team (especially the AI module and the dashboard) should expect
    results in. If the team agrees on different fields, change it
    here only and the rest of the code keeps working as-is.
    """
    return {
        "category": "API1:2023 - Broken Object Level Authorization",
        "endpoint": endpoint,
        "method": method,
        "severity": severity,
        "confidence": confidence,
        "evidence": evidence,
    }


# ---------------------------------------------------------------------------
# Check 1: Unauthorized Book Access
# ---------------------------------------------------------------------------

def detect_bola_book_access(users: list[dict], base_url: str = BASE_URL) -> dict:
    """
    Tries each user against another user's book.

    Returns a dict with two lists:
      - "findings": confirmed BOLA vulnerabilities.
      - "incomplete": checks that could not be completed (login
        failure, connection error, unexpected response shape). These
        are NOT "safe" results - they mean the test never actually
        ran, and must be reviewed manually or re-run, never silently
        treated as "no vulnerability found".
    """
    findings = []
    incomplete = []

    base_url = local_api_origin(base_url)
    books = get_all_books(base_url)
    if not books:
        print("[!] No books returned - make sure /createdb has run and VAmPI is up.")
        incomplete.append({"check": "book_access", "reason": "could not fetch book list"})
        return {"findings": findings, "incomplete": incomplete}

    # Build a dict: username -> their first book (enough to test BOLA)
    books_by_owner = {}
    for book in books:
        owner = book.get("user")
        if owner and owner not in books_by_owner:
            books_by_owner[owner] = book.get("book_title")

    for attacker in users:
        attacker_username = attacker["username"]

        # Find a book belonging to someone other than the attacker
        victim_book = None
        for owner, book_title in books_by_owner.items():
            if owner != attacker_username:
                victim_book = book_title
                break

        if victim_book is None:
            continue  # no suitable victim for this user

        # Log in "fresh" right before the test, to avoid the token
        # expiring (VAmPI tokens expire fast).
        token, _ = login(attacker_username, attacker["password"], base_url)
        if not token:
            incomplete.append({
                "check": "book_access",
                "endpoint": f"/books/v1/{victim_book}",
                "attacker": attacker_username,
                "reason": "login failed - test did not run",
            })
            continue

        response = get_book(token, victim_book, base_url)

        if response is None:
            incomplete.append({
                "check": "book_access",
                "endpoint": f"/books/v1/{victim_book}",
                "attacker": attacker_username,
                "reason": "connection error - test did not complete",
            })
            continue

        if response.status_code == 200:
            try:
                response_json = response.json()
            except ValueError:
                incomplete.append({
                    "check": "book_access",
                    "endpoint": f"/books/v1/{victim_book}",
                    "attacker": attacker_username,
                    "reason": "got HTTP 200 but response body was not valid JSON",
                })
                continue

            book = extract_book_object(response_json, victim_book)
            if book is None:
                incomplete.append({
                    "check": "book_access",
                    "endpoint": f"/books/v1/{victim_book}",
                    "attacker": attacker_username,
                    "reason": "got HTTP 200 but response shape did not match the requested book_title",
                })
                continue

            actual_owner = book.get("owner")
            leaked_secret = book.get("secret")  # must confirm it's actually present, not assume it

            if actual_owner and actual_owner != attacker_username and leaked_secret:
                # NOTE on severity: HIGH is a fixed, deliberate classification for this
                # category, not a computed score. BOLA exposing another user's private
                # data is treated as HIGH per OWASP API Security Top 10 (API1:2023).
                # The project report should state this justification explicitly rather
                # than imply it's dynamically calculated.
                evidence = (
                    f"User '{attacker_username}' used their own token to request "
                    f"'{victim_book}', which belongs to '{actual_owner}'. "
                    f"The API returned HTTP 200 with a non-empty 'secret' field. "
                    f"The secret value has been redacted."
                )
                findings.append(
                    make_finding(
                        endpoint=f"/books/v1/{victim_book}",
                        method="GET",
                        severity="HIGH",
                        evidence=evidence,
                    )
                )
                print(f"[BOLA FOUND] {attacker_username} -> {victim_book} (owner: {actual_owner})")
            elif actual_owner and actual_owner != attacker_username:
                # owner differs but no secret field showed up - weaker finding, needs manual review
                evidence = (
                    f"User '{attacker_username}' received HTTP 200 for '{victim_book}' "
                    f"(owned by '{actual_owner}'), but no 'secret' field was present "
                    f"in the response. Needs manual verification."
                )
                findings.append(
                    make_finding(
                        endpoint=f"/books/v1/{victim_book}",
                        method="GET",
                        severity="MEDIUM",
                        evidence=evidence,
                        confidence="low",
                    )
                )
                print(f"[POSSIBLE BOLA] {attacker_username} -> {victim_book}: owner mismatch, no secret exposed.")
            else:
                print(f"[OK] {attacker_username} -> {victim_book}: got 200 but no unexpected data exposed.")

        elif response.status_code in (401, 403):
            print(f"[SAFE] {attacker_username} -> {victim_book}: properly blocked ({response.status_code}).")

        else:
            incomplete.append({
                "check": "book_access",
                "endpoint": f"/books/v1/{victim_book}",
                "attacker": attacker_username,
                "reason": f"unexpected status code {response.status_code} - not evaluated as safe or vulnerable",
            })

        # Small delay between attempts, be polite to the server
        time.sleep(0.3)

    return {"findings": findings, "incomplete": incomplete}


# ---------------------------------------------------------------------------
# Check 2: Unauthorized Password Change (with baseline + cleanup)
# ---------------------------------------------------------------------------

def _try_restore_password(
    username: str,
    current_password: str,
    original_password: str,
    label: str,
    base_url: str = BASE_URL,
) -> bool:
    """
    Logs in with current_password, then changes the password back to
    original_password using that account's OWN token, and verifies
    the restore worked. Returns True on success.
    """
    token, _ = login(username, current_password, base_url)
    if not token:
        print(f"[!] CLEANUP FAILED: could not log in as '{username}' ({label}) to restore the password.")
        return False

    restore_response = change_password(token, username, original_password, base_url)
    if restore_response is None or restore_response.status_code not in (200, 204):
        status = restore_response.status_code if restore_response else "no response"
        print(f"[!] CLEANUP FAILED: restoring '{username}' ({label}) password returned {status}.")
        return False

    verify_token, _ = login(username, original_password, base_url)
    if verify_token:
        print(f"[OK] Restored '{username}' ({label}) to their original password.")
        return True

    print(f"[!] CLEANUP FAILED: '{username}' ({label}) password change call succeeded but original password no longer works.")
    return False


def check_unauthorized_password_change(base_url: str = BASE_URL) -> dict:
    """
    Tries to change VICTIM_USER's password using ATTACKER_USER's
    token, then verifies the real-world effect (not just the status
    code) by attempting to log in with the new password - both as
    the intended victim, AND as the attacker, since some "fixed"
    builds of VAmPI may validate identity from the token and end up
    changing the ATTACKER's own password instead of rejecting the
    request outright. Either account that changed gets restored to
    its original password before the function returns, so repeated
    runs don't leave the database in a broken state.
    """
    findings = []
    incomplete = []
    base_url = local_api_origin(base_url)

    # --- 0. Baseline sanity check: both accounts must be able to log
    #     in with their current/expected passwords BEFORE we touch
    #     anything, otherwise we have no reliable "original" value to
    #     restore to, and any result from this run would be unreliable.
    attacker_token, _ = login(ATTACKER_USER["username"], ATTACKER_USER["password"], base_url)
    victim_token_baseline, _ = login(VICTIM_USER["username"], VICTIM_USER["password"], base_url)

    if not attacker_token or not victim_token_baseline:
        incomplete.append({
            "check": "unauthorized_password_change",
            "reason": (
                "baseline check failed: one or both accounts could not log in with "
                "their configured passwords. Run /createdb to reset VAmPI's data, "
                "update ATTACKER_USER/VICTIM_USER in the script, then re-run."
            ),
        })
        return {"findings": findings, "incomplete": incomplete}

    # Re-login right before the sensitive call (tokens expire fast).
    attacker_token, _ = login(ATTACKER_USER["username"], ATTACKER_USER["password"], base_url)
    if not attacker_token:
        incomplete.append({"check": "unauthorized_password_change", "reason": "attacker re-login failed before attack step"})
        return {"findings": findings, "incomplete": incomplete}

    change_response = change_password(attacker_token, VICTIM_USER["username"], TEMP_PASSWORD, base_url)

    if change_response is None:
        incomplete.append({"check": "unauthorized_password_change", "reason": "connection error during password-change attempt"})
        return {"findings": findings, "incomplete": incomplete}

    status = change_response.status_code

    if status in (401, 403):
        print(f"[SAFE] Password change for '{VICTIM_USER['username']}' was rejected ({status}). Endpoint validates ownership.")
        return {"findings": findings, "incomplete": incomplete}

    if status not in (200, 204):
        incomplete.append({
            "check": "unauthorized_password_change",
            "reason": f"unexpected status code {status} - neither a clear rejection nor a clear success, needs manual review",
        })
        return {"findings": findings, "incomplete": incomplete}

    # status was 200/204 ("looked" successful) - verify the real effect
    # against BOTH possible targets before concluding anything.
    victim_changed_token, _ = login(VICTIM_USER["username"], TEMP_PASSWORD, base_url)
    attacker_changed_token, _ = login(ATTACKER_USER["username"], TEMP_PASSWORD, base_url)

    if victim_changed_token:
        evidence = (
            f"User '{ATTACKER_USER['username']}' used their own token to call "
            f"PUT /users/v1/{VICTIM_USER['username']}/password and changed that "
            f"user's password without authorization (HTTP {status}). Verified by "
            f"successfully logging in as '{VICTIM_USER['username']}' with the new "
            f"password, confirming full account takeover."
        )
        findings.append(
            make_finding(
                endpoint=f"/users/v1/{VICTIM_USER['username']}/password",
                method="PUT",
                severity="CRITICAL",
                evidence=evidence,
            )
        )
        print(f"[CRITICAL FINDING] Unauthorized password change confirmed for '{VICTIM_USER['username']}'.")

        restored = _try_restore_password(
            VICTIM_USER["username"],
            TEMP_PASSWORD,
            VICTIM_USER["password"],
            label="victim",
            base_url=base_url,
        )
        if not restored:
            incomplete.append({
                "check": "unauthorized_password_change_cleanup",
                "reason": f"could not restore '{VICTIM_USER['username']}' to their original password - manual fix needed (or run /createdb).",
            })

    elif attacker_changed_token:
        # Edge case: the endpoint actually validated identity from the
        # token and changed the ATTACKER's own account instead of the
        # URL-specified victim. Not a vulnerability (no cross-account
        # access occurred), but worth noting and still needs cleanup.
        print(
            f"[SAFE] Password change request returned {status}, but it changed "
            f"'{ATTACKER_USER['username']}' own password (not the victim's). "
            f"The endpoint appears to validate identity from the token in this run."
        )
        restored = _try_restore_password(
            ATTACKER_USER["username"],
            TEMP_PASSWORD,
            ATTACKER_USER["password"],
            label="attacker",
            base_url=base_url,
        )
        if not restored:
            incomplete.append({
                "check": "unauthorized_password_change_cleanup",
                "reason": f"could not restore '{ATTACKER_USER['username']}' to their original password - manual fix needed (or run /createdb).",
            })

    else:
        incomplete.append({
            "check": "unauthorized_password_change",
            "reason": (
                f"PUT returned {status} (looked successful) but neither "
                f"'{VICTIM_USER['username']}' nor '{ATTACKER_USER['username']}' can log in "
                f"with the temporary password - inconclusive, needs manual verification."
            ),
        })

    return {"findings": findings, "incomplete": incomplete}


# ---------------------------------------------------------------------------
# Direct execution
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("[*] Starting local VAmPI BOLA checks ...\n")

    all_findings = []
    all_incomplete = []

    print("--- Check 1: Unauthorized Book Access ---")
    result_1 = detect_bola_book_access(TEST_USERS)
    all_findings += result_1["findings"]
    all_incomplete += result_1["incomplete"]

    print("\n--- Check 2: Unauthorized Password Change ---")
    result_2 = check_unauthorized_password_change()
    all_findings += result_2["findings"]
    all_incomplete += result_2["incomplete"]

    print("\n" + "=" * 60)
    if all_findings:
        print(f"Detected {len(all_findings)} BOLA finding(s):\n")
        for i, finding in enumerate(all_findings, start=1):
            print(f"{i}. [{finding['severity']}] {finding['method']} {finding['endpoint']}")
            print(f"   {finding['evidence']}\n")
    else:
        print("No BOLA vulnerabilities confirmed with the current data.")

    if all_incomplete:
        print(f"\n{len(all_incomplete)} check(s) did NOT complete and were NOT evaluated as safe:\n")
        for i, item in enumerate(all_incomplete, start=1):
            print(f"{i}. {item}")
    print("=" * 60)
