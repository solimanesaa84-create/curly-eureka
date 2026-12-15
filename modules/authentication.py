"""
authentication.py
==================
Detector for Broken Authentication (API2:2023).

Covers:

  User and Password Enumeration
     POST /users/v1/login returns a different message depending on
     whether the username exists or the password is wrong, letting
     an attacker enumerate valid usernames. (Name kept as "User and
     Password Enumeration" to match VAmPI's own official write-up of
     this vulnerability, rather than a shorter paraphrase.)

Note: the "Unauthorized Password Change" check that used to live
here was re-classified and moved to bola.py (API1:2023 - Broken
Object Level Authorization), since its root cause is the same
pattern as book access: an object identifier (a username in the URL
path) is trusted instead of being checked against the caller's
token identity. See bola.py's check_unauthorized_password_change().

Same approach as bola.py: standalone script, same shared Finding
shape, manual VAmPI testing in Burp/Swagger done first to confirm
real behavior before writing the detection logic.
"""

import requests

from core.safety import local_api_origin, local_api_request

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

BASE_URL = "http://localhost:5000"
REQUEST_TIMEOUT = 10  # seconds

# Usernames used to test enumeration. One must exist, one must not.
EXISTING_USER = {"username": "name1", "password": "pass1"}
NONEXISTENT_USERNAME_FOR_ENUM_TEST = "this_user_should_not_exist_123"

# IMPORTANT: both enumeration attempts below use this SAME wrong
# password. Using a different password for each attempt would
# confound the test - any difference in the response could then be
# explained by the password itself, not by whether the username
# exists. Changing exactly one variable (the username) is what makes
# the comparison valid.
ENUM_TEST_PASSWORD = "DefinitelyWrongPassword_123!"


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
    JSON, or if the JSON wasn't shaped like an object; the response
    object is still returned (when available) so callers can inspect
    the status code / message, which is the whole point of the
    enumeration test below.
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


# ---------------------------------------------------------------------------
# Shared Finding shape (same structure used in bola.py)
# ---------------------------------------------------------------------------

def make_finding(category, endpoint, method, severity, evidence, confidence="high") -> dict:
    return {
        "category": category,
        "endpoint": endpoint,
        "method": method,
        "severity": severity,
        "confidence": confidence,
        "evidence": evidence,
    }


# ---------------------------------------------------------------------------
# Check: User and Password Enumeration
# ---------------------------------------------------------------------------

def check_user_enumeration(base_url: str = BASE_URL) -> dict:
    """
    Compares the login response for:
      (a) an existing username with a deliberately WRONG password
      (b) a username that does not exist, with the SAME wrong password
    If the response message (or status code) differs between the two,
    an attacker can tell which usernames are valid.

    Before comparing, this also sanity-checks that EXISTING_USER can
    actually log in with its real (correct) password - otherwise
    we'd be comparing "nonexistent user" against an account that
    doesn't work either, which would make the test meaningless.
    """
    findings = []
    incomplete = []
    base_url = local_api_origin(base_url)

    # --- Baseline: make sure EXISTING_USER really is a valid, working account.
    baseline_token, baseline_response = login(
        EXISTING_USER["username"],
        EXISTING_USER["password"],
        base_url,
    )
    if not baseline_token:
        incomplete.append({
            "check": "user_enumeration",
            "reason": (
                f"baseline check failed: '{EXISTING_USER['username']}' could not log in "
                f"with its configured password ({baseline_response.status_code if baseline_response else 'no response'}). "
                f"Cannot run a meaningful enumeration test without a known-good account."
            ),
        })
        return {"findings": findings, "incomplete": incomplete}

    # --- The actual comparison: same wrong password, different usernames.
    _, response_existing_wrong_pw = login(EXISTING_USER["username"], ENUM_TEST_PASSWORD, base_url)
    _, response_nonexistent_user = login(NONEXISTENT_USERNAME_FOR_ENUM_TEST, ENUM_TEST_PASSWORD, base_url)

    if response_existing_wrong_pw is None or response_nonexistent_user is None:
        incomplete.append({
            "check": "user_enumeration",
            "reason": "connection error on one or both comparison login attempts",
        })
        return {"findings": findings, "incomplete": incomplete}

    try:
        message_existing = response_existing_wrong_pw.json().get("message", "")
        message_nonexistent = response_nonexistent_user.json().get("message", "")
    except ValueError:
        incomplete.append({
            "check": "user_enumeration",
            "reason": "one or both login responses were not valid JSON",
        })
        return {"findings": findings, "incomplete": incomplete}

    status_differs = response_existing_wrong_pw.status_code != response_nonexistent_user.status_code
    message_differs = message_existing != message_nonexistent

    if status_differs or message_differs:
        evidence = (
            f"POST /users/v1/login returns different responses depending on "
            f"whether the username exists, with the SAME incorrect password used "
            f"in both attempts. Existing username -> HTTP "
            f"{response_existing_wrong_pw.status_code}, message: '{message_existing}'. "
            f"Non-existent username -> HTTP {response_nonexistent_user.status_code}, "
            f"message: '{message_nonexistent}'. An attacker can use this difference "
            f"to enumerate valid usernames."
        )
        findings.append(
            make_finding(
                category="API2:2023 - Broken Authentication (User and Password Enumeration)",
                endpoint="/users/v1/login",
                method="POST",
                severity="MEDIUM",
                evidence=evidence,
            )
        )
        print("[FINDING] User/Password enumeration confirmed: login responses are distinguishable.")
    else:
        print("[SAFE] Login responses for wrong-password and non-existent-user look identical.")

    return {"findings": findings, "incomplete": incomplete}


# ---------------------------------------------------------------------------
# Direct execution
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("[*] Starting local VAmPI authentication checks ...\n")

    result = check_user_enumeration()
    findings = result["findings"]
    incomplete = result["incomplete"]

    print("\n" + "=" * 60)
    if findings:
        print(f"Detected {len(findings)} finding(s):\n")
        for i, finding in enumerate(findings, start=1):
            print(f"{i}. [{finding['severity']}] {finding['method']} {finding['endpoint']}")
            print(f"   {finding['evidence']}\n")
    else:
        print("No Broken Authentication issues confirmed with the current data.")

    if incomplete:
        print(f"\n{len(incomplete)} check(s) did NOT complete and were NOT evaluated as safe:\n")
        for i, item in enumerate(incomplete, start=1):
            print(f"{i}. {item}")
    print("=" * 60)
