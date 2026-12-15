from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import requests


def local_api_origin(base_url: str) -> str:
    """Validate a loopback HTTP(S) URL and return its origin for VAmPI checks."""
    try:
        parsed = urlsplit(base_url)
        hostname = parsed.hostname
        port = parsed.port
    except (TypeError, ValueError) as exc:
        raise ValueError("VAmPI checks are restricted to a valid loopback HTTP(S) URL.") from exc

    if (
        parsed.scheme not in {"http", "https"}
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("VAmPI checks are restricted to a valid loopback HTTP(S) URL.")

    is_loopback = hostname.lower() == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            is_loopback = False

    if not is_loopback:
        raise ValueError("VAmPI checks are restricted to localhost or a loopback IP address.")

    authority = f"[{hostname}]" if ":" in hostname else hostname
    if port is not None:
        authority = f"{authority}:{port}"
    return urlunsplit((parsed.scheme, authority, "", "", ""))


def local_api_request(method: str, url: str, **kwargs: Any) -> requests.Response:
    """Send one loopback-only request without proxies or redirect follow-ups."""
    local_api_origin(url)
    kwargs.pop("allow_redirects", None)
    with requests.Session() as session:
        session.trust_env = False
        return session.request(
            method=method.upper(),
            url=url,
            allow_redirects=False,
            **kwargs,
        )
