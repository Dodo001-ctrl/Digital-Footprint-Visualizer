"""Collect public exposure signals from supported services.

Only public profile metadata is queried. Email breach lookups use the public,
no-API-key XposedOrNot endpoint and are subject to its published rate limits.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import requests

APP_USER_AGENT = "DigitalFootprintVisualizer/1.1 (OSINT learning project)"
XPOSEDORNOT_ENDPOINT = "https://api.xposedornot.com/v1/check-email"
GITHUB_USER_ENDPOINT = "https://api.github.com/users"
REDDIT_USER_AGENT = "DigitalFootprintVisualizer/1.1 (public profile lookup)"

EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,39}$")


def classify_target(target: str) -> str:
    """Return 'email' or 'username', rejecting ambiguous/unsafe input."""
    cleaned = target.strip()
    if EMAIL_PATTERN.fullmatch(cleaned):
        return "email"
    if USERNAME_PATTERN.fullmatch(cleaned):
        return "username"
    raise ValueError(
        "Enter a valid email address or a username containing only letters, "
        "numbers, underscores, or hyphens (maximum 39 characters)."
    )


def _flatten_breach_names(value: Any) -> list[str]:
    """Extract breach names from XposedOrNot's nested list response."""
    names: list[str] = []
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned:
            names.append(cleaned)
    elif isinstance(value, list):
        for item in value:
            names.extend(_flatten_breach_names(item))
    return list(dict.fromkeys(names))


class FootprintScanner:
    """Query supported services and preserve lookup status information."""

    def __init__(
        self,
        timeout: float = 8.0,
        session: requests.Session | None = None,
    ) -> None:
        self.timeout = timeout
        self.session = session or requests.Session()

    def check_breaches(self, email: str) -> dict[str, Any]:
        """Query XposedOrNot's free email-breach endpoint (no API key required)."""
        url = f"{XPOSEDORNOT_ENDPOINT}/{quote(email.strip(), safe='')}"
        headers = {
            "User-Agent": APP_USER_AGENT,
            "Accept": "application/json",
        }
        try:
            response = self.session.get(url, headers=headers, timeout=self.timeout)
        except requests.RequestException as exc:
            return self._error("network_error", f"XposedOrNot request failed: {exc}")

        if response.status_code == 404:
            # XposedOrNot documents 404 as no data found for this lookup.
            return {
                "status": "clear",
                "provider": "XposedOrNot",
                "count": 0,
                "details": [],
                "message": "XposedOrNot returned no matching breach records.",
            }
        if response.status_code == 401:
            return self._error("unauthorized", "XposedOrNot rejected the request.")
        if response.status_code == 403:
            return self._error("forbidden", "XposedOrNot denied the request.")
        if response.status_code == 429:
            retry_after = response.headers.get("Retry-After")
            suffix = f" Retry after {retry_after} seconds." if retry_after else ""
            return self._error("rate_limited", f"XposedOrNot rate limit reached.{suffix}")
        if response.status_code in (502, 503, 504):
            return self._error("service_unavailable", f"XposedOrNot is temporarily unavailable (HTTP {response.status_code}).")
        if response.status_code != 200:
            return self._error("http_error", f"XposedOrNot returned HTTP {response.status_code}.")

        try:
            payload = response.json()
        except ValueError:
            return self._error("invalid_response", "XposedOrNot returned invalid JSON.")

        if not isinstance(payload, dict):
            return self._error("invalid_response", "XposedOrNot returned an unexpected response format.")

        error_text = payload.get("Error")
        if isinstance(error_text, str) and error_text.casefold() == "not found":
            return {
                "status": "clear",
                "provider": "XposedOrNot",
                "count": 0,
                "details": [],
                "message": "XposedOrNot returned no matching breach records.",
            }

        returned_email = payload.get("email")
        if isinstance(returned_email, str) and returned_email.casefold() != email.strip().casefold():
            return self._error("identity_mismatch", "XposedOrNot response email did not match the requested address.")

        if payload.get("status") not in ("success", None):
            return self._error("invalid_response", "XposedOrNot did not confirm a successful breach lookup.")

        names = _flatten_breach_names(payload.get("breaches", []))
        if not names and payload.get("status") != "success":
            return self._error("invalid_response", "XposedOrNot response did not contain a recognised result.")

        return {
            "status": "found" if names else "clear",
            "provider": "XposedOrNot",
            "count": len(names),
            "details": names,
            "message": (
                f"XposedOrNot returned {len(names)} breach record(s)."
                if names
                else "XposedOrNot returned no matching breach records."
            ),
        }

    def check_github(self, username: str) -> dict[str, Any]:
        """Verify a GitHub account through GitHub's public user API."""
        url = f"{GITHUB_USER_ENDPOINT}/{quote(username, safe='')}"
        try:
            response = self.session.get(
                url,
                headers={"User-Agent": APP_USER_AGENT, "Accept": "application/vnd.github+json"},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            return self._error("network_error", f"GitHub lookup failed: {exc}")

        if response.status_code == 404:
            return self._not_found("GitHub")
        if response.status_code == 403:
            remaining = response.headers.get("X-RateLimit-Remaining")
            message = "GitHub rate limit may have been reached." if remaining == "0" else "GitHub denied the request."
            return self._error("rate_limited" if remaining == "0" else "forbidden", message)
        if response.status_code != 200:
            return self._error("http_error", f"GitHub returned HTTP {response.status_code}.")

        try:
            profile = response.json()
        except ValueError:
            return self._error("invalid_response", "GitHub returned an unreadable response.")
        if not isinstance(profile, dict) or profile.get("login", "").casefold() != username.casefold():
            return self._error("invalid_response", "GitHub response did not match the requested username.")
        return {
            "status": "found",
            "platform": "GitHub",
            "url": profile.get("html_url", f"https://github.com/{username}"),
            "display_name": profile.get("name"),
            "public_repositories": profile.get("public_repos"),
            "message": "Public GitHub profile verified through the GitHub API.",
        }

    def check_reddit(self, username: str) -> dict[str, Any]:
        """Verify a Reddit profile from its public about.json response."""
        url = f"https://www.reddit.com/user/{quote(username, safe='')}/about.json"
        try:
            response = self.session.get(
                url,
                headers={"User-Agent": REDDIT_USER_AGENT, "Accept": "application/json"},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            return self._error("network_error", f"Reddit lookup failed: {exc}")

        if response.status_code == 404:
            return self._not_found("Reddit")
        if response.status_code in (401, 403, 429):
            return self._error("unavailable", f"Reddit did not allow the profile lookup (HTTP {response.status_code}).")
        if response.status_code != 200:
            return self._error("http_error", f"Reddit returned HTTP {response.status_code}.")

        try:
            payload = response.json()
            data = payload.get("data", {}) if isinstance(payload, dict) else {}
        except ValueError:
            return self._error("invalid_response", "Reddit returned an unreadable response.")

        actual_name = data.get("name") if isinstance(data, dict) else None
        if not isinstance(actual_name, str) or actual_name.casefold() != username.casefold():
            return self._not_found("Reddit")
        if data.get("is_suspended"):
            return {
                "status": "found",
                "platform": "Reddit",
                "url": f"https://www.reddit.com/user/{quote(username, safe='')}/",
                "message": "A Reddit account record exists; the account is marked as suspended.",
            }
        return {
            "status": "found",
            "platform": "Reddit",
            "url": f"https://www.reddit.com/user/{quote(username, safe='')}/",
            "message": "Public Reddit profile verified through its profile endpoint.",
        }

    @staticmethod
    def _not_found(platform: str) -> dict[str, Any]:
        return {"status": "not_found", "platform": platform, "message": "No matching public profile was returned."}

    @staticmethod
    def _error(code: str, message: str) -> dict[str, Any]:
        return {"status": "error", "error_code": code, "message": message}

    def scan_target(self, target: str) -> dict[str, Any]:
        """Scan one email address or one username."""
        target = target.strip()
        target_type = classify_target(target)
        if target_type == "email":
            return {
                "target_type": "email",
                "breaches": self.check_breaches(target),
                "profiles": {},
            }
        return {
            "target_type": "username",
            "breaches": {
                "status": "not_applicable",
                "provider": "XposedOrNot",
                "count": 0,
                "details": [],
                "message": "Breach lookup applies to email addresses, not usernames.",
            },
            "profiles": {
                "github": self.check_github(target),
                "reddit": self.check_reddit(target),
            },
        }


def scan_target(
    target: str,
    timeout: float = 8.0,
    session: requests.Session | None = None,
) -> dict[str, Any]:
    """Convenience wrapper retained for the command-line entry point."""
    scanner = FootprintScanner(timeout=timeout, session=session)
    return scanner.scan_target(target)
