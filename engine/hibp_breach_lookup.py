#!/usr/bin/env python3
"""HIBP breach metadata lookup for FX1 SHADOWCORE."""

import html
import json
import os
import re
import time
import urllib.error
import urllib.request
from urllib.parse import quote

USER_AGENT = "FX1-SHADOWCORE-EmailOSINT/2.1"
BASE_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/"
MIN_INTERVAL = 6.2

_last_request_at = 0.0


def clean_description(value):
    value = re.sub(r"<[^>]*>", " ", value or "")
    value = html.unescape(value)
    return " ".join(value.split())[:2000]


def lookup_breaches(email):
    """
    Query HIBP for breach metadata associated with one authorized email.

    Never retrieves passwords or credential contents.
    """

    global _last_request_at

    api_key = os.environ.get("HIBP_API_KEY", "").strip()

    if not api_key:
        return {
            "provider": "Have I Been Pwned",
            "status": "not_configured",
            "message": "HIBP_API_KEY environment variable is not set.",
            "breach_count": 0,
            "breaches": []
        }

    elapsed = time.monotonic() - _last_request_at
    if elapsed < MIN_INTERVAL:
        time.sleep(MIN_INTERVAL - elapsed)

    url = BASE_URL + quote(email, safe="") + "?truncateResponse=false"

    request = urllib.request.Request(
        url,
        headers={
            "hibp-api-key": api_key,
            "User-Agent": USER_AGENT,
            "Accept": "application/json"
        }
    )

    _last_request_at = time.monotonic()

    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            payload = json.loads(response.read().decode("utf-8"))

    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {
                "provider": "Have I Been Pwned",
                "status": "no_breaches_found",
                "message": "HIBP returned no matching breach records.",
                "breach_count": 0,
                "breaches": []
            }

        messages = {
            400: "HIBP rejected the request.",
            401: "HIBP rejected the API key.",
            403: "HIBP subscription does not permit this request.",
            429: "HIBP rate limit reached. Wait before retrying.",
            503: "HIBP service temporarily unavailable."
        }

        return {
            "provider": "Have I Been Pwned",
            "status": {
                401: "unauthorized",
                403: "forbidden",
                429: "rate_limited",
                503: "service_unavailable"
            }.get(exc.code, "api_error"),
            "http_status": exc.code,
            "message": messages.get(
                exc.code, f"HIBP returned HTTP {exc.code}."
            ),
            "retry_after": exc.headers.get("Retry-After"),
            "breach_count": 0,
            "breaches": []
        }

    except urllib.error.URLError as exc:
        return {
            "provider": "Have I Been Pwned",
            "status": "connection_error",
            "message": str(exc.reason),
            "breach_count": 0,
            "breaches": []
        }

    except (TimeoutError, OSError):
        return {
            "provider": "Have I Been Pwned",
            "status": "connection_error",
            "message": "HIBP request timed out or failed.",
            "breach_count": 0,
            "breaches": []
        }

    except (ValueError, json.JSONDecodeError):
        return {
            "provider": "Have I Been Pwned",
            "status": "invalid_response",
            "message": "HIBP returned invalid JSON.",
            "breach_count": 0,
            "breaches": []
        }

    if not isinstance(payload, list):
        return {
            "provider": "Have I Been Pwned",
            "status": "invalid_response",
            "message": "Unexpected HIBP response format.",
            "breach_count": 0,
            "breaches": []
        }

    breaches = []

    for item in payload:
        if not isinstance(item, dict):
            continue

        breaches.append({
            "name": item.get("Name"),
            "title": item.get("Title"),
            "domain": item.get("Domain"),
            "breach_date": item.get("BreachDate"),
            "added_date": item.get("AddedDate"),
            "modified_date": item.get("ModifiedDate"),
            "pwn_count": item.get("PwnCount"),
            "description": clean_description(
                item.get("Description", "")
            ),
            "data_classes": sorted(set(
                item.get("DataClasses", [])
            )),
            "is_verified": item.get("IsVerified"),
            "is_fabricated": item.get("IsFabricated"),
            "is_sensitive": item.get("IsSensitive"),
            "is_retired": item.get("IsRetired"),
            "is_spam_list": item.get("IsSpamList"),
            "is_malware": item.get("IsMalware"),
            "is_subscription_free": item.get("IsSubscriptionFree")
        })

    breaches.sort(
        key=lambda item: item.get("breach_date") or "",
        reverse=True
    )

    return {
        "provider": "Have I Been Pwned",
        "status": "found" if breaches else "no_breaches_found",
        "message": (
            "Matching breach records returned by HIBP."
            if breaches else
            "HIBP returned no matching breach records."
        ),
        "breach_count": len(breaches),
        "breaches": breaches
    }
