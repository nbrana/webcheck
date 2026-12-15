"""IIS fingerprinting from what a capture already recorded. Pure.

Headers are the strongest evidence but are often stripped or replaced by a
CDN/WAF, so page content (default IIS page, IIS/ASP.NET error pages) counts
too. Returns human-readable reasons; an empty list means no IIS evidence.
"""

from __future__ import annotations

import re

from .models import Capture

_TITLE_MARKERS = ("iis windows server", "internet information services", "iis7", "iis8", "iis 10")
_BODY_PATTERNS = (
    (re.compile(r"Internet Information Services", re.I), "page mentions Internet Information Services"),
    (re.compile(r"Server Error in '.*' Application", re.I), "ASP.NET error page"),
    (re.compile(r"HTTP Error \d{3}\.\d+ - ", re.I), "IIS detailed error page"),
    (re.compile(r"Microsoft-IIS", re.I), "page mentions Microsoft-IIS"),
)


def iis_signals(cap: Capture) -> list[str]:
    reasons: list[str] = []
    if cap.server and "microsoft-iis" in cap.server.lower():
        reasons.append(f"Server: {cap.server}")
    if cap.powered_by and "asp.net" in cap.powered_by.lower():
        reasons.append(f"X-Powered-By: {cap.powered_by}")
    if cap.aspnet_version:
        reasons.append(f"X-AspNet-Version: {cap.aspnet_version}")
    title = (cap.title or "").lower()
    if any(m in title for m in _TITLE_MARKERS):
        reasons.append(f"title: {cap.title}")
    body = cap.text_excerpt or ""
    for pattern, label in _BODY_PATTERNS:
        if pattern.search(body):
            reasons.append(label)
    return reasons


def is_iis(cap: Capture) -> bool:
    return bool(iis_signals(cap))
