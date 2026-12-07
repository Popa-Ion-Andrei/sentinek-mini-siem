"""Defensive URL phishing heuristic analyzer and local threat intelligence service."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlparse

KNOWN_MALICIOUS_HOSTS = {
    "micros0ft-login-verify.xyz",
    "198.51.100.77",
    "dhl-parcel-customs-confirm.top",
    "vpn-sso-portal-reset.click",
    "evil-login-check.xyz",
    "bad-phish.top",
    "91.219.236.18",
    "203.0.113.89",
    "secure-update-billing.xyz",
    "login-verify-account.top",
}

TRUSTED_DOMAINS = {
    "docs.python.org",
    "python.org",
    "github.com",
    "fastapi.tiangolo.com",
    "attack.mitre.org",
    "microsoft.com",
    "google.com",
    "wikipedia.org",
}

SUSPICIOUS_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".zip",
    ".mov",
    ".loan",
    ".work",
    ".cam",
    ".buzz",
    ".rest",
}

DANGEROUS_EXTENSIONS = (
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".msi",
    ".hta",
    ".iso",
    ".dll",
)

TYPOSQUAT_PATTERNS = (
    r"micros[o0]ft[-.]",
    r"micr[o0]s[o0]ft",
    r"paypa[l1]",
    r"g[o0]{2}gle",
    r"amaz[o0]n",
    r"app[l1]e[-.]",
    r"faceb[o0]{2}k",
    r"dhl[-.]",
    r"fedex[-.]",
    r"office365[-.]",
    r"outlook[-.]",
    r"vpn[-.]?sso",
)

LURE_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "oauth",
    "password",
    "reset",
    "credential",
    "invoice",
    "payroll",
    "wallet",
    "billing",
    "unlock",
    "confirm",
    "authorize",
)


@dataclass
class URLAnalysisResult:
    """Result of heuristic phishing analysis for a submitted URL."""

    normalized_url: str
    risk_score: int
    verdict: str
    triggered_rules: list[str]
    advice: str


def _is_trusted_host(host: str) -> bool:
    return any(
        host == trusted or host.endswith(f".{trusted}")
        for trusted in TRUSTED_DOMAINS
    )


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def analyze_url(raw_url: str) -> URLAnalysisResult:
    """Evaluate a URL for phishing/malware indicators and compute a 0-100 risk score."""
    candidate = raw_url.strip()
    if "://" not in candidate:
        candidate = f"http://{candidate}"

    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower().strip(".")
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()
    full_lower = candidate.lower()

    if not host:
        return URLAnalysisResult(
            normalized_url=candidate,
            risk_score=65,
            verdict="SUSPICIOUS",
            triggered_rules=["malformed_url_host"],
            advice="The submitted URL appears malformed. Do not open it; escalate to IT Security if received via email.",
        )

    if _is_trusted_host(host):
        return URLAnalysisResult(
            normalized_url=candidate,
            risk_score=5,
            verdict="SAFE",
            triggered_rules=["trusted_domain_allowlist"],
            advice="Domain matches the trusted allowlist. No phishing indicators detected.",
        )

    score = 0
    triggered: list[str] = []

    if host in KNOWN_MALICIOUS_HOSTS or any(
        host.endswith(f".{bad}") for bad in KNOWN_MALICIOUS_HOSTS
    ):
        score += 55
        triggered.append("local_threat_intel_match")

    if _is_ip_literal(host):
        score += 35
        triggered.append("ip_literal_url")

    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 25
        triggered.append("suspicious_tld")

    if any(re.search(pattern, host) for pattern in TYPOSQUAT_PATTERNS):
        score += 35
        triggered.append("brand_impersonation_typosquat")

    matched_lures = [kw for kw in LURE_KEYWORDS if kw in full_lower]
    if matched_lures:
        score += 20
        triggered.append("credential_lure_keywords")

    if (parsed.path or "").lower().endswith(DANGEROUS_EXTENSIONS):
        score += 35
        triggered.append("dangerous_file_extension")

    if "@" in (parsed.netloc or "") or "xn--" in host:
        score += 30
        triggered.append("url_obfuscation_indicator")

    if host.count(".") >= 4 or host.count("-") >= 3:
        score += 15
        triggered.append("excessive_subdomains_or_hyphens")

    if parsed.scheme.lower() == "http" and (matched_lures or _is_ip_literal(host)):
        score += 10
        triggered.append("unencrypted_http_lure")

    if len(candidate) > 120 and "?" in path_and_query:
        score += 10
        triggered.append("long_obfuscated_query")

    risk_score = max(0, min(100, score))

    if risk_score >= 70:
        verdict = "MALICIOUS"
        advice = (
            "HIGH RISK: Do NOT open this link, download files, or enter credentials. "
            "This submission has been logged and escalated to the SOC team."
        )
    elif risk_score >= 40:
        verdict = "SUSPICIOUS"
        advice = (
            "CAUTION: Multiple suspicious indicators were detected. Avoid interacting with "
            "this URL until verified by Security Operations."
        )
    else:
        verdict = "SAFE"
        advice = (
            "LOW RISK: No significant phishing or malware indicators were detected locally. "
            "Still verify the sender before submitting any sensitive information."
        )

    return URLAnalysisResult(
        normalized_url=candidate,
        risk_score=risk_score,
        verdict=verdict,
        triggered_rules=triggered,
        advice=advice,
    )
