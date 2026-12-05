"""Realistic SIEM telemetry and attack scenario generator for demos and testing."""

from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Any

from app.models import SecurityEvent
from app.services.normalizer import normalize_events

VALID_SCENARIOS = (
    "baseline_traffic",
    "brute_force",
    "ransomware_burst",
    "phishing_wave",
    "full_demo_dataset",
)


def _business_hours_anchor(now: datetime) -> datetime:
    """Return a recent daytime UTC timestamp (10:00-16:00) to avoid false off-hours alerts."""
    anchor = now.replace(hour=13, minute=30, second=0, microsecond=0)
    if anchor > now:
        anchor -= timedelta(days=1)
    return anchor


def _build_baseline_raw(now: datetime) -> list[dict[str, Any]]:
    anchor = _business_hours_anchor(now)
    employees = [
        ("m.popescu", "10.10.12.24", "WORKSTATION-07"),
        ("a.ionescu", "10.10.12.41", "WORKSTATION-14"),
        ("j.smith", "10.10.14.18", "DEV-LAPTOP-03"),
        ("d.georgescu", "172.16.8.55", "VPN-CLIENT-55"),
        ("employee", "10.10.12.19", "WORKSTATION-02"),
    ]
    events: list[dict[str, Any]] = []

    # Auth system normal logins
    for idx, (user, ip, host) in enumerate(employees):
        events.append(
            {
                "source": "auth_logs",
                "timestamp": (anchor - timedelta(minutes=55 - idx * 8)).isoformat(),
                "event_type": "login_success",
                "username": user,
                "src_ip": ip,
                "target_host": host,
                "auth_method": "sso_oidc" if idx % 2 == 0 else "ssh_key",
                "severity": "INFO",
            }
        )

    # Normal file activity (low entropy)
    normal_files = [
        ("m.popescu", "10.10.12.24", r"C:\Users\m.popescu\Documents\thesis_outline.docx", 4.12, "WINWORD.EXE"),
        ("j.smith", "10.10.14.18", "/home/j.smith/projects/api_server.py", 4.65, "code"),
        ("a.ionescu", "10.10.12.41", r"C:\Users\a.ionescu\Downloads\budget_2026.csv", 3.88, "excel.exe"),
        ("d.georgescu", "172.16.8.55", "/var/log/nginx/access.log", 4.41, "rsyslogd"),
    ]
    for idx, (user, ip, path, entropy, proc) in enumerate(normal_files):
        events.append(
            {
                "source": "file_monitor",
                "timestamp": (anchor - timedelta(minutes=42 - idx * 6)).isoformat(),
                "event_type": "file_modified",
                "user": user,
                "host_ip": ip,
                "file_path": path,
                "entropy": entropy,
                "process_name": proc,
                "severity": "INFO",
            }
        )

    # Benign URL checks
    benign_urls = [
        ("j.smith", "10.10.14.18", "https://docs.python.org/3/library/hashlib.html", 8),
        ("m.popescu", "10.10.12.24", "https://attack.mitre.org/techniques/T1110/", 12),
        ("employee", "10.10.12.19", "https://fastapi.tiangolo.com/tutorial/", 5),
    ]
    for idx, (user, ip, url, risk) in enumerate(benign_urls):
        events.append(
            {
                "source": "web_scanner",
                "timestamp": (anchor - timedelta(minutes=30 - idx * 5)).isoformat(),
                "event_type": "suspicious_url_report",
                "reported_by": user,
                "reporter_ip": ip,
                "url": url,
                "risk_score": risk,
                "verdict": "clean",
                "severity": "INFO",
            }
        )

    # Routine firewall events
    fw_rows = [
        ("10.10.14.18", "151.101.1.69", 443, "TCP", "allow", "INFO"),
        ("10.10.12.24", "10.10.1.10", 5432, "TCP", "allow", "INFO"),
        ("198.51.100.201", "203.0.113.10", 23, "TCP", "drop", "LOW"),
    ]
    for idx, (src, dst, port, proto, action, sev) in enumerate(fw_rows):
        events.append(
            {
                "source": "network_firewall",
                "timestamp": (anchor - timedelta(minutes=18 - idx * 4)).isoformat(),
                "firewall_action": action,
                "src_ip": src,
                "dst_ip": dst,
                "dst_port": port,
                "protocol": proto,
                "severity": sev,
            }
        )

    return events


def _build_brute_force_raw(now: datetime) -> list[dict[str, Any]]:
    attacker_ip = "185.220.101.42"
    target_host = "ssh-gw-01.corp.local"
    events: list[dict[str, Any]] = []

    # 1. Precursor reconnaissance port sweeps (matches Rule 6: port_scan >= 3 in 60s)
    scan_batches = [
        [21, 22, 23, 25, 80],
        [443, 445, 1433, 3306, 3389],
        [5432, 5900, 8080, 8443, 9200],
    ]
    for idx, ports in enumerate(scan_batches):
        events.append(
            {
                "source": "network_firewall",
                "timestamp": (now - timedelta(seconds=95 - idx * 12)).isoformat(),
                "event_type": "port_scan",
                "src_ip": attacker_ip,
                "dst_ip": "10.10.1.15",
                "ports": ports,
                "protocol": "TCP",
                "firewall_action": "drop",
                "severity": "MEDIUM",
            }
        )

    # 2. Rapid SSH/Web brute force login failures (matches Rule 1: >= 5 login_failed in 60s)
    targeted_users = ["root", "admin", "admin", "secops", "sysadmin", "admin", "deploy"]
    for idx, target_user in enumerate(targeted_users):
        events.append(
            {
                "source": "auth_logs",
                "timestamp": (now - timedelta(seconds=55 - idx * 5)).isoformat(),
                "event_type": "login_failed",
                "username": target_user,
                "src_ip": attacker_ip,
                "target_host": target_host,
                "auth_method": "ssh_password" if idx < 5 else "web_portal",
                "reason": "invalid_credentials",
            }
        )

    # 3. Successful compromise right after brute force (matches Rule 2: login_success within 120s)
    events.append(
        {
            "source": "auth_logs",
            "timestamp": (now - timedelta(seconds=8)).isoformat(),
            "event_type": "login_success",
            "username": "deploy",
            "src_ip": attacker_ip,
            "target_host": target_host,
            "auth_method": "ssh_password",
            "severity": "MEDIUM",
            "summary": "Successful SSH login for 'deploy' from 185.220.101.42 following repeated failures",
        }
    )

    return events


def _build_ransomware_burst_raw(now: datetime) -> list[dict[str, Any]]:
    host_ip = "10.10.24.108"
    actor = "m.popescu"
    proc = "svchost_upd.exe"
    events: list[dict[str, Any]] = []

    encrypted_targets = [
        (r"C:\Users\m.popescu\Finance\Q4_Payroll.xlsx.locked", 7.89),
        (r"C:\Users\m.popescu\Finance\Board_Deck_2026.pptx.locked", 7.94),
        (r"C:\Shared\Contracts\Vendor_Agreement_09.pdf.enc", 7.84),
        (r"C:\Shared\Contracts\Tax_Filings_2025.pdf.enc", 7.91),
        (r"C:\Shared\HR\Employee_Records_EU.csv.locked", 7.96),
        (r"C:\Shared\Accounting\Ledger_Backup.sqlite.locked", 7.98),
    ]
    for idx, (file_path, entropy) in enumerate(encrypted_targets):
        events.append(
            {
                "source": "file_monitor",
                "timestamp": (now - timedelta(seconds=26 - idx * 3)).isoformat(),
                "event_type": "high_entropy_write",
                "host_ip": host_ip,
                "hostname": "FINANCE-WS-04",
                "user": actor,
                "file_path": file_path,
                "entropy": entropy,
                "process_name": proc,
                "bytes_written": random.randint(120_000, 4_800_000),
            }
        )

    events.extend(
        [
            {
                "source": "file_monitor",
                "timestamp": (now - timedelta(seconds=7)).isoformat(),
                "event_type": "file_mass_modify",
                "host_ip": host_ip,
                "hostname": "FINANCE-WS-04",
                "user": actor,
                "directory": r"C:\Shared\Contracts",
                "files_affected": 38,
                "entropy": 7.92,
                "process_name": proc,
                "severity": "CRITICAL",
            },
            {
                "source": "file_monitor",
                "timestamp": (now - timedelta(seconds=5)).isoformat(),
                "event_type": "file_mass_modify",
                "host_ip": host_ip,
                "hostname": "FINANCE-WS-04",
                "user": actor,
                "directory": r"C:\Users\m.popescu\Finance",
                "files_affected": 27,
                "entropy": 7.87,
                "process_name": proc,
                "severity": "CRITICAL",
            },
            {
                "source": "file_monitor",
                "timestamp": (now - timedelta(seconds=3)).isoformat(),
                "event_type": "ransom_note_created",
                "host_ip": host_ip,
                "hostname": "FINANCE-WS-04",
                "user": actor,
                "file_path": r"C:\Users\m.popescu\Desktop\README_DECRYPT_NOW.txt",
                "entropy": 4.95,
                "process_name": proc,
                "severity": "CRITICAL",
            },
            {
                "source": "network_firewall",
                "timestamp": (now - timedelta(seconds=2)).isoformat(),
                "event_type": "connection_blocked",
                "src_ip": host_ip,
                "dst_ip": "91.219.236.18",
                "dst_port": 443,
                "protocol": "TCP",
                "firewall_action": "block",
                "severity": "HIGH",
                "summary": "Blocked suspected ransomware key-exchange beacon from FINANCE-WS-04 to 91.219.236.18:443",
            },
        ]
    )

    return events


def _build_phishing_wave_raw(now: datetime) -> list[dict[str, Any]]:
    phishing_reports = [
        (
            "m.popescu",
            "10.10.12.24",
            "https://micros0ft-login-verify.xyz/oauth2/authorize",
            94,
            "credential_harvesting",
            ["lookalike_domain", "newly_registered_tld"],
        ),
        (
            "a.ionescu",
            "10.10.12.41",
            "http://198.51.100.77/payroll-bonus-2026.exe",
            91,
            "malware_delivery",
            ["ip_literal_url", "executable_payload"],
        ),
        (
            "employee",
            "10.10.12.19",
            "https://dhl-parcel-customs-confirm.top/invoice?id=88412",
            82,
            "phishing",
            ["brand_impersonation", "suspicious_tld"],
        ),
        (
            "j.smith",
            "10.10.14.18",
            "https://vpn-sso-portal-reset.click/session",
            76,
            "credential_harvesting",
            ["vpn_lure"],
        ),
        (
            "d.georgescu",
            "172.16.8.55",
            "https://promo-newsletter-rewards.info/unsubscribe",
            44,
            "spam",
            ["marketing_tracker"],
        ),
        (
            "employee",
            "10.10.12.19",
            "https://cdn-assets-example.net/banner.png",
            22,
            "low_risk",
            ["false_alarm"],
        ),
    ]

    events: list[dict[str, Any]] = []
    for idx, (reporter, ip, url, score, category, extra_tags) in enumerate(phishing_reports):
        events.append(
            {
                "source": "web_scanner",
                "timestamp": (now - timedelta(minutes=14 - idx * 2)).isoformat(),
                "event_type": "suspicious_url_report",
                "reported_by": reporter,
                "reporter_ip": ip,
                "url": url,
                "risk_score": score,
                "category": category,
                "tags": extra_tags,
            }
        )

    events.extend(
        [
            {
                "source": "network_firewall",
                "timestamp": (now - timedelta(minutes=9)).isoformat(),
                "event_type": "connection_blocked",
                "src_ip": "10.10.12.41",
                "dst_ip": "198.51.100.77",
                "dst_port": 80,
                "protocol": "TCP",
                "firewall_action": "block",
                "severity": "HIGH",
                "summary": "Outbound HTTP download blocked to malicious phishing payload host 198.51.100.77",
            },
            {
                "source": "network_firewall",
                "timestamp": (now - timedelta(minutes=6)).isoformat(),
                "event_type": "connection_blocked",
                "src_ip": "10.10.12.24",
                "dst_ip": "203.0.113.89",
                "dst_port": 443,
                "protocol": "TCP",
                "firewall_action": "block",
                "severity": "MEDIUM",
                "summary": "Blocked outbound TLS connection to flagged credential-harvesting IP 203.0.113.89",
            },
        ]
    )

    return events


def _build_off_hours_privileged_raw(now: datetime) -> list[dict[str, Any]]:
    """Generate a privileged login explicitly inside 00:00-05:00 UTC for Rule 5 coverage."""
    off_hours_ts = now.replace(hour=2, minute=14, second=32, microsecond=0)
    if off_hours_ts > now:
        off_hours_ts -= timedelta(days=1)

    return [
        {
            "source": "auth_logs",
            "timestamp": off_hours_ts.isoformat(),
            "event_type": "login_success",
            "username": "sysadmin",
            "src_ip": "194.165.16.84",
            "target_host": "dc-primary-01.corp.local",
            "auth_method": "rdp",
            "severity": "MEDIUM",
            "summary": "Off-hours privileged RDP login by 'sysadmin' from 194.165.16.84 at 02:14 UTC",
        }
    ]


def generate_scenario_events(scenario: str) -> list[SecurityEvent]:
    """Generate normalized SecurityEvent objects for a named telemetry scenario."""
    if scenario not in VALID_SCENARIOS:
        raise ValueError(
            f"Unknown scenario {scenario!r}. Valid scenarios: {', '.join(VALID_SCENARIOS)}"
        )

    now = datetime.now(timezone.utc)
    if scenario == "baseline_traffic":
        raw_events = _build_baseline_raw(now)
    elif scenario == "brute_force":
        raw_events = _build_brute_force_raw(now)
    elif scenario == "ransomware_burst":
        raw_events = _build_ransomware_burst_raw(now)
    elif scenario == "phishing_wave":
        raw_events = _build_phishing_wave_raw(now)
    else:  # full_demo_dataset
        raw_events = (
            _build_baseline_raw(now)
            + _build_brute_force_raw(now)
            + _build_ransomware_burst_raw(now)
            + _build_phishing_wave_raw(now)
            + _build_off_hours_privileged_raw(now)
        )

    return normalize_events(raw_events)
