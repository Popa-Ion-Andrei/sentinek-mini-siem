"""Event normalization pipeline converting heterogeneous logs into SecurityEvent rows."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from app.models import SecurityEvent

CANONICAL_SOURCES = {
    "auth_system",
    "file_monitor",
    "web_analyzer",
    "firewall",
}

SOURCE_ALIASES = {
    "auth_logs": "auth_system",
    "auth_log": "auth_system",
    "auth_system": "auth_system",
    "auth": "auth_system",
    "sshd": "auth_system",
    "pam": "auth_system",
    "iam": "auth_system",
    "identity": "auth_system",
    "file_monitor": "file_monitor",
    "fim": "file_monitor",
    "filesystem": "file_monitor",
    "fs_monitor": "file_monitor",
    "edr_file": "file_monitor",
    "web_scanner": "web_analyzer",
    "web_analyzer": "web_analyzer",
    "url_scanner": "web_analyzer",
    "phishing_reporter": "web_analyzer",
    "waf": "web_analyzer",
    "web": "web_analyzer",
    "network_firewall": "firewall",
    "firewall": "firewall",
    "fw": "firewall",
    "netfilter": "firewall",
    "iptables": "firewall",
    "network": "firewall",
}

EVENT_TYPE_ALIASES = {
    "auth_failed": "login_failed",
    "failed_login": "login_failed",
    "login_failure": "login_failed",
    "ssh_failed": "login_failed",
    "authentication_failure": "login_failed",
    "login_failed": "login_failed",
    "auth_success": "login_success",
    "successful_login": "login_success",
    "login_succeeded": "login_success",
    "ssh_accepted": "login_success",
    "authentication_success": "login_success",
    "login_success": "login_success",
    "mass_modify": "file_mass_modify",
    "mass_file_modify": "file_mass_modify",
    "bulk_modify": "file_mass_modify",
    "file_mass_modify": "file_mass_modify",
    "entropy_write": "high_entropy_write",
    "encrypted_write": "high_entropy_write",
    "high_entropy_file": "high_entropy_write",
    "high_entropy_write": "high_entropy_write",
    "phishing_report": "suspicious_url_report",
    "malicious_url": "suspicious_url_report",
    "url_report": "suspicious_url_report",
    "suspicious_url": "suspicious_url_report",
    "suspicious_url_report": "suspicious_url_report",
    "port_sweep": "port_scan",
    "syn_scan": "port_scan",
    "network_scan": "port_scan",
    "port_scan": "port_scan",
    "fw_block": "connection_blocked",
    "blocked": "connection_blocked",
    "drop": "connection_blocked",
    "deny": "connection_blocked",
    "connection_blocked": "connection_blocked",
    "fw_allow": "connection_allowed",
    "allowed": "connection_allowed",
    "accept": "connection_allowed",
    "permit": "connection_allowed",
    "connection_allowed": "connection_allowed",
}

SEVERITY_ALIASES = {
    "info": "INFO",
    "informational": "INFO",
    "notice": "INFO",
    "low": "LOW",
    "medium": "MEDIUM",
    "med": "MEDIUM",
    "warn": "MEDIUM",
    "warning": "MEDIUM",
    "high": "HIGH",
    "err": "HIGH",
    "error": "HIGH",
    "alert": "HIGH",
    "critical": "CRITICAL",
    "crit": "CRITICAL",
    "fatal": "CRITICAL",
}

PRIVILEGED_USERS = {"admin", "root", "sysadmin", "secops", "dbadmin", "administrator"}
RANSOM_EXTENSIONS = (".locked", ".enc", ".crypt", ".crypted", ".encrypted", ".wnry")


def _first_present(payload: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        val = payload.get(key)
        if val is not None and val != "":
            return val
    return None


def _to_float(value: Any) -> float | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def _to_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        try:
            return int(float(value.strip()))
        except ValueError:
            return None
    return None


def _parse_list(value: Any) -> list[Any]:
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            try:
                parsed = json.loads(stripped)
                if isinstance(parsed, list):
                    return parsed
            except json.JSONDecodeError:
                pass
        return [item.strip() for item in stripped.split(",") if item.strip()]
    return [value]


def parse_timestamp(value: Any) -> datetime:
    """Parse ISO strings, Unix epochs, or common datetime formats into UTC-aware datetime."""
    if value is None or value == "":
        return datetime.now(timezone.utc)

    if isinstance(value, datetime):
        return (
            value.replace(tzinfo=timezone.utc)
            if value.tzinfo is None
            else value.astimezone(timezone.utc)
        )

    if isinstance(value, (int, float)):
        epoch = float(value)
        if epoch > 1e12:
            epoch /= 1000.0
        return datetime.fromtimestamp(epoch, tz=timezone.utc)

    if isinstance(value, str):
        text = value.strip()
        if not text:
            return datetime.now(timezone.utc)

        numeric = _to_float(text)
        if numeric is not None:
            if numeric > 1e12:
                numeric /= 1000.0
            return datetime.fromtimestamp(numeric, tz=timezone.utc)

        iso_candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
        try:
            dt = datetime.fromisoformat(iso_candidate)
            return (
                dt.replace(tzinfo=timezone.utc)
                if dt.tzinfo is None
                else dt.astimezone(timezone.utc)
            )
        except ValueError:
            pass

        for fmt in (
            "%Y-%m-%d %H:%M:%S.%f",
            "%Y-%m-%d %H:%M:%S",
            "%Y/%m/%d %H:%M:%S",
        ):
            try:
                return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue

    raise ValueError(f"Invalid timestamp format: {value!r}")


def normalize_source(raw: dict[str, Any], default_source: str | None = None) -> str:
    """Resolve raw source name or auto-detect source from payload attributes."""
    raw_source = _first_present(raw, ("source", "log_source", "sensor", "collector"))
    if raw_source is None:
        raw_source = default_source

    if raw_source is not None:
        key = str(raw_source).strip().lower().replace("-", "_").replace(" ", "_")
        if key in SOURCE_ALIASES:
            return SOURCE_ALIASES[key]
        raise ValueError(f"Unsupported event source: {raw_source!r}")

    # Auto-detect from telemetry structure when source is omitted
    if any(
        k in raw
        for k in ("entropy", "file_path", "path", "files_affected", "modified_count", "process_name")
    ):
        return "file_monitor"
    if any(k in raw for k in ("url", "target_url", "risk_score", "phishing_score", "http_method")):
        return "web_analyzer"
    if any(
        k in raw
        for k in ("dst_port", "ports", "scanned_ports", "protocol", "firewall_action")
    ):
        return "firewall"
    if any(k in raw for k in ("username", "user", "auth_method", "login_result", "status")):
        return "auth_system"

    raise ValueError("Unable to determine event source; provide 'source' field")


def normalize_event_type(raw: dict[str, Any], source: str) -> str:
    """Map raw event/action fields to canonical SIEM event_type strings."""
    raw_type = _first_present(raw, ("event_type", "event", "alert_type", "type"))
    if raw_type is not None:
        normalized = str(raw_type).strip().lower().replace("-", "_").replace(" ", "_")
        return EVENT_TYPE_ALIASES.get(normalized, normalized)

    # Infer event_type from source-specific fields when omitted
    if source == "auth_system":
        status_val = str(
            _first_present(raw, ("status", "result", "outcome", "action")) or ""
        ).lower()
        if status_val in {"fail", "failed", "failure", "denied", "invalid", "rejected"}:
            return "login_failed"
        if status_val in {"success", "succeeded", "ok", "accepted", "allowed"}:
            return "login_success"
        return "auth_event"

    if source == "file_monitor":
        entropy = _to_float(raw.get("entropy"))
        files_affected = _to_int(_first_present(raw, ("files_affected", "modified_count")))
        if entropy is not None and entropy >= 7.0:
            return "high_entropy_write"
        if files_affected is not None and files_affected >= 3:
            return "file_mass_modify"
        return "file_modified"

    if source == "web_analyzer":
        if any(k in raw for k in ("url", "target_url", "risk_score")):
            return "suspicious_url_report"
        return "web_scan_event"

    if source == "firewall":
        ports = _parse_list(_first_present(raw, ("ports", "scanned_ports")))
        port_count = _to_int(raw.get("port_count")) or len(ports)
        if port_count >= 3:
            return "port_scan"
        fw_action = str(
            _first_present(raw, ("firewall_action", "action", "disposition")) or ""
        ).lower()
        if fw_action in {"block", "blocked", "drop", "dropped", "deny", "denied"}:
            return "connection_blocked"
        return "connection_allowed"

    return "generic_event"


def normalize_severity(
    raw: dict[str, Any],
    source: str,
    event_type: str,
    username_actor: str | None,
) -> str:
    """Resolve canonical severity ('INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL')."""
    raw_sev = _first_present(raw, ("severity", "level", "priority"))
    if raw_sev is not None:
        sev_key = str(raw_sev).strip().lower()
        if sev_key in SEVERITY_ALIASES:
            return SEVERITY_ALIASES[sev_key]

    entropy = _to_float(raw.get("entropy"))
    risk_score = _to_float(_first_present(raw, ("risk_score", "phishing_score")))
    files_affected = _to_int(_first_present(raw, ("files_affected", "modified_count")))
    ports = _parse_list(_first_present(raw, ("ports", "scanned_ports")))

    if event_type == "high_entropy_write":
        if entropy is not None and entropy >= 7.5:
            return "CRITICAL"
        return "HIGH"

    if event_type == "file_mass_modify":
        if files_affected is not None and files_affected >= 20:
            return "CRITICAL"
        return "HIGH"

    if event_type == "ransom_note_created":
        return "CRITICAL"

    if event_type == "suspicious_url_report":
        if risk_score is not None:
            if risk_score >= 85:
                return "CRITICAL"
            if risk_score >= 70:
                return "HIGH"
            if risk_score >= 40:
                return "MEDIUM"
            return "LOW"
        return "MEDIUM"

    if event_type == "login_failed":
        if username_actor and username_actor.lower() in PRIVILEGED_USERS:
            return "MEDIUM"
        return "LOW"

    if event_type == "login_success":
        return "INFO"

    if event_type == "port_scan":
        if len(ports) >= 20:
            return "HIGH"
        return "MEDIUM"

    if event_type == "connection_blocked":
        return "LOW"

    if source == "firewall" and event_type == "outbound_c2_beacon":
        return "HIGH"

    return "INFO"


def _extract_target_resource(raw: dict[str, Any], source: str) -> str | None:
    explicit = raw.get("target_resource")
    if explicit is not None and explicit != "":
        return str(explicit)

    if source == "file_monitor":
        val = _first_present(raw, ("file_path", "path", "directory", "filename"))
        return str(val) if val is not None else None

    if source == "web_analyzer":
        val = _first_present(raw, ("url", "target_url", "domain", "endpoint", "host"))
        return str(val) if val is not None else None

    if source == "firewall":
        dst_ip = _first_present(raw, ("dst_ip", "dest_ip", "target_ip", "destination_ip"))
        dst_port = _first_present(raw, ("dst_port", "dest_port", "port"))
        ports = _parse_list(_first_present(raw, ("ports", "scanned_ports")))
        if dst_ip and dst_port is not None:
            return f"{dst_ip}:{dst_port}"
        if dst_ip and ports:
            preview = ",".join(str(p) for p in ports[:6])
            suffix = "..." if len(ports) > 6 else ""
            return f"{dst_ip} [ports:{preview}{suffix}]"
        if dst_ip:
            return str(dst_ip)
        if ports:
            return f"ports:{','.join(str(p) for p in ports[:8])}"
        return None

    val = _first_present(raw, ("target_host", "hostname", "host", "service", "endpoint"))
    return str(val) if val is not None else None


def _build_summary(
    raw: dict[str, Any],
    source: str,
    event_type: str,
    source_ip: str | None,
    username_actor: str | None,
    target_resource: str | None,
) -> str:
    explicit = _first_present(raw, ("summary", "message", "description", "msg"))
    if explicit is not None:
        return str(explicit)

    actor = username_actor or "unknown"
    src = source_ip or "unknown-ip"
    target = target_resource or "unknown-target"

    if source == "auth_system":
        method = _first_present(raw, ("auth_method", "protocol", "service")) or "auth"
        return f"{event_type.replace('_', ' ').title()} ({method}) for '{actor}' from {src} on {target}"

    if source == "file_monitor":
        entropy = _to_float(raw.get("entropy"))
        proc = raw.get("process_name")
        extra = []
        if entropy is not None:
            extra.append(f"entropy={entropy:.2f}")
        if proc:
            extra.append(f"proc={proc}")
        suffix = f" ({', '.join(extra)})" if extra else ""
        return f"File event '{event_type}' on {target} by '{actor}'{suffix}"

    if source == "web_analyzer":
        risk = _to_float(_first_present(raw, ("risk_score", "phishing_score")))
        risk_str = f" [risk={risk:.0f}]" if risk is not None else ""
        return f"Web analyzer '{event_type}'{risk_str}: {target} reported by '{actor}' ({src})"

    if source == "firewall":
        proto = raw.get("protocol") or "TCP"
        return f"Firewall '{event_type}' ({proto}) from {src} -> {target}"

    return f"Security event {event_type} from {source}"


def _build_tags(
    raw: dict[str, Any],
    source: str,
    event_type: str,
    username_actor: str | None,
    target_resource: str | None,
) -> list[str]:
    tags: list[str] = [f"source:{source}", f"event:{event_type}"]

    if username_actor and username_actor.lower() in PRIVILEGED_USERS:
        tags.append("privileged_account")

    protocol = _first_present(raw, ("protocol", "auth_method"))
    if protocol:
        tags.append(f"proto:{str(protocol).lower()}")

    entropy = _to_float(raw.get("entropy"))
    if entropy is not None and entropy >= 7.5:
        tags.append("high_entropy")
        tags.append("mitre_candidate:T1486")

    if target_resource and any(
        target_resource.lower().endswith(ext) for ext in RANSOM_EXTENSIONS
    ):
        tags.append("ransomware_extension")

    risk_score = _to_float(_first_present(raw, ("risk_score", "phishing_score")))
    if risk_score is not None and risk_score >= 70:
        tags.append("high_risk_url")
        tags.append("mitre_candidate:T1566")

    if event_type == "login_failed":
        tags.append("auth_failure")
        tags.append("mitre_candidate:T1110")
    elif event_type == "port_scan":
        tags.append("reconnaissance")
        tags.append("mitre_candidate:T1046")

    for custom_tag in _parse_list(raw.get("tags")):
        tag_str = str(custom_tag).strip()
        if tag_str:
            tags.append(tag_str)

    # Preserve deterministic order while deduplicating
    return list(dict.fromkeys(tags))


def _coerce_raw_payload(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize numeric/list values when raw events arrive from CSV strings."""
    cleaned = dict(raw)
    for float_key in ("entropy", "risk_score", "phishing_score"):
        if float_key in cleaned and isinstance(cleaned[float_key], str):
            parsed = _to_float(cleaned[float_key])
            if parsed is not None:
                cleaned[float_key] = parsed

    for int_key in ("dst_port", "src_port", "files_affected", "modified_count", "port_count"):
        if int_key in cleaned and isinstance(cleaned[int_key], str):
            parsed_int = _to_int(cleaned[int_key])
            if parsed_int is not None:
                cleaned[int_key] = parsed_int

    for list_key in ("ports", "scanned_ports"):
        if list_key in cleaned and isinstance(cleaned[list_key], str):
            items = _parse_list(cleaned[list_key])
            coerced = [_to_int(item) if _to_int(item) is not None else item for item in items]
            cleaned[list_key] = coerced

    return cleaned


def normalize_event(
    raw_event: dict[str, Any], default_source: str | None = None
) -> SecurityEvent:
    """Convert one heterogeneous raw event dict into an unsaved SecurityEvent ORM object."""
    if not isinstance(raw_event, dict) or not raw_event:
        raise ValueError("Each event must be a non-empty JSON object")

    raw = _coerce_raw_payload(raw_event)
    source = normalize_source(raw, default_source=default_source)
    timestamp = parse_timestamp(
        _first_present(
            raw, ("timestamp", "@timestamp", "event_time", "time", "created_at", "date")
        )
    )
    event_type = normalize_event_type(raw, source)

    raw_ip = _first_present(
        raw,
        (
            "source_ip",
            "src_ip",
            "client_ip",
            "remote_ip",
            "ip",
            "host_ip",
            "reporter_ip",
            "attacker_ip",
        ),
    )
    source_ip = str(raw_ip).strip() if raw_ip is not None else None

    raw_actor = _first_present(
        raw,
        (
            "username_actor",
            "username",
            "user",
            "actor",
            "account",
            "process_user",
            "reported_by",
            "email",
        ),
    )
    username_actor = str(raw_actor).strip() if raw_actor is not None else None

    target_resource = _extract_target_resource(raw, source)
    severity = normalize_severity(raw, source, event_type, username_actor)
    summary = _build_summary(
        raw, source, event_type, source_ip, username_actor, target_resource
    )
    tags = _build_tags(raw, source, event_type, username_actor, target_resource)

    return SecurityEvent(
        timestamp=timestamp,
        source=source,
        event_type=event_type,
        severity=severity,
        source_ip=source_ip,
        username_actor=username_actor,
        target_resource=target_resource,
        summary=summary,
        raw_payload=json.dumps(raw, default=str),
        normalized_tags=json.dumps(tags),
    )


def normalize_events(
    raw_events: list[dict[str, Any]], default_source: str | None = None
) -> list[SecurityEvent]:
    """Normalize a batch of raw event dictionaries into SecurityEvent ORM instances."""
    return [normalize_event(item, default_source=default_source) for item in raw_events]
