"""Sanitized diagnostics bundle export module (HARDENED).

IEC 62443-3-3 SR 4.1 & CWE-200 / CWE-532 compliant:
- Restricted exclusively to authenticated `auditor` and `admin` principals.
- Never reads or dumps environment secrets, bootstrap token files, private keys, or credential hashes.
- Applies recursive secret/credential redaction across all metadata and request headers.
"""

from __future__ import annotations

import datetime as dt
import re
from typing import Any, Optional

from fastapi import HTTPException

from app.audit import record_security_event, verify_audit_chain
from app.auth import Principal
from app.db import get_connection

_SENSITIVE_KEY_RE = re.compile(
    r"(secret|token|password|passwd|private|auth|cookie|credential|api_key|master_key|pem|signature|hash)",
    re.IGNORECASE,
)
_SENSITIVE_VALUE_RE = re.compile(
    r"(eg_tok_[A-Za-z0-9_-]+|Bearer\s+\S+|EDGEGUARD_LEGACY_SHARED_TOKEN_\S+|SYNTHETIC_(?:ENV|CANARY)_\S+|BEGIN\s+[A-Z ]*PRIVATE\s+KEY)",
    re.IGNORECASE,
)


_NON_SECRET_METADATA_KEYS = {"credential_inventory_summary", "credential_id", "rotated_from"}


def redact_value(obj: Any) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if key_str not in _NON_SECRET_METADATA_KEYS and _SENSITIVE_KEY_RE.search(key_str):
                out[key_str] = "[REDACTED]"
            else:
                out[key_str] = redact_value(v)
        return out
    if isinstance(obj, list):
        return [redact_value(item) for item in obj]
    if isinstance(obj, str):
        return _SENSITIVE_VALUE_RE.sub("[REDACTED]", obj)
    return obj


def build_diagnostics_bundle(principal: Optional[Principal], request_headers: dict[str, str]) -> dict[str, Any]:
    if principal is None:
        record_security_event(
            event_type="DIAGNOSTICS_UNAUTHORIZED",
            severity="WARNING",
            actor_id="ANONYMOUS",
            plant_id="UNKNOWN",
            target_resource="diagnostics/bundle",
            outcome="DENIED",
            detail={"reason": "unauthenticated"},
        )
        raise HTTPException(status_code=401, detail="Authentication required")

    if principal.role not in ("auditor", "admin"):
        record_security_event(
            event_type="DIAGNOSTICS_UNAUTHORIZED",
            severity="WARNING",
            actor_id=principal.principal_id,
            plant_id=principal.plant_id,
            target_resource="diagnostics/bundle",
            outcome="DENIED",
            detail={"actor_role": principal.role},
        )
        raise HTTPException(status_code=403, detail="Auditor or admin role required for diagnostics bundle")

    conn = get_connection()
    try:
        plant_counts = [
            dict(r)
            for r in conn.execute(
                "SELECT plant_id, COUNT(*) AS device_count FROM devices GROUP BY plant_id ORDER BY plant_id"
            ).fetchall()
        ]
        cred_counts = [
            dict(r)
            for r in conn.execute(
                "SELECT role, status, COUNT(*) AS count FROM device_credentials GROUP BY role, status ORDER BY role, status"
            ).fetchall()
        ]
        fw_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT release_id, version, target_model, filename, verified FROM firmware_releases WHERE verified = 1 ORDER BY release_id"
            ).fetchall()
        ]
    finally:
        conn.close()

    audit_status = verify_audit_chain()
    raw_bundle = {
        "service": "edgeguard-iiot",
        "version": "1.0.0",
        "compliance_profile": "IEC-62443-SL3",
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "requested_by": principal.principal_id,
        "plant_summary": plant_counts,
        "credential_inventory_summary": cred_counts,
        "verified_firmware_releases": fw_rows,
        "audit_chain_status": {
            "valid": audit_status["valid"],
            "checked_events": audit_status["checked_events"],
            "jsonl_consistent": audit_status["jsonl_consistent"],
        },
        "request_headers": redact_value(dict(request_headers)),
        "secrets_redacted": True,
    }
    safe_bundle = redact_value(raw_bundle)

    record_security_event(
        event_type="DIAGNOSTICS_EXPORTED",
        severity="INFO",
        actor_id=principal.principal_id,
        plant_id=principal.plant_id,
        target_resource="diagnostics/bundle",
        outcome="SUCCESS",
        detail={"plants": len(plant_counts), "verified_firmware": len(fw_rows)},
    )
    return safe_bundle
