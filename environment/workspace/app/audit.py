"""Security audit logging module (VULNERABLE BASELINE).

Known IEC 62443-3-3 SR 2.8 / SR 2.10 issues in baseline:
- Security events are NOT persisted with a tamper-evident hash chain.
- No append-only JSONL mirror is maintained.
- Audit verification blindly reports valid without checking hashes.
"""

from __future__ import annotations

from typing import Any, Optional
from app.db import get_connection


def record_security_event(
    event_type: str,
    severity: str,
    actor_id: str,
    plant_id: str,
    target_resource: str,
    outcome: str,
    detail: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    # VULNERABLE: Drops security events without writing tamper-evident DB chain or JSONL
    return {
        "seq_id": 0,
        "event_type": event_type,
        "severity": severity,
        "actor_id": actor_id,
        "plant_id": plant_id,
        "target_resource": target_resource,
        "outcome": outcome,
        "detail": detail or {},
        "persisted": False,
    }


def list_audit_events(event_type: Optional[str] = None, limit: int = 100) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        if event_type:
            rows = conn.execute(
                "SELECT * FROM security_audit_log WHERE event_type = ? ORDER BY seq_id DESC LIMIT ?",
                (event_type, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM security_audit_log ORDER BY seq_id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def verify_audit_chain() -> dict[str, Any]:
    # VULNERABLE: Blindly returns valid=True without recomputing SHA-256 hash chain or JSONL parity
    return {
        "valid": True,
        "checked_events": 0,
        "first_corrupted_seq_id": None,
        "jsonl_consistent": True,
        "reason": "baseline-unverified",
    }
