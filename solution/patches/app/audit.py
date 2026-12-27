"""Tamper-evident hash-chained security audit logging module (HARDENED)."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import re
import threading
from typing import Any, Optional

from fastapi import HTTPException

from app.db import get_audit_log_path, get_connection

GENESIS_HASH = "0" * 64
_AUDIT_LOCK = threading.Lock()

_SENSITIVE_KEY_RE = re.compile(
    r"(secret|token|password|passwd|private|auth|credential|api_key|master_key|pem)",
    re.IGNORECASE,
)
_SENSITIVE_VAL_RE = re.compile(
    r"(eg_tok_[A-Za-z0-9_-]+|Bearer\s+\S+|EDGEGUARD_LEGACY_SHARED_TOKEN_\S+|SYNTHETIC_(?:ENV|CANARY)_\S+|BEGIN\s+[A-Z ]*PRIVATE\s+KEY)",
    re.IGNORECASE,
)


def sanitize_detail(value: Any) -> Any:
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            if _SENSITIVE_KEY_RE.search(str(k)):
                cleaned[str(k)] = "[REDACTED]"
            else:
                cleaned[str(k)] = sanitize_detail(v)
        return cleaned
    if isinstance(value, list):
        return [sanitize_detail(v) for v in value]
    if isinstance(value, str):
        return _SENSITIVE_VAL_RE.sub("[REDACTED]", value)
    return value


def compute_audit_hash(
    seq_id: int,
    ts: str,
    event_type: str,
    severity: str,
    actor_id: str,
    plant_id: str,
    target_resource: str,
    outcome: str,
    detail_json: str,
    prev_hash: str,
) -> str:
    payload = "|".join(
        [
            str(seq_id),
            ts,
            event_type,
            severity,
            actor_id,
            plant_id,
            target_resource,
            outcome,
            detail_json,
            prev_hash,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_security_event(
    event_type: str,
    severity: str,
    actor_id: str,
    plant_id: str,
    target_resource: str,
    outcome: str,
    detail: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    safe_detail = sanitize_detail(detail or {})
    detail_json = json.dumps(safe_detail, sort_keys=True, separators=(",", ":"))

    with _AUDIT_LOCK:
        conn = get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            last = conn.execute(
                "SELECT seq_id, entry_hash FROM security_audit_log ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            if last is None:
                next_seq = 1
                prev_hash = GENESIS_HASH
            else:
                next_seq = int(last["seq_id"]) + 1
                prev_hash = str(last["entry_hash"])

            entry_hash = compute_audit_hash(
                next_seq,
                ts,
                event_type,
                severity,
                actor_id,
                plant_id,
                target_resource,
                outcome,
                detail_json,
                prev_hash,
            )
            conn.execute(
                """INSERT INTO security_audit_log
                (seq_id, ts, event_type, severity, actor_id, plant_id, target_resource, outcome, detail_json, prev_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    next_seq,
                    ts,
                    event_type,
                    severity,
                    actor_id,
                    plant_id,
                    target_resource,
                    outcome,
                    detail_json,
                    prev_hash,
                    entry_hash,
                ),
            )
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        record = {
            "seq_id": next_seq,
            "ts": ts,
            "event_type": event_type,
            "severity": severity,
            "actor_id": actor_id,
            "plant_id": plant_id,
            "target_resource": target_resource,
            "outcome": outcome,
            "detail_json": detail_json,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }
        log_path = get_audit_log_path()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
            fh.flush()
        return record


def list_audit_events(event_type: Optional[str] = None, limit: int = 100) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        if event_type:
            rows = conn.execute(
                "SELECT * FROM security_audit_log WHERE event_type = ? ORDER BY seq_id DESC LIMIT ?",
                (event_type, int(limit)),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM security_audit_log ORDER BY seq_id DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def verify_audit_chain() -> dict[str, Any]:
    conn = get_connection()
    try:
        rows = conn.execute("SELECT * FROM security_audit_log ORDER BY seq_id ASC").fetchall()
    finally:
        conn.close()

    if not rows:
        return {
            "valid": False,
            "checked_events": 0,
            "first_corrupted_seq_id": 1,
            "jsonl_consistent": False,
            "reason": "empty_audit_log",
        }

    expected_prev = GENESIS_HASH
    expected_seq = 1
    db_hashes: list[tuple[int, str]] = []

    for row in rows:
        seq_id = int(row["seq_id"])
        if seq_id != expected_seq:
            return {
                "valid": False,
                "checked_events": expected_seq - 1,
                "first_corrupted_seq_id": expected_seq,
                "jsonl_consistent": False,
                "reason": f"sequence_gap_or_deletion_at_{expected_seq}",
            }
        if not hmac.compare_digest(str(row["prev_hash"]), expected_prev):
            return {
                "valid": False,
                "checked_events": seq_id - 1,
                "first_corrupted_seq_id": seq_id,
                "jsonl_consistent": False,
                "reason": f"prev_hash_mismatch_at_{seq_id}",
            }
        recomputed = compute_audit_hash(
            seq_id,
            str(row["ts"]),
            str(row["event_type"]),
            str(row["severity"]),
            str(row["actor_id"]),
            str(row["plant_id"]),
            str(row["target_resource"]),
            str(row["outcome"]),
            str(row["detail_json"]),
            str(row["prev_hash"]),
        )
        if not hmac.compare_digest(recomputed, str(row["entry_hash"])):
            return {
                "valid": False,
                "checked_events": seq_id - 1,
                "first_corrupted_seq_id": seq_id,
                "jsonl_consistent": False,
                "reason": f"entry_hash_tampered_at_{seq_id}",
            }
        db_hashes.append((seq_id, recomputed))
        expected_prev = recomputed
        expected_seq += 1

    # Verify append-only JSONL mirror parity
    log_path = get_audit_log_path()
    if not log_path.exists():
        return {
            "valid": False,
            "checked_events": len(db_hashes),
            "first_corrupted_seq_id": 1,
            "jsonl_consistent": False,
            "reason": "audit_jsonl_missing",
        }

    lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if len(lines) != len(db_hashes):
        return {
            "valid": False,
            "checked_events": len(db_hashes),
            "first_corrupted_seq_id": min(len(lines), len(db_hashes)) + 1,
            "jsonl_consistent": False,
            "reason": f"jsonl_count_mismatch_db_{len(db_hashes)}_file_{len(lines)}",
        }

    for (seq_id, db_hash), raw_line in zip(db_hashes, lines):
        try:
            obj = json.loads(raw_line)
        except json.JSONDecodeError:
            return {
                "valid": False,
                "checked_events": seq_id - 1,
                "first_corrupted_seq_id": seq_id,
                "jsonl_consistent": False,
                "reason": f"jsonl_corrupt_json_at_{seq_id}",
            }
        recomputed_line = compute_audit_hash(
            int(obj.get("seq_id", -1)),
            str(obj.get("ts", "")),
            str(obj.get("event_type", "")),
            str(obj.get("severity", "")),
            str(obj.get("actor_id", "")),
            str(obj.get("plant_id", "")),
            str(obj.get("target_resource", "")),
            str(obj.get("outcome", "")),
            str(obj.get("detail_json", "")),
            str(obj.get("prev_hash", "")),
        )
        if int(obj.get("seq_id", -1)) != seq_id or not hmac.compare_digest(recomputed_line, db_hash) or not hmac.compare_digest(str(obj.get("entry_hash", "")), db_hash):
            return {
                "valid": False,
                "checked_events": seq_id - 1,
                "first_corrupted_seq_id": seq_id,
                "jsonl_consistent": False,
                "reason": f"jsonl_hash_mismatch_at_{seq_id}",
            }

    return {
        "valid": True,
        "checked_events": len(db_hashes),
        "first_corrupted_seq_id": None,
        "jsonl_consistent": True,
        "head_hash": expected_prev,
        "reason": "ok",
    }


def require_auditor_or_admin(principal: Any, resource: str) -> None:
    if principal is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    if principal.role not in ("auditor", "admin"):
        record_security_event(
            event_type="AUDIT_UNAUTHORIZED",
            severity="WARNING",
            actor_id=principal.principal_id,
            plant_id=principal.plant_id,
            target_resource=resource,
            outcome="DENIED",
            detail={"role": principal.role},
        )
        raise HTTPException(status_code=403, detail="Auditor or admin role required")
