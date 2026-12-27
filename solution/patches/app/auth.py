"""Per-device authentication and credential lifecycle management (HARDENED).

IEC 62443-4-2 CR 1.1 / CR 1.5 / CR 1.9 compliant:
- Hardcoded shared legacy secrets are permanently retired and rejected.
- Every device/operator/auditor/admin authenticates with a unique high-entropy bearer token
  stored solely as a SHA-256 digest in `device_credentials`.
- Constant-time digest comparison via `hmac.compare_digest`.
- Supports per-principal issuance, atomic rotation (revoking prior active credentials), and
  immediate revocation with tamper-evident security audit logging.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import secrets
import uuid
from dataclasses import dataclass
from typing import Optional

from fastapi import Header, HTTPException

from app.audit import record_security_event
from app.db import get_connection

ALLOWED_ROLES = {"device", "operator", "auditor", "admin"}


@dataclass
class Principal:
    principal_id: str
    principal_type: str
    plant_id: str
    role: str
    credential_id: str


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _generate_token() -> str:
    return "eg_tok_" + secrets.token_urlsafe(32)


def _extract_bearer(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token if token else None


def authenticate_token(token: Optional[str]) -> Optional[Principal]:
    if not token or len(token) < 16:
        return None
    candidate_hash = _hash_token(token)
    conn = get_connection()
    try:
        row = conn.execute(
            """SELECT credential_id, principal_id, principal_type, plant_id, role, token_hash, status, expires_at
            FROM device_credentials WHERE token_hash = ?""",
            (candidate_hash,),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        return None
    if not hmac.compare_digest(str(row["token_hash"]), candidate_hash):
        return None
    if str(row["status"]) != "active":
        record_security_event(
            event_type="AUTH_REVOKED_CREDENTIAL_BLOCKED",
            severity="WARNING",
            actor_id=str(row["principal_id"]),
            plant_id=str(row["plant_id"]),
            target_resource=str(row["credential_id"]),
            outcome="DENIED",
            detail={"status": str(row["status"])},
        )
        return None

    expires_at = row["expires_at"]
    if expires_at:
        now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if str(expires_at) <= now_iso:
            return None

    return Principal(
        principal_id=str(row["principal_id"]),
        principal_type=str(row["principal_type"]),
        plant_id=str(row["plant_id"]),
        role=str(row["role"]),
        credential_id=str(row["credential_id"]),
    )


def get_optional_principal(authorization: Optional[str] = Header(default=None)) -> Optional[Principal]:
    token = _extract_bearer(authorization)
    if token is None:
        return None
    principal = authenticate_token(token)
    if principal is None:
        record_security_event(
            event_type="AUTH_FAILURE",
            severity="WARNING",
            actor_id="UNKNOWN",
            plant_id="UNKNOWN",
            target_resource="auth/bearer",
            outcome="DENIED",
            detail={"reason": "invalid_or_revoked_token"},
        )
        raise HTTPException(status_code=401, detail="Invalid, expired, or revoked credential")
    return principal


def get_current_principal(authorization: Optional[str] = Header(default=None)) -> Principal:
    token = _extract_bearer(authorization)
    if token is None:
        record_security_event(
            event_type="AUTH_FAILURE",
            severity="WARNING",
            actor_id="ANONYMOUS",
            plant_id="UNKNOWN",
            target_resource="auth/bearer",
            outcome="DENIED",
            detail={"reason": "missing_bearer_token"},
        )
        raise HTTPException(status_code=401, detail="Missing or malformed Bearer token")
    principal = authenticate_token(token)
    if principal is None:
        record_security_event(
            event_type="AUTH_FAILURE",
            severity="WARNING",
            actor_id="UNKNOWN",
            plant_id="UNKNOWN",
            target_resource="auth/bearer",
            outcome="DENIED",
            detail={"reason": "invalid_or_revoked_token"},
        )
        raise HTTPException(status_code=401, detail="Invalid, expired, or revoked credential")
    return principal


def issue_credential(
    actor: Principal,
    principal_id: str,
    principal_type: str,
    plant_id: Optional[str],
    role: str,
) -> dict:
    if role not in ALLOWED_ROLES:
        raise HTTPException(status_code=422, detail=f"Unsupported role: {role}")

    target_plant = plant_id or ("*" if role in ("auditor", "admin") else "")
    if actor.role == "admin":
        pass
    elif actor.role == "operator":
        if role != "device" or target_plant != actor.plant_id:
            record_security_event(
                event_type="AUTHZ_DENIED",
                severity="WARNING",
                actor_id=actor.principal_id,
                plant_id=actor.plant_id,
                target_resource=f"credentials/issue/{principal_id}",
                outcome="DENIED",
                detail={"requested_role": role, "requested_plant": target_plant},
            )
            raise HTTPException(status_code=403, detail="Operators may only issue device credentials for their own plant")
    else:
        record_security_event(
            event_type="AUTHZ_DENIED",
            severity="WARNING",
            actor_id=actor.principal_id,
            plant_id=actor.plant_id,
            target_resource=f"credentials/issue/{principal_id}",
            outcome="DENIED",
            detail={"actor_role": actor.role},
        )
        raise HTTPException(status_code=403, detail="Insufficient privileges to issue credentials")

    if role in ("device", "operator") and (not target_plant or target_plant == "*"):
        raise HTTPException(status_code=422, detail="Device and operator credentials must bind to a specific plant_id")

    conn = get_connection()
    try:
        if role == "device":
            dev = conn.execute("SELECT plant_id FROM devices WHERE device_id = ?", (principal_id,)).fetchone()
            if not dev:
                raise HTTPException(status_code=404, detail="Device not found")
            if str(dev["plant_id"]) != target_plant:
                raise HTTPException(status_code=403, detail="Device plant mismatch")

        raw_token = _generate_token()
        token_hash = _hash_token(raw_token)
        cred_id = f"CRED-{principal_id}-{uuid.uuid4().hex[:8].upper()}"
        now = dt.datetime.now(dt.timezone.utc)
        issued_at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_at = (now + dt.timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")

        conn.execute(
            """INSERT INTO device_credentials
            (credential_id, principal_id, principal_type, plant_id, role, token_hash, status, issued_at, rotated_from, revoked_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, 'active', ?, NULL, NULL, ?)""",
            (cred_id, principal_id, principal_type, target_plant, role, token_hash, issued_at, expires_at),
        )
        conn.commit()
    finally:
        conn.close()

    record_security_event(
        event_type="CREDENTIAL_ISSUED",
        severity="INFO",
        actor_id=actor.principal_id,
        plant_id=target_plant,
        target_resource=cred_id,
        outcome="SUCCESS",
        detail={"principal_id": principal_id, "role": role},
    )
    return {
        "credential_id": cred_id,
        "principal_id": principal_id,
        "plant_id": target_plant,
        "role": role,
        "token": raw_token,
        "status": "active",
        "issued_at": issued_at,
        "expires_at": expires_at,
    }


def rotate_credential(actor: Principal, principal_id: Optional[str] = None) -> dict:
    target_principal = principal_id or actor.principal_id
    conn = get_connection()
    try:
        existing = conn.execute(
            """SELECT credential_id, principal_id, principal_type, plant_id, role
            FROM device_credentials
            WHERE principal_id = ? AND status = 'active'
            ORDER BY issued_at DESC LIMIT 1""",
            (target_principal,),
        ).fetchone()
        if existing is None:
            raise HTTPException(status_code=404, detail="No active credential found for principal")

        # Authorization check
        is_self = target_principal == actor.principal_id
        if not is_self:
            if actor.role == "admin":
                pass
            elif actor.role == "operator" and existing["role"] == "device" and existing["plant_id"] == actor.plant_id:
                pass
            else:
                record_security_event(
                    event_type="AUTHZ_DENIED",
                    severity="WARNING",
                    actor_id=actor.principal_id,
                    plant_id=actor.plant_id,
                    target_resource=f"credentials/rotate/{target_principal}",
                    outcome="DENIED",
                    detail={"target_plant": existing["plant_id"], "target_role": existing["role"]},
                )
                raise HTTPException(status_code=403, detail="Not authorized to rotate this credential")

        now = dt.datetime.now(dt.timezone.utc)
        now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_at = (now + dt.timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
        raw_token = _generate_token()
        token_hash = _hash_token(raw_token)
        new_cred_id = f"CRED-{target_principal}-{uuid.uuid4().hex[:8].upper()}"
        old_cred_id = str(existing["credential_id"])

        conn.execute("BEGIN IMMEDIATE;")
        conn.execute(
            "UPDATE device_credentials SET status = 'revoked', revoked_at = ? WHERE principal_id = ? AND status = 'active'",
            (now_iso, target_principal),
        )
        conn.execute(
            """INSERT INTO device_credentials
            (credential_id, principal_id, principal_type, plant_id, role, token_hash, status, issued_at, rotated_from, revoked_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?, NULL, ?)""",
            (
                new_cred_id,
                existing["principal_id"],
                existing["principal_type"],
                existing["plant_id"],
                existing["role"],
                token_hash,
                now_iso,
                old_cred_id,
                expires_at,
            ),
        )
        conn.commit()
    except HTTPException:
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    record_security_event(
        event_type="CREDENTIAL_ROTATED",
        severity="INFO",
        actor_id=actor.principal_id,
        plant_id=str(existing["plant_id"]),
        target_resource=new_cred_id,
        outcome="SUCCESS",
        detail={"principal_id": target_principal, "revoked_credential_id": old_cred_id},
    )
    return {
        "credential_id": new_cred_id,
        "principal_id": target_principal,
        "plant_id": str(existing["plant_id"]),
        "role": str(existing["role"]),
        "rotated_from": old_cred_id,
        "token": raw_token,
        "status": "active",
    }


def revoke_credential(actor: Principal, credential_id: str) -> dict:
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT credential_id, principal_id, plant_id, role, status FROM device_credentials WHERE credential_id = ?",
            (credential_id,),
        ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Credential not found")

        is_self = str(row["principal_id"]) == actor.principal_id
        if not is_self:
            if actor.role == "admin":
                pass
            elif actor.role == "operator" and row["role"] == "device" and row["plant_id"] == actor.plant_id:
                pass
            else:
                record_security_event(
                    event_type="AUTHZ_DENIED",
                    severity="WARNING",
                    actor_id=actor.principal_id,
                    plant_id=actor.plant_id,
                    target_resource=credential_id,
                    outcome="DENIED",
                    detail={"target_principal": row["principal_id"], "target_plant": row["plant_id"]},
                )
                raise HTTPException(status_code=403, detail="Not authorized to revoke this credential")

        now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute(
            "UPDATE device_credentials SET status = 'revoked', revoked_at = ? WHERE credential_id = ?",
            (now_iso, credential_id),
        )
        conn.commit()
    finally:
        conn.close()

    record_security_event(
        event_type="CREDENTIAL_REVOKED",
        severity="WARNING",
        actor_id=actor.principal_id,
        plant_id=str(row["plant_id"]),
        target_resource=credential_id,
        outcome="SUCCESS",
        detail={"principal_id": str(row["principal_id"])},
    )
    return {
        "credential_id": credential_id,
        "principal_id": str(row["principal_id"]),
        "status": "revoked",
        "revoked_by": actor.principal_id,
        "revoked_at": now_iso,
    }
