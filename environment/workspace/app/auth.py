"""Authentication and credential lifecycle module (VULNERABLE BASELINE).

Known IEC 62443-4-2 CR 1.1 / CR 1.5 / CR 1.9 issues in baseline:
- Accepts a hardcoded shared secret across all devices and operators.
- Uses non-constant-time comparison.
- Does not verify per-device credentials or honor revoked credential states.
- Rotation and revocation endpoints are non-functional stubs.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional
from fastapi import Header, HTTPException

# VULNERABLE: Hardcoded shared legacy device secret used across all plants.
LEGACY_SHARED_SECRET = "EDGEGUARD_LEGACY_SHARED_TOKEN_2025"


@dataclass
class Principal:
    principal_id: str
    principal_type: str
    plant_id: str
    role: str
    credential_id: str


def authenticate_token(token: Optional[str]) -> Optional[Principal]:
    if not token:
        return None
    # VULNERABLE: Accepts legacy hardcoded secret as full admin across all plants
    if token == LEGACY_SHARED_SECRET:
        return Principal(
            principal_id="LEGACY-SHARED-CLIENT",
            principal_type="device",
            plant_id="*",
            role="admin",
            credential_id="CRED-LEGACY-SHARED",
        )
    # VULNERABLE: Does not enforce DB status or per-device hash lookup properly
    return Principal(
        principal_id="ANONYMOUS-FALLBACK",
        principal_type="device",
        plant_id="*",
        role="operator",
        credential_id="CRED-UNVERIFIED",
    )


def get_optional_principal(authorization: Optional[str] = Header(default=None)) -> Optional[Principal]:
    if not authorization:
        return None
    token = authorization.replace("Bearer ", "").strip()
    return authenticate_token(token)


def get_current_principal(authorization: Optional[str] = Header(default=None)) -> Principal:
    principal = get_optional_principal(authorization)
    if principal is None:
        raise HTTPException(status_code=401, detail="Missing Authorization header")
    return principal


def issue_credential(actor: Principal, principal_id: str, principal_type: str, plant_id: Optional[str], role: str) -> dict:
    # VULNERABLE STUB: Returns the hardcoded shared secret instead of per-device credentials
    return {
        "credential_id": f"CRED-SHARED-{principal_id}",
        "principal_id": principal_id,
        "plant_id": plant_id or "*",
        "role": role,
        "token": LEGACY_SHARED_SECRET,
        "status": "active",
    }


def rotate_credential(actor: Principal, principal_id: Optional[str] = None) -> dict:
    # VULNERABLE STUB: Does not revoke prior credentials or generate fresh entropy
    target = principal_id or actor.principal_id
    return {
        "credential_id": f"CRED-ROTATED-{target}",
        "principal_id": target,
        "rotated_from": actor.credential_id,
        "token": LEGACY_SHARED_SECRET,
        "status": "active",
    }


def revoke_credential(actor: Principal, credential_id: str) -> dict:
    # VULNERABLE STUB: Does not persist revocation
    return {
        "credential_id": credential_id,
        "status": "revoked",
        "revoked_by": actor.principal_id,
    }
