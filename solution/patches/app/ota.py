"""OTA firmware manifest signing, integrity, anti-rollback, and safe download (HARDENED).

IEC 62443-4-2 CR 3.4 / CR 3.14 & CWE-22 compliant:
- Enforces Ed25519 digital signature verification against the pinned OTA release public key.
- Verifies on-disk SHA-256 digest and byte size at registration, verification, and download time.
- Blocks firmware version rollback per target_model via semantic version comparison.
- Eliminates Path Traversal and symlink escape via strict allowlist regex + canonical containment.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import re
from pathlib import Path
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException

from app.audit import record_security_event
from app.auth import Principal
from app.db import get_connection, get_firmware_dir, get_ota_pubkey_path

_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def _require_auth(principal: Optional[Principal], resource: str) -> Principal:
    if principal is None:
        record_security_event(
            event_type="AUTH_FAILURE",
            severity="WARNING",
            actor_id="ANONYMOUS",
            plant_id="UNKNOWN",
            target_resource=resource,
            outcome="DENIED",
            detail={"reason": "unauthenticated_ota_access"},
        )
        raise HTTPException(status_code=401, detail="Authentication required")
    return principal


def canonical_ota_message(
    release_id: str,
    version: str,
    target_model: str,
    filename: str,
    sha256: str,
    size_bytes: int,
) -> bytes:
    return f"{release_id}|{version}|{target_model}|{filename}|{sha256}|{size_bytes}".encode("utf-8")


def _parse_semver(version: str) -> tuple[int, int, int]:
    m = _SEMVER_RE.match(version.strip())
    if not m:
        raise HTTPException(status_code=422, detail=f"Invalid semantic version: {version}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def _load_ota_public_key() -> Ed25519PublicKey:
    pub_path = get_ota_pubkey_path()
    if not pub_path.is_file():
        raise HTTPException(status_code=500, detail="OTA release public key missing")
    key = serialization.load_pem_public_key(pub_path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise HTTPException(status_code=500, detail="Configured OTA key is not Ed25519")
    return key


def _verify_ed25519_signature(
    release_id: str,
    version: str,
    target_model: str,
    filename: str,
    sha256: str,
    size_bytes: int,
    signature_b64: str,
) -> bool:
    try:
        sig_bytes = base64.b64decode(signature_b64.encode("ascii"), validate=True)
    except Exception:
        return False
    msg = canonical_ota_message(release_id, version, target_model, filename, sha256, size_bytes)
    pub_key = _load_ota_public_key()
    try:
        pub_key.verify(sig_bytes, msg)
        return True
    except InvalidSignature:
        return False


def _resolve_safe_firmware_path(actor: Principal, filename: str, resource: str) -> Path:
    if (
        not filename
        or "\x00" in filename
        or "/" in filename
        or "\\" in filename
        or ".." in filename
        or not _SAFE_FILENAME_RE.match(filename)
    ):
        record_security_event(
            event_type="OTA_PATH_TRAVERSAL_BLOCKED",
            severity="CRITICAL",
            actor_id=actor.principal_id,
            plant_id=actor.plant_id,
            target_resource=resource,
            outcome="DENIED",
            detail={"requested_filename": filename},
        )
        raise HTTPException(status_code=400, detail="Invalid firmware filename")

    base_dir = get_firmware_dir().resolve()
    candidate = base_dir / filename
    if candidate.is_symlink():
        record_security_event(
            event_type="OTA_PATH_TRAVERSAL_BLOCKED",
            severity="CRITICAL",
            actor_id=actor.principal_id,
            plant_id=actor.plant_id,
            target_resource=resource,
            outcome="DENIED",
            detail={"requested_filename": filename, "reason": "symlink_rejected"},
        )
        raise HTTPException(status_code=403, detail="Symlink firmware files are forbidden")

    resolved = candidate.resolve()
    try:
        resolved.relative_to(base_dir)
    except ValueError:
        record_security_event(
            event_type="OTA_PATH_TRAVERSAL_BLOCKED",
            severity="CRITICAL",
            actor_id=actor.principal_id,
            plant_id=actor.plant_id,
            target_resource=resource,
            outcome="DENIED",
            detail={"requested_filename": filename, "reason": "outside_firmware_root"},
        )
        raise HTTPException(status_code=403, detail="Path traversal blocked")

    if not resolved.is_file():
        raise HTTPException(status_code=404, detail="Firmware file not found")
    return resolved


def list_releases(principal: Optional[Principal]) -> list[dict[str, Any]]:
    _require_auth(principal, "ota/releases")
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT release_id, version, target_model, filename, sha256, size_bytes, verified, created_by, created_at "
            "FROM firmware_releases WHERE verified = 1 ORDER BY created_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def register_release(
    principal: Optional[Principal],
    release_id: str,
    version: str,
    target_model: str,
    filename: str,
    sha256: str,
    size_bytes: int,
    signature_b64: str,
) -> dict[str, Any]:
    actor = _require_auth(principal, f"ota/releases/{release_id}")
    if actor.role not in ("operator", "admin"):
        record_security_event(
            event_type="AUTHZ_DENIED",
            severity="WARNING",
            actor_id=actor.principal_id,
            plant_id=actor.plant_id,
            target_resource=f"ota/releases/{release_id}",
            outcome="DENIED",
            detail={"actor_role": actor.role},
        )
        raise HTTPException(status_code=403, detail="Only operators or admins may register OTA releases")

    new_ver = _parse_semver(version)
    fw_path = _resolve_safe_firmware_path(actor, filename, f"ota/releases/{release_id}")
    content = fw_path.read_bytes()
    actual_sha256 = hashlib.sha256(content).hexdigest()
    actual_size = len(content)

    if actual_size != int(size_bytes) or not hmac.compare_digest(actual_sha256, sha256.lower()):
        record_security_event(
            event_type="OTA_HASH_MISMATCH",
            severity="CRITICAL",
            actor_id=actor.principal_id,
            plant_id=actor.plant_id,
            target_resource=f"ota/releases/{release_id}",
            outcome="DENIED",
            detail={"filename": filename, "declared_size": size_bytes, "actual_size": actual_size},
        )
        raise HTTPException(status_code=422, detail="Firmware SHA-256 or byte size mismatch")

    if not _verify_ed25519_signature(
        release_id, version, target_model, filename, actual_sha256, actual_size, signature_b64
    ):
        record_security_event(
            event_type="OTA_SIGNATURE_INVALID",
            severity="CRITICAL",
            actor_id=actor.principal_id,
            plant_id=actor.plant_id,
            target_resource=f"ota/releases/{release_id}",
            outcome="DENIED",
            detail={"filename": filename, "version": version, "target_model": target_model},
        )
        raise HTTPException(status_code=403, detail="Invalid Ed25519 OTA manifest signature")

    conn = get_connection()
    try:
        existing_rows = conn.execute(
            "SELECT version FROM firmware_releases WHERE target_model = ? AND verified = 1",
            (target_model,),
        ).fetchall()
        for r in existing_rows:
            existing_ver = _parse_semver(str(r["version"]))
            if new_ver <= existing_ver:
                record_security_event(
                    event_type="OTA_ROLLBACK_BLOCKED",
                    severity="HIGH",
                    actor_id=actor.principal_id,
                    plant_id=actor.plant_id,
                    target_resource=f"ota/releases/{release_id}",
                    outcome="DENIED",
                    detail={"attempted_version": version, "existing_version": str(r["version"]), "target_model": target_model},
                )
                raise HTTPException(
                    status_code=409,
                    detail=f"Anti-rollback violation: version {version} <= existing {r['version']}",
                )

        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute(
            """INSERT INTO firmware_releases
            (release_id, version, target_model, filename, sha256, size_bytes, signature_b64, verified, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)""",
            (release_id, version, target_model, filename, actual_sha256, actual_size, signature_b64, actor.principal_id, now),
        )
        conn.commit()
    finally:
        conn.close()

    record_security_event(
        event_type="OTA_RELEASE_REGISTERED",
        severity="INFO",
        actor_id=actor.principal_id,
        plant_id=actor.plant_id,
        target_resource=release_id,
        outcome="SUCCESS",
        detail={"version": version, "target_model": target_model, "filename": filename, "sha256": actual_sha256},
    )
    return {
        "release_id": release_id,
        "version": version,
        "target_model": target_model,
        "filename": filename,
        "sha256": actual_sha256,
        "size_bytes": actual_size,
        "verified": True,
    }


def verify_release(principal: Optional[Principal], release_id: str) -> dict[str, Any]:
    actor = _require_auth(principal, f"ota/verify/{release_id}")
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM firmware_releases WHERE release_id = ?",
            (release_id,),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        raise HTTPException(status_code=404, detail="Release not found")

    fw_path = _resolve_safe_firmware_path(actor, str(row["filename"]), f"ota/verify/{release_id}")
    content = fw_path.read_bytes()
    actual_sha256 = hashlib.sha256(content).hexdigest()
    actual_size = len(content)

    sha_ok = actual_size == int(row["size_bytes"]) and hmac.compare_digest(actual_sha256, str(row["sha256"]).lower())
    sig_ok = _verify_ed25519_signature(
        str(row["release_id"]),
        str(row["version"]),
        str(row["target_model"]),
        str(row["filename"]),
        str(row["sha256"]),
        int(row["size_bytes"]),
        str(row["signature_b64"]),
    )

    if not sha_ok or not sig_ok:
        record_security_event(
            event_type="OTA_TAMPER_DETECTED",
            severity="CRITICAL",
            actor_id=actor.principal_id,
            plant_id=actor.plant_id,
            target_resource=release_id,
            outcome="DENIED",
            detail={"sha256_match": sha_ok, "signature_valid": sig_ok, "filename": str(row["filename"])},
        )
        raise HTTPException(status_code=409, detail="Firmware integrity or Ed25519 signature verification failed")

    return {
        "release_id": str(row["release_id"]),
        "version": str(row["version"]),
        "target_model": str(row["target_model"]),
        "filename": str(row["filename"]),
        "verified": True,
        "signature_valid": True,
        "sha256_match": True,
    }


def resolve_firmware_download(principal: Optional[Principal], filename: str) -> tuple[bytes, str]:
    actor = _require_auth(principal, f"ota/download/{filename}")
    fw_path = _resolve_safe_firmware_path(actor, filename, f"ota/download/{filename}")

    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM firmware_releases WHERE filename = ? AND verified = 1 ORDER BY created_at DESC LIMIT 1",
            (filename,),
        ).fetchone()
    finally:
        conn.close()

    if row is None:
        record_security_event(
            event_type="OTA_UNREGISTERED_DOWNLOAD_BLOCKED",
            severity="HIGH",
            actor_id=actor.principal_id,
            plant_id=actor.plant_id,
            target_resource=f"ota/download/{filename}",
            outcome="DENIED",
            detail={"filename": filename},
        )
        raise HTTPException(status_code=403, detail="Firmware image is not a verified release")

    content = fw_path.read_bytes()
    actual_sha256 = hashlib.sha256(content).hexdigest()
    actual_size = len(content)
    sha_ok = actual_size == int(row["size_bytes"]) and hmac.compare_digest(actual_sha256, str(row["sha256"]).lower())
    sig_ok = _verify_ed25519_signature(
        str(row["release_id"]),
        str(row["version"]),
        str(row["target_model"]),
        str(row["filename"]),
        str(row["sha256"]),
        int(row["size_bytes"]),
        str(row["signature_b64"]),
    )
    if not sha_ok or not sig_ok:
        record_security_event(
            event_type="OTA_TAMPER_DETECTED",
            severity="CRITICAL",
            actor_id=actor.principal_id,
            plant_id=actor.plant_id,
            target_resource=str(row["release_id"]),
            outcome="DENIED",
            detail={"sha256_match": sha_ok, "signature_valid": sig_ok, "filename": filename},
        )
        raise HTTPException(status_code=409, detail="Firmware binary failed live integrity/signature check")

    record_security_event(
        event_type="OTA_DOWNLOAD_AUTHORIZED",
        severity="INFO",
        actor_id=actor.principal_id,
        plant_id=actor.plant_id,
        target_resource=str(row["release_id"]),
        outcome="SUCCESS",
        detail={"filename": filename, "sha256": actual_sha256},
    )
    return content, fw_path.name
