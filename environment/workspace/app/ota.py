"""OTA firmware manifest and image distribution module (VULNERABLE BASELINE).

Known IEC 62443-4-2 CR 3.4 / CR 3.14 / CWE-22 issues in baseline:
- Registers firmware releases WITHOUT verifying Ed25519 digital signatures or SHA-256 hashes.
- Allows firmware version rollback to older versions.
- Download endpoint directly joins user-supplied filename to FIRMWARE_DIR, exposing Path Traversal.
"""

from __future__ import annotations

import datetime as dt
import os
from typing import Any, Optional

from fastapi import HTTPException

from app.auth import Principal
from app.db import get_connection, get_firmware_dir


def list_releases(principal: Optional[Principal]) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT release_id, version, target_model, filename, sha256, size_bytes, verified, created_by, created_at "
            "FROM firmware_releases ORDER BY created_at DESC"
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
    # VULNERABLE: Accepts unsigned/forged/mismatched/rollback firmware without checks
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    actor_id = principal.principal_id if principal else "ANONYMOUS"
    conn = get_connection()
    try:
        conn.execute(
            """INSERT OR REPLACE INTO firmware_releases
            (release_id, version, target_model, filename, sha256, size_bytes, signature_b64, verified, created_by, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (release_id, version, target_model, filename, sha256, size_bytes, signature_b64, 1, actor_id, now),
        )
        conn.commit()
        return {
            "release_id": release_id,
            "version": version,
            "target_model": target_model,
            "filename": filename,
            "verified": True,
        }
    finally:
        conn.close()


def verify_release(principal: Optional[Principal], release_id: str) -> dict[str, Any]:
    # VULNERABLE: Trusts DB row blindly without verifying Ed25519 signature or on-disk SHA-256
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM firmware_releases WHERE release_id = ?",
            (release_id,),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Release not found")
        return {
            "release_id": row["release_id"],
            "version": row["version"],
            "verified": True,
            "signature_valid": True,
            "sha256_match": True,
        }
    finally:
        conn.close()


def resolve_firmware_download(principal: Optional[Principal], filename: str) -> tuple[bytes, str]:
    # VULNERABLE: Direct path join allows `../secrets/plant_master_vault.txt` Path Traversal!
    target = os.path.join(str(get_firmware_dir()), filename)
    if not os.path.isfile(target):
        raise HTTPException(status_code=404, detail="Firmware file not found")
    with open(target, "rb") as fh:
        return fh.read(), os.path.basename(target)
