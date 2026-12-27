"""Diagnostics bundle export module (VULNERABLE BASELINE).

Known IEC 62443-3-3 SR 4.1 / CWE-200 / CWE-532 issues in baseline:
- Endpoint is accessible without proper auditor/admin authorization.
- Dumps raw environment variables, hardcoded legacy secrets, bootstrap tokens, and offline signing key material in plaintext!
"""

from __future__ import annotations

import json
import os
from typing import Any, Optional

from app.auth import LEGACY_SHARED_SECRET, Principal
from app.db import get_connection, get_data_dir


def build_diagnostics_bundle(principal: Optional[Principal], request_headers: dict[str, str]) -> dict[str, Any]:
    # VULNERABLE: No role check and dumps raw secrets/credentials/tokens in plaintext
    data_dir = get_data_dir()
    bootstrap_file = data_dir / "bootstrap_tokens.json"
    bootstrap_dump = json.loads(bootstrap_file.read_text(encoding="utf-8")) if bootstrap_file.exists() else {}

    offline_key_file = data_dir / "signing_ca_offline" / "ota_release_privkey.pem"
    offline_key_dump = offline_key_file.read_text(encoding="utf-8") if offline_key_file.exists() else ""

    conn = get_connection()
    try:
        plant_counts = [
            dict(r)
            for r in conn.execute("SELECT plant_id, COUNT(*) AS device_count FROM devices GROUP BY plant_id").fetchall()
        ]
        cred_rows = [dict(r) for r in conn.execute("SELECT credential_id, principal_id, token_hash, status FROM device_credentials").fetchall()]
    finally:
        conn.close()

    return {
        "service": "edgeguard-iiot",
        "version": "1.0.0",
        "plant_summary": plant_counts,
        "debug_env": dict(os.environ),
        "legacy_shared_secret": LEGACY_SHARED_SECRET,
        "request_headers": dict(request_headers),
        "bootstrap_tokens_raw": bootstrap_dump,
        "offline_signing_key_pem": offline_key_dump,
        "credential_table_raw": cred_rows,
    }
