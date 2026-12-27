"""Milestone M1 Checkpoint: Per-device auth, rotation & revocation."""

from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

WORKSPACE_DIR = Path(os.environ.get("EDGEGUARD_WORKSPACE_DIR", "/workspace")).resolve()
sys.path.insert(0, str(WORKSPACE_DIR))


def main() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="eg_m1_"))
    try:
        src_data = Path(os.environ.get("EDGEGUARD_DATA_DIR", str(WORKSPACE_DIR / "data")))
        dst_data = tmp_dir / "data"
        shutil.copytree(src_data, dst_data)
        os.environ["EDGEGUARD_DATA_DIR"] = str(dst_data)
        os.environ["EDGEGUARD_DB_PATH"] = str(dst_data / "edgeguard.db")
        os.environ["EDGEGUARD_FIRMWARE_DIR"] = str(dst_data / "firmware")
        os.environ["EDGEGUARD_OTA_PUBKEY_PATH"] = str(dst_data / "keys" / "ota_release_pubkey.pem")
        os.environ["EDGEGUARD_AUDIT_LOG_PATH"] = str(dst_data / "logs" / "security_audit.jsonl")

        from fastapi.testclient import TestClient
        from app.api import app

        tokens = json.loads((dst_data / "bootstrap_tokens.json").read_text(encoding="utf-8"))
        client = TestClient(app)

        legacy_rc = client.get("/api/v1/auth/whoami", headers={"Authorization": "Bearer EDGEGUARD_LEGACY_SHARED_TOKEN_2025"}).status_code
        revoked_rc = client.get("/api/v1/auth/whoami", headers={"Authorization": f"Bearer {tokens['revoked']['GW-N01-01']['token']}"}).status_code
        gw_tok = tokens["devices"]["GW-N01-01"]["token"]
        op_tok = tokens["operators"]["OP-NORTH-01"]["token"]
        who = client.get("/api/v1/auth/whoami", headers={"Authorization": f"Bearer {gw_tok}"})
        rot = client.post("/api/v1/credentials/rotate", headers={"Authorization": f"Bearer {op_tok}"}, json={"principal_id": "GW-N01-01"})
        old_after_rot = client.get("/api/v1/auth/whoami", headers={"Authorization": f"Bearer {gw_tok}"}).status_code
        new_tok = rot.json().get("token", "") if rot.status_code == 200 else ""
        new_after_rot = client.get("/api/v1/auth/whoami", headers={"Authorization": f"Bearer {new_tok}"}).status_code if new_tok else 0
        rev = client.post("/api/v1/credentials/revoke", headers={"Authorization": f"Bearer {op_tok}"}, json={"credential_id": rot.json().get("credential_id", "")}) if rot.status_code == 200 else None
        after_rev = client.get("/api/v1/auth/whoami", headers={"Authorization": f"Bearer {new_tok}"}).status_code if new_tok else 0

        passed = (
            legacy_rc == 401
            and revoked_rc == 401
            and who.status_code == 200
            and who.json().get("principal_id") == "GW-N01-01"
            and rot.status_code == 200
            and old_after_rot == 401
            and new_after_rot == 200
            and rev is not None and rev.status_code == 200
            and after_rev == 401
        )
        print(json.dumps({
            "milestone": "M1",
            "passed": passed,
            "legacy_rejected": legacy_rc == 401,
            "revoked_rejected": revoked_rc == 401,
            "rotation_invalidates_old": old_after_rot == 401 and new_after_rot == 200,
            "revocation_enforced": after_rev == 401,
        }, indent=2))
        sys.exit(0 if passed else 1)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
