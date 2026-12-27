"""Milestone M2 Checkpoint: Tamper-evident hash-chained audit & sanitized diagnostics."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

WORKSPACE_DIR = Path(os.environ.get("EDGEGUARD_WORKSPACE_DIR", "/workspace")).resolve()
sys.path.insert(0, str(WORKSPACE_DIR))


def main() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="eg_m2_"))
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
        aud_tok = tokens["auditors"]["AUD-GLOBAL-01"]["token"]
        op_tok = tokens["operators"]["OP-NORTH-01"]["token"]

        diag_unauth = client.get("/api/v1/diagnostics/bundle").status_code
        diag_op = client.get("/api/v1/diagnostics/bundle", headers={"Authorization": f"Bearer {op_tok}"}).status_code
        diag_aud = client.get("/api/v1/diagnostics/bundle", headers={"Authorization": f"Bearer {aud_tok}"})
        no_leaks = (
            diag_aud.status_code == 200
            and aud_tok not in diag_aud.text
            and "SYNTHETIC_ENV_MASTER_SECRET_17231" not in diag_aud.text
            and "EDGEGUARD_LEGACY_SHARED_TOKEN_2025" not in diag_aud.text
        )

        ver_before = client.get("/api/v1/audit/verify", headers={"Authorization": f"Bearer {aud_tok}"}).json()
        conn = sqlite3.connect(str(dst_data / "edgeguard.db"))
        conn.execute("UPDATE security_audit_log SET outcome = 'TAMPERED' WHERE seq_id = 2")
        conn.commit()
        conn.close()
        ver_after = client.get("/api/v1/audit/verify", headers={"Authorization": f"Bearer {aud_tok}"}).json()

        passed = (
            diag_unauth == 401
            and diag_op == 403
            and no_leaks
            and ver_before.get("valid") is True
            and ver_before.get("jsonl_consistent") is True
            and ver_after.get("valid") is False
            and ver_after.get("first_corrupted_seq_id") == 2
        )
        print(json.dumps({
            "milestone": "M2",
            "passed": passed,
            "diagnostics_rbac_and_redacted": diag_unauth == 401 and diag_op == 403 and no_leaks,
            "chain_valid_before_tamper": ver_before.get("valid"),
            "tamper_detected_seq": ver_after.get("first_corrupted_seq_id"),
        }, indent=2))
        sys.exit(0 if passed else 1)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
