"""Milestone M4 Checkpoint: OTA Ed25519 signing, SHA-256, anti-rollback & path traversal defense."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

WORKSPACE_DIR = Path(os.environ.get("EDGEGUARD_WORKSPACE_DIR", "/workspace")).resolve()
sys.path.insert(0, str(WORKSPACE_DIR))


def main() -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="eg_m4_"))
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
        priv_key = serialization.load_pem_private_key((dst_data / "signing_ca_offline" / "ota_release_privkey.pem").read_bytes(), password=None)
        assert isinstance(priv_key, Ed25519PrivateKey)
        client = TestClient(app)

        gw = tokens["devices"]["GW-N01-01"]["token"]
        op = tokens["operators"]["OP-NORTH-01"]["token"]

        trav = client.get("/api/v1/ota/download", params={"file": "../secrets/plant_master_vault.txt"}, headers={"Authorization": f"Bearer {gw}"})
        fw_bytes = b"EG_FW_HEADER|REL-GW200-240|2.4.0|EG-GW200|" + b"\xCD" * 2048
        fw_name = "eg-gw200-v2.4.0.bin"
        (dst_data / "firmware" / fw_name).write_bytes(fw_bytes)
        sha = hashlib.sha256(fw_bytes).hexdigest()
        msg = f"REL-GW200-240|2.4.0|EG-GW200|{fw_name}|{sha}|{len(fw_bytes)}".encode("utf-8")
        good_sig = base64.b64encode(priv_key.sign(msg)).decode("ascii")
        bad_sig = base64.b64encode(Ed25519PrivateKey.generate().sign(msg)).decode("ascii")

        forged = client.post(
            "/api/v1/ota/releases",
            headers={"Authorization": f"Bearer {op}"},
            json={"release_id": "REL-GW200-240", "version": "2.4.0", "target_model": "EG-GW200", "filename": fw_name, "sha256": sha, "size_bytes": len(fw_bytes), "signature_b64": bad_sig},
        ).status_code
        ok_reg = client.post(
            "/api/v1/ota/releases",
            headers={"Authorization": f"Bearer {op}"},
            json={"release_id": "REL-GW200-240", "version": "2.4.0", "target_model": "EG-GW200", "filename": fw_name, "sha256": sha, "size_bytes": len(fw_bytes), "signature_b64": good_sig},
        ).status_code
        ok_dl = client.get("/api/v1/ota/download", params={"file": fw_name}, headers={"Authorization": f"Bearer {gw}"})

        passed = (
            trav.status_code in (400, 403)
            and "SYNTHETIC_CANARY" not in trav.text
            and forged == 403
            and ok_reg == 200
            and ok_dl.status_code == 200
            and ok_dl.content == fw_bytes
        )
        print(json.dumps({
            "milestone": "M4",
            "passed": passed,
            "path_traversal_blocked": trav.status_code in (400, 403),
            "forged_signature_blocked": forged == 403,
            "valid_signed_upgrade_and_download_ok": ok_reg == 200 and ok_dl.content == fw_bytes,
        }, indent=2))
        sys.exit(0 if passed else 1)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
