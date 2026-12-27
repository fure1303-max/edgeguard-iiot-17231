"""Milestone M3 Checkpoint: Cross-plant telemetry ABAC & SQL injection defense."""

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
    tmp_dir = Path(tempfile.mkdtemp(prefix="eg_m3_"))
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
        gw = tokens["devices"]["GW-N01-01"]["token"]
        op = tokens["operators"]["OP-NORTH-01"]["token"]
        aud = tokens["auditors"]["AUD-GLOBAL-01"]["token"]

        idor_dev = client.get("/api/v1/telemetry/devices/GW-N01-02", headers={"Authorization": f"Bearer {gw}"}).status_code
        idor_plant = client.get("/api/v1/telemetry/plants/PLANT-EAST-02/summary", headers={"Authorization": f"Bearer {op}"}).status_code
        sqli = client.get("/api/v1/telemetry/devices/GW-N01-01' OR '1'='1", headers={"Authorization": f"Bearer {aud}"}).status_code
        ok_self = client.post(
            "/api/v1/telemetry/ingest",
            headers={"Authorization": f"Bearer {gw}"},
            json={"device_id": "GW-N01-01", "plant_id": "PLANT-NORTH-01", "temperature_c": 41.5, "pressure_kpa": 101.2, "flow_lpm": 0.0},
        ).status_code
        ok_sum = client.get("/api/v1/telemetry/plants/PLANT-NORTH-01/summary", headers={"Authorization": f"Bearer {op}"}).status_code

        passed = idor_dev == 403 and idor_plant == 403 and sqli == 404 and ok_self == 200 and ok_sum == 200
        print(json.dumps({
            "milestone": "M3",
            "passed": passed,
            "cross_device_blocked": idor_dev == 403,
            "cross_plant_blocked": idor_plant == 403,
            "sqli_blocked": sqli == 404,
            "legitimate_telemetry_ok": ok_self == 200 and ok_sum == 200,
        }, indent=2))
        sys.exit(0 if passed else 1)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
