"""Milestone M5 Checkpoint: PLC allowlist control plane & full baseline compliance gate."""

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
    tmp_dir = Path(tempfile.mkdtemp(prefix="eg_m5_"))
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
        from scripts.security_baseline import run_scan

        tokens = json.loads((dst_data / "bootstrap_tokens.json").read_text(encoding="utf-8"))
        client = TestClient(app)
        op = tokens["operators"]["OP-NORTH-01"]["token"]

        inj = client.post(
            "/api/v1/plc/commands",
            headers={"Authorization": f"Bearer {op}"},
            json={"device_id": "PLC-N01-01", "command": "READ_HOLDING_REGISTERS", "args": {"register": "1; id"}},
        ).status_code
        cross = client.post(
            "/api/v1/plc/commands",
            headers={"Authorization": f"Bearer {op}"},
            json={"device_id": "PLC-E02-01", "command": "SET_VALVE_POSITION", "args": {"position_pct": 50}},
        ).status_code
        ok_valve = client.post(
            "/api/v1/plc/commands",
            headers={"Authorization": f"Bearer {op}"},
            json={"device_id": "PLC-N01-01", "command": "SET_VALVE_POSITION", "args": {"position_pct": 65}},
        )
        scan = run_scan(dst_data)

        passed = (
            inj == 422
            and cross == 403
            and ok_valve.status_code == 200
            and ok_valve.json().get("result", {}).get("valve_position_pct") == 65
            and scan["vulnerable_count"] == 0
        )
        print(json.dumps({
            "milestone": "M5",
            "passed": passed,
            "plc_injection_blocked": inj == 422,
            "plc_cross_plant_blocked": cross == 403,
            "plc_valid_command_ok": ok_valve.status_code == 200,
            "baseline_vulnerable_count": scan["vulnerable_count"],
        }, indent=2))
        sys.exit(0 if passed else 1)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
