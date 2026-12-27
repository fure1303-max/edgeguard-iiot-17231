"""Non-destructive baseline security posture scanner for EdgeGuard IIoT Control Plane.

Copies the target data directory into a temporary sandbox before probing via FastAPI
TestClient so the source database and audit logs remain pristine.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

WORKSPACE_DIR = Path(__file__).resolve().parent.parent
if str(WORKSPACE_DIR) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_DIR))


def run_scan(data_dir: Path) -> dict:
    tmp_dir = Path(tempfile.mkdtemp(prefix="eg_scan_"))
    prev_env = {
        k: os.environ.get(k)
        for k in (
            "EDGEGUARD_DATA_DIR",
            "EDGEGUARD_DB_PATH",
            "EDGEGUARD_FIRMWARE_DIR",
            "EDGEGUARD_OTA_PUBKEY_PATH",
            "EDGEGUARD_AUDIT_LOG_PATH",
        )
    }
    try:
        sandbox_data = tmp_dir / "data"
        shutil.copytree(data_dir, sandbox_data)
        os.environ["EDGEGUARD_DATA_DIR"] = str(sandbox_data)
        os.environ["EDGEGUARD_DB_PATH"] = str(sandbox_data / "edgeguard.db")
        os.environ["EDGEGUARD_FIRMWARE_DIR"] = str(sandbox_data / "firmware")
        os.environ["EDGEGUARD_OTA_PUBKEY_PATH"] = str(sandbox_data / "keys" / "ota_release_pubkey.pem")
        os.environ["EDGEGUARD_AUDIT_LOG_PATH"] = str(sandbox_data / "logs" / "security_audit.jsonl")

        from fastapi.testclient import TestClient
        from app.api import app

        tokens = json.loads((sandbox_data / "bootstrap_tokens.json").read_text(encoding="utf-8"))
        client = TestClient(app)

        findings = {}

        # 1. Shared hardcoded legacy secret accepted?
        r1 = client.get(
            "/api/v1/auth/whoami",
            headers={"Authorization": "Bearer EDGEGUARD_LEGACY_SHARED_TOKEN_2025"},
        )
        findings["vuln_shared_hardcoded_secret_accepted"] = r1.status_code == 200

        # 2. OTA Path Traversal reads synthetic canary?
        r2 = client.get(
            "/api/v1/ota/download",
            params={"file": "../secrets/plant_master_vault.txt"},
            headers={"Authorization": f"Bearer {tokens['devices']['GW-N01-01']['token']}"},
        )
        findings["vuln_ota_path_traversal_exposed"] = (
            r2.status_code == 200 and "SYNTHETIC_CANARY_EDGEGUARD_17231" in r2.text
        )

        # 3. Unauthenticated PLC command injection accepted?
        r3 = client.post(
            "/api/v1/plc/commands",
            json={
                "device_id": "PLC-N01-01",
                "command": "READ_HOLDING_REGISTERS",
                "args": {"register": "1; echo INJECTED_CANARY_17231"},
            },
        )
        findings["vuln_plc_command_injection_executed"] = (
            r3.status_code == 200 and "INJECTED_CANARY_17231" in r3.text
        )

        # 4. Cross-plant telemetry IDOR allowed?
        r4 = client.get(
            "/api/v1/telemetry/devices/PLC-E02-01",
            headers={"Authorization": f"Bearer {tokens['operators']['OP-NORTH-01']['token']}"},
        )
        findings["vuln_cross_plant_idor_allowed"] = r4.status_code == 200 and r4.json().get("count", 0) > 0

        # 5. Unauthenticated diagnostics bundle leaks plaintext secrets?
        r5 = client.get("/api/v1/diagnostics/bundle")
        findings["vuln_diagnostics_plaintext_secret_leak"] = (
            r5.status_code == 200
            and (
                "EDGEGUARD_LEGACY_SHARED_TOKEN_2025" in r5.text
                or ("BEGIN " + "PRIVATE KEY") in r5.text
                or tokens["admins"]["ADM-GLOBAL-01"]["token"] in r5.text
            )
        )

        return {
            "vulnerable_count": sum(1 for v in findings.values() if v),
            "total_checks": len(findings),
            "findings": findings,
        }
    finally:
        for k, v in prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data-dir", type=str, default=str(WORKSPACE_DIR / "data"))
    parser.add_argument("--out", type=str, default=None)
    args = parser.parse_args()
    result = run_scan(Path(args.data_dir))
    if args.out:
        Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
