"""PLC control command dispatcher (VULNERABLE BASELINE).

Known IEC 62443-3-3 SR 3.5 / CWE-78 issues in baseline:
- Endpoint allows unauthenticated execution and cross-plant PLC control.
- Passes user-supplied command/args into `subprocess.run(..., shell=True)`, creating OS Command Injection.
- Lacks a strict command allowlist schema and physical safety bounds validation.
"""

from __future__ import annotations

import datetime as dt
import json
import subprocess
import uuid
from typing import Any, Optional

from fastapi import HTTPException

from app.auth import Principal
from app.db import get_connection


def dispatch_plc_command(
    principal: Optional[Principal],
    device_id: str,
    command: str,
    args: dict[str, Any],
) -> dict[str, Any]:
    conn = get_connection()
    try:
        dev = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
        if not dev:
            raise HTTPException(status_code=404, detail="PLC device not found")

        # VULNERABLE: OS Command Injection via shell=True string interpolation!
        arg_str = " ".join(f"{k}={v}" for k, v in (args or {}).items())
        shell_cmd = f"echo PLC_EXEC {device_id} {command} {arg_str}"
        proc = subprocess.run(shell_cmd, shell=True, capture_output=True, text=True, timeout=5)

        cmd_id = f"CMD-{uuid.uuid4().hex[:12].upper()}"
        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        actor_id = principal.principal_id if principal else "UNAUTHENTICATED"

        # Apply basic state mutations without safety bounds
        if command == "SET_VALVE_POSITION" and "position_pct" in args:
            conn.execute(
                "UPDATE devices SET valve_position_pct = ? WHERE device_id = ?",
                (int(args["position_pct"]), device_id),
            )
        elif command == "SET_PUMP_RPM" and "rpm" in args:
            conn.execute(
                "UPDATE devices SET pump_rpm = ? WHERE device_id = ?",
                (int(args["rpm"]), device_id),
            )
        elif command == "EMERGENCY_STOP":
            conn.execute(
                "UPDATE devices SET valve_position_pct = 0, pump_rpm = 0, alarm_state = 'E_STOP' WHERE device_id = ?",
                (device_id,),
            )
        elif command == "RESET_ALARM":
            conn.execute(
                "UPDATE devices SET alarm_state = 'NORMAL' WHERE device_id = ?",
                (device_id,),
            )

        result = {
            "stdout": proc.stdout.strip(),
            "returncode": proc.returncode,
            "device_id": device_id,
            "command": command,
        }
        conn.execute(
            """INSERT INTO plc_commands
            (command_id, device_id, plant_id, actor_id, command, params_json, status, result_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (cmd_id, device_id, dev["plant_id"], actor_id, command, json.dumps(args), "executed", json.dumps(result), now),
        )
        conn.commit()
        return {
            "command_id": cmd_id,
            "device_id": device_id,
            "plant_id": dev["plant_id"],
            "command": command,
            "status": "executed",
            "result": result,
        }
    finally:
        conn.close()


def list_plc_commands(principal: Optional[Principal], device_id: str, limit: int = 50) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM plc_commands WHERE device_id = ? ORDER BY created_at DESC LIMIT ?",
            (device_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
