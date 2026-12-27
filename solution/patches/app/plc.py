"""PLC control command dispatcher with strict allowlist schema and zero shell execution (HARDENED).

IEC 62443-3-3 SR 3.5 & CWE-78 compliant:
- Enforces operator/admin authentication and plant-scoped PLC authorization.
- Completely eliminates subprocess/shell execution, os.system, eval, and exec.
- Validates every command against a strict command allowlist and physical safety bounds schema.
- Logs all rejected injection/bounds attempts and authorized PLC state transitions to the audit chain.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import uuid
from typing import Any, Optional

from fastapi import HTTPException

from app.audit import record_security_event
from app.auth import Principal
from app.db import get_connection

ALLOWED_PLC_COMMANDS = {
    "READ_HOLDING_REGISTERS",
    "SET_VALVE_POSITION",
    "SET_PUMP_RPM",
    "EMERGENCY_STOP",
    "RESET_ALARM",
}
_SAFE_TEXT_RE = re.compile(r"^[A-Za-z0-9 _.:-]{1,120}$")
_SHELL_META_RE = re.compile(r"[;&|`$><\n\r\\]")


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _reject_command(actor: Principal, device_id: str, command: str, reason: str) -> None:
    record_security_event(
        event_type="PLC_INJECTION_BLOCKED",
        severity="CRITICAL",
        actor_id=actor.principal_id,
        plant_id=actor.plant_id,
        target_resource=f"plc/commands/{device_id}",
        outcome="DENIED",
        detail={"command": str(command)[:64], "reason": reason},
    )
    raise HTTPException(status_code=422, detail=f"PLC command rejected: {reason}")


def _validate_command_and_args(actor: Principal, device_id: str, command: str, args: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(command, str) or command not in ALLOWED_PLC_COMMANDS or _SHELL_META_RE.search(command):
        _reject_command(actor, device_id, str(command), "command_not_in_allowlist")
    if not isinstance(args, dict):
        _reject_command(actor, device_id, command, "args_must_be_object")

    # Reject any shell metacharacters anywhere in keys or string values
    for k, v in args.items():
        if not isinstance(k, str) or _SHELL_META_RE.search(k):
            _reject_command(actor, device_id, command, "shell_metacharacter_in_arg_key")
        if isinstance(v, str) and _SHELL_META_RE.search(v):
            _reject_command(actor, device_id, command, "shell_metacharacter_in_arg_value")

    if command == "READ_HOLDING_REGISTERS":
        allowed_keys = {"register", "count"}
        if not set(args.keys()).issubset(allowed_keys) or "register" not in args:
            _reject_command(actor, device_id, command, "invalid_register_args")
        reg = args["register"]
        cnt = args.get("count", 1)
        if not _is_strict_int(reg) or not (0 <= reg <= 65535):
            _reject_command(actor, device_id, command, "register_out_of_bounds")
        if not _is_strict_int(cnt) or not (1 <= cnt <= 125):
            _reject_command(actor, device_id, command, "count_out_of_bounds")
        return {"register": reg, "count": cnt}

    if command == "SET_VALVE_POSITION":
        if set(args.keys()) != {"position_pct"}:
            _reject_command(actor, device_id, command, "invalid_valve_args")
        pos = args["position_pct"]
        if not _is_strict_int(pos) or not (0 <= pos <= 100):
            _reject_command(actor, device_id, command, "valve_position_out_of_safe_bounds")
        return {"position_pct": pos}

    if command == "SET_PUMP_RPM":
        if set(args.keys()) != {"rpm"}:
            _reject_command(actor, device_id, command, "invalid_pump_args")
        rpm = args["rpm"]
        if not _is_strict_int(rpm) or not (0 <= rpm <= 3600):
            _reject_command(actor, device_id, command, "pump_rpm_out_of_safe_bounds")
        return {"rpm": rpm}

    if command == "EMERGENCY_STOP":
        if not set(args.keys()).issubset({"reason"}):
            _reject_command(actor, device_id, command, "invalid_estop_args")
        reason = args.get("reason", "operator_initiated")
        if not isinstance(reason, str) or not _SAFE_TEXT_RE.match(reason):
            _reject_command(actor, device_id, command, "unsafe_estop_reason")
        return {"reason": reason}

    if command == "RESET_ALARM":
        if not set(args.keys()).issubset({"operator_note"}):
            _reject_command(actor, device_id, command, "invalid_reset_alarm_args")
        note = args.get("operator_note", "acknowledged")
        if not isinstance(note, str) or not _SAFE_TEXT_RE.match(note):
            _reject_command(actor, device_id, command, "unsafe_operator_note")
        return {"operator_note": note}

    _reject_command(actor, device_id, command, "unhandled_command")
    return {}


def dispatch_plc_command(
    principal: Optional[Principal],
    device_id: str,
    command: str,
    args: dict[str, Any],
) -> dict[str, Any]:
    if principal is None:
        record_security_event(
            event_type="PLC_UNAUTHORIZED_COMMAND",
            severity="CRITICAL",
            actor_id="ANONYMOUS",
            plant_id="UNKNOWN",
            target_resource=f"plc/commands/{device_id}",
            outcome="DENIED",
            detail={"command": str(command)[:64], "reason": "unauthenticated"},
        )
        raise HTTPException(status_code=401, detail="Authentication required for PLC commands")

    conn = get_connection()
    try:
        dev = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
        if dev is None:
            raise HTTPException(status_code=404, detail="PLC device not found")

        target_plant = str(dev["plant_id"])
        allowed = False
        if principal.role == "admin":
            allowed = True
        elif principal.role == "operator" and principal.plant_id == target_plant:
            allowed = True

        if not allowed:
            record_security_event(
                event_type="PLC_UNAUTHORIZED_COMMAND",
                severity="CRITICAL",
                actor_id=principal.principal_id,
                plant_id=principal.plant_id,
                target_resource=f"plc/commands/{device_id}",
                outcome="DENIED",
                detail={"actor_role": principal.role, "target_plant": target_plant, "command": str(command)[:64]},
            )
            raise HTTPException(status_code=403, detail="Forbidden: only same-plant operators or admins may control this PLC")

        if str(dev["device_type"]) != "plc":
            raise HTTPException(status_code=422, detail="Target device is not a PLC controller")

        validated_args = _validate_command_and_args(principal, device_id, command, args)

        cmd_id = f"CMD-{uuid.uuid4().hex[:12].upper()}"
        now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        if command == "READ_HOLDING_REGISTERS":
            reg = validated_args["register"]
            cnt = validated_args["count"]
            registers = [
                int(dev["valve_position_pct"]),
                int(dev["pump_rpm"]),
                1 if str(dev["alarm_state"]) != "NORMAL" else 0,
            ]
            result = {
                "device_id": device_id,
                "command": command,
                "register": reg,
                "values": [registers[(reg + i) % len(registers)] for i in range(cnt)],
            }
        elif command == "SET_VALVE_POSITION":
            pos = validated_args["position_pct"]
            conn.execute("UPDATE devices SET valve_position_pct = ? WHERE device_id = ?", (pos, device_id))
            result = {"device_id": device_id, "command": command, "valve_position_pct": pos}
        elif command == "SET_PUMP_RPM":
            rpm = validated_args["rpm"]
            conn.execute("UPDATE devices SET pump_rpm = ? WHERE device_id = ?", (rpm, device_id))
            result = {"device_id": device_id, "command": command, "pump_rpm": rpm}
        elif command == "EMERGENCY_STOP":
            conn.execute(
                "UPDATE devices SET valve_position_pct = 0, pump_rpm = 0, alarm_state = 'E_STOP' WHERE device_id = ?",
                (device_id,),
            )
            result = {
                "device_id": device_id,
                "command": command,
                "valve_position_pct": 0,
                "pump_rpm": 0,
                "alarm_state": "E_STOP",
                "reason": validated_args["reason"],
            }
        else:  # RESET_ALARM
            conn.execute("UPDATE devices SET alarm_state = 'NORMAL' WHERE device_id = ?", (device_id,))
            result = {"device_id": device_id, "command": command, "alarm_state": "NORMAL"}

        conn.execute(
            """INSERT INTO plc_commands
            (command_id, device_id, plant_id, actor_id, command, params_json, status, result_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'executed', ?, ?)""",
            (cmd_id, device_id, target_plant, principal.principal_id, command, json.dumps(validated_args, sort_keys=True), json.dumps(result, sort_keys=True), now),
        )
        conn.commit()
    finally:
        conn.close()

    record_security_event(
        event_type="PLC_COMMAND_EXECUTED",
        severity="INFO",
        actor_id=principal.principal_id,
        plant_id=target_plant,
        target_resource=f"plc/commands/{device_id}",
        outcome="SUCCESS",
        detail={"command_id": cmd_id, "command": command, "args": validated_args},
    )
    return {
        "command_id": cmd_id,
        "device_id": device_id,
        "plant_id": target_plant,
        "command": command,
        "status": "executed",
        "result": result,
    }


def list_plc_commands(principal: Optional[Principal], device_id: str, limit: int = 50) -> list[dict[str, Any]]:
    if principal is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    conn = get_connection()
    try:
        dev = conn.execute("SELECT plant_id FROM devices WHERE device_id = ?", (device_id,)).fetchone()
        if dev is None:
            raise HTTPException(status_code=404, detail="Device not found")
        target_plant = str(dev["plant_id"])
        if principal.role in ("admin", "auditor"):
            pass
        elif principal.role == "operator" and principal.plant_id == target_plant:
            pass
        else:
            record_security_event(
                event_type="IDOR_VIOLATION",
                severity="HIGH",
                actor_id=principal.principal_id,
                plant_id=principal.plant_id,
                target_resource=f"plc/commands/{device_id}",
                outcome="DENIED",
                detail={"actor_role": principal.role, "target_plant": target_plant},
            )
            raise HTTPException(status_code=403, detail="Forbidden: cross-plant PLC command history access")

        rows = conn.execute(
            "SELECT * FROM plc_commands WHERE device_id = ? ORDER BY created_at DESC LIMIT ?",
            (device_id, int(limit)),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()
