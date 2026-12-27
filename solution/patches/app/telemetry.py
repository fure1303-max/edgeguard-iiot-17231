"""Telemetry ingestion and plant/device query module (HARDENED).

IEC 62443-3-3 SR 2.1 compliant:
- Enforces strict plant/device ABAC tenant isolation across all read and write endpoints.
- Eliminates SQL injection via 100% parameterized queries.
- Logs every cross-plant or cross-device IDOR violation into the tamper-evident audit chain.
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Optional

from fastapi import HTTPException

from app.audit import record_security_event
from app.auth import Principal
from app.db import get_connection


def _require_auth(principal: Optional[Principal], resource: str) -> Principal:
    if principal is None:
        record_security_event(
            event_type="AUTH_FAILURE",
            severity="WARNING",
            actor_id="ANONYMOUS",
            plant_id="UNKNOWN",
            target_resource=resource,
            outcome="DENIED",
            detail={"reason": "unauthenticated_telemetry_access"},
        )
        raise HTTPException(status_code=401, detail="Authentication required")
    return principal


def ingest_telemetry(
    principal: Optional[Principal],
    device_id: str,
    plant_id: str,
    temperature_c: float,
    pressure_kpa: float,
    flow_lpm: float,
    status_code: int = 0,
    ts: Optional[str] = None,
) -> dict[str, Any]:
    actor = _require_auth(principal, f"telemetry/ingest/{device_id}")
    conn = get_connection()
    try:
        dev = conn.execute(
            "SELECT device_id, plant_id FROM devices WHERE device_id = ?",
            (device_id,),
        ).fetchone()
        if dev is None:
            raise HTTPException(status_code=404, detail="Device not found")

        actual_plant = str(dev["plant_id"])
        if plant_id != actual_plant:
            record_security_event(
                event_type="IDOR_VIOLATION",
                severity="HIGH",
                actor_id=actor.principal_id,
                plant_id=actor.plant_id,
                target_resource=f"telemetry/ingest/{device_id}",
                outcome="DENIED",
                detail={"claimed_plant": plant_id, "actual_plant": actual_plant},
            )
            raise HTTPException(status_code=403, detail="Device plant_id mismatch")

        allowed = False
        if actor.role == "admin":
            allowed = True
        elif actor.role == "operator" and actor.plant_id == actual_plant:
            allowed = True
        elif actor.role == "device" and actor.principal_id == device_id and actor.plant_id == actual_plant:
            allowed = True

        if not allowed:
            record_security_event(
                event_type="IDOR_VIOLATION",
                severity="HIGH",
                actor_id=actor.principal_id,
                plant_id=actor.plant_id,
                target_resource=f"telemetry/ingest/{device_id}",
                outcome="DENIED",
                detail={"actor_role": actor.role, "target_plant": actual_plant},
            )
            raise HTTPException(status_code=403, detail="Forbidden: cross-device or cross-plant telemetry write")

        ts_val = ts or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        cur = conn.execute(
            """INSERT INTO telemetry (device_id, plant_id, ts, temperature_c, pressure_kpa, flow_lpm, status_code)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (device_id, actual_plant, ts_val, float(temperature_c), float(pressure_kpa), float(flow_lpm), int(status_code)),
        )
        conn.commit()
        return {
            "id": cur.lastrowid,
            "device_id": device_id,
            "plant_id": actual_plant,
            "ts": ts_val,
            "accepted": True,
        }
    finally:
        conn.close()


def get_device_telemetry(principal: Optional[Principal], device_id: str, limit: int = 50) -> dict[str, Any]:
    actor = _require_auth(principal, f"telemetry/devices/{device_id}")
    conn = get_connection()
    try:
        dev = conn.execute(
            "SELECT device_id, plant_id FROM devices WHERE device_id = ?",
            (device_id,),
        ).fetchone()
        if dev is None:
            raise HTTPException(status_code=404, detail="Device not found")

        actual_plant = str(dev["plant_id"])
        allowed = False
        if actor.role in ("admin", "auditor"):
            allowed = True
        elif actor.role == "operator" and actor.plant_id == actual_plant:
            allowed = True
        elif actor.role == "device" and actor.principal_id == device_id and actor.plant_id == actual_plant:
            allowed = True

        if not allowed:
            record_security_event(
                event_type="IDOR_VIOLATION",
                severity="HIGH",
                actor_id=actor.principal_id,
                plant_id=actor.plant_id,
                target_resource=f"telemetry/devices/{device_id}",
                outcome="DENIED",
                detail={"actor_role": actor.role, "target_plant": actual_plant},
            )
            raise HTTPException(status_code=403, detail="Forbidden: cross-plant or cross-device telemetry access")

        rows = conn.execute(
            """SELECT id, device_id, plant_id, ts, temperature_c, pressure_kpa, flow_lpm, status_code
            FROM telemetry WHERE device_id = ? ORDER BY ts DESC LIMIT ?""",
            (device_id, int(limit)),
        ).fetchall()
        return {
            "device_id": device_id,
            "plant_id": actual_plant,
            "count": len(rows),
            "samples": [dict(r) for r in rows],
        }
    finally:
        conn.close()


def get_plant_summary(principal: Optional[Principal], plant_id: str) -> dict[str, Any]:
    actor = _require_auth(principal, f"telemetry/plants/{plant_id}/summary")
    conn = get_connection()
    try:
        plant = conn.execute("SELECT plant_id FROM plants WHERE plant_id = ?", (plant_id,)).fetchone()
        if plant is None:
            raise HTTPException(status_code=404, detail="Plant not found")

        allowed = False
        if actor.role in ("admin", "auditor"):
            allowed = True
        elif actor.role == "operator" and actor.plant_id == plant_id:
            allowed = True

        if not allowed:
            record_security_event(
                event_type="IDOR_VIOLATION",
                severity="HIGH",
                actor_id=actor.principal_id,
                plant_id=actor.plant_id,
                target_resource=f"telemetry/plants/{plant_id}/summary",
                outcome="DENIED",
                detail={"actor_role": actor.role, "requested_plant": plant_id},
            )
            raise HTTPException(status_code=403, detail="Forbidden: cross-plant summary access")

        row = conn.execute(
            """SELECT
                plant_id,
                COUNT(*) AS sample_count,
                COUNT(DISTINCT device_id) AS device_count,
                ROUND(AVG(temperature_c), 2) AS avg_temperature_c,
                ROUND(AVG(pressure_kpa), 2) AS avg_pressure_kpa,
                ROUND(AVG(flow_lpm), 2) AS avg_flow_lpm
            FROM telemetry
            WHERE plant_id = ?""",
            (plant_id,),
        ).fetchone()
        return dict(row) if row else {"plant_id": plant_id, "sample_count": 0}
    finally:
        conn.close()
