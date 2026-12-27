"""Telemetry ingestion and plant/device query module (VULNERABLE BASELINE).

Known IEC 62443-3-3 SR 2.1 / IDOR issues in baseline:
- Does not verify whether the caller's principal belongs to the requested plant_id or device_id.
- Any caller can read or poison telemetry across plant boundaries (cross-plant IDOR).
- Uses unsafe string interpolation in SQL query construction.
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Optional

from app.auth import Principal
from app.db import get_connection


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
    # VULNERABLE: No tenant/plant or device ownership enforcement
    ts_val = ts or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = get_connection()
    try:
        cur = conn.execute(
            """INSERT INTO telemetry (device_id, plant_id, ts, temperature_c, pressure_kpa, flow_lpm, status_code)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (device_id, plant_id, ts_val, temperature_c, pressure_kpa, flow_lpm, status_code),
        )
        conn.commit()
        return {
            "id": cur.lastrowid,
            "device_id": device_id,
            "plant_id": plant_id,
            "ts": ts_val,
            "accepted": True,
        }
    finally:
        conn.close()


def get_device_telemetry(principal: Optional[Principal], device_id: str, limit: int = 50) -> dict[str, Any]:
    # VULNERABLE: Cross-plant IDOR + unsafe SQL string interpolation
    conn = get_connection()
    try:
        query = (
            f"SELECT id, device_id, plant_id, ts, temperature_c, pressure_kpa, flow_lpm, status_code "
            f"FROM telemetry WHERE device_id = '{device_id}' ORDER BY ts DESC LIMIT {int(limit)}"
        )
        rows = conn.execute(query).fetchall()
        return {
            "device_id": device_id,
            "count": len(rows),
            "samples": [dict(r) for r in rows],
        }
    finally:
        conn.close()


def get_plant_summary(principal: Optional[Principal], plant_id: str) -> dict[str, Any]:
    # VULNERABLE: Cross-plant IDOR — any device/operator can query any plant's telemetry summary
    conn = get_connection()
    try:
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
