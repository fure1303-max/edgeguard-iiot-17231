"""Database connection and schema management for EdgeGuard IIoT."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path


def get_workspace_dir() -> Path:
    env_val = os.environ.get("EDGEGUARD_WORKSPACE_DIR")
    if env_val:
        return Path(env_val)
    return Path(__file__).resolve().parent.parent


def get_data_dir() -> Path:
    env_val = os.environ.get("EDGEGUARD_DATA_DIR")
    if env_val:
        return Path(env_val)
    return get_workspace_dir() / "data"


def get_db_path() -> Path:
    env_val = os.environ.get("EDGEGUARD_DB_PATH")
    if env_val:
        return Path(env_val)
    return get_data_dir() / "edgeguard.db"


def get_firmware_dir() -> Path:
    env_val = os.environ.get("EDGEGUARD_FIRMWARE_DIR")
    if env_val:
        return Path(env_val)
    return get_data_dir() / "firmware"


def get_ota_pubkey_path() -> Path:
    env_val = os.environ.get("EDGEGUARD_OTA_PUBKEY_PATH")
    if env_val:
        return Path(env_val)
    return get_data_dir() / "keys" / "ota_release_pubkey.pem"


def get_audit_log_path() -> Path:
    env_val = os.environ.get("EDGEGUARD_AUDIT_LOG_PATH")
    if env_val:
        return Path(env_val)
    return get_data_dir() / "logs" / "security_audit.jsonl"


def get_connection(db_path: Path | str | None = None) -> sqlite3.Connection:
    target = Path(db_path) if db_path is not None else get_db_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=15000;")
    return conn


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS plants (
    plant_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    region TEXT NOT NULL,
    safety_zone TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    plant_id TEXT NOT NULL REFERENCES plants(plant_id),
    model TEXT NOT NULL,
    device_type TEXT NOT NULL,
    firmware_version TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'online',
    valve_position_pct INTEGER NOT NULL DEFAULT 50,
    pump_rpm INTEGER NOT NULL DEFAULT 1200,
    alarm_state TEXT NOT NULL DEFAULT 'NORMAL'
);

CREATE TABLE IF NOT EXISTS device_credentials (
    credential_id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL,
    principal_type TEXT NOT NULL,
    plant_id TEXT NOT NULL,
    role TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',
    issued_at TEXT NOT NULL,
    rotated_from TEXT,
    revoked_at TEXT,
    expires_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_creds_principal_status
    ON device_credentials(principal_id, status);

CREATE TABLE IF NOT EXISTS telemetry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL REFERENCES devices(device_id),
    plant_id TEXT NOT NULL REFERENCES plants(plant_id),
    ts TEXT NOT NULL,
    temperature_c REAL NOT NULL,
    pressure_kpa REAL NOT NULL,
    flow_lpm REAL NOT NULL,
    status_code INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_telemetry_device_ts
    ON telemetry(device_id, ts DESC);

CREATE INDEX IF NOT EXISTS idx_telemetry_plant_ts
    ON telemetry(plant_id, ts DESC);

CREATE TABLE IF NOT EXISTS firmware_releases (
    release_id TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    target_model TEXT NOT NULL,
    filename TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    signature_b64 TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS plc_commands (
    command_id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL REFERENCES devices(device_id),
    plant_id TEXT NOT NULL REFERENCES plants(plant_id),
    actor_id TEXT NOT NULL,
    command TEXT NOT NULL,
    params_json TEXT NOT NULL,
    status TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_plc_commands_device_ts
    ON plc_commands(device_id, created_at DESC);

CREATE TABLE IF NOT EXISTS security_audit_log (
    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    plant_id TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
);
"""


def init_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_SQL)
    conn.commit()
