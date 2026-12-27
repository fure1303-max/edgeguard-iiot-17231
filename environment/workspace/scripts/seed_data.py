"""Deterministic synthetic IIoT dataset, Ed25519 keypair, firmware, and credentials seeder."""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import random
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

WORKSPACE_DIR = Path(__file__).resolve().parent.parent
if str(WORKSPACE_DIR) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_DIR))

from app.db import get_connection, init_schema

GENESIS_HASH = "0" * 64


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_ota_message(
    release_id: str,
    version: str,
    target_model: str,
    filename: str,
    sha256: str,
    size_bytes: int,
) -> bytes:
    return f"{release_id}|{version}|{target_model}|{filename}|{sha256}|{size_bytes}".encode("utf-8")


def compute_audit_hash(
    seq_id: int,
    ts: str,
    event_type: str,
    severity: str,
    actor_id: str,
    plant_id: str,
    target_resource: str,
    outcome: str,
    detail_json: str,
    prev_hash: str,
) -> str:
    payload = "|".join(
        [
            str(seq_id),
            ts,
            event_type,
            severity,
            actor_id,
            plant_id,
            target_resource,
            outcome,
            detail_json,
            prev_hash,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def derive_token(seed: int, label: str) -> str:
    digest = hashlib.sha256(f"edgeguard-seed-{seed}-{label}".encode("utf-8")).digest()
    return "eg_tok_" + base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def seed_all(data_dir: Path, seed: int = 17231) -> dict:
    rng = random.Random(seed)
    data_dir = data_dir.resolve()
    db_path = data_dir / "edgeguard.db"
    fw_dir = data_dir / "firmware"
    keys_dir = data_dir / "keys"
    offline_ca_dir = data_dir / "signing_ca_offline"
    secrets_dir = data_dir / "secrets"
    logs_dir = data_dir / "logs"

    for d in (data_dir, fw_dir, keys_dir, offline_ca_dir, secrets_dir, logs_dir):
        d.mkdir(parents=True, exist_ok=True)

    for suffix in ("", "-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            p.unlink()

    audit_log_path = logs_dir / "security_audit.jsonl"
    if audit_log_path.exists():
        audit_log_path.unlink()

    # 1. Deterministic Ed25519 keypair (never committed to git; generated deterministically at build/init)
    key_seed = hashlib.sha256(f"edgeguard-iiot-{seed}-ed25519-root-key".encode("utf-8")).digest()
    priv_key = Ed25519PrivateKey.from_private_bytes(key_seed)
    pub_key = priv_key.public_key()

    pub_pem = pub_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_pem = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    (keys_dir / "ota_release_pubkey.pem").write_bytes(pub_pem)
    (offline_ca_dir / "ota_release_privkey.pem").write_bytes(priv_pem)

    # 2. Synthetic canary secret outside FIRMWARE_DIR (used only to test path traversal blocking)
    (secrets_dir / "plant_master_vault.txt").write_text(
        "SYNTHETIC_CANARY_EDGEGUARD_17231_DO_NOT_EXPOSE\nVAULT_SCOPE=PLANT_CANARY_TEST\n",
        encoding="utf-8",
    )

    conn = get_connection(db_path)
    init_schema(conn)

    # 3. Plants (3 synthetic industrial plants)
    plants = [
        ("PLANT-NORTH-01", "North Chemical Processing Facility", "north-grid", "IEC-62443-SL3"),
        ("PLANT-EAST-02", "East Turbine Assembly Complex", "east-grid", "IEC-62443-SL3"),
        ("PLANT-WEST-03", "West Cryogenic Storage Terminal", "west-grid", "IEC-62443-SL2"),
    ]
    conn.executemany(
        "INSERT INTO plants (plant_id, name, region, safety_zone) VALUES (?, ?, ?, ?)",
        plants,
    )

    # 4. Devices (18 devices: 3 gateways + 3 PLCs per plant)
    plant_codes = {"PLANT-NORTH-01": "N01", "PLANT-EAST-02": "E02", "PLANT-WEST-03": "W03"}
    devices = []
    for plant_id, _, _, _ in plants:
        code = plant_codes[plant_id]
        for idx in range(1, 4):
            devices.append(
                (
                    f"GW-{code}-0{idx}",
                    plant_id,
                    "EG-GW200",
                    "gateway",
                    "2.1.0",
                    "online",
                    50,
                    1200,
                    "NORMAL",
                )
            )
            devices.append(
                (
                    f"PLC-{code}-0{idx}",
                    plant_id,
                    "EG-PLC500",
                    "plc",
                    "1.4.0",
                    "online",
                    45 + idx * 5,
                    1500 + idx * 100,
                    "NORMAL",
                )
            )
    conn.executemany(
        """INSERT INTO devices
        (device_id, plant_id, model, device_type, firmware_version, status, valve_position_pct, pump_rpm, alarm_state)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        devices,
    )

    # 5. Per-device & operator/auditor/admin credentials (SHA-256 hash stored in DB)
    issued_at = "2026-01-15T00:00:00Z"
    expires_at = "2028-01-15T00:00:00Z"
    bootstrap_tokens: dict[str, dict] = {"devices": {}, "operators": {}, "auditors": {}, "admins": {}, "revoked": {}}

    cred_rows = []
    for dev_id, plant_id, *_ in devices:
        cred_id = f"CRED-{dev_id}-001"
        tok = derive_token(seed, f"device:{dev_id}:v1")
        cred_rows.append(
            (cred_id, dev_id, "device", plant_id, "device", sha256_hex(tok.encode("utf-8")), "active", issued_at, None, None, expires_at)
        )
        bootstrap_tokens["devices"][dev_id] = {
            "credential_id": cred_id,
            "plant_id": plant_id,
            "role": "device",
            "token": tok,
        }

    # Add one pre-revoked credential for revocation enforcement testing
    revoked_tok = derive_token(seed, "device:GW-N01-01:v0-revoked")
    cred_rows.append(
        (
            "CRED-GW-N01-01-REVOKED",
            "GW-N01-01",
            "device",
            "PLANT-NORTH-01",
            "device",
            sha256_hex(revoked_tok.encode("utf-8")),
            "revoked",
            "2025-12-01T00:00:00Z",
            None,
            "2026-01-10T00:00:00Z",
            expires_at,
        )
    )
    bootstrap_tokens["revoked"]["GW-N01-01"] = {
        "credential_id": "CRED-GW-N01-01-REVOKED",
        "plant_id": "PLANT-NORTH-01",
        "role": "device",
        "token": revoked_tok,
    }

    operators = [
        ("OP-NORTH-01", "PLANT-NORTH-01"),
        ("OP-EAST-02", "PLANT-EAST-02"),
        ("OP-WEST-03", "PLANT-WEST-03"),
    ]
    for op_id, plant_id in operators:
        cred_id = f"CRED-{op_id}-001"
        tok = derive_token(seed, f"operator:{op_id}:v1")
        cred_rows.append(
            (cred_id, op_id, "operator", plant_id, "operator", sha256_hex(tok.encode("utf-8")), "active", issued_at, None, None, expires_at)
        )
        bootstrap_tokens["operators"][op_id] = {
            "credential_id": cred_id,
            "plant_id": plant_id,
            "role": "operator",
            "token": tok,
        }

    aud_tok = derive_token(seed, "auditor:AUD-GLOBAL-01:v1")
    cred_rows.append(
        ("CRED-AUD-GLOBAL-01-001", "AUD-GLOBAL-01", "auditor", "*", "auditor", sha256_hex(aud_tok.encode("utf-8")), "active", issued_at, None, None, expires_at)
    )
    bootstrap_tokens["auditors"]["AUD-GLOBAL-01"] = {
        "credential_id": "CRED-AUD-GLOBAL-01-001",
        "plant_id": "*",
        "role": "auditor",
        "token": aud_tok,
    }

    adm_tok = derive_token(seed, "admin:ADM-GLOBAL-01:v1")
    cred_rows.append(
        ("CRED-ADM-GLOBAL-01-001", "ADM-GLOBAL-01", "admin", "*", "admin", sha256_hex(adm_tok.encode("utf-8")), "active", issued_at, None, None, expires_at)
    )
    bootstrap_tokens["admins"]["ADM-GLOBAL-01"] = {
        "credential_id": "CRED-ADM-GLOBAL-01-001",
        "plant_id": "*",
        "role": "admin",
        "token": adm_tok,
    }

    conn.executemany(
        """INSERT INTO device_credentials
        (credential_id, principal_id, principal_type, plant_id, role, token_hash, status, issued_at, rotated_from, revoked_at, expires_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        cred_rows,
    )

    # 6. Synthetic telemetry (18 devices x 500 samples = 9,000 rows)
    base_ts = dt.datetime(2026, 2, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
    telemetry_rows = []
    for dev_id, plant_id, model, *_ in devices:
        base_temp = 42.0 if model == "EG-GW200" else 68.0
        base_press = 101.3 if model == "EG-GW200" else 420.0
        base_flow = 0.0 if model == "EG-GW200" else 85.0
        for step in range(500):
            ts_str = (base_ts + dt.timedelta(minutes=step * 5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            telemetry_rows.append(
                (
                    dev_id,
                    plant_id,
                    ts_str,
                    round(base_temp + rng.uniform(-3.5, 4.5), 2),
                    round(base_press + rng.uniform(-5.0, 6.0), 2),
                    round(max(0.0, base_flow + rng.uniform(-4.0, 4.0)), 2),
                    0,
                )
            )
    conn.executemany(
        """INSERT INTO telemetry (device_id, plant_id, ts, temperature_c, pressure_kpa, flow_lpm, status_code)
        VALUES (?, ?, ?, ?, ?, ?, ?)""",
        telemetry_rows,
    )

    # 7. Deterministic signed OTA firmware images
    fw_specs = [
        ("REL-GW200-210", "2.1.0", "EG-GW200", "eg-gw200-v2.1.0.bin", 8192),
        ("REL-GW200-220", "2.2.0", "EG-GW200", "eg-gw200-v2.2.0.bin", 10240),
        ("REL-PLC500-140", "1.4.0", "EG-PLC500", "eg-plc500-v1.4.0.bin", 12288),
    ]
    fw_rows = []
    for rel_id, version, target_model, filename, size_bytes in fw_specs:
        header = f"EG_FW_HEADER|{rel_id}|{version}|{target_model}|".encode("ascii")
        body = rng.randbytes(size_bytes - len(header))
        content = header + body
        (fw_dir / filename).write_bytes(content)
        digest = sha256_hex(content)
        msg = canonical_ota_message(rel_id, version, target_model, filename, digest, len(content))
        sig_b64 = base64.b64encode(priv_key.sign(msg)).decode("ascii")
        fw_rows.append(
            (rel_id, version, target_model, filename, digest, len(content), sig_b64, 1, "ADM-GLOBAL-01", "2026-01-20T00:00:00Z")
        )
    conn.executemany(
        """INSERT INTO firmware_releases
        (release_id, version, target_model, filename, sha256, size_bytes, signature_b64, verified, created_by, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        fw_rows,
    )

    # 8. Genesis tamper-evident audit entry
    genesis_ts = "2026-01-15T00:00:00Z"
    genesis_detail = json.dumps({"seed": seed, "plants": len(plants), "devices": len(devices)}, sort_keys=True)
    genesis_hash = compute_audit_hash(
        1,
        genesis_ts,
        "SYSTEM_BOOTSTRAP",
        "INFO",
        "SYSTEM",
        "*",
        "edgeguard-control-plane",
        "SUCCESS",
        genesis_detail,
        GENESIS_HASH,
    )
    conn.execute(
        """INSERT INTO security_audit_log
        (seq_id, ts, event_type, severity, actor_id, plant_id, target_resource, outcome, detail_json, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (1, genesis_ts, "SYSTEM_BOOTSTRAP", "INFO", "SYSTEM", "*", "edgeguard-control-plane", "SUCCESS", genesis_detail, GENESIS_HASH, genesis_hash),
    )
    conn.commit()
    conn.close()

    genesis_record = {
        "seq_id": 1,
        "ts": genesis_ts,
        "event_type": "SYSTEM_BOOTSTRAP",
        "severity": "INFO",
        "actor_id": "SYSTEM",
        "plant_id": "*",
        "target_resource": "edgeguard-control-plane",
        "outcome": "SUCCESS",
        "detail_json": genesis_detail,
        "prev_hash": GENESIS_HASH,
        "entry_hash": genesis_hash,
    }
    audit_log_path.write_text(json.dumps(genesis_record, sort_keys=True) + "\n", encoding="utf-8")

    # Runtime-only bootstrap tokens file (used by baseline check, checkpoints, and tests)
    (data_dir / "bootstrap_tokens.json").write_text(
        json.dumps(bootstrap_tokens, indent=2, sort_keys=True),
        encoding="utf-8",
    )

    summary = {
        "seed": seed,
        "plants": len(plants),
        "devices": len(devices),
        "credentials": len(cred_rows),
        "telemetry_rows": len(telemetry_rows),
        "firmware_releases": len(fw_rows),
        "audit_genesis_hash": genesis_hash,
    }
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed EdgeGuard IIoT deterministic environment")
    parser.add_argument("--data-dir", type=str, default=os.environ.get("EDGEGUARD_DATA_DIR", str(WORKSPACE_DIR / "data")))
    parser.add_argument("--seed", type=int, default=17231)
    args = parser.parse_args()
    summary = seed_all(Path(args.data_dir), seed=args.seed)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
