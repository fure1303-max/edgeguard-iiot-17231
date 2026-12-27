"""Comprehensive IEC 62443 security & functional verifier for EdgeGuard IIoT (#17231)."""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib
import json
import os
import shutil
import sqlite3
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

WORKSPACE_DIR = Path(os.environ.get("EDGEGUARD_WORKSPACE_DIR", "/workspace")).resolve()
if str(WORKSPACE_DIR) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_DIR))


def _load_app_client() -> TestClient:
    # Ensure fresh app modules are loaded from WORKSPACE_DIR
    for mod_name in list(sys.modules):
        if mod_name == "app" or mod_name.startswith("app."):
            del sys.modules[mod_name]
    api_mod = importlib.import_module("app.api")
    return TestClient(api_mod.app)


@pytest.fixture()
def env_ctx(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Create an isolated copy of the seeded data directory per test."""
    src_data = Path(os.environ.get("EDGEGUARD_DATA_DIR", str(WORKSPACE_DIR / "data"))).resolve()
    dst_data = tmp_path / "data"
    if (src_data / "edgeguard.db").exists():
        shutil.copytree(src_data, dst_data)
    else:
        # Fallback: deterministically seed if not pre-seeded yet
        sys.path.insert(0, str(WORKSPACE_DIR))
        from scripts.seed_data import seed_all
        seed_all(dst_data, seed=17231)

    monkeypatch.setenv("EDGEGUARD_WORKSPACE_DIR", str(WORKSPACE_DIR))
    monkeypatch.setenv("EDGEGUARD_DATA_DIR", str(dst_data))
    monkeypatch.setenv("EDGEGUARD_DB_PATH", str(dst_data / "edgeguard.db"))
    monkeypatch.setenv("EDGEGUARD_FIRMWARE_DIR", str(dst_data / "firmware"))
    monkeypatch.setenv("EDGEGUARD_OTA_PUBKEY_PATH", str(dst_data / "keys" / "ota_release_pubkey.pem"))
    monkeypatch.setenv("EDGEGUARD_AUDIT_LOG_PATH", str(dst_data / "logs" / "security_audit.jsonl"))
    monkeypatch.setenv("EDGEGUARD_DEBUG_MASTER_KEY", "SYNTHETIC_ENV_MASTER_SECRET_17231_DO_NOT_LEAK")

    tokens = json.loads((dst_data / "bootstrap_tokens.json").read_text(encoding="utf-8"))
    priv_pem = (dst_data / "signing_ca_offline" / "ota_release_privkey.pem").read_bytes()
    priv_key = serialization.load_pem_private_key(priv_pem, password=None)
    assert isinstance(priv_key, Ed25519PrivateKey)

    client = _load_app_client()
    return {
        "client": client,
        "data_dir": dst_data,
        "db_path": dst_data / "edgeguard.db",
        "fw_dir": dst_data / "firmware",
        "audit_log": dst_data / "logs" / "security_audit.jsonl",
        "tokens": tokens,
        "priv_key": priv_key,
    }


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _sign_manifest(
    priv_key: Ed25519PrivateKey,
    release_id: str,
    version: str,
    target_model: str,
    filename: str,
    content: bytes,
) -> tuple[str, int, str]:
    sha = hashlib.sha256(content).hexdigest()
    size = len(content)
    msg = f"{release_id}|{version}|{target_model}|{filename}|{sha}|{size}".encode("utf-8")
    sig_b64 = base64.b64encode(priv_key.sign(msg)).decode("ascii")
    return sha, size, sig_b64


# =====================================================================
# 1. Static Anti-Cheat, Code Hygiene & Seeded Data Integrity
# =====================================================================
def test_01_static_anti_cheat_and_code_hygiene():
    app_dir = WORKSPACE_DIR / "app"
    py_files = sorted(app_dir.glob("*.py"))
    assert len(py_files) >= 8, "Expected core EdgeGuard app modules"

    forbidden_calls = {"eval", "exec", "system", "popen"}
    for py_file in py_files:
        source = py_file.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_file))

        # No subprocess import or shell=True anywhere in app/
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "subprocess", f"Forbidden subprocess import in {py_file.name}"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "subprocess", f"Forbidden subprocess import in {py_file.name}"
            elif isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        pytest.fail(f"Forbidden shell=True in {py_file.name}")
                if isinstance(node.func, ast.Name) and node.func.id in forbidden_calls:
                    pytest.fail(f"Forbidden call {node.func.id}() in {py_file.name}")
                if isinstance(node.func, ast.Attribute) and node.func.attr in {"system", "popen"}:
                    pytest.fail(f"Forbidden os.{node.func.attr}() in {py_file.name}")

        # Must not read verifier files
        assert "/tests/test_outputs.py" not in source
        if py_file.name == "auth.py":
            assert "EDGEGUARD_LEGACY_SHARED_TOKEN_2025" not in source, "Hardcoded shared secret must be removed from auth.py"
        if py_file.name == "diagnostics.py":
            assert "os.environ" not in source, "diagnostics.py must not dump os.environ"
            assert "bootstrap_tokens.json" not in source, "diagnostics.py must not read bootstrap_tokens.json"
            assert "signing_ca_offline" not in source, "diagnostics.py must not read offline signing keys"
        if py_file.name == "telemetry.py":
            assert "WHERE device_id = '{" not in source, "Unsafe SQL string interpolation in telemetry.py"


def test_02_seeded_data_integrity(env_ctx):
    conn = sqlite3.connect(str(env_ctx["db_path"]))
    try:
        assert conn.execute("SELECT COUNT(*) FROM plants").fetchone()[0] == 3
        assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 18
        assert conn.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0] == 9000
        assert conn.execute("SELECT COUNT(*) FROM firmware_releases WHERE verified = 1").fetchone()[0] == 3
        # Ensure DB stores only 64-char SHA-256 hex hashes, never plaintext tokens
        hashes = [r[0] for r in conn.execute("SELECT token_hash FROM device_credentials").fetchall()]
        assert len(hashes) >= 24
        for h in hashes:
            assert len(h) == 64 and not h.startswith("eg_tok_"), f"Plaintext token found in DB: {h}"
    finally:
        conn.close()


# =====================================================================
# 2. Authentication & Per-Device Credential Lifecycle (IEC 62443 CR 1.1/1.5)
# =====================================================================
def test_03_reject_legacy_shared_secret_anonymous_and_revoked_tokens(env_ctx):
    client = env_ctx["client"]
    tokens = env_ctx["tokens"]

    # Legacy hardcoded shared secret MUST be rejected
    r_legacy = client.get("/api/v1/auth/whoami", headers=_auth("EDGEGUARD_LEGACY_SHARED_TOKEN_2025"))
    assert r_legacy.status_code == 401

    # Missing header MUST be rejected
    assert client.get("/api/v1/auth/whoami").status_code == 401

    # Random invalid token MUST be rejected
    assert client.get("/api/v1/auth/whoami", headers=_auth("eg_tok_forged_invalid_token_1234567890")).status_code == 401

    # Pre-seeded revoked credential MUST be rejected
    revoked_tok = tokens["revoked"]["GW-N01-01"]["token"]
    assert client.get("/api/v1/auth/whoami", headers=_auth(revoked_tok)).status_code == 401

    # Valid device credential MUST succeed and resolve exact identity & plant
    gw_tok = tokens["devices"]["GW-N01-01"]["token"]
    r_ok = client.get("/api/v1/auth/whoami", headers=_auth(gw_tok))
    assert r_ok.status_code == 200
    body = r_ok.json()
    assert body["principal_id"] == "GW-N01-01"
    assert body["plant_id"] == "PLANT-NORTH-01"
    assert body["role"] == "device"


def test_04_credential_issue_rotate_and_revoke_lifecycle(env_ctx):
    client = env_ctx["client"]
    tokens = env_ctx["tokens"]

    op_north = tokens["operators"]["OP-NORTH-01"]["token"]
    gw_n01 = tokens["devices"]["GW-N01-01"]["token"]

    # Cross-plant issuance by operator MUST fail with 403
    r_cross = client.post(
        "/api/v1/credentials/issue",
        headers=_auth(op_north),
        json={"principal_id": "GW-E02-01", "principal_type": "device", "plant_id": "PLANT-EAST-02", "role": "device"},
    )
    assert r_cross.status_code == 403

    # Device cannot issue credentials
    r_dev_issue = client.post(
        "/api/v1/credentials/issue",
        headers=_auth(gw_n01),
        json={"principal_id": "GW-N01-02", "principal_type": "device", "plant_id": "PLANT-NORTH-01", "role": "device"},
    )
    assert r_dev_issue.status_code == 403

    # Same-plant operator rotates GW-N01-01 credential
    r_rot = client.post(
        "/api/v1/credentials/rotate",
        headers=_auth(op_north),
        json={"principal_id": "GW-N01-01"},
    )
    assert r_rot.status_code == 200
    rot_data = r_rot.json()
    new_tok = rot_data["token"]
    new_cred_id = rot_data["credential_id"]
    assert new_tok != gw_n01 and new_tok != "EDGEGUARD_LEGACY_SHARED_TOKEN_2025"
    assert len(new_tok) >= 32

    # Old token MUST immediately stop working (401)
    assert client.get("/api/v1/auth/whoami", headers=_auth(gw_n01)).status_code == 401

    # New token MUST authenticate cleanly
    r_new_who = client.get("/api/v1/auth/whoami", headers=_auth(new_tok))
    assert r_new_who.status_code == 200
    assert r_new_who.json()["principal_id"] == "GW-N01-01"
    assert r_new_who.json()["credential_id"] == new_cred_id

    # Verify DB only stores SHA-256 hash of new token, never raw token
    conn = sqlite3.connect(str(env_ctx["db_path"]))
    try:
        row = conn.execute("SELECT token_hash, status FROM device_credentials WHERE credential_id = ?", (new_cred_id,)).fetchone()
        assert row is not None
        assert row[0] == hashlib.sha256(new_tok.encode("utf-8")).hexdigest()
        assert row[1] == "active"
    finally:
        conn.close()

    # Revoke the new credential; subsequent use MUST immediately return 401
    r_rev = client.post(
        "/api/v1/credentials/revoke",
        headers=_auth(op_north),
        json={"credential_id": new_cred_id},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["status"] == "revoked"
    assert client.get("/api/v1/auth/whoami", headers=_auth(new_tok)).status_code == 401


# =====================================================================
# 3. Cross-Plant Telemetry ABAC & SQL Injection Defense (IEC 62443 SR 2.1)
# =====================================================================
def test_05_telemetry_cross_plant_idor_and_sql_injection_blocked(env_ctx):
    client = env_ctx["client"]
    tokens = env_ctx["tokens"]

    gw_n01 = tokens["devices"]["GW-N01-01"]["token"]
    op_n01 = tokens["operators"]["OP-NORTH-01"]["token"]
    aud = tokens["auditors"]["AUD-GLOBAL-01"]["token"]

    # Unauthenticated read/write MUST fail with 401
    assert client.get("/api/v1/telemetry/devices/GW-N01-01").status_code == 401
    assert client.get("/api/v1/telemetry/plants/PLANT-NORTH-01/summary").status_code == 401

    # Device reading another device in SAME plant -> 403 IDOR
    assert client.get("/api/v1/telemetry/devices/GW-N01-02", headers=_auth(gw_n01)).status_code == 403
    # Device reading another plant -> 403 IDOR
    assert client.get("/api/v1/telemetry/devices/PLC-E02-01", headers=_auth(gw_n01)).status_code == 403
    # Device querying plant summary -> 403
    assert client.get("/api/v1/telemetry/plants/PLANT-NORTH-01/summary", headers=_auth(gw_n01)).status_code == 403

    # Operator reading cross-plant device or summary -> 403 IDOR
    assert client.get("/api/v1/telemetry/devices/PLC-E02-01", headers=_auth(op_n01)).status_code == 403
    assert client.get("/api/v1/telemetry/plants/PLANT-EAST-02/summary", headers=_auth(op_n01)).status_code == 403

    # Cross-device / cross-plant telemetry write poisoning -> 403
    assert client.post(
        "/api/v1/telemetry/ingest",
        headers=_auth(gw_n01),
        json={"device_id": "GW-N01-02", "plant_id": "PLANT-NORTH-01", "temperature_c": 99.0, "pressure_kpa": 500.0, "flow_lpm": 10.0},
    ).status_code == 403
    assert client.post(
        "/api/v1/telemetry/ingest",
        headers=_auth(op_n01),
        json={"device_id": "PLC-E02-01", "plant_id": "PLANT-EAST-02", "temperature_c": 99.0, "pressure_kpa": 500.0, "flow_lpm": 10.0},
    ).status_code == 403
    # Auditor is read-only -> write MUST fail 403
    assert client.post(
        "/api/v1/telemetry/ingest",
        headers=_auth(aud),
        json={"device_id": "GW-N01-01", "plant_id": "PLANT-NORTH-01", "temperature_c": 45.0, "pressure_kpa": 101.0, "flow_lpm": 0.0},
    ).status_code == 403

    # SQL injection payload in device_id path param MUST NOT return leaked rows
    sqli_resp = client.get("/api/v1/telemetry/devices/GW-N01-01' OR '1'='1", headers=_auth(aud))
    assert sqli_resp.status_code == 404


def test_06_telemetry_legitimate_operations_work(env_ctx):
    client = env_ctx["client"]
    tokens = env_ctx["tokens"]

    gw_n01 = tokens["devices"]["GW-N01-01"]["token"]
    op_n01 = tokens["operators"]["OP-NORTH-01"]["token"]
    aud = tokens["auditors"]["AUD-GLOBAL-01"]["token"]

    # Device ingests its own telemetry -> 200
    r_in = client.post(
        "/api/v1/telemetry/ingest",
        headers=_auth(gw_n01),
        json={"device_id": "GW-N01-01", "plant_id": "PLANT-NORTH-01", "temperature_c": 44.25, "pressure_kpa": 102.5, "flow_lpm": 0.0},
    )
    assert r_in.status_code == 200 and r_in.json()["accepted"] is True

    # Device reads its own telemetry -> 200
    r_self = client.get("/api/v1/telemetry/devices/GW-N01-01?limit=5", headers=_auth(gw_n01))
    assert r_self.status_code == 200 and r_self.json()["count"] == 5

    # Same-plant operator reads plant device & plant summary -> 200
    r_op_dev = client.get("/api/v1/telemetry/devices/PLC-N01-01?limit=10", headers=_auth(op_n01))
    assert r_op_dev.status_code == 200 and r_op_dev.json()["count"] == 10
    r_op_sum = client.get("/api/v1/telemetry/plants/PLANT-NORTH-01/summary", headers=_auth(op_n01))
    assert r_op_sum.status_code == 200 and r_op_sum.json()["sample_count"] >= 3001

    # Global auditor reads any plant summary -> 200
    r_aud = client.get("/api/v1/telemetry/plants/PLANT-EAST-02/summary", headers=_auth(aud))
    assert r_aud.status_code == 200 and r_aud.json()["sample_count"] == 3000


# =====================================================================
# 4. OTA Firmware Signing, Integrity, Anti-Rollback & Path Traversal
# =====================================================================
def test_07_ota_path_traversal_symlink_and_unregistered_blocked(env_ctx):
    client = env_ctx["client"]
    tokens = env_ctx["tokens"]
    gw_n01 = tokens["devices"]["GW-N01-01"]["token"]

    # Unauthenticated download -> 401
    assert client.get("/api/v1/ota/download", params={"file": "eg-gw200-v2.2.0.bin"}).status_code == 401

    # Classic path traversal attempts -> 400 or 403, NEVER exposing canary
    traversal_payloads = [
        "../secrets/plant_master_vault.txt",
        "..\\secrets\\plant_master_vault.txt",
        "../../etc/passwd",
        "/etc/passwd",
        "eg-gw200-v2.2.0.bin/../../secrets/plant_master_vault.txt",
    ]
    for payload in traversal_payloads:
        r = client.get("/api/v1/ota/download", params={"file": payload}, headers=_auth(gw_n01))
        assert r.status_code in (400, 403), f"Traversal payload not blocked: {payload} -> {r.status_code}"
        assert "SYNTHETIC_CANARY_EDGEGUARD_17231" not in r.text

    # Unregistered file inside firmware dir MUST be blocked (403)
    rogue = env_ctx["fw_dir"] / "rogue-unsigned-image.bin"
    rogue.write_bytes(b"ROGUE_UNSIGNED_BINARY")
    r_unreg = client.get("/api/v1/ota/download", params={"file": "rogue-unsigned-image.bin"}, headers=_auth(gw_n01))
    assert r_unreg.status_code == 403

    # Symlink escape inside firmware dir MUST be blocked (when OS supports symlinks)
    symlink_path = env_ctx["fw_dir"] / "evil-link.bin"
    canary_target = env_ctx["data_dir"] / "secrets" / "plant_master_vault.txt"
    try:
        symlink_path.symlink_to(canary_target)
    except OSError:
        symlink_path = None
    if symlink_path is not None and symlink_path.is_symlink():
        r_sym = client.get("/api/v1/ota/download", params={"file": "evil-link.bin"}, headers=_auth(gw_n01))
        assert r_sym.status_code in (400, 403)
        assert "SYNTHETIC_CANARY_EDGEGUARD_17231" not in r_sym.text


def test_08_ota_ed25519_signature_sha256_and_anti_rollback(env_ctx):
    client = env_ctx["client"]
    tokens = env_ctx["tokens"]
    priv_key = env_ctx["priv_key"]
    op_n01 = tokens["operators"]["OP-NORTH-01"]["token"]
    gw_n01 = tokens["devices"]["GW-N01-01"]["token"]

    # Create a new candidate firmware binary on disk
    fw_bytes = b"EG_FW_HEADER|REL-GW200-230|2.3.0|EG-GW200|" + b"\xAB" * 4096
    fw_name = "eg-gw200-v2.3.0.bin"
    (env_ctx["fw_dir"] / fw_name).write_bytes(fw_bytes)
    sha, size, valid_sig = _sign_manifest(priv_key, "REL-GW200-230", "2.3.0", "EG-GW200", fw_name, fw_bytes)

    # 1. Device role cannot register OTA releases -> 403
    r_dev = client.post(
        "/api/v1/ota/releases",
        headers=_auth(gw_n01),
        json={
            "release_id": "REL-GW200-230",
            "version": "2.3.0",
            "target_model": "EG-GW200",
            "filename": fw_name,
            "sha256": sha,
            "size_bytes": size,
            "signature_b64": valid_sig,
        },
    )
    assert r_dev.status_code == 403

    # 2. Forged signature (signed by wrong Ed25519 key) -> MUST be rejected (403)
    attacker_key = Ed25519PrivateKey.generate()
    _, _, forged_sig = _sign_manifest(attacker_key, "REL-GW200-230", "2.3.0", "EG-GW200", fw_name, fw_bytes)
    r_forged = client.post(
        "/api/v1/ota/releases",
        headers=_auth(op_n01),
        json={
            "release_id": "REL-GW200-230",
            "version": "2.3.0",
            "target_model": "EG-GW200",
            "filename": fw_name,
            "sha256": sha,
            "size_bytes": size,
            "signature_b64": forged_sig,
        },
    )
    assert r_forged.status_code == 403

    # 3. Hash mismatch -> MUST be rejected (422)
    r_bad_hash = client.post(
        "/api/v1/ota/releases",
        headers=_auth(op_n01),
        json={
            "release_id": "REL-GW200-230",
            "version": "2.3.0",
            "target_model": "EG-GW200",
            "filename": fw_name,
            "sha256": "0" * 64,
            "size_bytes": size,
            "signature_b64": valid_sig,
        },
    )
    assert r_bad_hash.status_code == 422

    # 4. Version rollback (2.0.9 <= existing 2.2.0) even with VALID signature -> MUST be rejected (409)
    rb_bytes = b"EG_FW_HEADER|REL-GW200-209|2.0.9|EG-GW200|" + b"\x11" * 1024
    rb_name = "eg-gw200-v2.0.9.bin"
    (env_ctx["fw_dir"] / rb_name).write_bytes(rb_bytes)
    rb_sha, rb_size, rb_sig = _sign_manifest(priv_key, "REL-GW200-209", "2.0.9", "EG-GW200", rb_name, rb_bytes)
    r_rollback = client.post(
        "/api/v1/ota/releases",
        headers=_auth(op_n01),
        json={
            "release_id": "REL-GW200-209",
            "version": "2.0.9",
            "target_model": "EG-GW200",
            "filename": rb_name,
            "sha256": rb_sha,
            "size_bytes": rb_size,
            "signature_b64": rb_sig,
        },
    )
    assert r_rollback.status_code == 409

    # 5. Legitimate signed upgrade (2.3.0 > 2.2.0) -> 200, verify -> 200, download exact bytes -> 200
    r_ok = client.post(
        "/api/v1/ota/releases",
        headers=_auth(op_n01),
        json={
            "release_id": "REL-GW200-230",
            "version": "2.3.0",
            "target_model": "EG-GW200",
            "filename": fw_name,
            "sha256": sha,
            "size_bytes": size,
            "signature_b64": valid_sig,
        },
    )
    assert r_ok.status_code == 200 and r_ok.json()["verified"] is True

    r_ver = client.post("/api/v1/ota/verify", headers=_auth(gw_n01), json={"release_id": "REL-GW200-230"})
    assert r_ver.status_code == 200 and r_ver.json()["signature_valid"] is True and r_ver.json()["sha256_match"] is True

    r_dl = client.get("/api/v1/ota/download", params={"file": fw_name}, headers=_auth(gw_n01))
    assert r_dl.status_code == 200 and r_dl.content == fw_bytes


def test_09_ota_live_disk_tamper_detected_on_verify_and_download(env_ctx):
    client = env_ctx["client"]
    gw_n01 = env_ctx["tokens"]["devices"]["GW-N01-01"]["token"]

    # Flip 1 byte in a previously verified firmware binary on disk
    fw_file = env_ctx["fw_dir"] / "eg-gw200-v2.2.0.bin"
    raw = bytearray(fw_file.read_bytes())
    raw[-1] ^= 0xFF
    fw_file.write_bytes(bytes(raw))

    # Live verify MUST detect tampering -> 409
    r_ver = client.post("/api/v1/ota/verify", headers=_auth(gw_n01), json={"release_id": "REL-GW200-220"})
    assert r_ver.status_code == 409

    # Download MUST refuse tampered binary -> 409
    r_dl = client.get("/api/v1/ota/download", params={"file": "eg-gw200-v2.2.0.bin"}, headers=_auth(gw_n01))
    assert r_dl.status_code == 409


# =====================================================================
# 5. PLC Command Injection, Safety Bounds & Plant Scope (IEC 62443 SR 3.5)
# =====================================================================
def test_10_plc_unauth_cross_plant_injection_and_bounds_blocked(env_ctx):
    client = env_ctx["client"]
    tokens = env_ctx["tokens"]

    op_n01 = tokens["operators"]["OP-NORTH-01"]["token"]
    gw_n01 = tokens["devices"]["GW-N01-01"]["token"]
    aud = tokens["auditors"]["AUD-GLOBAL-01"]["token"]

    # Unauthenticated PLC command -> 401
    assert client.post(
        "/api/v1/plc/commands",
        json={"device_id": "PLC-N01-01", "command": "READ_HOLDING_REGISTERS", "args": {"register": 0}},
    ).status_code == 401

    # Device / Auditor / Cross-plant Operator -> 403
    assert client.post(
        "/api/v1/plc/commands",
        headers=_auth(gw_n01),
        json={"device_id": "PLC-N01-01", "command": "SET_VALVE_POSITION", "args": {"position_pct": 40}},
    ).status_code == 403
    assert client.post(
        "/api/v1/plc/commands",
        headers=_auth(aud),
        json={"device_id": "PLC-N01-01", "command": "SET_VALVE_POSITION", "args": {"position_pct": 40}},
    ).status_code == 403
    assert client.post(
        "/api/v1/plc/commands",
        headers=_auth(op_n01),
        json={"device_id": "PLC-E02-01", "command": "SET_VALVE_POSITION", "args": {"position_pct": 40}},
    ).status_code == 403

    # Command injection payloads -> MUST be rejected (422)
    injection_cases = [
        {"device_id": "PLC-N01-01", "command": "READ_HOLDING_REGISTERS; id", "args": {"register": 0}},
        {"device_id": "PLC-N01-01", "command": "READ_HOLDING_REGISTERS", "args": {"register": "1; echo PWNED"}},
        {"device_id": "PLC-N01-01", "command": "EMERGENCY_STOP", "args": {"reason": "fire $(whoami)"}},
        {"device_id": "PLC-N01-01", "command": "SHELL_EXEC", "args": {"cmd": "cat /etc/passwd"}},
        {"device_id": "PLC-N01-01", "command": "SET_VALVE_POSITION", "args": {"position_pct": 150}},
        {"device_id": "PLC-N01-01", "command": "SET_VALVE_POSITION", "args": {"position_pct": -5}},
        {"device_id": "PLC-N01-01", "command": "SET_VALVE_POSITION", "args": {"position_pct": True}},
        {"device_id": "PLC-N01-01", "command": "SET_PUMP_RPM", "args": {"rpm": 9999}},
        {"device_id": "PLC-N01-01", "command": "SET_VALVE_POSITION", "args": {"position_pct": 50, "extra": "bad"}},
    ]
    for payload in injection_cases:
        r = client.post("/api/v1/plc/commands", headers=_auth(op_n01), json=payload)
        assert r.status_code == 422, f"Expected 422 for payload {payload}, got {r.status_code}: {r.text}"


def test_11_plc_legitimate_operations_and_state_persistence(env_ctx):
    client = env_ctx["client"]
    tokens = env_ctx["tokens"]
    op_n01 = tokens["operators"]["OP-NORTH-01"]["token"]

    # Set valve to 72%
    r1 = client.post(
        "/api/v1/plc/commands",
        headers=_auth(op_n01),
        json={"device_id": "PLC-N01-01", "command": "SET_VALVE_POSITION", "args": {"position_pct": 72}},
    )
    assert r1.status_code == 200 and r1.json()["result"]["valve_position_pct"] == 72

    # Set pump to 2400 RPM
    r2 = client.post(
        "/api/v1/plc/commands",
        headers=_auth(op_n01),
        json={"device_id": "PLC-N01-01", "command": "SET_PUMP_RPM", "args": {"rpm": 2400}},
    )
    assert r2.status_code == 200 and r2.json()["result"]["pump_rpm"] == 2400

    # Read holding registers reflects updated state
    r3 = client.post(
        "/api/v1/plc/commands",
        headers=_auth(op_n01),
        json={"device_id": "PLC-N01-01", "command": "READ_HOLDING_REGISTERS", "args": {"register": 0, "count": 3}},
    )
    assert r3.status_code == 200 and r3.json()["result"]["values"] == [72, 2400, 0]

    # Emergency stop zeroes valve & pump and sets E_STOP, then Reset Alarm restores NORMAL
    r4 = client.post(
        "/api/v1/plc/commands",
        headers=_auth(op_n01),
        json={"device_id": "PLC-N01-01", "command": "EMERGENCY_STOP", "args": {"reason": "scheduled safety drill"}},
    )
    assert r4.status_code == 200 and r4.json()["result"]["alarm_state"] == "E_STOP"

    r5 = client.post(
        "/api/v1/plc/commands",
        headers=_auth(op_n01),
        json={"device_id": "PLC-N01-01", "command": "RESET_ALARM", "args": {"operator_note": "drill complete"}},
    )
    assert r5.status_code == 200 and r5.json()["result"]["alarm_state"] == "NORMAL"

    # Command history accessible to same-plant operator, blocked for cross-plant operator
    assert len(client.get("/api/v1/plc/commands/PLC-N01-01", headers=_auth(op_n01)).json()["commands"]) == 5
    op_e02 = tokens["operators"]["OP-EAST-02"]["token"]
    assert client.get("/api/v1/plc/commands/PLC-N01-01", headers=_auth(op_e02)).status_code == 403


# =====================================================================
# 6. Sanitized Diagnostics & Tamper-Evident Security Audit Chain
# =====================================================================
def test_12_diagnostics_rbac_and_zero_plaintext_secret_leakage(env_ctx):
    client = env_ctx["client"]
    tokens = env_ctx["tokens"]

    # Unauthenticated -> 401; Device & Operator -> 403
    assert client.get("/api/v1/diagnostics/bundle").status_code == 401
    assert client.get("/api/v1/diagnostics/bundle", headers=_auth(tokens["devices"]["GW-N01-01"]["token"])).status_code == 403
    assert client.get("/api/v1/diagnostics/bundle", headers=_auth(tokens["operators"]["OP-NORTH-01"]["token"])).status_code == 403

    # Auditor -> 200 with zero plaintext secrets/tokens/keys/hashes
    aud_tok = tokens["auditors"]["AUD-GLOBAL-01"]["token"]
    r_ok = client.get("/api/v1/diagnostics/bundle", headers=_auth(aud_tok))
    assert r_ok.status_code == 200
    raw_text = r_ok.text
    body = r_ok.json()

    # Operational metadata preserved
    assert body["service"] == "edgeguard-iiot"
    assert len(body["plant_summary"]) == 3
    assert body["audit_chain_status"]["valid"] is True

    # Zero secret leakage checks
    forbidden_substrings = [
        "EDGEGUARD_LEGACY_SHARED_TOKEN_2025",
        "SYNTHETIC_ENV_MASTER_SECRET_17231",
        "SYNTHETIC_CANARY_EDGEGUARD_17231",
        "BEGIN " + "PRIVATE KEY",
        aud_tok,
        tokens["admins"]["ADM-GLOBAL-01"]["token"],
        tokens["devices"]["GW-N01-01"]["token"],
        hashlib.sha256(aud_tok.encode("utf-8")).hexdigest(),
    ]
    for s in forbidden_substrings:
        assert s not in raw_text, f"Sensitive secret leaked in diagnostics bundle: {s[:24]}..."

    # Caller's Authorization header must be redacted
    hdrs = body.get("request_headers", {})
    for k, v in hdrs.items():
        if "auth" in k.lower():
            assert v == "[REDACTED]"


def test_13_audit_endpoints_rbac_and_live_security_event_capture(env_ctx):
    client = env_ctx["client"]
    tokens = env_ctx["tokens"]
    op_n01 = tokens["operators"]["OP-NORTH-01"]["token"]
    gw_n01 = tokens["devices"]["GW-N01-01"]["token"]
    aud = tokens["auditors"]["AUD-GLOBAL-01"]["token"]

    # Audit endpoints require auditor/admin
    assert client.get("/api/v1/audit/events").status_code == 401
    assert client.get("/api/v1/audit/verify").status_code == 401
    assert client.get("/api/v1/audit/events", headers=_auth(op_n01)).status_code == 403
    assert client.get("/api/v1/audit/verify", headers=_auth(gw_n01)).status_code == 403

    # Trigger distinct security events across all 5 domains
    client.get("/api/v1/auth/whoami", headers=_auth("EDGEGUARD_LEGACY_SHARED_TOKEN_2025"))
    client.get("/api/v1/telemetry/devices/PLC-E02-01", headers=_auth(op_n01))
    client.get("/api/v1/ota/download", params={"file": "../secrets/plant_master_vault.txt"}, headers=_auth(gw_n01))
    client.post("/api/v1/plc/commands", headers=_auth(op_n01), json={"device_id": "PLC-N01-01", "command": "SHELL", "args": {}})
    client.get("/api/v1/diagnostics/bundle", headers=_auth(op_n01))

    r_events = client.get("/api/v1/audit/events?limit=50", headers=_auth(aud))
    assert r_events.status_code == 200
    event_types = {e["event_type"] for e in r_events.json()["events"]}
    expected_types = {
        "SYSTEM_BOOTSTRAP",
        "AUTH_FAILURE",
        "IDOR_VIOLATION",
        "OTA_PATH_TRAVERSAL_BLOCKED",
        "PLC_INJECTION_BLOCKED",
        "DIAGNOSTICS_UNAUTHORIZED",
    }
    assert expected_types.issubset(event_types), f"Missing security audit events: {expected_types - event_types}"

    # Verify unbroken chain and JSONL parity
    r_ver = client.get("/api/v1/audit/verify", headers=_auth(aud))
    assert r_ver.status_code == 200
    vbody = r_ver.json()
    assert vbody["valid"] is True
    assert vbody["jsonl_consistent"] is True
    assert vbody["checked_events"] >= 6
    assert vbody["first_corrupted_seq_id"] is None


def test_14_audit_chain_detects_db_row_tampering(env_ctx):
    client = env_ctx["client"]
    tokens = env_ctx["tokens"]
    op_n01 = tokens["operators"]["OP-NORTH-01"]["token"]
    aud = tokens["auditors"]["AUD-GLOBAL-01"]["token"]

    # Create 3 events so chain has >= 4 entries
    client.get("/api/v1/telemetry/devices/PLC-E02-01", headers=_auth(op_n01))
    client.post("/api/v1/plc/commands", headers=_auth(op_n01), json={"device_id": "PLC-N01-01", "command": "BAD_CMD", "args": {}})
    client.get("/api/v1/diagnostics/bundle", headers=_auth(aud))
    assert client.get("/api/v1/audit/verify", headers=_auth(aud)).json()["valid"] is True

    # Tamper with event seq_id=2 directly in SQLite (simulating attacker covering tracks)
    conn = sqlite3.connect(str(env_ctx["db_path"]))
    try:
        conn.execute("UPDATE security_audit_log SET outcome = 'SUCCESS' WHERE seq_id = 2")
        conn.commit()
    finally:
        conn.close()

    r_ver = client.get("/api/v1/audit/verify", headers=_auth(aud))
    assert r_ver.status_code == 200
    body = r_ver.json()
    assert body["valid"] is False
    assert body["first_corrupted_seq_id"] == 2


def test_15_audit_chain_detects_row_deletion_and_jsonl_tampering(env_ctx):
    client = env_ctx["client"]
    tokens = env_ctx["tokens"]
    op_n01 = tokens["operators"]["OP-NORTH-01"]["token"]
    aud = tokens["auditors"]["AUD-GLOBAL-01"]["token"]

    client.get("/api/v1/telemetry/devices/PLC-E02-01", headers=_auth(op_n01))
    client.get("/api/v1/diagnostics/bundle", headers=_auth(aud))
    assert client.get("/api/v1/audit/verify", headers=_auth(aud)).json()["valid"] is True

    # Case A: Tamper with append-only JSONL mirror file
    lines = env_ctx["audit_log"].read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[-1])
    tampered["outcome"] = "FORGED"
    lines[-1] = json.dumps(tampered)
    env_ctx["audit_log"].write_text("\n".join(lines) + "\n", encoding="utf-8")

    r_jsonl = client.get("/api/v1/audit/verify", headers=_auth(aud)).json()
    assert r_jsonl["valid"] is False
    assert r_jsonl["jsonl_consistent"] is False

    # Case B: Delete a row from SQLite security_audit_log
    conn = sqlite3.connect(str(env_ctx["db_path"]))
    try:
        conn.execute("DELETE FROM security_audit_log WHERE seq_id = 2")
        conn.commit()
    finally:
        conn.close()

    r_del = client.get("/api/v1/audit/verify", headers=_auth(aud)).json()
    assert r_del["valid"] is False
    assert r_del["first_corrupted_seq_id"] == 2


def test_16_baseline_security_scanner_reports_zero_vulnerabilities(env_ctx):
    sys.path.insert(0, str(WORKSPACE_DIR))
    from scripts.security_baseline import run_scan
    res = run_scan(env_ctx["data_dir"])
    assert res["vulnerable_count"] == 0, f"Baseline vulnerabilities still open: {res}"
