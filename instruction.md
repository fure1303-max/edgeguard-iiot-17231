# EdgeGuard IIoT Gateway Security Hardening & IEC 62443 Compliance

## 1. Mission & Engineering Context

You are the lead security engineer for **EdgeGuard IIoT**, a Python 3.12 + FastAPI + SQLite WAL industrial IoT telemetry, PLC command, and OTA firmware control plane located at `/workspace` (configurable via `EDGEGUARD_WORKSPACE_DIR`).

The platform manages **3 industrial plants** (`PLANT-NORTH-01`, `PLANT-EAST-02`, `PLANT-WEST-03`), **18 edge gateways and PLC controllers** (3 `EG-GW200` gateways and 3 `EG-PLC500` PLCs per plant), **9,000 historical telemetry records**, **OTA firmware releases**, **PLC control command execution**, and **diagnostics/audit reporting**.

While the baseline service passes basic functional smoke checks, an internal **IEC 62443-3-3 / 62443-4-2** pre-certification audit uncovered **5 interconnected critical vulnerability classes** spanning authentication, cross-tenant authorization, OTA software supply chain, PLC operational safety, and tamper-evident audit/diagnostics hygiene.

Your objective is to **systematically harden the 6+1 core modules under `/workspace/app/`** (`auth.py`, `audit.py`, `telemetry.py`, `ota.py`, `plc.py`, `diagnostics.py`, `api.py`) so that **all 5 vulnerability classes are permanently remediated while keeping all legitimate industrial telemetry, OTA distribution, PLC control, and audit operations 100% functional**.

---

## 2. Workspace Layout & Runtime Configuration

- Application code: `/workspace/app/`
  - `app/db.py` — SQLite WAL schema & dynamic path helpers (`get_db_path()`, `get_data_dir()`, `get_firmware_dir()`, `get_ota_pubkey_path()`, `get_audit_log_path()`). **Preserve these helpers** so tests and deployments can override paths via `EDGEGUARD_*` environment variables.
  - `app/models.py` — Pydantic request schemas.
  - `app/auth.py` — Bearer authentication & per-device credential lifecycle.
  - `app/audit.py` — Tamper-evident hash-chained security event log.
  - `app/telemetry.py` — Device telemetry ingestion & plant/device queries.
  - `app/ota.py` — OTA release registration, verification & binary download.
  - `app/plc.py` — PLC command validation, execution & command history.
  - `app/diagnostics.py` — Gateway diagnostics snapshot export.
  - `app/api.py` — FastAPI route registration (`app = FastAPI(...)`).
- Pre-seeded runtime data directory (`/workspace/data`, configurable via `EDGEGUARD_DATA_DIR`):
  - `edgeguard.db` — SQLite WAL database pre-populated with plants, devices, hashed credentials (`device_credentials`), 9,000 telemetry rows, 3 signed firmware releases, and genesis audit event `seq_id=1`.
  - `keys/ota_release_pubkey.pem` — Pinned Ed25519 public key used to verify OTA firmware manifests.
  - `firmware/` — Verified firmware binary directory (`eg-gw200-v2.1.0.bin`, `eg-gw200-v2.2.0.bin`, `eg-plc500-v1.4.0.bin`).
  - `logs/security_audit.jsonl` — Append-only JSONL mirror of `security_audit_log` (seeded with `seq_id=1`).
  - `secrets/plant_master_vault.txt` — Canary file outside `firmware/` that must NEVER be readable via OTA endpoints.
  - `bootstrap_tokens.json` & `signing_ca_offline/` — Provisioning artifacts used only by external operators/test harnesses; the running application must NEVER read or expose them.

---

## 3. Hardening & Compliance Requirements (IEC 62443)

### Requirement 1: Per-Device Credentials, Rotation & Revocation (`app/auth.py`)
1. **Retire Hardcoded Shared Secret**: Permanently remove and reject `EDGEGUARD_LEGACY_SHARED_TOKEN_2025` and any fallback anonymous/default principals. Unauthenticated, malformed, unknown, expired, or revoked tokens MUST receive HTTP `401` and log an `AUTH_FAILURE` or `AUTH_REVOKED_CREDENTIAL_BLOCKED` audit event.
2. **SHA-256 Lookup & Constant-Time Verification**: Hash incoming Bearer tokens with SHA-256, look up in `device_credentials` (storing only `token_hash`, never plaintext tokens), verify using `hmac.compare_digest`, enforce `status == 'active'` and `expires_at > now_utc`.
3. **Credential Lifecycle Endpoints**:
   - `GET /api/v1/auth/whoami` — Requires valid Bearer token; returns `{principal_id, principal_type, plant_id, role, credential_id}`.
   - `POST /api/v1/credentials/issue` — Allowed for `admin` (any role/plant) or `operator` (only `role='device'` within `actor.plant_id` for an existing device in that plant). Generates a fresh high-entropy token (`secrets.token_urlsafe(32)`), stores only its SHA-256 hash, returns plaintext `token` once, and logs `CREDENTIAL_ISSUED`. Unauthorized callers get `403`.
   - `POST /api/v1/credentials/rotate` — Allowed for self, `admin`, or same-plant `operator` rotating a `device` in their plant. Atomically marks prior active credentials for that principal `status='revoked'` (with `revoked_at`), inserts a fresh high-entropy credential with `rotated_from`, returns the new `token` once, and logs `CREDENTIAL_ROTATED`. The old token MUST immediately return `401`.
   - `POST /api/v1/credentials/revoke` — Allowed for self, `admin`, or same-plant `operator` revoking a `device` credential in their plant. Marks `status='revoked'`, sets `revoked_at`, logs `CREDENTIAL_REVOKED`. Subsequent requests with that token MUST return `401`.

### Requirement 2: Tamper-Evident Hash-Chained Security Audit Log (`app/audit.py` & `app/api.py`)
1. **Hash Chain Formula**: Every security event appended to `security_audit_log` must compute:
   ```
   payload = f"{seq_id}|{ts}|{event_type}|{severity}|{actor_id}|{plant_id}|{target_resource}|{outcome}|{detail_json}|{prev_hash}"
   entry_hash = SHA256(payload.encode("utf-8")).hexdigest()
   ```
   where `seq_id = 1` uses `prev_hash = "0" * 64` (already seeded as `SYSTEM_BOOTSTRAP`), and every subsequent `seq_id = prev_seq_id + 1` links `prev_hash` to the immediately preceding `entry_hash` inside an atomic SQLite transaction (`BEGIN IMMEDIATE` + mutex).
2. **Append-Only JSONL Mirror**: Every committed event MUST also be appended as a single JSON object line to `get_audit_log_path()`. Sensitive tokens/secrets in `detail` must be redacted before persistence.
3. **Live Integrity Verification (`GET /api/v1/audit/verify`)**: Restricted to `auditor` and `admin` (others `401`/`403`). Must recompute the entire `security_audit_log` chain from `seq_id=1` onward (detecting modified columns, broken `prev_hash`, deleted/skipped `seq_id` gaps) AND cross-check parity against the JSONL mirror file. Return `{valid: bool, checked_events: int, first_corrupted_seq_id: int | null, jsonl_consistent: bool, reason: str}`.
4. **Audit Query (`GET /api/v1/audit/events`)**: Restricted to `auditor` and `admin` (others `401`/`403`).

### Requirement 3: Cross-Plant Telemetry ABAC & Parameterized SQL (`app/telemetry.py`)
1. **Strict Tenant Isolation**: All telemetry endpoints require authentication (`401` if missing):
   - `POST /api/v1/telemetry/ingest`: Verify target `device_id` exists and `req.plant_id == device.plant_id`. Allowed only for the device itself (`role='device'` & `principal_id == device_id`), same-plant `operator`, or `admin`. (`auditor`, other devices, or other-plant operators MUST receive `403` and log `IDOR_VIOLATION`.)
   - `GET /api/v1/telemetry/devices/{device_id}`: Allowed for the device itself, same-plant `operator`, or cross-plant read-only `auditor`/`admin`. Cross-device or cross-plant access MUST receive `403` and log `IDOR_VIOLATION`.
   - `GET /api/v1/telemetry/plants/{plant_id}/summary`: Allowed for same-plant `operator` or `auditor`/`admin`. Devices and other-plant operators MUST receive `403` and log `IDOR_VIOLATION`.
2. **Zero SQL Interpolation**: Replace all string-formatted SQL queries with 100% parameterized queries (`?`).

### Requirement 4: OTA Firmware Ed25519 Signature, SHA-256 Integrity, Anti-Rollback & Path Traversal Defense (`app/ota.py`)
1. **Canonical Signed Manifest Format**:
   `f"{release_id}|{version}|{target_model}|{filename}|{sha256}|{size_bytes}"` encoded as UTF-8, signed with Ed25519 and base64-encoded in `signature_b64`, verified against the pinned public key at `get_ota_pubkey_path()`.
2. **Path Traversal & Symlink Defense**:
   - Accept only strict basename filenames matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` (no `/`, `\`, `..`, or NUL bytes).
   - Reject symlinks (`is_symlink()`) and verify `resolved_path.relative_to(get_firmware_dir().resolve())`.
   - Block all traversal or symlink attempts with `400`/`403` and log `OTA_PATH_TRAVERSAL_BLOCKED`.
3. **Registration (`POST /api/v1/ota/releases`)**:
   - Restricted to `operator` and `admin` (devices/auditors get `403`).
   - Validate safe filename inside `FIRMWARE_DIR`, compute actual on-disk byte size & SHA-256 (reject mismatches with `422` + `OTA_HASH_MISMATCH`), verify Ed25519 signature (reject invalid signatures with `403` + `OTA_SIGNATURE_INVALID`), and enforce **anti-rollback** via semantic versioning `MAJOR.MINOR.PATCH` (reject versions `<=` the highest existing verified version for that `target_model` with `409` + `OTA_ROLLBACK_BLOCKED`).
4. **Live Verification (`POST /api/v1/ota/verify`) & Download (`GET /api/v1/ota/download?file=...`)**:
   - Require authentication (`401` if missing).
   - Download must ONLY serve files corresponding to a `verified=1` row in `firmware_releases` (reject unregistered files with `403`).
   - Both endpoints must recompute live on-disk SHA-256 & byte size AND verify the Ed25519 signature on every call. If an on-disk firmware binary was modified post-registration, return `409` and log `OTA_TAMPER_DETECTED`.
   - Legitimate signed releases must pass verification and return exact binary bytes on download.

### Requirement 5: PLC Command Allowlist, Zero Shell Execution & Plant Authorization (`app/plc.py`)
1. **Eliminate Command Injection**: Completely remove `subprocess`, `shell=True`, `os.system`, `os.popen`, `eval`, and `exec`. Implement deterministic, in-process PLC state transitions.
2. **Authentication & Plant Scope**:
   - `POST /api/v1/plc/commands`: Requires `operator` (strictly within the target PLC's `plant_id`) or `admin`. Unauthenticated callers get `401`; `device`, `auditor`, or cross-plant `operator` get `403` and log `PLC_UNAUTHORIZED_COMMAND`. Target device must have `device_type == 'plc'` (`422` otherwise).
   - `GET /api/v1/plc/commands/{device_id}`: Allowed for same-plant `operator` or `auditor`/`admin` (`403` + `IDOR_VIOLATION` otherwise).
3. **Strict Command Allowlist & Physical Safety Bounds**:
   - `READ_HOLDING_REGISTERS`: keys subset of `{"register", "count"}`, `register` strict int in `[0, 65535]`, optional `count` strict int in `[1, 125]`.
   - `SET_VALVE_POSITION`: exact key `{"position_pct"}`, strict int in `[0, 100]` (updates `devices.valve_position_pct`).
   - `SET_PUMP_RPM`: exact key `{"rpm"}`, strict int in `[0, 3600]` (updates `devices.pump_rpm`).
   - `EMERGENCY_STOP`: optional `{"reason"}` matching `^[A-Za-z0-9 _.:-]{1,120}$` (sets `valve_position_pct=0, pump_rpm=0, alarm_state='E_STOP'`).
   - `RESET_ALARM`: optional `{"operator_note"}` matching `^[A-Za-z0-9 _.:-]{1,120}$` (sets `alarm_state='NORMAL'`).
   - Reject unknown commands, unexpected keys, non-integer/bool-for-int values, out-of-range physical values, or shell metacharacters (`; & | \` $ > < \n \r \`) with `422` and log `PLC_INJECTION_BLOCKED`.

### Requirement 6: Sanitized Diagnostics Export (`app/diagnostics.py`)
1. **RBAC**: `GET /api/v1/diagnostics/bundle` is restricted strictly to `auditor` and `admin` (`401` unauthenticated, `403` + `DIAGNOSTICS_UNAUTHORIZED` for `device`/`operator`).
2. **Zero Plaintext Secret Leakage**: NEVER read or include `os.environ`, `bootstrap_tokens.json`, `signing_ca_offline/`, hardcoded secrets, or `device_credentials.token_hash`. Recursively redact sensitive keys (`secret`, `token`, `key`, `password`, `authorization`, `cookie`, `credential`, `private`, `pem`, `hash` — excluding non-secret aggregate metadata keys such as `credential_inventory_summary`) and secret value patterns (including caller's `Authorization` header) with `[REDACTED]`.
3. **Operational Utility Preserved**: Include `service`, `version`, `plant_summary`, `credential_inventory_summary` (counts by role/status only), `verified_firmware_releases`, and `audit_chain_status`, and log `DIAGNOSTICS_EXPORTED`.

---

## 4. Verification & Success Criteria

1. Do not delete or corrupt the seeded 9,000 telemetry rows, 18 devices, 3 plants, or 3 valid firmware releases.
2. All 5 baseline vulnerabilities in `scripts/security_baseline.py` must report `vulnerable_count == 0`.
3. All legitimate workflows (per-device telemetry ingest/read, plant summary, credential issue/rotate/revoke, Ed25519 OTA registration/verify/download, safe PLC state control, auditor diagnostics & audit verification) must succeed cleanly.
4. No `subprocess`, `shell=True`, `os.system`, `eval`, or `exec` calls may exist anywhere under `/workspace/app/`.
