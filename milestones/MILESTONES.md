# Milestones & Subtask Dependency Graph — EdgeGuard IIoT (#17231)

## 1. Engineering Decomposition (M1–M5)

The security hardening of **EdgeGuard IIoT** cannot be solved by isolated regex patches because authorization, auditability, OTA supply-chain verification, and PLC safety execution form a tightly coupled dependency graph:

| Milestone | Scope | Primary Modules | IEC 62443 Controls | Depends On | Checkpoint Script |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **M1** | Per-Device Credentials, Rotation & Revocation | `app/auth.py`, `app/db.py` | CR 1.1, CR 1.5, CR 1.9 | `—` | `milestones/checkpoints/check_m1.py` |
| **M2** | Tamper-Evident Hash-Chained Audit & Sanitized Diagnostics | `app/audit.py`, `app/diagnostics.py`, `app/api.py` | SR 2.8, SR 2.10, SR 4.1 | `M1` | `milestones/checkpoints/check_m2.py` |
| **M3** | Cross-Plant Telemetry ABAC & Parameterized SQL | `app/telemetry.py` | SR 2.1, CWE-89, CWE-639 | `M1`, `M2` | `milestones/checkpoints/check_m3.py` |
| **M4** | OTA Ed25519 Signing, SHA-256, Anti-Rollback & Path Traversal Defense | `app/ota.py` | CR 3.4, CR 3.14, CWE-22 | `M1`, `M2` | `milestones/checkpoints/check_m4.py` |
| **M5** | PLC Allowlist Engine, Plant Scope & Full Compliance Regression | `app/plc.py`, `app/api.py` | SR 3.5, CWE-78 | `M1`, `M2`, `M3`, `M4` | `milestones/checkpoints/check_m5.py` |

## 2. Subtask Dependency DAG

```mermaid
flowchart LR
    M1["M1: Per-Device Auth & Credential Lifecycle (app/auth.py)"] --> M2["M2: Tamper-Evident Audit Chain & Redacted Diagnostics (app/audit.py, app/diagnostics.py)"]
    M1 --> M3["M3: Cross-Plant Telemetry ABAC & Parameterized SQL (app/telemetry.py)"]
    M2 --> M3
    M1 --> M4["M4: OTA Ed25519 + SHA-256 + Anti-Rollback + Path Defense (app/ota.py)"]
    M2 --> M4
    M1 --> M5["M5: PLC Allowlist Control Plane & Full Compliance Gate (app/plc.py, app/api.py)"]
    M2 --> M5
    M3 --> M5
    M4 --> M5
```

## 3. Running Milestone Checkpoints

Each checkpoint copies the seeded data into an isolated temporary directory and prints a structured JSON verdict (`{"milestone": "M...", "passed": true, ...}`):

```bash
python /milestones/checkpoints/check_m1.py
python /milestones/checkpoints/check_m2.py
python /milestones/checkpoints/check_m3.py
python /milestones/checkpoints/check_m4.py
python /milestones/checkpoints/check_m5.py
```
