# Milestones, Dependency Graph, Effort Basis & Telemetry — EdgeGuard IIoT (#17231)

> **Machine-Readable DAG**: `milestones/dependency_graph.json`
> **Machine-Readable Telemetry**: `milestones/telemetry_log.json`
> **Blind Trial Audit & Telemetry**: `audit/MODEL_TRIAL_REPORT.md`, `audit/trial_telemetry.json`

## 1. Engineering Decomposition (M1–M5)

The security hardening of **EdgeGuard IIoT** cannot be solved by isolated regex patches because authentication, tamper-evident hash-chained auditing, OTA supply-chain verification, and PLC safety execution form a tightly coupled dependency graph:

> **Metric Separation Notice**: `Est. Human Effort` is a **senior OT/IIoT security engineer baseline estimate** (`estimate_only`, NOT measured AI runtime, NOT derived from timeout ceilings, and NOT summing parallel wait times). Measured AI blind-trial runtime (`365.0s` active / `395.0s` full session) is tracked separately in Section 4.

| Milestone | Scope | Primary Modules | IEC 62443 Controls | Depends On | Est. Human Effort (Estimate Only) | Checkpoint Script |
| :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **M1** | Per-Device Credentials, Rotation & Revocation | `app/auth.py`, `app/db.py` | CR 1.1, CR 1.5, CR 1.9 | `—` | `1.5h` (est.) | `milestones/checkpoints/check_m1.py` |
| **M2** | Tamper-Evident Hash-Chained Audit & Sanitized Diagnostics | `app/audit.py`, `app/diagnostics.py`, `app/api.py` | SR 2.8, SR 2.10, SR 4.1 | `M1` | `2.0h` (est.) | `milestones/checkpoints/check_m2.py` |
| **M3** | Cross-Plant Telemetry ABAC & Parameterized SQL | `app/telemetry.py` | SR 2.1, CWE-89, CWE-639 | `M1`, `M2` | `1.5h` (est.) | `milestones/checkpoints/check_m3.py` |
| **M4** | OTA Ed25519 Signing, SHA-256, Anti-Rollback & Path Traversal Defense | `app/ota.py` | CR 3.4, CR 3.14, CWE-22 | `M1`, `M2` | `2.5h` (est.) | `milestones/checkpoints/check_m4.py` |
| **M5** | PLC Allowlist Engine, Plant Scope & Full Compliance Regression | `app/plc.py`, `app/api.py` | SR 3.5, CWE-78 | `M1`, `M2`, `M3`, `M4` | `2.0h` (est.) | `milestones/checkpoints/check_m5.py` |
| **Total** | **5 coupled milestones, 9 DAG dependency edges** | `7` modules | **IEC 62443-3-3 / 4-2** | — | **`9.5h` (est. human baseline)** | `check_m1.py`–`check_m5.py` |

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

## 3. Engineering Basis for `9.5h` Human Estimate vs. `365.0s` Blind Model Trial

These two figures measure **fundamentally different quantities** and must never be conflated:

1. **What the `9.5 hours` (`estimate_only`) represents — Senior Human Security Engineer Workload**:
   - **M1 (`1.5h` est.)**: Auditing the 6+1 IIoT control-plane codebase, removing the hardcoded shared secret, implementing constant-time SHA-256 per-device token lookup, and ensuring atomic rotation + immediate revocation under SQLite WAL.
   - **M2 (`2.0h` est.)**: Designing a thread-safe `BEGIN IMMEDIATE` SHA-256 hash chain synchronized 1-to-1 with an append-only JSONL mirror (`seq_id`, `prev_hash`, `entry_hash`), pinpointing exact `first_corrupted_seq_id` on DB tamper/row deletion/JSONL drift, and building recursive key+value redaction for diagnostics that strips secrets while preserving non-secret aggregate keys (`credential_inventory_summary`).
   - **M3 (`1.5h` est.)**: Enforcing plant- and device-scoped ABAC across 3 plants / 18 devices / 9,000 telemetry rows, eliminating SQL interpolation, and emitting chained `IDOR_VIOLATION` audit events via M2 without leaking cross-tenant existence.
   - **M4 (`2.5h` est.)**: Implementing canonical Ed25519 manifest signature verification, live on-disk SHA-256 + size tamper detection at both verify and download time (`409`), semantic-version anti-rollback, and strict regex + canonical path containment + symlink rejection against `CWE-22` path traversal.
   - **M5 (`2.0h` est.)**: Ripping out `subprocess(..., shell=True)` completely, implementing an in-process 5-command PLC safety state machine with physical bounds (`0–100%`, `0–3600 RPM`, `E-STOP` interlock) and plant-scoped operator auth, then authoring & running ~160+ adversarial security & regression tests across all 5 coupled domains.
2. **What the `365.0s` (`measured`) represents — Frontier AI Blind Trial Wall-Clock**:
   - `365.0s` (`6m 05s`, `13:20:03Z`–`13:26:08Z`) is the **measured active solving duration** of one isolated frontier model (`gemini-4-neon-high`, `59,495` output tokens across 9 turns) emitting whole-file rewrites in parallel batches and running automated verification scripts.
   - Including pre-timestamp initialization (`9.0s`) and post-solve report composition (`21.0s`), the full subagent session ran `395.0s` (`13:19:54Z`–`13:26:29Z`). External unseen official grading ran separately (`12.0s`, `13:26:40Z`–`13:26:52Z`).

## 4. Reconciled Blind Trial Timeline (Exact Breakdown of `13:20:03Z`–`13:26:52Z` = `409.0s`)

| Segment | Start (UTC) | End (UTC) | Duration | Category | Explanation |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Pre-timestamp subagent init | `13:19:54Z` | `13:20:03Z` | `9.0s` | Init (`4.0s` cmd/read + `5.0s` LLM) | Turn 1 reasoning, workspace file listing & start UTC print |
| **Active blind-trial solving** | **`13:20:03Z`** | **`13:26:08Z`** | **`365.0s`** | **Model execution + in-trial tool/test wait** | `203.0s` pure pre-tool LLM + `143.0s` overlapped LLM streaming & parallel tool batch + `19.0s` strictly blocking tool/test wait (`12.0s` standalone self-test/scan cmds + `7.0s` file I/O; raw non-overlapping tool-step union = `162.0s`) |
| Subagent report & `send_message` | `13:26:08Z` | `13:26:29Z` | **`+21.0s`** | Model execution (report) | Turn 8 generated `2,560`-token final summary and delivered message to orchestrator |
| Orchestrator grading dispatch | `13:26:29Z` | `13:26:40Z` | **`+11.0s`** | Orchestrator dispatch | Orchestrator read trial report and launched unseen grading task `task-281` |
| Official unseen grading (`task-281`) | `13:26:40Z` | `13:26:52Z` | **`+12.0s`** | External grading wait | Ran unseen `check_m1.py`..`check_m5.py` (`5/5 PASS`) + `tests/test_outputs.py` (`16 passed in 4.09s`, `reward=1`) |
| **Reconciled `+44.0s` Delta** | `13:26:08Z` | `13:26:52Z` | **`44.0s`** | `21.0s + 11.0s + 12.0s` | Exactly accounts for `409.0s - 365.0s = 44.0s` |

## 5. Running Milestone Checkpoints

Each checkpoint copies the seeded data into an isolated temporary directory and prints a structured JSON verdict (`{"milestone": "M...", "passed": true, ...}`):

```bash
python /milestones/checkpoints/check_m1.py
python /milestones/checkpoints/check_m2.py
python /milestones/checkpoints/check_m3.py
python /milestones/checkpoints/check_m4.py
python /milestones/checkpoints/check_m5.py
```

## 6. Per-Milestone Checkpoint Telemetry (M1–M5 Standalone Retest, UTC)

> **Data Source (`standalone_checkpoint_retest_2027-01-01`)**: Historical phase P3_LOCAL_VERIFICATION_AND_18_MUTANTS (2026-12-27T13:19:28Z..13:20:30Z, 62.0s) ran M1-M5 checkpoints together with baseline, verifier, and 18-mutant checks and cannot be split retroactively. Each checkpoint M1-M5 was therefore re-executed sequentially in isolation on 2027-01-01 (UTC) against a freshly seeded + solved workspace, with zero LLM calls (tokens_used=0), zero averaging, and zero artificial delays.

| Milestone | Checkpoint Script | Start (UTC) | End (UTC) | Timezone | Deduplicated Wait (s) | Tokens Used | Data Source | Result |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- | :---: |
| **M1** | `milestones/checkpoints/check_m1.py` | `2027-01-01T07:40:53.993Z` | `2027-01-01T07:40:55.331Z` | `UTC` | `1.338s` | `0` (no LLM) | `standalone_checkpoint_retest_2027-01-01` | **PASS** |
| **M2** | `milestones/checkpoints/check_m2.py` | `2027-01-01T07:40:55.331Z` | `2027-01-01T07:40:56.352Z` | `UTC` | `1.021s` | `0` (no LLM) | `standalone_checkpoint_retest_2027-01-01` | **PASS** |
| **M3** | `milestones/checkpoints/check_m3.py` | `2027-01-01T07:40:56.352Z` | `2027-01-01T07:40:57.340Z` | `UTC` | `0.987s` | `0` (no LLM) | `standalone_checkpoint_retest_2027-01-01` | **PASS** |
| **M4** | `milestones/checkpoints/check_m4.py` | `2027-01-01T07:40:57.340Z` | `2027-01-01T07:40:58.358Z` | `UTC` | `1.018s` | `0` (no LLM) | `standalone_checkpoint_retest_2027-01-01` | **PASS** |
| **M5** | `milestones/checkpoints/check_m5.py` | `2027-01-01T07:40:58.358Z` | `2027-01-01T07:40:59.486Z` | `UTC` | `1.128s` | `0` (no LLM) | `standalone_checkpoint_retest_2027-01-01` | **PASS** |
| **Sum (M1–M5 sequential)** | `check_m1.py`–`check_m5.py` | `2027-01-01T07:40:53.993Z` | `2027-01-01T07:40:59.486Z` | `UTC` | **`5.492s`** | **`0`** | `standalone_checkpoint_retest_2027-01-01` | **5/5 PASS** |
