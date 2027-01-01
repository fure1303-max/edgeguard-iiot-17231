# Isolated Blind Model Trial Report — EdgeGuard IIoT (#17231)

## 1. Isolation Protocol
- **Trial Agent**: `gemini-4-neon-high` (isolated subagent `f8d707c1-b917-4c70-a463-5ae77803326e`)
- **Visible Inputs Only**: `instruction.md` and a fresh seeded copy of `environment/workspace/` inside an isolated sandbox (`_blind_trial/`).
- **Strictly Hidden**: `solution/`, `tests/`, `mutations/`, and `milestones/` were completely inaccessible during solving.
- **Evaluation**: After the trial agent concluded and removed its own temporary self-test script, the orchestrator (`task-281`) ran the unseen official `milestones/checkpoints/check_m1.py`..`check_m5.py` and `tests/test_outputs.py` directly against the trial workspace.

## 2. Reconciled Measured Timestamps, Model Execution vs. Wait vs. Grading

> **Audit Reconciliation**: `audit/trial_telemetry.json` and `milestones/telemetry_log.json` are unified to the exact second against raw UTC transcripts (`f8d707c1-...` and orchestrator `task-281`). Specifically, the `+44.0s` difference between `13:26:08Z` (`365.0s`) and `13:26:52Z` (`409.0s`) breaks down into: **`+21.0s`** subagent report composition (`13:26:08Z`–`13:26:29Z`) + **`+11.0s`** orchestrator dispatch (`13:26:29Z`–`13:26:40Z`) + **`+12.0s`** official unseen grading (`13:26:40Z`–`13:26:52Z`).

| Segment | Start (UTC) | End (UTC) | Measured Duration | Role / Category | Details |
| :--- | :---: | :---: | :---: | :--- | :--- |
| Pre-timestamp init | `2026-12-27T13:19:54Z` | `2026-12-27T13:20:03Z` | `9.0s` | Subagent init | Turn 1 reasoning (`5.0s`) + initial file read & UTC start print (`4.0s`) |
| **Active Solving Window** | `2026-12-27T13:20:03Z` | `2026-12-27T13:26:08Z` | **`365.0s`** (`6m 05s`) | **Model execution + in-trial tool wait** | `346.0s` LLM thinking & streamed code generation (`203.0s` pre-tool + `143.0s` overlapped with parallel `write_file`/`security_baseline.py` batches in Turns 3–4) + **`19.0s`** strictly blocking wait = `16.0s` across 4 command/batch entries (`2.0s` Turn 3 flush + `2.0s` Turn 4 post-stream + `4.0s` Turn 5 self-test + `8.0s` Turn 7 final scan/cleanup) + **`3.0s`** across 3 non-batch file I/O entries (`1.0s` Turn 1 read tail `13:20:03Z–13:20:04Z` + `1.0s` Turn 2 parallel reads `13:20:15Z–13:20:16Z` + `1.0s` Turn 6 `edit_file` `13:25:53Z–13:25:54Z`). Raw non-overlapping transcript tool-step union = `162.0s` (`66.0s` cmd + `96.0s` I/O) |
| Final report & `send_message` | `2026-12-27T13:26:08Z` | `2026-12-27T13:26:29Z` | **`21.0s`** | Subagent reporting | Turn 8 generated `2,560`-token final report and delivered to orchestrator (`Full subagent session = 395.0s`) |
| Orchestrator dispatch | `2026-12-27T13:26:29Z` | `2026-12-27T13:26:40Z` | **`11.0s`** | Orchestrator scheduling | Received subagent summary and launched unseen grading script `task-281` |
| Official unseen grading | `2026-12-27T13:26:40Z` | `2026-12-27T13:26:52Z` | **`12.0s`** | External grading wait | Executed unseen M1–M5 (`5/5 PASS`) and unseen 16-test verifier (`16 passed in 4.09s`, `reward=1`) |

- **Token Usage (`measured`)**: Peak context `105,183` tokens (`102,564` cached, `2,619` uncached; `20.1%` of 524,288 window); cumulative across `9` turns (`28` tool calls): `109,290` input, `596,567` cache-read, `59,495` output tokens.
- **Files Modified**: `app/audit.py`, `app/auth.py`, `app/telemetry.py`, `app/ota.py`, `app/plc.py`, `app/diagnostics.py`, `app/api.py` (`app/db.py`, `app/models.py`, and seeded `data/` untouched).
- **Relation to M1–M5 `9.5h` Human Estimate (`estimate_only`)**: `9.5 hours` is the estimated senior OT/IIoT security engineer effort across all 5 IEC 62443 milestones (see `milestones/MILESTONES.md` §3), whereas `365.0s` (`395.0s` full session) is the measured wall-clock time of one frontier AI model producing `59,495` tokens in batched tool turns.

## 3. Unseen Official Verifier & Checkpoint Results
- **Baseline Security Scanner**: `vulnerable_count = 0 / 5`
- **Unseen M1–M5 Checkpoints**: **`5 / 5 PASS`** (`M1=true`, `M2=true`, `M3=true`, `M4=true`, `M5=true`)
- **Unseen 16-Test Official Verifier (`tests/test_outputs.py`)**: **`16 passed in 4.09s` (`reward = 1`)**

## 4. Divergent Architectural Choices (Proof of Non-Overfitting)
The blind model independently solved the task without copying the reference patch:
- Used `isolation_level = None` explicit `BEGIN IMMEDIATE` SQLite transactions in `app/audit.py` and wrote/flushed JSONL inside the same mutex critical section before SQLite commit.
- Enforced `Depends(get_current_principal)` at the FastAPI router layer for all `/api/v1/*` endpoints (vs. `get_optional_principal` + module-level auth helpers in the reference solution).
- Implemented cross-tenant existence shielding (returning `403` before DB lookup when a device targets another `device_id`) while preserving `404` for authorized in-scope lookups.

## 5. Specification Feedback Adopted from Blind Trial
- **Redaction key overlap (`credential` vs `credential_inventory_summary`)**: The blind trial identified that naively redacting every key matching `credential` would also redact the required `credential_inventory_summary` aggregate object in `/api/v1/diagnostics/bundle`. This finding was immediately adopted into both `instruction.md` (explicitly noting non-secret aggregate metadata key exclusions) and `solution/patches/app/diagnostics.py`.
