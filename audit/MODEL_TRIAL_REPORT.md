# Isolated Blind Model Trial Report — EdgeGuard IIoT (#17231)

## 1. Isolation Protocol
- **Trial Agent**: `gemini-4-neon-high` (isolated subagent `f8d707c1-b917-4c70-a463-5ae77803326e`)
- **Visible Inputs Only**: `instruction.md` and a fresh seeded copy of `environment/workspace/` inside an isolated sandbox (`_blind_trial/`).
- **Strictly Hidden**: `solution/`, `tests/`, `mutations/`, and `milestones/` were completely inaccessible during solving.
- **Evaluation**: After the trial agent concluded and removed its own temporary self-test script, the evaluator ran the unseen official `milestones/checkpoints/check_m1.py`..`check_m5.py` and `tests/test_outputs.py` directly against the trial workspace.

## 2. Telemetry Summary
- **Start (UTC)**: `2026-12-27T13:20:03Z`
- **End (UTC)**: `2026-12-27T13:26:08Z`
- **Wall-Clock Duration**: `365.0s` (`6m 05s`)
- **Token Usage**: `105,183` total tokens (`102,564` cached, `2,619` uncached; `20.1%` of context window)
- **Files Modified**: `app/audit.py`, `app/auth.py`, `app/telemetry.py`, `app/ota.py`, `app/plc.py`, `app/diagnostics.py`, `app/api.py` (`app/db.py`, `app/models.py`, and seeded `data/` untouched)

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
