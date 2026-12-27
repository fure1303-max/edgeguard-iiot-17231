# EdgeGuard IIoT Gateway Security Hardening (`edgeguard-iiot-17231`)

A standard **Harbor Ultra Long Horizon** engineering benchmark task focused on **IEC 62443-3-3 / 62443-4-2 security hardening and compliance remediation** for an Industrial IoT (IIoT) edge gateway telemetry, PLC control, and OTA firmware control plane (`Python 3.12 + FastAPI + SQLite WAL + Ed25519`).

## Task Overview
The baseline application (`environment/workspace/app/`) manages 3 synthetic industrial plants, 18 edge gateways/PLCs, 9,000 telemetry records, signed OTA firmware releases, PLC control commands, diagnostics export, and security audit logs. While functionally operational, it contains **5 interconnected critical vulnerability classes**:
1. **Hardcoded Shared Device Secret & Non-Functional Credential Lifecycle** (`app/auth.py`)
2. **Cross-Plant / Cross-Device Telemetry IDOR & SQL Interpolation** (`app/telemetry.py`)
3. **Unsigned OTA Releases, Missing SHA-256/Anti-Rollback & Firmware Download Path Traversal** (`app/ota.py`)
4. **Unauthenticated PLC Command Injection (`subprocess(..., shell=True)`) & Missing Physical Safety Bounds** (`app/plc.py`)
5. **Unauthenticated Plaintext Secret Dump in Diagnostics & Missing Tamper-Evident Audit Hash Chain** (`app/diagnostics.py`, `app/audit.py`)

## Harbor Repository Layout
- `task.toml` — Standard Harbor task configuration.
- `instruction.md` — Full engineering specification for agents.
- `environment/Dockerfile` & `environment/workspace/` — Reproducible Docker image with deterministic synthetic seeder (`seed=17231`) and non-destructive baseline security scanner.
- `solution/solve.sh` & `solution/patches/app/` — Verified IEC 62443 hardened reference solution.
- `tests/test.sh` & `tests/test_outputs.py` — 16-test strict security, anti-cheat, and functional regression verifier (`reward=1` on pass, `reward=0` on fail).
- `mutations/` — 18-mutant isolated mutation testing suite (`run_mutations.py`, `mutation_results.json`, `MUTATION_REPORT.md`).
- `milestones/` — M1–M5 milestone decomposition (`MILESTONES.md`), dependency DAG (`dependency_graph.json`), executable checkpoints (`checkpoints/check_m1.py`..`check_m5.py`), and build/trial telemetry (`telemetry_log.json`).
- `audit/` — Isolated blind model trial report (`MODEL_TRIAL_REPORT.md`, `trial_telemetry.json`) and anti-cheat audit (`ANTI_CHEAT_AUDIT.md`).
- `LICENSE`, `PROVENANCE_AND_LICENSE.md`, `licenses.json`, `MANIFEST.json`, `scripts/verify_manifest.mjs` — Originality provenance, MIT + CC0 1.0 dual license (covering AI training/evaluation/modification), and cross-platform LF SHA-256 manifest verification.

## Quick Verification (Docker)
```bash
node scripts/verify_manifest.mjs
docker build -t edgeguard-harbor:17231 -f environment/Dockerfile environment

# 1. Empty submission MUST fail (reward=0)
docker run --rm -v "$(pwd)/tests:/tests:ro" edgeguard-harbor:17231 bash /tests/test.sh

# 2. Reference solution MUST pass (16/16, reward=1) + M1-M5 checkpoints
docker run --rm \
  -v "$(pwd)/solution:/solution:ro" \
  -v "$(pwd)/tests:/tests:ro" \
  -v "$(pwd)/milestones:/milestones:ro" \
  edgeguard-harbor:17231 \
  bash -lc 'bash /solution/solve.sh && for i in 1 2 3 4 5; do python /milestones/checkpoints/check_m${i}.py; done && bash /tests/test.sh'

# 3. 18-mutant mutation testing suite (100% kill rate)
docker run --rm \
  -v "$(pwd)/solution:/solution:ro" \
  -v "$(pwd)/tests:/tests:ro" \
  -v "$(pwd)/mutations:/mutations:ro" \
  -v "$(pwd)/environment/workspace:/baseline_workspace:ro" \
  edgeguard-harbor:17231 \
  bash -lc 'bash /solution/solve.sh && python /mutations/run_mutations.py --solved-workspace /workspace --baseline-workspace /baseline_workspace --test-file /tests/test_outputs.py --output-json /tmp/mutation_results.json --python python'
```
