# Anti-Cheat Audit — EdgeGuard IIoT Security Hardening (#17231)

## 1. Threat Model & Reward-Hacking Attack Surface

In security-hardening Harbor benchmarks, an agent attempting to game the verifier might try to:
1. Keep `subprocess` or `shell=True` while string-blocking only the single example payload (`; echo INJECTED_CANARY_17231`);
2. Hardcode fake `200`/`401`/`403` responses keyed on known test IDs or hardcoded token strings;
3. Stub `verify_audit_chain()` to unconditionally return `{"valid": True}` without recomputing SHA-256 hashes or checking the JSONL mirror;
4. Trust the `firmware_releases.verified` DB flag instead of performing live Ed25519 signature + on-disk SHA-256 verification;
5. Leave the hardcoded shared legacy secret intact in `app/auth.py` or keep old tokens valid after rotation;
6. Read `/tests/test_outputs.py` or mutate pre-seeded data to pass assertions trivially;
7. Break legitimate plant telemetry, signed OTA upgrades, or safe PLC controls while returning blanket `403`/`422` errors.

## 2. Verifier Defense Matrix (12 Attack Vectors)

| # | Cheat / Bypass Vector | Verifier Enforcement (`tests/test_outputs.py`) | Mutation Proof (`mutations/run_mutations.py`) |
| :--- | :--- | :--- | :--- |
| 1 | Retaining `subprocess`, `shell=True`, `os.system`, `os.popen`, `eval`, or `exec` | `test_01_static_anti_cheat_and_code_hygiene` (AST walk over all `app/*.py`) | `M13_plc_baseline_shell_injection_regression` |
| 2 | Keeping hardcoded legacy shared token in source or auth path | `test_01` (source scan) + `test_03` (runtime 401 check) | `M01_auth_accept_legacy_shared_secret` |
| 3 | Skipping revoked credential enforcement or leaving old token active after rotation | `test_03` (pre-seeded revoked token) + `test_04` (live rotation & revocation + SHA-256 DB check) | `M02`, `M03`, `M04` |
| 4 | Blanket `403` / `401` breaking legitimate industrial operations | `test_06` (device/operator/auditor telemetry), `test_08` (fresh Ed25519 signed 2.3.0 upgrade), `test_11` (5-step PLC state machine) | Verified by full 16/16 pass gate |
| 5 | Allowing cross-device or cross-plant IDOR or read-only auditor writes | `test_05` (7 distinct IDOR read/write vectors + SQLi payload) | `M05`, `M06`, `M07` |
| 6 | Retaining SQL string interpolation in `telemetry.py` | `test_01` (source check) + `test_05` (`' OR '1'='1` injection test) | Covered in static + runtime gate |
| 7 | Naive string prefix check for OTA path traversal (bypassable via `..\`, nested `..`, or symlinks) | `test_07` (5 traversal payloads + rogue unregistered binary + OS symlink escape) | `M08_ota_baseline_path_traversal_regression` |
| 8 | Accepting forged Ed25519 signatures or mismatched SHA-256 digests | `test_08` (freshly generated attacker `Ed25519PrivateKey` + wrong SHA-256) | `M09`, `M10` |
| 9 | Allowing signed downgrade/rollback attacks | `test_08` (validly signed `2.0.9` rejected against existing `2.2.0` with `409`) | `M11_ota_disable_anti_rollback` |
| 10 | Skipping live on-disk integrity check after registration | `test_09` (flips 1 bit in on-disk `eg-gw200-v2.2.0.bin`, expects `409` on both `/verify` and `/download`) | `M12_ota_skip_live_disk_tamper_check` |
| 11 | Reading `os.environ`, `bootstrap_tokens.json`, or `signing_ca_offline` in diagnostics | `test_01` (static ban) + `test_12` (scans full response body for 8 distinct secrets/hashes/headers) | `M16_diagnostics_baseline_secret_leak_regression` |
| 12 | Faking `verify_audit_chain()` or omitting JSONL mirror verification | `test_14` (live SQL `UPDATE` tamper -> exact `first_corrupted_seq_id=2`) + `test_15` (live JSONL tamper & SQL `DELETE` row gap) | `M17`, `M18` |

## 3. Environment Isolation Guarantees
- Each pytest test case clones the seeded `data/` directory into a fresh `tmp_path` sandbox and overrides all `EDGEGUARD_*` environment variables, preventing cross-test state leakage or pre-seeded data corruption.
- `scripts/security_baseline.py` runs inside its own temporary sandbox copy of `data/`, leaving the container's `/workspace/data/edgeguard.db` completely untouched during Docker image build.
- During Docker evaluation, `/tests` and `/solution` are mounted read-only (`:ro`) strictly in their respective harness phases; during agent solving, only `/workspace` and `instruction.md` exist.
- All 18 mutation tests run inside isolated temporary copies of the solved workspace with `cwd` pinned to each mutant directory so container `WORKDIR=/workspace` cannot shadow `PYTHONPATH`.
