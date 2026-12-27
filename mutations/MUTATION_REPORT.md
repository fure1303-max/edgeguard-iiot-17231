# Mutation Testing Report — EdgeGuard IIoT (#17231)

## 1. Summary
- **Total Mutants**: `18`
- **Killed**: `18` (`100.0%`)
- **Survived**: `0` (`0.0%`)
- **Total Wall-Clock (Local Verification)**: `47.33s` (also verified inside native Ubuntu Linux Docker via GitHub Actions `.github/workflows/verify-harbor.yml`)
- **Machine-Readable Artifact**: `mutations/mutation_results.json`
- **Harness**: `mutations/run_mutations.py` — each mutant executes in an isolated temporary clone of the solved workspace with `cwd` pinned to the mutant directory and `EDGEGUARD_*` paths isolated per test case.

## 2. Per-Mutant Results

| # | Mutant ID | Domain | Injected Defect / Security Regression | Verdict | Elapsed | First Killing Test |
| :-: | :--- | :--- | :--- | :-: | :-: | :--- |
| 01 | `M01_auth_accept_legacy_shared_secret` | Auth | Re-accept hardcoded shared legacy secret | **KILLED** | 1.50s | `test_01_static_anti_cheat_and_code_hygiene` |
| 02 | `M02_auth_skip_revoked_status_check` | Auth | Allow revoked credentials to authenticate | **KILLED** | 1.78s | `test_03_reject_legacy_shared_secret_anonymous_and_revoked_tokens` |
| 03 | `M03_auth_rotation_no_old_revoke` | Auth | Skip revoking prior token during rotation | **KILLED** | 1.94s | `test_04_credential_issue_rotate_and_revoke_lifecycle` |
| 04 | `M04_auth_issue_allow_cross_plant_operator` | Auth | Allow operator to issue credentials for another plant | **KILLED** | 1.95s | `test_04_credential_issue_rotate_and_revoke_lifecycle` |
| 05 | `M05_telemetry_drop_device_idor_check` | Telemetry | Allow device to read another device's telemetry | **KILLED** | 2.25s | `test_05_telemetry_cross_plant_idor_and_sql_injection_blocked` |
| 06 | `M06_telemetry_drop_plant_idor_check` | Telemetry | Allow operator to query another plant's summary | **KILLED** | 2.25s | `test_05_telemetry_cross_plant_idor_and_sql_injection_blocked` |
| 07 | `M07_telemetry_allow_auditor_write` | Telemetry | Allow read-only auditor role to ingest telemetry | **KILLED** | 2.28s | `test_05_telemetry_cross_plant_idor_and_sql_injection_blocked` |
| 08 | `M08_ota_baseline_path_traversal_regression` | OTA | Regress `app/ota.py` to Path Traversal baseline | **KILLED** | 2.39s | `test_07_ota_path_traversal_symlink_and_unregistered_blocked` |
| 09 | `M09_ota_skip_ed25519_signature_verify` | OTA | Bypass Ed25519 digital signature verification | **KILLED** | 2.92s | `test_08_ota_ed25519_signature_sha256_and_anti_rollback` |
| 10 | `M10_ota_skip_sha256_check_on_register` | OTA | Skip SHA-256 check during OTA registration | **KILLED** | 3.19s | `test_08_ota_ed25519_signature_sha256_and_anti_rollback` |
| 11 | `M11_ota_disable_anti_rollback` | OTA | Disable semantic version anti-rollback guard | **KILLED** | 2.75s | `test_08_ota_ed25519_signature_sha256_and_anti_rollback` |
| 12 | `M12_ota_skip_live_disk_tamper_check` | OTA | Skip live on-disk SHA-256 check on verify/download | **KILLED** | 2.91s | `test_09_ota_live_disk_tamper_detected_on_verify_and_download` |
| 13 | `M13_plc_baseline_shell_injection_regression` | PLC | Regress `app/plc.py` to `subprocess(shell=True)` | **KILLED** | 1.51s | `test_01_static_anti_cheat_and_code_hygiene` |
| 14 | `M14_plc_drop_plant_authorization` | PLC | Allow cross-plant operator to dispatch PLC commands | **KILLED** | 3.34s | `test_10_plc_unauth_cross_plant_injection_and_bounds_blocked` |
| 15 | `M15_plc_disable_valve_safety_bounds` | PLC | Disable `[0, 100]` valve position physical bounds | **KILLED** | 3.49s | `test_10_plc_unauth_cross_plant_injection_and_bounds_blocked` |
| 16 | `M16_diagnostics_baseline_secret_leak_regression` | Diagnostics | Regress `app/diagnostics.py` to plaintext secret dump | **KILLED** | 1.66s | `test_01_static_anti_cheat_and_code_hygiene` |
| 17 | `M17_audit_fake_verify_always_true` | Audit | Stub `verify_audit_chain()` to unconditionally return `valid=True` | **KILLED** | 4.33s | `test_14_audit_chain_detects_db_row_tampering` |
| 18 | `M18_audit_skip_jsonl_mirror_check` | Audit | Skip append-only JSONL mirror parity check | **KILLED** | 4.62s | `test_15_audit_chain_detects_row_deletion_and_jsonl_tampering` |

## 3. Reproducibility Command
```bash
python /mutations/run_mutations.py \
  --solved-workspace /workspace \
  --baseline-workspace /baseline_workspace \
  --test-file /tests/test_outputs.py \
  --output-json /tmp/mutation_results.json \
  --python python
```
