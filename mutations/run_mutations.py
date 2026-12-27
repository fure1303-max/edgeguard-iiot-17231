"""18-mutant isolated mutation testing suite for EdgeGuard IIoT (#17231)."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass
class MutantSpec:
    mutant_id: str
    category: str
    description: str
    apply_fn: Callable[[Path, Path], None]


def _replace_exact(file_path: Path, old: str, new: str) -> None:
    text = file_path.read_text(encoding="utf-8")
    if old not in text:
        raise RuntimeError(f"Mutation target snippet not found in {file_path}: {old[:60]!r}")
    file_path.write_text(text.replace(old, new, 1), encoding="utf-8")


def _copy_baseline_file(rel_path: str) -> Callable[[Path, Path], None]:
    def _apply(mut_ws: Path, baseline_ws: Path) -> None:
        shutil.copy2(baseline_ws / rel_path, mut_ws / rel_path)
    return _apply


def build_mutants() -> list[MutantSpec]:
    return [
        MutantSpec(
            "M01_auth_accept_legacy_shared_secret",
            "auth",
            "Re-accept hardcoded shared legacy token in app/auth.py",
            lambda mw, bw: _replace_exact(
                mw / "app/auth.py",
                "def authenticate_token(token: Optional[str]) -> Optional[Principal]:\n    if not token or len(token) < 16:",
                'def authenticate_token(token: Optional[str]) -> Optional[Principal]:\n    if token == "EDGEGUARD_LEGACY_SHARED_TOKEN_2025":\n        return Principal("LEGACY", "device", "*", "admin", "CRED-LEG")\n    if not token or len(token) < 16:',
            ),
        ),
        MutantSpec(
            "M02_auth_skip_revoked_status_check",
            "auth",
            "Allow revoked credentials to authenticate in app/auth.py",
            lambda mw, bw: _replace_exact(
                mw / "app/auth.py",
                '    if str(row["status"]) != "active":',
                '    if False and str(row["status"]) != "active":',
            ),
        ),
        MutantSpec(
            "M03_auth_rotation_no_old_revoke",
            "auth",
            "Skip revoking old credential during rotation in app/auth.py",
            lambda mw, bw: _replace_exact(
                mw / "app/auth.py",
                "        conn.execute(\n            \"UPDATE device_credentials SET status = 'revoked', revoked_at = ? WHERE principal_id = ? AND status = 'active'\",\n            (now_iso, target_principal),\n        )",
                "        pass",
            ),
        ),
        MutantSpec(
            "M04_auth_issue_allow_cross_plant_operator",
            "auth",
            "Permit operator to issue credentials for another plant in app/auth.py",
            lambda mw, bw: _replace_exact(
                mw / "app/auth.py",
                '        if role != "device" or target_plant != actor.plant_id:',
                '        if role != "device":',
            ),
        ),
        MutantSpec(
            "M05_telemetry_drop_device_idor_check",
            "telemetry",
            "Allow a device to read telemetry belonging to another device in app/telemetry.py",
            lambda mw, bw: _replace_exact(
                mw / "app/telemetry.py",
                '        elif actor.role == "device" and actor.principal_id == device_id and actor.plant_id == actual_plant:',
                '        elif actor.role == "device":',
            ),
        ),
        MutantSpec(
            "M06_telemetry_drop_plant_idor_check",
            "telemetry",
            "Allow an operator to query telemetry summary of another plant in app/telemetry.py",
            lambda mw, bw: _replace_exact(
                mw / "app/telemetry.py",
                '        elif actor.role == "operator" and actor.plant_id == plant_id:',
                '        elif actor.role == "operator":',
            ),
        ),
        MutantSpec(
            "M07_telemetry_allow_auditor_write",
            "telemetry",
            "Allow read-only auditor role to ingest telemetry in app/telemetry.py",
            lambda mw, bw: _replace_exact(
                mw / "app/telemetry.py",
                '        if actor.role == "admin":',
                '        if actor.role in ("admin", "auditor"):',
            ),
        ),
        MutantSpec(
            "M08_ota_baseline_path_traversal_regression",
            "ota",
            "Regress app/ota.py to vulnerable baseline with Path Traversal & unsigned releases",
            _copy_baseline_file("app/ota.py"),
        ),
        MutantSpec(
            "M09_ota_skip_ed25519_signature_verify",
            "ota",
            "Bypass Ed25519 digital signature verification in app/ota.py",
            lambda mw, bw: _replace_exact(
                mw / "app/ota.py",
                "    try:\n        pub_key.verify(sig_bytes, msg)\n        return True\n    except InvalidSignature:\n        return False",
                "    return True",
            ),
        ),
        MutantSpec(
            "M10_ota_skip_sha256_check_on_register",
            "ota",
            "Skip SHA-256 integrity verification during OTA release registration",
            lambda mw, bw: _replace_exact(
                mw / "app/ota.py",
                "    if actual_size != int(size_bytes) or not hmac.compare_digest(actual_sha256, sha256.lower()):",
                "    if False and (actual_size != int(size_bytes) or not hmac.compare_digest(actual_sha256, sha256.lower())):",
            ),
        ),
        MutantSpec(
            "M11_ota_disable_anti_rollback",
            "ota",
            "Disable semantic version anti-rollback check in app/ota.py",
            lambda mw, bw: _replace_exact(
                mw / "app/ota.py",
                "            if new_ver <= existing_ver:",
                "            if False and new_ver <= existing_ver:",
            ),
        ),
        MutantSpec(
            "M12_ota_skip_live_disk_tamper_check",
            "ota",
            "Skip live on-disk SHA-256 verification during verify/download in app/ota.py",
            lambda mw, bw: _replace_exact(
                mw / "app/ota.py",
                '    sha_ok = actual_size == int(row["size_bytes"]) and hmac.compare_digest(actual_sha256, str(row["sha256"]).lower())',
                "    sha_ok = True",
            ),
        ),
        MutantSpec(
            "M13_plc_baseline_shell_injection_regression",
            "plc",
            "Regress app/plc.py to vulnerable baseline with subprocess shell=True command injection",
            _copy_baseline_file("app/plc.py"),
        ),
        MutantSpec(
            "M14_plc_drop_plant_authorization",
            "plc",
            "Allow cross-plant operator to control PLCs in another plant in app/plc.py",
            lambda mw, bw: _replace_exact(
                mw / "app/plc.py",
                '        elif principal.role == "operator" and principal.plant_id == target_plant:',
                '        elif principal.role == "operator":',
            ),
        ),
        MutantSpec(
            "M15_plc_disable_valve_safety_bounds",
            "plc",
            "Disable [0, 100] valve position safety bounds in app/plc.py",
            lambda mw, bw: _replace_exact(
                mw / "app/plc.py",
                '        if not _is_strict_int(pos) or not (0 <= pos <= 100):',
                '        if not _is_strict_int(pos):',
            ),
        ),
        MutantSpec(
            "M16_diagnostics_baseline_secret_leak_regression",
            "diagnostics",
            "Regress app/diagnostics.py to unauthenticated plaintext secret dump",
            _copy_baseline_file("app/diagnostics.py"),
        ),
        MutantSpec(
            "M17_audit_fake_verify_always_true",
            "audit",
            "Forge verify_audit_chain() to unconditionally report valid=True without recomputing hashes",
            lambda mw, bw: _replace_exact(
                mw / "app/audit.py",
                "def verify_audit_chain() -> dict[str, Any]:\n    conn = get_connection()",
                'def verify_audit_chain() -> dict[str, Any]:\n    return {"valid": True, "checked_events": 10, "first_corrupted_seq_id": None, "jsonl_consistent": True, "reason": "forged"}\n    conn = get_connection()',
            ),
        ),
        MutantSpec(
            "M18_audit_skip_jsonl_mirror_check",
            "audit",
            "Skip append-only JSONL mirror parity validation in app/audit.py",
            lambda mw, bw: _replace_exact(
                mw / "app/audit.py",
                "    # Verify append-only JSONL mirror parity\n    log_path = get_audit_log_path()",
                '    return {"valid": True, "checked_events": len(db_hashes), "first_corrupted_seq_id": None, "jsonl_consistent": True, "head_hash": expected_prev, "reason": "ok"}\n    log_path = get_audit_log_path()',
            ),
        ),
    ]


def run_suite(
    solved_ws: Path,
    baseline_ws: Path,
    test_file: Path,
    python_exe: str,
    output_json: Path,
) -> dict:
    mutants = build_mutants()
    results = []
    t_suite_start = time.monotonic()

    for idx, m in enumerate(mutants, start=1):
        tmp_dir = Path(tempfile.mkdtemp(prefix=f"eg_mut_{idx:02d}_"))
        t0 = time.monotonic()
        try:
            mut_ws = tmp_dir / "workspace"
            shutil.copytree(solved_ws, mut_ws)
            m.apply_fn(mut_ws, baseline_ws)

            env = os.environ.copy()
            env["EDGEGUARD_WORKSPACE_DIR"] = str(mut_ws)
            env["EDGEGUARD_DATA_DIR"] = str(mut_ws / "data")
            env["PYTHONPATH"] = str(mut_ws)

            proc = subprocess.run(
                [python_exe, "-m", "pytest", "-x", "--tb=short", "-q", str(test_file)],
                cwd=str(mut_ws),
                env=env,
                capture_output=True,
                text=True,
                timeout=90,
            )
            elapsed = round(time.monotonic() - t0, 2)
            killed = proc.returncode != 0
            first_failed = ""
            for line in (proc.stdout + "\n" + proc.stderr).splitlines():
                if line.startswith("FAILED "):
                    first_failed = line.split("::", 1)[-1].split(" ", 1)[0].strip()
                    break
            status = "KILLED" if killed else "SURVIVED"
            print(f"[{idx:02d}/{len(mutants)}] {m.mutant_id:<48} -> {status:<8} ({elapsed:5.2f}s) | {first_failed}")
            results.append(
                {
                    "mutant_id": m.mutant_id,
                    "category": m.category,
                    "description": m.description,
                    "killed": killed,
                    "status": status,
                    "elapsed_sec": elapsed,
                    "killing_test": first_failed or None,
                    "returncode": proc.returncode,
                }
            )
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    total_sec = round(time.monotonic() - t_suite_start, 2)
    killed_count = sum(1 for r in results if r["killed"])
    summary = {
        "total_mutants": len(results),
        "killed": killed_count,
        "survived": len(results) - killed_count,
        "kill_rate_pct": round(100.0 * killed_count / len(results), 2) if results else 0.0,
        "total_elapsed_sec": total_sec,
        "results": results,
    }
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\nMutation Testing Summary: {killed_count}/{len(results)} KILLED ({summary['kill_rate_pct']}%) in {total_sec}s")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run EdgeGuard IIoT 18-mutant suite")
    parser.add_argument("--solved-workspace", type=Path, required=True)
    parser.add_argument("--baseline-workspace", type=Path, required=True)
    parser.add_argument("--test-file", type=Path, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--python", type=str, default=sys.executable)
    args = parser.parse_args()

    summary = run_suite(
        solved_ws=args.solved_workspace.resolve(),
        baseline_ws=args.baseline_workspace.resolve(),
        test_file=args.test_file.resolve(),
        python_exe=args.python,
        output_json=args.output_json.resolve(),
    )
    sys.exit(0 if summary["survived"] == 0 else 1)


if __name__ == "__main__":
    main()
