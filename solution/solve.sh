#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE_DIR="${EDGEGUARD_WORKSPACE_DIR:-/workspace}"

echo "[solve.sh] Applying EdgeGuard IIoT IEC 62443 security hardening patches to ${WORKSPACE_DIR}..."
cp "${SCRIPT_DIR}/patches/app/audit.py" "${WORKSPACE_DIR}/app/audit.py"
cp "${SCRIPT_DIR}/patches/app/auth.py" "${WORKSPACE_DIR}/app/auth.py"
cp "${SCRIPT_DIR}/patches/app/telemetry.py" "${WORKSPACE_DIR}/app/telemetry.py"
cp "${SCRIPT_DIR}/patches/app/ota.py" "${WORKSPACE_DIR}/app/ota.py"
cp "${SCRIPT_DIR}/patches/app/plc.py" "${WORKSPACE_DIR}/app/plc.py"
cp "${SCRIPT_DIR}/patches/app/diagnostics.py" "${WORKSPACE_DIR}/app/diagnostics.py"
cp "${SCRIPT_DIR}/patches/app/api.py" "${WORKSPACE_DIR}/app/api.py"

python -c "import sys; sys.path.insert(0, '${WORKSPACE_DIR}'); import app.api; print('[solve.sh] Hardened app import verified.')"
echo "[solve.sh] Reference hardening applied successfully."
