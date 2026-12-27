#!/usr/bin/env bash
set -euo pipefail

mkdir -p /logs/verifier
WORKSPACE_DIR="${EDGEGUARD_WORKSPACE_DIR:-/workspace}"
TEST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

export EDGEGUARD_WORKSPACE_DIR="${WORKSPACE_DIR}"
export PYTHONPATH="${WORKSPACE_DIR}:${PYTHONPATH:-}"

set +e
python -m pytest -v "${TEST_DIR}/test_outputs.py"
RC=$?
set -e

if [ "${RC}" -eq 0 ]; then
  echo "1" > /logs/verifier/reward.txt
  echo "[test.sh] VERIFIER RESULT: PASS (reward=1)"
  exit 0
else
  echo "0" > /logs/verifier/reward.txt
  echo "[test.sh] VERIFIER RESULT: FAIL (reward=0, exit=${RC})"
  exit "${RC}"
fi
