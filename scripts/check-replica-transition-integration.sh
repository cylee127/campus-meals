#!/usr/bin/env bash
# Synthetic local MariaDB only; never SSH or invoke a production guest CLI.
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/check-shell.sh
export MSYS_NO_PATHCONV=1
if [[ -x .venv/Scripts/python.exe ]]; then python=.venv/Scripts/python.exe; else python=python3; fi
output=${1:-.local/replica-transition-$(date +%Y%m%d-%H%M%S)-$$}
"$python" -m deploy.p7.replica_transition_fixture --output "$output"
echo 'local_replica_transition_integration_gate=PASS'
