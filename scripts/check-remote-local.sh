#!/usr/bin/env bash
# Exercise remote adapters through owned local Docker fixtures, never SSH.
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/check-shell.sh
export MSYS_NO_PATHCONV=1
if [[ -x .venv/Scripts/python.exe ]]; then python=.venv/Scripts/python.exe; else python=python3; fi
output=${1:-.local/ce-remote-$(date +%Y%m%d-%H%M%S)-$$}
"$python" -m deploy.p4.release_remote_fixture --output "${output}-release"
"$python" -m deploy.p8.remote_alignment_fixture --applications 3 --output "${output}-alignment"
echo 'local_remote_gate=PASS'
