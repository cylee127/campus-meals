#!/usr/bin/env bash
# Disposable local Docker services only; no SSH, cloud APIs or production inventory.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
if [[ -x .venv/Scripts/python.exe ]]; then python=.venv/Scripts/python.exe; else python=python3; fi
output=${1:-.local/e-alignment-$(date +%Y%m%d-%H%M%S)-$$}
"$python" -m deploy.p8.local_alignment_fixture --output "$output"
