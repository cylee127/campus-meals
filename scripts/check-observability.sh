#!/usr/bin/env bash
# Local fixtures only. No SSH, cloud API, production traffic or external webhook.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
if [[ -x .venv/Scripts/python.exe ]]; then
    python=.venv/Scripts/python.exe
else
    python=python3
fi
output=${1:-.local/d-observe-$(date +%Y%m%d-%H%M%S)-$$}
"$python" -m deploy.p6.verify_local --output "$output"
