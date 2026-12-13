#!/usr/bin/env bash
# Only disposable local Docker resources are created by this integration fixture.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."
if [[ -x .venv/Scripts/python.exe ]]; then
    python=.venv/Scripts/python.exe
else
    python=python3
fi
output=${1:-.local/c-release-$(date +%Y%m%d-%H%M%S)-$$}
"$python" -m deploy.p4.local_release_fixture --output "$output"
