#!/usr/bin/env bash
# Combined local regression gate. No cloud operations or SSH.
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/check-shell.sh
bash scripts/check-ab.sh
bash scripts/check-release.sh
echo 'local_abc_gate=PASS'
