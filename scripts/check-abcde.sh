#!/usr/bin/env bash
# Reuse every A/B/C/D gate, then exercise E on owned local resources only.
set -euo pipefail
cd "$(dirname "$0")/.."
output=${1:-.local/e-alignment-$(date +%Y%m%d-%H%M%S)-$$}
bash scripts/check-shell.sh
bash scripts/check-abcd.sh "${output}-observability"
bash scripts/check-alignment.sh "$output"
echo 'local_abcde_gate=PASS'
