#!/usr/bin/env bash
# Complete local gate; never connects to cloud VMs or injects production failures.
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/check-shell.sh
bash scripts/check-abc.sh
bash deploy/p6/check-nginx-metrics.sh
bash deploy/p6/check-rules.sh
bash scripts/check-observability.sh "${1:-.local/d-observe-$(date +%Y%m%d-%H%M%S)-$$}"
echo 'local_abcd_gate=PASS'
