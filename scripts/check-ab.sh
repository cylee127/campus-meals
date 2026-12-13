#!/usr/bin/env bash
# Local-only A/B gate. Never uses SSH, Terraform or a cloud Docker context.
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/check-shell.sh
bash scripts/local.sh test
bash deploy/p7/vip/check-config.sh
bash deploy/p7/vip/check-nginx.sh
echo 'local_ab_gate=PASS'
