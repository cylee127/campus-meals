#!/usr/bin/env bash
# Parse each public shell source separately. Never execute deployment scripts.
set -euo pipefail
cd "$(dirname "$0")/.."
unset GLOBIGNORE
shopt -u nullglob
if (( $# )); then
  scripts=("$@")
else
  # Keep unmatched globs: a missing source group must fail instead of being skipped.
  scripts=(scripts/*.sh deploy/p4/*.sh deploy/p5/*.sh deploy/p6/*.sh
    deploy/p7/*.sh deploy/p7/vip/*.sh deploy/p8/*.sh recovery/*.sh
    terraform/templates/*.sh)
fi
for script in "${scripts[@]}"; do
  [[ -f "$script" && -r "$script" ]] || {
    printf 'Shell source is missing or unreadable: %s\n' "$script" >&2
    exit 2
  }
  bash -n -- "$script"
done
printf 'shell_syntax=PASS files=%s\n' "${#scripts[@]}"
