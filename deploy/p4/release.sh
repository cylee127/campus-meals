#!/usr/bin/env bash
# C local release entry point. No SSH or Terraform is invoked by this command.
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ -x .venv/Scripts/python.exe ]]; then
    exec .venv/Scripts/python.exe -m deploy.p4.release "$@"
else
    exec python3 -m deploy.p4.release "$@"
fi
