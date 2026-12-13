#!/usr/bin/env bash
# Pure local gate. No SSH, cloud credentials, guest dispatch or Docker mutations.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -x .venv/Scripts/python.exe ]]; then python=.venv/Scripts/python.exe; else python=python3; fi
sources=(deploy/p7/replica_transition.py deploy/p7/replica_transition_guest.py deploy/p7/replica_seed_grants.py deploy/p7/replica_transition_fixture.py)
tests=(tests/test_replica_transition.py tests/test_replica_transition_guest.py tests/test_replica_seed_grants.py)
bash scripts/check-shell.sh
"$python" -m ruff check "${sources[@]}" "${tests[@]}"
"$python" -m ruff format --check "${sources[@]}" "${tests[@]}"
"$python" -m mypy --platform linux --explicit-package-bases "${sources[@]}"
"$python" -m pytest -q "${tests[@]}"
"$python" -m deploy.p7.replica_transition describe
echo 'local_replica_transition_gate=PASS'
