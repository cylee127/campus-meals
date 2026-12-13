#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

action=${1:-start}
project=campus-meals-v22-demo
env_file=.local/p2-demo.env
schema=campus_meals

compose() {
    docker --context desktop-linux compose -p "$project" --env-file "$env_file" -f compose.yaml "$@"
}

prepare_env() {
    umask 077
    mkdir -p .local
    python - "$env_file" "$schema" <<'PY'
from pathlib import Path
import os
import secrets
import sys
import tempfile

path, schema = Path(sys.argv[1]), sys.argv[2]
if not path.exists():
    with tempfile.TemporaryDirectory(dir=path.parent) as scratch:
        candidate = Path(scratch) / "credentials"
        keys = ("DB_PASSWORD", "DB_ROOT_PASSWORD", "DEMO_STUDENT_PASSWORD", "DEMO_STAFF_PASSWORD")
        lines = [f"MEALS_DB_NAME={schema}", "MEALS_PORT=15050"]
        lines.extend(f"{key}={secrets.token_hex(24)}" for key in keys)
        candidate.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
        try:
            # Publish the complete file without overwriting another start's credentials.
            os.link(candidate, path)
        except FileExistsError:
            pass
PY
    compose config --quiet
}

case "$action" in
    prepare)
        prepare_env
        ;;
    start)
        prepare_env
        compose build web
        compose run --rm -T seed
        compose up --detach --wait web
        compose ps web
        ;;
    status)
        compose ps
        ;;
    stop)
        compose stop web redis db
        ;;
    test)
        project="campus-meals-v22-test-$(date +%s)-$$"
        env_file=.local/p2-test.env
        schema=campus_meals_test
        prepare_env
        # Each invocation owns its unique test database and volume.
        trap 'compose down --volumes' EXIT
        compose build checks
        compose run --rm -T checks
        compose stop redis
        compose run --no-deps --rm -T -e EXPECT_REDIS_OFFLINE=1 checks \
            python -m pytest -q -s tests/test_order_api.py::test_orders_continue_when_redis_is_unavailable
        ;;
    *)
        echo "Usage: bash scripts/local.sh {prepare|start|test|status|stop}" >&2
        exit 2
        ;;
esac
