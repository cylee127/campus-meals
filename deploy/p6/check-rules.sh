#!/usr/bin/env bash
# Parse production configuration and run deterministic rule cases without a network.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
if [[ -x .venv/Scripts/python.exe ]]; then python=.venv/Scripts/python.exe; else python=python3; fi
"$python" -m deploy.p6.rules_test
out=$(mktemp -d "$(pwd)/.local/d-rules-XXXXXX")
native=$out
if command -v cygpath >/dev/null; then native=$(cygpath -am "$out"); fi
cp deploy/p6/alerts.yml deploy/p6/alerts.test.yml "$out/"
"$python" - "$native" <<'PY'
from pathlib import Path
import sys
config=Path('deploy/p6/prometheus.yml.in').read_text(encoding='utf-8')
for i,key in enumerate(('EDGE1','EDGE2','PRIMARY','REPLICA','OPS'),1):
    config=config.replace('@'+key+'@',f'127.0.0.{i}')
assert '@' not in config
Path(sys.argv[1],'prometheus.yml').write_text(config,encoding='utf-8',newline='\n')
PY
check=(docker --context desktop-linux run --rm --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --tmpfs /tmp -v "$native:/etc/prometheus:ro" \
    -w /etc/prometheus --entrypoint /bin/promtool prom/prometheus:v3.5.0)
"${check[@]}" check config /etc/prometheus/prometheus.yml
"${check[@]}" test rules /etc/prometheus/alerts.test.yml
echo 'local_promtool_gate=PASS'
