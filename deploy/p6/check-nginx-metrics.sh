#!/usr/bin/env bash
# Production Nginx template and Python collector; no SSH or published ports.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
pc=(docker --context desktop-linux)
root=$(pwd)
out=$(mktemp -d "$root/.local/d-nginx-XXXXXX")
mkdir "$out/tls" "$out/output"
native=$out
if command -v cygpath >/dev/null; then native=$(cygpath -am "$out"); fi
if [[ -x .venv/Scripts/python.exe ]]; then python=.venv/Scripts/python.exe; else python=python3; fi
"$python" - "$native" <<'PY'
from pathlib import Path
import sys
text=Path('deploy/p5/nginx.conf.in').read_text(encoding='utf-8')
for key,value in {'@NODE@':'edge-app-01','@EDGE1@':'127.0.0.1','@EDGE2@':'127.0.0.2','@EXTRA_SERVER@':'','@ASSET@':'fixture'}.items():
    text=text.replace(key,value)
text=text.replace('access_log syslog:server=unix:/dev/log,nohostname,tag=campus_edge,severity=info meals;', 'access_log /output/access.log meals;')
Path(sys.argv[1],'nginx.conf').write_text(text,encoding='utf-8',newline='\n')
PY
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=campus-meals.test' \
    -addext 'subjectAltName=DNS:campus-meals.test' -keyout "$native/tls/edge.key" -out "$native/tls/edge.crt" >/dev/null 2>&1
run="cm-d-nginx-$(date +%s)-$$"
server="$run-server"
client="$run-client"
cleanup() {
    for name in "$client" "$server"; do
        if [[ $("${pc[@]}" container inspect -f '{{index .Config.Labels "campus-meals.d-nginx"}}' "$name" 2>/dev/null) == "$run" ]]; then
            "${pc[@]}" rm -f "$name" >/dev/null
        fi
    done
}
trap cleanup EXIT
mounts=(-v "$native:/fixture:ro" -v "$native/tls:/run/tls:ro" -v "$native/output:/output")
"${pc[@]}" run --rm --network none --read-only --tmpfs /tmp --tmpfs /var/cache/nginx \
    "${mounts[@]}" nginx:1.28-alpine nginx -c /fixture/nginx.conf -t
"${pc[@]}" run -d --name "$server" --label "campus-meals.d-nginx=$run" --network none --read-only \
    --cap-drop NET_ADMIN --cap-drop NET_RAW --tmpfs /tmp --tmpfs /var/cache/nginx \
    "${mounts[@]}" nginx:1.28-alpine nginx -c /fixture/nginx.conf -g 'daemon off;' >/dev/null
"${pc[@]}" run --rm --name "$client" --label "campus-meals.d-nginx=$run" --network "container:$server" \
    --read-only --cap-drop NET_ADMIN --cap-drop NET_RAW --tmpfs /tmp "${mounts[@]}" \
    campus-meals-v22-checks:local python -m deploy.p6.test_nginx_metrics
"${pc[@]}" run --rm --network none --read-only --tmpfs /tmp "${mounts[@]}" campus-meals-v22-checks:local \
    python -m deploy.p6.edge_metrics /output/state.json /output/metrics.prom edge-app-01 --journal-jsonl /output/journal.jsonl
cp "$out/output/state.json" "$out/output/state-first.json"
"${pc[@]}" run --rm --network none --read-only --tmpfs /tmp "${mounts[@]}" campus-meals-v22-checks:local \
    python -m deploy.p6.edge_metrics /output/state.json /output/metrics.prom edge-app-01 --journal-jsonl /output/journal.jsonl
"$python" - "$native/output" <<'PY'
import json
from pathlib import Path
import sys
folder=Path(sys.argv[1])
before=json.loads((folder/'state-first.json').read_text(encoding='utf-8'))
after=json.loads((folder/'state.json').read_text(encoding='utf-8'))
for name in ('cursor','values','events','started','migration'):
    assert before[name] == after[name], name
assert after['events']['accepted'] == 18
assert after['last_success'] >= before['last_success']
result=json.loads((folder/'result.json').read_text(encoding='utf-8'))
result['collector_second_run_added_events']=0
result['collector_cursor_preserved']=True
(folder/'result.json').write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
print(json.dumps(result))
PY
echo "local_nginx_metrics=PASS evidence=$out/output"
