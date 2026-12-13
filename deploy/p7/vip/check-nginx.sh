#!/usr/bin/env bash
# Local Docker only: no SSH, published ports, host networking or assigned VIP.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../../.."
pc=(docker --context desktop-linux)
checker=${1:-campus-meals-keepalived-config:local}
nginx_image=nginx:1.28-alpine
"${pc[@]}" image inspect "$checker" >/dev/null
if ! "${pc[@]}" image inspect "$nginx_image" >/dev/null 2>&1; then
    "${pc[@]}" pull "$nginx_image"
fi
command -v openssl >/dev/null
if [[ -x .venv/Scripts/python.exe ]]; then
    python=.venv/Scripts/python.exe
else
    python=python3
fi
mkdir -p .local
fixture=$(mktemp -d "$(pwd)/.local/vip-nginx-XXXXXX")
mkdir "$fixture/tls"
fixture_host=$fixture
if command -v cygpath >/dev/null; then
    fixture_host=$(cygpath -am "$fixture")
fi
"$python" -m deploy.p7.vip.test_nginx_integration prepare deploy/p5/nginx.conf.in "$fixture_host/nginx.conf"
cp deploy/p7/vip/test_nginx_integration.py "$fixture/"
mkdir -p "$fixture/deploy/p7/vip"
cp deploy/p7/vip/ingress_patch.py "$fixture/deploy/p7/vip/"
# This throwaway certificate belongs only to the local fixture.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj '/CN=campus-meals.test' -addext 'subjectAltName=DNS:campus-meals.test' \
    -keyout "$fixture_host/tls/edge.key" -out "$fixture_host/tls/edge.crt" >"$fixture/openssl.log" 2>&1 || {
        cat "$fixture/openssl.log" >&2
        exit 1
    }
run="cm-vip-nginx-$(date +%s)-$$"
syntax="$run-syntax"
nginx="$run-server"
client="$run-client"
cleanup() {
    for node in "$client" "$nginx" "$syntax"; do
        if [[ $("${pc[@]}" inspect -f '{{index .Config.Labels "campus-meals.vip-check"}}' "$node" 2>/dev/null) == "$run" ]]; then
            "${pc[@]}" rm -f "$node" >/dev/null
        fi
    done
}
trap cleanup EXIT
mounts=(-v "$fixture_host:/fixture:ro" -v "$fixture_host/tls:/run/tls:ro")
"${pc[@]}" run --rm --name "$syntax" --label "campus-meals.vip-check=$run" \
    --network none --cap-drop NET_ADMIN --cap-drop NET_RAW --read-only \
    --tmpfs /var/cache/nginx --tmpfs /var/run --tmpfs /tmp \
    "${mounts[@]}" --entrypoint nginx "$nginx_image" -c /fixture/nginx.conf -t
"${pc[@]}" run -d --name "$nginx" --label "campus-meals.vip-check=$run" \
    --network none --cap-drop NET_ADMIN --cap-drop NET_RAW --read-only \
    --tmpfs /var/cache/nginx --tmpfs /var/run --tmpfs /tmp \
    "${mounts[@]}" --entrypoint nginx "$nginx_image" -c /fixture/nginx.conf -g 'daemon off;' >/dev/null
"${pc[@]}" run -d --name "$client" --label "campus-meals.vip-check=$run" \
    --network "container:$nginx" --cap-drop NET_ADMIN --cap-drop NET_RAW --read-only \
    --tmpfs /tmp --tmpfs /run "${mounts[@]}" --entrypoint sleep "$checker" infinity >/dev/null
"${pc[@]}" exec "$client" python3 /fixture/test_nginx_integration.py
# The client keeps the isolated namespace alive after its Nginx process stops.
"${pc[@]}" stop --time 3 "$nginx" >/dev/null
set +e
"${pc[@]}" exec "$client" /usr/local/lib/campus-meals/check-ingress
rc=$?
set -e
[[ $rc == 1 ]]
echo 'actual_nginx_stopped vip_check=1'
echo 'public_health_path=404 local_only_nginx_integration=PASS'
