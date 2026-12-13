#!/usr/bin/env bash
set -euo pipefail
role=${1:?expected edge role}
case "$role" in edge-app-01|edge-app-02) ;; *) exit 2 ;; esac
[[ $(hostname -s) == "campus-meals-$role" ]] || exit 3
work=$(cd "$(dirname "$0")" && pwd)
# The saved config and TLS material live on this edge only.
root=/etc/campus-meals/ingress
sudo install -d -m 0700 "$root" "$root/tls"
sudo install -d -m 0755 "$root/static"
sudo docker image inspect nginx:1.28-alpine >/dev/null
sudo docker run --rm --network none \
    -v "$work/nginx.conf:/etc/nginx/nginx.conf:ro" \
    -v "$work/tls:/run/tls:ro" nginx:1.28-alpine nginx -t
sudo install -m 0644 "$work/meals.css" "$root/static/meals.css"
sudo install -m 0644 "$work/tls/edge.crt" "$root/tls/edge.crt"
sudo install -m 0600 "$work/tls/edge.key" "$root/tls/edge.key"
if sudo test -f "$root/nginx.conf"; then sudo cp "$root/nginx.conf" "$root/nginx.previous"; fi
sudo install -m 0644 "$work/nginx.conf" "$root/nginx.conf"
name=campus-meals-ingress
if sudo docker container inspect "$name" >/dev/null 2>&1; then
    [[ $(sudo docker inspect -f '{{index .Config.Labels "campus-meals.role"}}' "$name") == "$role" ]] || exit 4
    sudo docker exec "$name" nginx -c /etc/campus-ingress/nginx.conf -t
    sudo docker exec "$name" nginx -c /etc/campus-ingress/nginx.conf -s reload
else
    sudo docker run -d --name "$name" --label "campus-meals.role=$role" --restart unless-stopped \
        --network host --log-opt max-size=5m --log-opt max-file=2 \
        -v "$root:/etc/campus-ingress:ro" -v "$root/tls:/run/tls:ro" \
        -v "$root/static:/srv/static:ro" -v /run/systemd/journal/dev-log:/dev/log \
        nginx:1.28-alpine nginx -c /etc/campus-ingress/nginx.conf -g 'daemon off;' >/dev/null
fi
