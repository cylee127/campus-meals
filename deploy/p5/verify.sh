#!/usr/bin/env bash
# Student VPN only. Real addresses, cookie contents, and tokens stay out of the report.
set -euo pipefail
umask 077
name=campus-meals.test
ssh_config=${SSH_CONFIG:-.local/p3-p10-ssh.conf}
nat=$(ssh -G -F "$ssh_config" ops-01 2>/dev/null | awk '$1=="hostname"{print $2}')
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
asset=$(sha256sum app/static/meals.css | cut -c1-12)
revocation=()
if curl -V | head -1 | grep -qi schannel; then revocation=(--ssl-revoke-best-effort); fi
for port in 443 8443; do
    role=edge-app-01
    if [[ $port == 8443 ]]; then role=edge-app-02; fi
    python - "$nat" "$port" "$role" <<'PY'
import socket, ssl, sys
from pathlib import Path
context = ssl.create_default_context(cafile=".local/p5-tls/ca.crt")
expected = ssl.PEM_cert_to_DER_cert(Path(".local/p5-tls", sys.argv[3], "tls", "edge.crt").read_text())
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5) as sock:
    with context.wrap_socket(sock, server_hostname="campus-meals.test") as tls:
        assert expected == tls.getpeercert(binary_form=True)
PY
    # -q avoids user .curlrc options (including accidental --insecure).
    request() {
        curl -q "${revocation[@]}" --silent --show-error --noproxy '*' --proto '=https' --tlsv1.2 \
            --connect-timeout 4 --max-time 10 --cacert .local/p5-tls/ca.crt \
            --resolve "$name:$port:$nat" -D "$tmp/headers" -o "$tmp/body" \
            -w '%{http_code}' "https://$name:$port/$1"
    }
    header() { awk -v key="$1" 'tolower($1)==tolower(key ":"){gsub(/\r/,"",$2);print $2}' "$tmp/headers"; }
    : > "$tmp/apps"
    for ((i=0; i<12; i++)); do
        [[ $(request healthz) == 200 && $(header X-Meals-Ingress) == "$role" ]]
        python -c 'import json,sys; assert json.load(open(sys.argv[1]))["status"]=="ok"' "$tmp/body"
        app=$(header X-App-Node)
        [[ $app == edge-app-01 || $app == edge-app-02 ]]
        echo "$app" >> "$tmp/apps"
    done
    [[ $(sort -u "$tmp/apps" | wc -l) -eq 2 ]]
    first=$(grep -cx edge-app-01 "$tmp/apps")
    second=$(grep -cx edge-app-02 "$tmp/apps")
    echo "VPN TCP $port TLS SAN+CA verified; $role ingress, health 12/12; apps $first / $second"
    [[ $(request readyz) == 200 && $(request metrics) == 403 ]]
    [[ $(request "static/meals.$asset.css") == 200 ]]
    [[ $(sha256sum "$tmp/body" | cut -c1-12) == "$asset" ]]
    [[ $(request api/orders) == 401 ]]
    [[ $(request api/menus) == 200 ]]
    python - "$tmp/body" <<'PY'
import json, sys
from pathlib import Path
corners = json.loads(Path("app/data/active-corners.json").read_text(encoding="utf-8"))["active_corners"]
menus = json.loads(Path(sys.argv[1]).read_bytes())["menus"]
assert {m["restaurant_name"] for m in menus} == set(corners)
print(f"5 active restaurants, {len(menus)} menu records; ready 200, metric 403, private orders 401, versioned CSS 200")
PY
    ssh -F "$ssh_config" "$role" \
        "sudo journalctl -t campus_edge --no-pager -o cat -n 100" | \
        python -c 'import json,sys; r=sys.argv[1]; rows=[json.loads(s) for s in sys.stdin if s.strip()]; assert any(x["ingress"]==r and x["route"]=="health" and x["status"]==200 for x in rows); print(r+" ingress journal corroborated")' "$role"
done
