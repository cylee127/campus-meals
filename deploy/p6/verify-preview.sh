#!/usr/bin/env bash
# Verify the provisioned dashboard using temporary PC containers and real node metrics.
set -euo pipefail
umask 077
cfg=${SSH_CONFIG:-.local/p3-p10-ssh.conf}
out=$(mktemp -d .local/p6-preview-XXXXXX)
native=$(cd "$out" && pwd -W)
pc=(docker --context desktop-linux)
tunnel=''
prom=''
graf=''
cleanup() {
    if [[ -n $graf ]]; then "${pc[@]}" stop -t 2 "$graf" >/dev/null || :; fi
    if [[ -n $prom ]]; then "${pc[@]}" stop -t 2 "$prom" >/dev/null || :; fi
    if [[ -n $tunnel ]]; then kill "$tunnel" 2>/dev/null || :; wait "$tunnel" 2>/dev/null || :; fi
}
trap cleanup EXIT
ip_for() { ssh -G -F "$cfg" "$1" 2>/dev/null | awk '$1=="hostname"{print $2}'; }
first=$(ip_for edge-app-01)
ops=$(ssh -F "$cfg" ops-01 "ip -4 route get '$first'" | awk '{for(i=1;i<NF;i++) if ($i=="src") print $(i+1)}')
# All forwarding sockets are loopback-only. Cloud resources stay read-only.
forwards=()
port=19311
cp deploy/p6/alerts.yml "$out/"
printf 'global: {scrape_interval: 5s}\nrule_files: ["/etc/prometheus/alerts.yml"]\nscrape_configs:\n  - job_name: campus\n    static_configs:\n' > "$out/prometheus.yml"
for role in edge-app-01 edge-app-02 db-primary db-replica ops-01; do
    ip=$(ip_for "$role"); if [[ $role == ops-01 ]]; then ip=$ops; fi
    forwards+=(-L "127.0.0.1:$port:$ip:9100")
    printf '      - targets: ["host.docker.internal:%s"]\n        labels: {node: %s}\n' "$port" "$role" >> "$out/prometheus.yml"
    ((port+=1))
done
ssh -F "$cfg" -o ExitOnForwardFailure=yes -NT "${forwards[@]}" ops-01 &
tunnel=$!
sleep 2
kill -0 "$tunnel"
MSYS_NO_PATHCONV=1 "${pc[@]}" pull grafana/grafana:12.3.0 >/dev/null
prom=$(MSYS_NO_PATHCONV=1 "${pc[@]}" run -d --rm -v "$native:/etc/prometheus:ro" --tmpfs /prometheus:uid=65534,gid=65534 \
    -p 127.0.0.1::9090 -p 127.0.0.1::3000 prom/prometheus:v3.5.0)
graf_native=$(cd deploy/p6 && pwd -W)
export GF_SECURITY_ADMIN_PASSWORD
GF_SECURITY_ADMIN_PASSWORD=$(openssl rand -hex 28)
graf=$(MSYS_NO_PATHCONV=1 "${pc[@]}" run -d --rm --network "container:$prom" --tmpfs /var/lib/grafana:uid=472,gid=472 \
    -e GF_SECURITY_ADMIN_PASSWORD -e GF_AUTH_ANONYMOUS_ENABLED=false -e GF_USERS_ALLOW_SIGN_UP=false \
    -v "$graf_native/datasource.yml:/etc/grafana/provisioning/datasources/campus.yml:ro" \
    -v "$graf_native/dashboards.yml:/etc/grafana/provisioning/dashboards/campus.yml:ro" \
    -v "$graf_native/dashboard.json:/etc/grafana/campus-dashboards/campus.json:ro" grafana/grafana:12.3.0)
graf_url="http://$("${pc[@]}" port "$prom" 3000/tcp)"
prom_url="http://$("${pc[@]}" port "$prom" 9090/tcp)"
python - "$prom_url" "$graf_url" <<'PY'
import base64, json, os, sys, time, urllib.error, urllib.parse, urllib.request
sys.path.insert(0, ".")
from deploy.p6.dashboard_contract import validate_dashboard
p,g = sys.argv[1:]
auth = base64.b64encode(("admin:"+os.environ["GF_SECURITY_ADMIN_PASSWORD"]).encode()).decode()
def fetch(url, authenticated=False):
    req = urllib.request.Request(url, headers={"Authorization": "Basic "+auth} if authenticated else {})
    return json.load(urllib.request.urlopen(req,timeout=3))
for attempt in range(24):
    try:
        targets = fetch(p+"/api/v1/targets")["data"]["activeTargets"]
        dashboard = fetch(g+"/api/dashboards/uid/campus-meals", True)["dashboard"]
        if len(targets)==5 and all(t["health"]=="up" for t in targets):
            break
    except (OSError, KeyError):
        pass
    time.sleep(3)
else:
    raise SystemExit("temporary dashboard or 5 target scrapes not ready")
print("PC temporary Prometheus targets UP 5/5; authenticated Grafana dashboard loaded")
try:
    fetch(g+"/api/dashboards/uid/campus-meals")
except urllib.error.HTTPError as err:
    assert err.code==401
else:
    raise AssertionError("anonymous dashboard access unexpectedly allowed")
validate_dashboard(dashboard)
query_count=0
for panel in dashboard["panels"]:
    for target in panel["targets"]:
        params=urllib.parse.urlencode({"query":target["expr"]})
        fetch(g+"/api/datasources/proxy/uid/campus-prom/api/v1/query?"+params, True)
        query_count+=1
print(f"Grafana required panels verified; {query_count} live PromQL queries accepted; anonymous access 401")
PY
if [[ ${P6_CAPTURE:-0} == 1 ]]; then
    # Optional PC-side capture with Playwright and the already installed Chrome browser.
    python - "$graf_url" "$prom_url" <<'PY'
import json, os, sys, time, urllib.parse, urllib.request
sys.path.insert(0, ".local/p6-browser-lib")
from playwright.sync_api import sync_playwright
sys.path.insert(0, "deploy/p5")
from verify_orders import Client
url, prom_url = sys.argv[1:]
for attempt in range(12):
    expr = urllib.parse.urlencode({"query": 'count(rate(node_cpu_seconds_total{mode="idle"}[2m]))'})
    data = json.load(urllib.request.urlopen(prom_url+"/api/v1/query?"+expr, timeout=3))
    if data["data"]["result"]:
        break
    time.sleep(3)
else:
    raise SystemExit("waiting for the second real CPU sample timed out")
# Generate 120 read-only menu samples. New-order panels need separate order traffic.
edges = (Client(443), Client(8443))
for _ in range(12):
    started = time.monotonic()
    for i in range(10):
        assert "menus" in edges[i % 2].request("GET", "/api/menus", 200)
    time.sleep(max(0, 4 - (time.monotonic() - started)))
print("Dashboard capture traffic: 120 successful read-only menu requests over at least 48s")
with sync_playwright() as playwright:
    browser = playwright.chromium.launch(channel="chrome", headless=True)
    context = browser.new_context(viewport={"width": 1750, "height": 1560}, device_scale_factor=1)
    auth = context.request.post(url+"/login", data={"user":"admin","password":os.environ["GF_SECURITY_ADMIN_PASSWORD"]})
    assert auth.ok
    page = context.new_page()
    page.goto(url+"/d/campus-meals/campus-meals?from=now-1m&to=now&refresh=5s&kiosk", wait_until="domcontentloaded")
    page.get_by_text("노드 CPU 사용률", exact=True).first.wait_for(timeout=45000)
    page.locator(".uplot canvas").first.wait_for(state="attached", timeout=30000)
    page.wait_for_timeout(6000)
    page.screenshot(path="evidence/p6/grafana-live.png")
    browser.close()
print("Actual Grafana dashboard screenshot saved")
PY
fi
