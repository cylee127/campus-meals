#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export SHELL=/usr/bin/bash PATH="/usr/bin:$PATH"
cfg=.local/p3-p10-ssh.conf
head_node=edge-app-01
ssh -F "$cfg" "$head_node" 'sudo -n install -m 644 /dev/stdin /opt/campus-meals/p4/verify-flow.py' < deploy/p4/verify-flow.py
python -c 'import pathlib,json; p=pathlib.Path(".local/p4"); print(json.dumps({r:(p/r).read_text().strip() for r in ("staff","student")}))' |
    ssh -F "$cfg" "$head_node" 'sudo -n python3 /opt/campus-meals/p4/verify-flow.py'
for role in edge-app-01 edge-app-02; do
    printf '%s ' "$role"
    ssh -F "$cfg" "$role" 'set -e; sudo -n docker inspect --format "app={{.Image}} user={{.Config.User}} restart={{.HostConfig.RestartPolicy.Name}} health={{.State.Health.Status}}" campus-meals-web; sudo -n docker exec campus-meals-web gunicorn --version; sudo -n docker image inspect --format "redis={{.Id}}" redis:7.4.7-alpine; sudo -n docker exec campus-meals-redis redis-cli ping'
done
ssh -F "$cfg" db-primary 'sudo -n docker image inspect --format "db={{.Id}}" mariadb:11.4.8'
stats=$(ssh -F "$cfg" db-primary 'sudo -n docker exec -i campus-meals-primary sh -ec '\''MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot -N -B campus_meals'\''' <<'SQL'
SELECT
 (SELECT COUNT(*) FROM daily_inventory i WHERE i.remaining +
  COALESCE((SELECT SUM(o.quantity) FROM orders o WHERE o.inventory_id=i.id AND o.status<>'CANCELLED'),0)<>i.supply),
 (SELECT COUNT(*) FROM orders o WHERE o.status='PICKED_UP' AND
  (SELECT COUNT(*) FROM order_events e WHERE e.order_id=o.id AND e.status IN ('PLACED','PREPARING','READY','PICKED_UP'))<>4),
 (SELECT COUNT(*) FROM orders o WHERE
  (SELECT COUNT(*) FROM idempotency_requests k WHERE k.order_id=o.id)<>1);
SQL
)
[[ "$stats" == $'0\t0\t0' ]]
echo 'ledger discrepancy=0; incomplete pickup history=0; unmatched order/request=0'
