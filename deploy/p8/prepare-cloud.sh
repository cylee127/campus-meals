#!/usr/bin/env bash
# Prepare the synthetic ledger without switching either HTTPS entrance.
set -euo pipefail
umask 077
export SHELL=/usr/bin/bash
source deploy/p7/account-grants.sh
cfg=${SSH_CONFIG:-.local/p3-p10-ssh.conf}
tf=${TERRAFORM:-terraform}
pc_python=${PYTHON:-python}
work=.local/p8-cohort
mkdir -p "$work"
"$tf" -chdir=terraform output -json inventory > "$work/inventory.json"
roles=(db-primary edge-app-01 edge-app-02)
if "$pc_python" -c 'import json,sys;sys.exit("app-03" not in json.load(open(sys.argv[1])))' "$work/inventory.json"; then roles+=(app-03); fi
declare -A addr
connection=(-F "$cfg" -o BatchMode=yes -o StrictHostKeyChecking=yes)
for role in "${roles[@]}"; do
  read -r expected address < <("$pc_python" -c 'import json,sys,uuid,ipaddress; r=sys.argv[2]; v=json.load(open(sys.argv[1]))[r]; a=ipaddress.IPv4Address(v["private_ip"]); assert v["name"]=="campus-meals-"+r and a.is_private; print(uuid.UUID(v["id"]),a)' "$work/inventory.json" "$role")
  [[ $(ssh "${connection[@]}" "$role" 'cat /var/lib/cloud/data/instance-id') == "$expected" ]]
  [[ $(ssh "${connection[@]}" "$role" hostname -s) == "campus-meals-$role" ]]
  address=${address%$'\r'}
  [[ $address =~ ^[0-9]+(\.[0-9]+){3}$ ]]
  addr[$role]=$address
done
for name in password db-password; do
  if [[ ! -e "$work/$name" ]]; then (set -C; openssl rand -hex 32 > "$work/$name"); fi
  grep -Eq '^[0-9a-f]{64}$' "$work/$name"
done
primary() {
  ssh "${connection[@]}" db-primary "sudo docker exec -i campus-meals-primary sh -ec 'MYSQL_PWD=\"\$(cat /run/secrets/primary-root)\" exec mariadb -uroot --batch --skip-column-names \"\$@\"' sh $*"
}
free=$(ssh "${connection[@]}" db-primary "df --output=avail -B1 /var/lib/docker | tail -1")
[[ $free =~ ^[[:space:]]*[0-9]+$ && $free -gt 2147483648 ]]
# Complete grant-scope checks before creating the benchmark schema or users.
for role in "${roles[@]:1}"; do
  exists=$(printf "SELECT COUNT(*) FROM mysql.global_priv WHERE User='meals_bench' AND Host='%s';\n" "${addr[$role]}" | primary)
  if [[ "$exists" != 0 ]]; then
    grants=$(printf "SHOW GRANTS FOR 'meals_bench'@'%s';\n" "${addr[$role]}" | primary --raw)
    printf '%s\n' "$grants" | account_grants_safe app-benchmark || { unset grants; echo 'Existing benchmark privileges require explicit review.' >&2; exit 2; }
    unset grants
  fi
  unexpected=$(printf "SELECT COUNT(*) FROM mysql.db WHERE User='meals_bench' AND Host='%s' AND LOWER(HEX(Db)) <> '63616d7075735c5f6d65616c735c5f62656e6368';\n" "${addr[$role]}" | primary)
  [[ "$unexpected" == 0 ]] || { echo 'Existing benchmark account grants require explicit review.' >&2; exit 2; }
done
echo 'CREATE DATABASE IF NOT EXISTS campus_meals_bench CHARACTER SET utf8mb4' | primary
primary campus_meals_bench < app/schema.sql
for role in "${roles[@]:1}"; do
  pw=$(<"$work/db-password")
  # Existing unescaped DB grants include LIKE wildcards. Never silently revoke
  # them or widen the reviewed E profile during a preparation run.
  unexpected=$(printf "SELECT COUNT(*) FROM mysql.db WHERE User='meals_bench' AND Host='%s' AND LOWER(HEX(Db)) <> '63616d7075735c5f6d65616c735c5f62656e6368';\n" "${addr[$role]}" | primary)
  [[ "$unexpected" == 0 ]] || { unset pw; echo 'Existing benchmark account grants require explicit review.' >&2; exit 2; }
  {
    printf "CREATE USER IF NOT EXISTS 'meals_bench'@'%s' IDENTIFIED BY '%s';\n" "${addr[$role]}" "$pw"
    printf 'GRANT SELECT,INSERT,UPDATE,DELETE ON `campus\_meals\_bench`.* TO '\''meals_bench'\''@'\''%s'\'';\n' "${addr[$role]}"
  } | primary >/dev/null 2>&1 || { echo "Benchmark grant failed" >&2; exit 2; }
  unset pw
  ssh "${connection[@]}" "$role" 'sudo install -d -m 0700 /etc/campus-meals/benchmark; sudo install -m 0400 -o 65534 /dev/stdin /etc/campus-meals/benchmark/db-password' < "$work/db-password"
done
# Revoke the old App-03 principal after returning to the base inventory.
if [[ -v 'addr[app-03]' ]]; then
  printf '%s\n' "${addr[app-03]}" > "$work/app03-address"
elif [[ -f "$work/app03-address" ]]; then
  read -r previous < "$work/app03-address"
  [[ $previous =~ ^[0-9]+(\.[0-9]+){2}\.13$ && $previous != "${addr[edge-app-01]}" && $previous != "${addr[edge-app-02]}" ]]
  printf "DROP USER IF EXISTS 'meals_bench'@'%s';\n" "$previous" | primary
  rm -- "$work/app03-address"
fi
n=$(printf 'SELECT COUNT(*) FROM orders\n' | primary campus_meals_bench)
if [[ $n == 0 ]]; then
  ssh "${connection[@]}" edge-app-01 'sudo install -d -m 0755 /opt/campus-meals/p8; sudo install -m 0644 /dev/stdin /opt/campus-meals/p8/seed_benchmark.py' < scenarios/seed_benchmark.py
  image=$(ssh "${connection[@]}" edge-app-01 "sudo docker inspect -f '{{.Config.Image}}' campus-meals-web")
  [[ $image =~ ^campus-meals-app:[a-zA-Z0-9._-]+$ ]]
  ssh "${connection[@]}" edge-app-01 "sudo docker run --rm -i --network host --read-only -e DB_NAME=campus_meals_bench -e DB_USER=meals_bench -e DB_HOST=${addr[db-primary]} -e DB_PASSWORD_FILE=/run/secrets/db-password -e PYTHONPATH=/srv -v /etc/campus-meals/benchmark/db-password:/run/secrets/db-password:ro -v /opt/campus-meals/p8/seed_benchmark.py:/srv/bench.py:ro '$image' python /srv/bench.py --existing-schema --password-file /dev/stdin" < "$work/password"
elif [[ ! $n =~ ^[0-9]+$ || $n -lt 100000 ]]; then
  echo 'Incomplete history in the benchmark database. Inspect its snapshot.' >&2; exit 2
fi
# Add a new KST business day without resetting any existing stock or orders.
primary campus_meals_bench <<'SQL'
INSERT INTO daily_inventory(menu_id,service_date,supply,remaining,opens_at,closes_at)
SELECT m.id,DATE(UTC_TIMESTAMP()+INTERVAL 9 HOUR),
       IF(s.id IS NOT NULL,100000,IF(m.is_available AND m.price_won>0,30,0)),
       IF(s.id IS NOT NULL,100000,IF(m.is_available AND m.price_won>0,30,0)),
       '00:00:00','24:00:00' FROM menus m
LEFT JOIN (SELECT MIN(id) id FROM menus WHERE is_available AND price_won>0 GROUP BY restaurant_id) s ON s.id=m.id
WHERE TRUE ON DUPLICATE KEY UPDATE id=daily_inventory.id;
SQL
[[ $(primary campus_meals_bench < recovery/verify-ledger.sql) == 0 ]]
printf 'SELECT COUNT(*) FROM orders; SELECT COUNT(DISTINCT user_id) FROM orders; SELECT COUNT(*) FROM order_events;\n' | primary campus_meals_bench
echo 'Benchmark SQL ledger passed.'
