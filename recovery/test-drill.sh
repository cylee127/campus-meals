#!/usr/bin/env bash
# Run from the repository root in Git Bash or Bash. Only the host's local Docker daemon is used.
set -euo pipefail
export MSYS_NO_PATHCONV=1
[[ -r app/schema.sql && -r deploy/p7/bootstrap-replica.sh ]]
context=$(docker context show)
endpoint=$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}')
case "${DOCKER_HOST:-$endpoint}" in unix://*|npipe://*) ;; *) echo 'Use a local Docker socket.' >&2; exit 1 ;; esac
image=mariadb:11.4.8
run="cm-p7-$(date -u +%s)-$(openssl rand -hex 4)"
network="$run-net"
source="$run-primary"
replica="$run-replica"
restore="$run-restore"
pw=$(openssl rand -hex 32)
repl_pw=$(openssl rand -hex 32)
# Docker inherits a disposable credential by name. All ports stay on the internal network.
nodes=()
cleanup() {
    for node in "${nodes[@]}"; do
        [[ "$(docker inspect --format '{{index .Config.Labels "campus-meals.drill"}}' "$node" 2>/dev/null)" == "$run" ]] &&
            docker rm -fv "$node" >/dev/null
    done
    [[ "$(docker network inspect --format '{{index .Labels "campus-meals.drill"}}' "$network" 2>/dev/null)" == "$run" ]] &&
        docker network rm "$network" >/dev/null
}
docker network create --internal --label "campus-meals.drill=$run" "$network" >/dev/null
trap cleanup EXIT
launch() {
    local name=$1
    shift
    MARIADB_ROOT_PASSWORD="$pw" docker run -d --name "$name" --label "campus-meals.drill=$run" --network "$network" \
        -e MARIADB_ROOT_PASSWORD -e MARIADB_ROOT_HOST=% "$image" "$@" > /dev/null
    nodes+=("$name")
}
launch "$source" --server-id=1 --log-bin=mysql-bin --binlog-format=ROW
launch "$replica" --server-id=2 --read-only=1 --relay-log=replica-relay '--replicate-wild-do-table=campus\_meals.%'
launch "$restore"
for node in "${nodes[@]}"; do
    docker exec "$node" bash -ec 'umask 077; mkdir -p /work; printf "[client]\nuser=root\npassword=%s\n" "$MARIADB_ROOT_PASSWORD" >/work/admin.cnf'
    ready=0
    for ((n=0; n<120; n++)); do
        if docker exec "$node" mariadb --defaults-extra-file=/work/admin.cnf -NBe 'SELECT 1' >/dev/null 2>&1 &&
            docker exec "$node" mariadb-admin --defaults-extra-file=/work/admin.cnf --protocol=tcp -h127.0.0.1 ping >/dev/null 2>&1; then
            ready=1
            break
        fi
        sleep 1
    done
    [[ "$ready" == 1 ]]
done
admin() { docker exec -i "$1" mariadb --defaults-extra-file=/work/admin.cnf -NB "${@:2}"; }
start=$(date -u +%FT%TZ)
admin "$source" -e 'CREATE DATABASE campus_meals CHARACTER SET utf8mb4'
admin "$source" campus_meals < app/schema.sql
admin "$source" campus_meals < recovery/fixture.sql
admin "$source" campus_meals <<'SQL'
START TRANSACTION;
UPDATE daily_inventory SET supply=supply+100000 WHERE id=1;
INSERT INTO orders (id,user_id,inventory_id,quantity,unit_price_won,status)
 SELECT seq+2,1,1,1,6000,'PLACED' FROM seq_1_to_100000;
INSERT INTO idempotency_requests (user_id,request_key,inventory_id,quantity,order_id)
 SELECT 1, CONCAT('synthetic-load-',seq),1,1,seq+2 FROM seq_1_to_100000;
INSERT INTO order_events (order_id,status) SELECT seq+2,'PLACED' FROM seq_1_to_100000;
COMMIT;
SQL
for user in campus_repl campus_seed campus_backup; do
    printf "CREATE USER '%s'@'%%' IDENTIFIED BY '%s';\n" "$user" "$repl_pw" | admin "$source"
done
admin "$source" <<'SQL'
GRANT REPLICATION SLAVE ON *.* TO 'campus_repl'@'%';
GRANT RELOAD, BINLOG MONITOR ON *.* TO 'campus_seed'@'%';
GRANT SELECT, SHOW VIEW, TRIGGER ON `campus\_meals`.* TO 'campus_seed'@'%', 'campus_backup'@'%';
SQL
client_file() {
    printf '[client]\nhost=%s\nuser=%s\npassword=%s\n' "$source" "$2" "$repl_pw" |
        docker exec -i "$1" bash -ec 'umask 077; cat > "$1"' bash "$3"
}
client_file "$replica" campus_seed /work/source.cnf
client_file "$source" campus_backup /work/source.cnf
printf '%s\n' "$repl_pw" | docker exec -i "$replica" bash -ec 'umask 077; cat > /work/repl.pw'
docker cp deploy/p7/bootstrap-replica.sh "$replica:/work/bootstrap-replica.sh"
for attempt in 1 2; do
    docker exec "$replica" bash /work/bootstrap-replica.sh /work/source.cnf /work/admin.cnf "$source" /work/repl.pw
done
admin "$source" campus_meals -e "INSERT INTO restaurants (name) VALUES ('synthetic-replication-check')"
coords=$(admin "$source" -e 'SHOW MASTER STATUS' | awk '{print $1, $2}')
read -r log_file log_pos <<< "$coords"
waited=$(admin "$replica" -e "SELECT MASTER_POS_WAIT('$log_file',$log_pos,20)")
[[ "$waited" =~ ^[0-9]+$ ]]
[[ "$(admin "$replica" campus_meals -e "SELECT COUNT(*) FROM restaurants WHERE name='synthetic-replication-check'")" == 1 ]]
docker cp deploy/p7/backup.sh "$source:/work/backup.sh"
docker cp recovery/restore-isolated.sh "$restore:/work/restore-isolated.sh"
docker cp recovery/verify-ledger.sql "$restore:/work/verify-ledger.sql"
docker exec "$restore" bash -ec 'umask 077; mkdir -p /work/archive; openssl req -x509 -newkey rsa:3072 -nodes -days 1 -subj /CN=LocalDrill -keyout /work/recipient.key -out /work/recipient.crt 2>/dev/null'
docker cp "$restore:/work/recipient.crt" - | docker cp - "$source:/work"
docker exec "$source" mkdir -p /work/archive
back_start=$(date +%s)
id=$(docker exec "$source" bash /work/backup.sh /work/source.cnf /work/recipient.crt /work/archive)
[[ "$id" =~ ^snapshot-[0-9]{8}T[0-9]{6}Z-[a-zA-Z0-9]{6}$ ]]
back_seconds=$(($(date +%s)-back_start))
bytes=$(docker exec "$source" stat -c %s "/work/archive/work/$id/database.cms")
docker cp "$source:/work/archive/work/$id" - | docker cp - "$restore:/work/archive"
restore_args=(bash /work/restore-isolated.sh /work/admin.cnf "/work/archive/$id" /work/recipient.crt /work/recipient.key)
restore_start=$(date +%s)
docker exec "$restore" "${restore_args[@]}" campus_meals_restore_drill
restore_seconds=$(($(date +%s)-restore_start))
counts="SELECT (SELECT COUNT(*) FROM orders), (SELECT COUNT(*) FROM idempotency_requests), (SELECT COUNT(*) FROM order_events), (SELECT SUM(remaining) FROM daily_inventory), (SELECT COUNT(*) FROM restaurants)"
source_values=$(admin "$source" campus_meals -e "$counts")
[[ "$source_values" == $'100002\t100002\t100005\t28\t2' ]]
[[ "$(admin "$replica" campus_meals -e "$counts")" == "$source_values" ]]
[[ "$(admin "$restore" campus_meals_restore_drill -e "$counts")" == "$source_values" ]]
if docker exec "$restore" "${restore_args[@]}" campus_meals_restore_drill >/dev/null 2>&1; then exit 1; fi
docker exec "$restore" bash -ec 'printf x >> "/work/archive/$1/database.cms"' bash "$id"
if docker exec "$restore" "${restore_args[@]}" campus_meals_restore_corrupt >/dev/null 2>&1; then exit 1; fi
[[ "$(admin "$restore" -e "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name='campus_meals_restore_corrupt'")" == 0 ]]
docker exec "$source" bash -ec 'umask 077; printf "[client]\nuser=invalid_source\n" > /work/bad.cnf'
if docker exec "$source" bash /work/backup.sh /work/bad.cnf /work/recipient.crt /work/archive >/dev/null 2>&1; then exit 1; fi
docker exec "$source" bash -ec 'cd /work/archive/work; shopt -s nullglob; good=(snapshot-*); partial=(.partial-*); [[ ${#good[@]} == 1 && ${#partial[@]} == 0 ]]; cd "${good[0]}"; sha256sum --status -c SHA256SUMS'
printf 'run=%s start=%s finish=%s\n' "$run" "$start" "$(date -u +%FT%TZ)"
printf 'orders/request_keys/events/remaining/restaurants: %s\n' "$source_values"
printf 'encrypted_bytes=%s backup_seconds=%s independent_restore_seconds=%s\n' "$bytes" "$back_seconds" "$restore_seconds"
echo 'Replica marker replicated, ledger equal, checksum corruption rejected, duplicate restore rejected and failed backup preserved last copy.'
