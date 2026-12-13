#!/usr/bin/env bash
# Run inside the assigned empty replica container; seed and replication use different users.
set -euo pipefail
trap 'echo "Replica verification failed at line $LINENO." >&2' ERR
umask 077
[[ $# -ge 4 && $# -le 5 ]] || { echo 'Usage: bootstrap-replica.sh source.cnf replica-admin.cnf source-host replication-password-file [work|aligned]' >&2; exit 2; }
seed=$1
admin=$2
source_host=$3
scope=${5:-work}
case "$scope" in
    work) databases=(campus_meals); expected_filters='campus\_meals.%' ;;
    aligned) databases=(campus_meals campus_meals_bench); expected_filters=$'campus\\_meals.%\ncampus\\_meals\\_bench.%' ;;
    *) echo 'Unsupported replication scope.' >&2; exit 2 ;;
esac
password=$(cat "$4")
[[ "$source_host" =~ ^[a-zA-Z0-9.-]+$ && "$password" =~ ^[0-9a-f]{48,96}$ ]]
client=(mariadb --defaults-extra-file="$admin" --batch --skip-column-names --raw)
source_sql=(mariadb --defaults-extra-file="$seed" --batch --skip-column-names)
[[ "$("${client[@]}" -e 'SELECT CONCAT(@@server_id,":",@@read_only + 0)')" == '2:1' ]]
[[ "$("${source_sql[@]}" -e 'SELECT CONCAT(@@server_id,":",@@log_bin + 0,":",@@binlog_format)')" == '1:1:ROW' ]]
# Underscores are literal DB characters, not LIKE wildcards. Configured filters
# must match even before a channel exists; an old broad filter needs review.
filters=$("${client[@]}" -e 'SELECT @@global.replicate_wild_do_table' | tr ',' '\n' | LC_ALL=C sort)
[[ "$filters" == "$expected_filters" ]] || { echo 'Replication filters do not match the reviewed scope; no reseed or filter mutation performed.' >&2; exit 1; }
expected_tables='daily_inventory,idempotency_requests,menus,order_events,orders,restaurants,sessions,users'
schema_ok() {
    local connection=$1 database
    for database in "${databases[@]}"; do
        local actual
        actual=$(mariadb --defaults-extra-file="$connection" -NB -e "SELECT GROUP_CONCAT(TABLE_NAME ORDER BY BINARY TABLE_NAME) FROM information_schema.tables WHERE TABLE_SCHEMA='$database' AND TABLE_TYPE='BASE TABLE'")
        [[ "$actual" == "$expected_tables" ]] || return 1
    done
}
schema_ok "$seed" || { echo 'Source schema set is incomplete.' >&2; exit 1; }
exec 9>/tmp/campus-meals-p7-seed.lock
flock -n 9 || exit 75
status() { mariadb --defaults-extra-file="$admin" --vertical -e 'SHOW SLAVE STATUS'; }
field() { awk -v key="$1:" '$1 == key {print $2}' <<< "$report"; }
healthy() {
    [[ "$(field Master_Host)" == "$source_host" && "$(field Master_User)" == campus_repl &&
       "$(field Slave_IO_Running)" == Yes && "$(field Slave_SQL_Running)" == Yes &&
       "$(field Last_IO_Errno)" == 0 && "$(field Last_SQL_Errno)" == 0 ]]
}
caught_up() {
    local file position waited
    read -r file position < <("${source_sql[@]}" -e 'SHOW MASTER STATUS' | awk '{print $1, $2}')
    [[ "$file" =~ ^[A-Za-z0-9_.-]+$ && "$position" =~ ^[0-9]+$ ]] || return 1
    waited=$("${client[@]}" -e "SELECT MASTER_POS_WAIT('$file',$position,30)")
    [[ "$waited" =~ ^[0-9]+$ ]]
}
report=$(status)
if [[ -n "$report" ]]; then
    healthy || { echo 'Existing replication configuration requires operator review.' >&2; exit 1; }
    schema_ok "$admin" || { echo 'Existing replication does not contain the reviewed schema set.' >&2; exit 1; }
    caught_up || { echo 'Replica has not reached the captured source position.' >&2; exit 1; }
    echo "Existing replica is healthy and covers scope=$scope (IO=Yes SQL=Yes read_only=1)."
    exit 0
fi
for database in "${databases[@]}"; do
    [[ "$("${client[@]}" -e "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name='$database'")" == 0 ]] ||
        { echo 'Target schema exists; refusing to reseed.' >&2; exit 1; }
done

work=$(mktemp /tmp/campus-p7-seed-XXXXXX.sql)
trap 'rm -f -- "$work"' EXIT
mariadb-dump --defaults-extra-file="$seed" --single-transaction --master-data=2 --quick \
    --skip-add-drop-table --no-tablespaces --hex-blob --databases "${databases[@]}" > "$work"
coordinates=$(sed -nE "s/^-- CHANGE MASTER TO MASTER_LOG_FILE='([a-zA-Z0-9_.-]+)', MASTER_LOG_POS=([0-9]+);$/\1 \2/p" "$work")
[[ "$coordinates" =~ ^([a-zA-Z0-9_.-]+)[[:space:]]([0-9]+)$ ]]
binlog=${BASH_REMATCH[1]}
position=${BASH_REMATCH[2]}
"${client[@]}" < "$work"
# Never present credential-bearing SQL on the command line or in task output.
printf "CHANGE MASTER TO MASTER_HOST='%s', MASTER_PORT=3306, MASTER_USER='campus_repl', MASTER_PASSWORD='%s', MASTER_LOG_FILE='%s', MASTER_LOG_POS=%s, MASTER_USE_GTID=no;\nSTART SLAVE;\n" \
    "$source_host" "$password" "$binlog" "$position" | "${client[@]}" 2>/dev/null
for ((n=0; n<60; n++)); do
    report=$(status)
    if healthy && schema_ok "$admin" && caught_up; then
        echo "Seeded replica is healthy and covers scope=$scope (IO=Yes SQL=Yes read_only=1)."
        exit 0
    fi
    sleep 1
done
echo 'Replica did not reach healthy status within 60 seconds.' >&2
exit 1
