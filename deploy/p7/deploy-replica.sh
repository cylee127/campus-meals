#!/usr/bin/env bash
# Git Bash entry point: the two previously verified SSH aliases are the only targets.
set -euo pipefail
cfg=${1:-.local/p3-p10-ssh.conf}
scope=${2:-work}
[[ $# -le 2 && ( "$scope" == work || "$scope" == aligned ) ]] || { echo 'Usage: deploy-replica.sh [ssh-config] [work|aligned]' >&2; exit 2; }
[[ -r "$cfg" && -r deploy/p7/bootstrap-replica.sh && -r deploy/p7/account-grants.sh ]]
export SHELL=/usr/bin/bash
remote() { ssh -o BatchMode=yes -F "$cfg" "$@"; }
primary=$(remote db-primary 'set -eu; test "$(hostname -s)" = campus-meals-db-primary; ip -4 -o addr show dev ens3 | awk "{print \$4}" | cut -d/ -f1')
replica=$(remote db-replica 'set -eu; test "$(hostname -s)" = campus-meals-db-replica; ip -4 -o addr show dev ens3 | awk "{print \$4}" | cut -d/ -f1')
[[ "$primary" =~ ^[0-9.]+$ && "$replica" =~ ^[0-9.]+$ && "$primary" != "$replica" ]]
revoke_seed() {
    # Keep only the login for the existing seed user between runs.
    remote db-primary "sudo bash -s -- '$replica'" <<'REVOKE'
set -euo pipefail
peer=$1
[[ "$(hostname -s)" == campus-meals-db-primary ]]
printf "SET SESSION sql_log_bin=0; REVOKE ALL PRIVILEGES, GRANT OPTION FROM 'campus_seed'@'%s';\n" "$peer" |
    docker exec -i campus-meals-primary sh -ec 'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot'
REVOKE
}
cat deploy/p7/account-grants.sh - <<'PRIMARY' | remote db-primary "sudo bash -s -- '$replica' '$scope'"
set -euo pipefail
umask 077
peer=$1
scope=$2
case "$scope" in work) databases=(campus_meals) ;; aligned) databases=(campus_meals campus_meals_bench) ;; *) exit 2 ;; esac
container=campus-meals-primary
[[ "$(hostname -s)" == campus-meals-db-primary ]]
[[ "$(docker inspect --format '{{.State.Running}}' "$container")" == true ]]
install -d -m 0700 /etc/campus-meals/p7
cd /etc/campus-meals/p7
for name in replica-password seed-password; do
    [[ -e "$name" ]] || openssl rand -hex 32 > "$name"
    [[ -f "$name" && ! -L "$name" && "$(stat -c '%U:%a' "$name")" == root:600 ]]
done
repl=$(cat replica-password)
seed=$(cat seed-password)
[[ "$repl" =~ ^[0-9a-f]{64}$ && "$seed" =~ ^[0-9a-f]{64}$ ]]
exists=$(printf "SELECT COUNT(*) FROM mysql.global_priv WHERE User='campus_repl' AND Host='%s';\n" "$peer" |
    docker exec -i "$container" sh -ec 'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot -NB')
if [[ "$exists" != 0 ]]; then
    grants=$(printf "SHOW GRANTS FOR 'campus_repl'@'%s';\n" "$peer" |
        docker exec -i "$container" sh -ec 'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot -NB --raw')
    printf '%s\n' "$grants" | account_grants_safe replication || { unset grants; echo 'Existing replication privileges require explicit review.' >&2; exit 1; }
    unset grants
fi
exists=$(printf "SELECT COUNT(*) FROM mysql.global_priv WHERE User='campus_seed' AND Host='%s';\n" "$peer" |
    docker exec -i "$container" sh -ec 'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot -NB')
if [[ "$exists" != 0 ]]; then
    grants=$(printf "SHOW GRANTS FOR 'campus_seed'@'%s';\n" "$peer" |
        docker exec -i "$container" sh -ec 'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot -NB --raw')
    printf '%s\n' "$grants" | account_grants_safe "seed-$scope" || { unset grants; echo 'Existing seed privileges require explicit review.' >&2; exit 1; }
    unset grants
fi
case "$scope" in
    work) allowed_hex="'63616d7075735c5f6d65616c73'" ;;
    aligned) allowed_hex="'63616d7075735c5f6d65616c73','63616d7075735c5f6d65616c735c5f62656e6368'" ;;
esac
unexpected=$(printf "SELECT COUNT(*) FROM mysql.db WHERE User='campus_seed' AND Host='%s' AND LOWER(HEX(Db)) NOT IN (%s);\n" "$peer" "$allowed_hex" |
    docker exec -i "$container" sh -ec 'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot -NB')
[[ "$unexpected" == 0 ]] || { echo 'Existing seed account has broader or unrelated schema grants; explicit review is required.' >&2; exit 1; }
if ! {
    printf 'SET SESSION sql_log_bin=0;\n'
    printf "CREATE USER IF NOT EXISTS 'campus_repl'@'%s' IDENTIFIED BY '%s';\n" "$peer" "$repl"
    printf "CREATE USER IF NOT EXISTS 'campus_seed'@'%s' IDENTIFIED BY '%s';\n" "$peer" "$seed"
    printf "GRANT REPLICATION SLAVE ON *.* TO 'campus_repl'@'%s';\n" "$peer"
    printf "GRANT RELOAD, BINLOG MONITOR ON *.* TO 'campus_seed'@'%s';\n" "$peer"
    for database in "${databases[@]}"; do
        case "$database" in campus_meals) grant_database='campus\_meals' ;; campus_meals_bench) grant_database='campus\_meals\_bench' ;; *) exit 2 ;; esac
        printf 'GRANT SELECT, SHOW VIEW, TRIGGER ON `%s`.* TO '\''campus_seed'\''@'\''%s'\'';\n' "$grant_database" "$peer"
    done
} | docker exec -i "$container" sh -ec 'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot' >/dev/null 2>&1; then
    echo 'Primary role provisioning failed; inspect the scoped accounts privately.' >&2
    exit 1
fi
PRIMARY
trap revoke_seed EXIT
remote db-replica 'sudo install -d -m 0700 /etc/campus-meals/p7; sudo install -d -m 0755 /opt/campus-meals/p7'
# Streams end at root-only files on the replica; the workstation retains no role passwords.
for name in replica-password seed-password; do
    remote db-primary "sudo cat /etc/campus-meals/p7/$name" |
        remote db-replica "sudo bash -c 'umask 077; cat > /etc/campus-meals/p7/.$name.next && mv /etc/campus-meals/p7/.$name.next /etc/campus-meals/p7/$name'"
done
remote db-replica 'sudo tee /opt/campus-meals/p7/bootstrap-replica.sh >/dev/null' < deploy/p7/bootstrap-replica.sh
remote db-replica "sudo bash -s -- '$primary' '$scope'" <<'REPLICA'
set -euo pipefail
umask 077
writer=$1
scope=$2
case "$scope" in
    work) filters=('--replicate-wild-do-table=campus\_meals.%') ;;
    aligned) filters=('--replicate-wild-do-table=campus\_meals.%' '--replicate-wild-do-table=campus\_meals\_bench.%') ;;
    *) exit 2 ;;
esac
[[ "$(hostname -s)" == campus-meals-db-replica ]]
root=/etc/campus-meals/p7
container=campus-meals-replica
cd "$root"
[[ -e replica-root ]] || openssl rand -hex 32 >replica-root
[[ "$(stat -c '%U:%a' replica-root)" == root:600 ]]
printf '[client]\nuser=root\npassword=%s\n' "$(cat replica-root)" > replica-admin.cnf
printf '[client]\nhost=%s\nuser=campus_seed\npassword=%s\n' "$writer" "$(cat seed-password)" > source.cnf
if ! docker container inspect "$container" >/dev/null 2>&1; then
    if docker volume inspect campus-meals-replica-data >/dev/null 2>&1; then
        echo 'An existing unattached data volume needs review.' >&2
        exit 1
    fi
    # Outbound replication needs no published port. Local administrative reads use docker exec.
    docker run -d --pull=never --name "$container" --restart unless-stopped \
        --label campus-meals.role=replica -e MARIADB_ROOT_PASSWORD_FILE=/run/secrets/replica-root \
        -v "$root:/run/secrets:ro" -v campus-meals-replica-data:/var/lib/mysql \
        -v /opt/campus-meals/p7:/opt/p7:ro --tmpfs /tmp:rw,noexec,nosuid,nodev \
        mariadb:11.4.8 --server-id=2 --read-only=1 --relay-log=replica-relay "${filters[@]}" >/dev/null
fi
[[ "$(docker inspect --format '{{index .Config.Labels "campus-meals.role"}}:{{.State.Running}}' "$container")" == replica:true ]]
for ((n=0; n<100; n++)); do
    if docker exec "$container" mariadb --defaults-extra-file=/run/secrets/replica-admin.cnf --protocol=tcp -h127.0.0.1 -NBe 'SELECT 1' >/dev/null 2>&1; then break; fi
    sleep 1
done
docker exec "$container" bash /opt/p7/bootstrap-replica.sh /run/secrets/source.cnf /run/secrets/replica-admin.cnf "$writer" /run/secrets/replica-password "$scope"
REPLICA
