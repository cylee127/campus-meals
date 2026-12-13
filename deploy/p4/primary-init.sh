#!/usr/bin/env bash
# Executed as root on the project DB VM; all generated values remain on this host or an authorized edge.
set -euo pipefail
umask 077
source /etc/campus-meals/p4/network.env
[[ "$ROLE" == db-primary && "$(hostname -s)" == "$NODE_NAME" ]]
base=/etc/campus-meals/p4
for file in primary-root migration-db; do
    if [[ ! -s "$base/$file" ]]; then openssl rand -hex 32 > "$base/$file"; fi
done
cd /opt/campus-meals/p4
docker compose --env-file "$base/network.env" -f primary.yaml up -d --no-recreate --pull never --wait
admin() {
    docker exec -i campus-meals-primary sh -ec 'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot --batch --skip-column-names "$@"' sh "$@"
}
runtime=$(cat "$base/runtime-db")
migrate=$(cat "$base/migration-db")
[[ "$runtime" =~ ^[a-f0-9]{64}$ && "$migrate" =~ ^[a-f0-9]{64}$ ]]
hosts=("$EDGE1_IP" "$EDGE2_IP")
if [[ -n "${APP3_IP:-}" ]]; then hosts+=("$APP3_IP"); fi
old_host=""
if [[ -s "$base/app03-granted-host" ]]; then old_host=$(cat "$base/app03-granted-host"); fi
{
    printf "CREATE USER IF NOT EXISTS 'meals_migrate'@'localhost' IDENTIFIED BY '%s';\n" "$migrate"
    echo "GRANT CREATE, ALTER, INDEX, REFERENCES ON campus_meals.* TO 'meals_migrate'@'localhost';"
    for address in "${hosts[@]}"; do
        printf "CREATE USER IF NOT EXISTS 'meals_runtime'@'%s' IDENTIFIED BY '%s';\n" "$address" "$runtime"
        printf "GRANT SELECT, INSERT, UPDATE, DELETE ON campus_meals.* TO 'meals_runtime'@'%s';\n" "$address"
    done
    if [[ -n "$old_host" && "$old_host" != "${APP3_IP:-}" ]]; then
        [[ "$old_host" =~ ^[0-9.]+$ && "$old_host" != "$EDGE1_IP" && "$old_host" != "$EDGE2_IP" ]] || exit 1
        printf "DROP USER IF EXISTS 'meals_runtime'@'%s';\n" "$old_host"
    fi
} | admin
printf '%s\n' "${APP3_IP:-}" > "$base/app03-granted-host"
tables=$(admin -e "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='campus_meals'")
if [[ "$tables" == 0 && "${1:-demo}" == restore ]]; then
    echo 'Empty recovery target ready for the verified backup.'
elif [[ "$tables" == 0 ]]; then
    # Read the password from stdin before the SQL, never pass it in argv or docker inspect.
    { cat "$base/migration-db"; cat schema.sql; } | docker exec -i campus-meals-primary sh -ec 'read -r MYSQL_PWD; export MYSQL_PWD; exec mariadb -umeals_migrate campus_meals'
elif [[ "$tables" != 8 ]]; then
    echo 'Unexpected schema. Inspect migrations before proceeding.' >&2
    exit 1
fi
echo 'primary-ready'
