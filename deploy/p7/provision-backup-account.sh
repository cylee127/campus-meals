#!/usr/bin/env bash
# Run as root on db-primary. The local export account uses the container Unix socket.
set -euo pipefail
umask 077
[[ "$(hostname -s)" == campus-meals-db-primary && $# -ge 1 && $# -le 2 ]]
peer=$1
profile=${2:-work}
case "$profile" in
    work) database=campus_meals; grant_database='campus\_meals'; suffix='' ;;
    benchmark) database=campus_meals_bench; grant_database='campus\_meals\_bench'; suffix=_bench ;;
    *) echo 'Unsupported backup profile.' >&2; exit 2 ;;
esac
if [[ "$peer" == localhost ]]; then
    user=campus_export
elif [[ "$peer" =~ ^[0-9]{1,3}([.][0-9]{1,3}){3}$ ]]; then
    user=campus_backup
else
    exit 2
fi
user+=$suffix
dir=/etc/campus-meals/p7
install -d -m 0700 "$dir"
file="$dir/$user-password"
[[ -e "$file" ]] || openssl rand -hex 32 > "$file"
[[ ! -L "$file" && "$(stat -c '%U:%a' "$file")" == root:600 ]]
password=$(cat "$file")
[[ "$password" =~ ^[0-9a-f]{64}$ ]]
if ! declare -F account_grants_safe >/dev/null; then
    helper="$(dirname "${BASH_SOURCE[0]}")/account-grants.sh"
    [[ -r "$helper" ]] || { echo 'The reviewed grant validator must accompany this script.' >&2; exit 2; }
    source "$helper"
fi
exists=$(printf "SELECT COUNT(*) FROM mysql.global_priv WHERE User='%s' AND Host='%s';\n" "$user" "$peer" |
    docker exec -i campus-meals-primary sh -ec 'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot -NB')
if [[ "$exists" != 0 ]]; then
    grants=$(printf "SHOW GRANTS FOR '%s'@'%s';\n" "$user" "$peer" |
        docker exec -i campus-meals-primary sh -ec 'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot -NB --raw')
    printf '%s\n' "$grants" | account_grants_safe "backup-$profile" || { unset grants; echo 'Existing backup privileges require explicit review.' >&2; exit 1; }
    unset grants
fi
grant_hex=$(printf '%s' "$grant_database" | od -An -tx1 | tr -d ' \n')
unexpected=$(printf "SELECT COUNT(*) FROM mysql.db WHERE User='%s' AND Host='%s' AND LOWER(HEX(Db)) <> '%s';\n" "$user" "$peer" "$grant_hex" |
    docker exec -i campus-meals-primary sh -ec 'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot -NB')
[[ "$unexpected" == 0 ]] || { echo 'Existing backup account has broader or unrelated schema grants; review them explicitly.' >&2; exit 1; }
if ! {
    printf 'SET SESSION sql_log_bin=0;\n'
    printf "CREATE USER IF NOT EXISTS '%s'@'%s' IDENTIFIED BY '%s';\n" "$user" "$peer" "$password"
    printf 'GRANT SELECT, SHOW VIEW, TRIGGER ON `%s`.* TO '\''%s'\''@'\''%s'\'';\n' "$grant_database" "$user" "$peer"
} | docker exec -i campus-meals-primary sh -ec 'MYSQL_PWD="$(cat /run/secrets/primary-root)" exec mariadb -uroot' >/dev/null 2>&1; then
    echo 'Backup user provisioning failed.' >&2
    exit 1
fi
printf '[client]\nuser=%s\npassword=%s\n' "$user" "$password" > "$dir/$user.cnf"
if [[ "$peer" == localhost ]]; then
    docker exec -i campus-meals-primary sh -ec 'umask 077; cat >"/run/$1"' sh "campus-export$suffix.cnf" < "$dir/$user.cnf"
fi
