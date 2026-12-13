#!/usr/bin/env bash
# Restore a PC archive into a fresh local Docker DB with no network and no published ports.
set -euo pipefail
umask 077
export MSYS_NO_PATHCONV=1
[[ $# -ge 3 && $# -le 4 && -s "$2" && -s "$3" ]] || { echo 'Usage: verify-pc.sh snapshot-directory recipient.crt private-key [work|benchmark|legacy-work]' >&2; exit 2; }
profile=${4:-work}
case "$profile" in work|benchmark|legacy-work) ;; *) echo 'Unsupported restore profile.' >&2; exit 2 ;; esac
snap=$(cd "$1" && pwd)
key=$3
cert=$2
case "${DOCKER_HOST:-$(docker context inspect "$(docker context show)" --format '{{.Endpoints.docker.Host}}')}" in
    unix://*|npipe://*) ;; *) echo 'A local Docker daemon is required.' >&2; exit 2 ;;
esac
node="cm-p7-verify-$(openssl rand -hex 8)"
cleanup() {
    if [[ "$(docker inspect --format '{{index .Config.Labels "campus-meals.verify"}}' "$node" 2>/dev/null)" == "$node" ]]; then
        docker rm -fv "$node" >/dev/null
    fi
}
# All database files, option files and plaintext recovered tables live in this container's RAM.
MARIADB_ROOT_PASSWORD=$(openssl rand -hex 32) docker run --pull=never -d --network none --name "$node" \
    --label "campus-meals.verify=$node" -e MARIADB_ROOT_PASSWORD \
    --tmpfs /var/lib/mysql:rw,nosuid,nodev,size=1g --tmpfs /work:rw,noexec,nosuid,nodev,size=256m \
    mariadb:11.4.8 >/dev/null
trap cleanup EXIT
docker exec "$node" bash -ec 'umask 077; mkdir /work/archive; printf "[client]\nuser=root\npassword=%s\n" "$MARIADB_ROOT_PASSWORD" >/work/admin.cnf'
for ((n=0; n<90; n++)); do
    docker exec "$node" mariadb --defaults-extra-file=/work/admin.cnf --protocol=tcp -h127.0.0.1 -NBe 'SELECT 1' >/dev/null 2>&1 && break
    sleep 1
done
files=(database.cms SHA256SUMS interval.txt)
if [[ "$profile" != legacy-work ]]; then files+=(metadata.txt); fi
for file in "${files[@]}"; do
    docker exec -i "$node" sh -ec 'umask 077; cat > "/work/archive/$1"' sh "$file" < "$snap/$file"
done
docker exec -i "$node" sh -ec 'umask 077; cat >/work/recipient.crt' < "$cert"
docker exec -i "$node" bash -ec 'umask 077; cat >/work/recipient.key' < "$key"
for f in restore-isolated.sh verify-ledger.sql counts.sql ledger-digest.sh; do
    docker exec -i "$node" sh -ec 'umask 077; cat > "/work/$1"' sh "$f" < "recovery/$f"
done
start=$(date +%s)
docker exec "$node" bash /work/restore-isolated.sh /work/admin.cnf /work/archive /work/recipient.crt \
    /work/recipient.key campus_meals_restore_verified "$profile"
docker exec "$node" bash -ec 'mariadb --defaults-extra-file=/work/admin.cnf --batch campus_meals_restore_verified < /work/counts.sql'
docker exec "$node" bash /work/ledger-digest.sh /work/admin.cnf campus_meals_restore_verified
printf 'isolated_restore_seconds=%s\n' "$(($(date +%s)-start))"
