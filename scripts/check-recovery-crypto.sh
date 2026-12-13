#!/usr/bin/env bash
# Local synthetic data only. Exercise the exact dual-recipient backup/restore path.
set -euo pipefail
export MSYS_NO_PATHCONV=1
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH
[[ "$(docker context show)" == desktop-linux ]]
case "$(docker context inspect desktop-linux --format '{{.Endpoints.docker.Host}}')" in npipe://*|unix://*) ;; *) exit 2 ;; esac
node="cm-recovery-crypto-$(date -u +%s)-$RANDOM"
cleanup() {
    if [[ "$(docker inspect --format '{{index .Config.Labels "campus-meals.crypto-test"}}' "$node" 2>/dev/null)" == "$node" ]]; then
        docker rm -fv "$node" >/dev/null
    fi
}
MARIADB_ROOT_PASSWORD=$(openssl rand -hex 32) docker run --pull=never -d --name "$node" \
    --label "campus-meals.crypto-test=$node" --network none --memory 1g --cpus 1 \
    --read-only --tmpfs /var/lib/mysql:rw,nosuid,nodev,size=768m \
    --tmpfs /run/mysqld:rw,nosuid,nodev,size=16m --tmpfs /tmp:rw,nosuid,nodev,size=64m \
    --tmpfs /work:rw,nosuid,nodev,size=256m -e MARIADB_ROOT_PASSWORD mariadb:11.4.8 >/dev/null
trap cleanup EXIT
docker exec "$node" bash -ec 'umask 077; printf "[client]\nuser=root\npassword=%s\n" "$MARIADB_ROOT_PASSWORD" >/work/admin.cnf'
ready=0
for ((n=0;n<90;n++)); do
    if docker exec "$node" mariadb --defaults-extra-file=/work/admin.cnf --protocol=tcp -h127.0.0.1 -NBe 'SELECT 1' >/dev/null 2>&1; then ready=1; break; fi
    sleep 1
done
[[ $ready == 1 ]]
for f in app/schema.sql recovery/fixture.sql deploy/p7/backup.sh recovery/restore-isolated.sh recovery/verify-ledger.sql recovery/ledger-digest.sh; do
    docker exec -i "$node" bash -ec 'umask 077; cat > "/work/$1"' bash "${f##*/}" < "$f"
done
docker exec -i "$node" bash <<'GUEST'
set -euo pipefail
umask 077
for cert in original verification wrong; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=LocalSyntheticRecovery \
        -keyout "/work/$cert.key" -out "/work/$cert.crt" >/dev/null 2>&1
done
mkdir /work/archives
for profile in work benchmark; do
    db=campus_meals
    [[ $profile == work ]] || db=campus_meals_bench
    mariadb --defaults-extra-file=/work/admin.cnf -e "CREATE DATABASE $db CHARACTER SET utf8mb4"
    mariadb --defaults-extra-file=/work/admin.cnf "$db" < /work/schema.sql
    mariadb --defaults-extra-file=/work/admin.cnf "$db" < /work/fixture.sql
    snapshot=$(bash /work/backup.sh /work/admin.cnf /work/original.crt /work/archives "$profile" unversioned /work/verification.crt)
    path="/work/archives/$profile/$snapshot"
    original=$(bash /work/ledger-digest.sh /work/admin.cnf "$db")
    for cert in original verification; do
        target="campus_meals_restore_${profile}_${cert}"
        bash /work/restore-isolated.sh /work/admin.cnf "$path" "/work/$cert.crt" "/work/$cert.key" "$target" "$profile" >/dev/null
        [[ "$(bash /work/ledger-digest.sh /work/admin.cnf "$target")" == "$original" ]]
    done
    if bash /work/restore-isolated.sh /work/admin.cnf "$path" /work/wrong.crt /work/wrong.key campus_meals_restore_wrong "$profile" >/dev/null 2>&1; then exit 1; fi
    [[ $(mariadb --defaults-extra-file=/work/admin.cnf -NBe "SELECT COUNT(*) FROM information_schema.schemata WHERE schema_name='campus_meals_restore_wrong'") == 0 ]]
    printf '%s_dual_recipient_restore=PASS wrong_key_rejected=PASS rows_preserved=PASS\n' "$profile"
done
if bash /work/backup.sh /work/admin.cnf /work/original.crt /work/archives work unversioned /work/missing.crt >/dev/null 2>&1; then exit 1; fi
if bash /work/backup.sh /work/admin.cnf /work/original.crt /work/archives work unversioned /work/original.crt >/dev/null 2>&1; then exit 1; fi
printf 'invalid_additional_recipient_rejected=PASS\n'
GUEST
printf 'local_recovery_crypto_gate=PASS\n'
