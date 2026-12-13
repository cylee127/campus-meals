#!/usr/bin/env bash
set -euo pipefail
umask 077
unset DOCKER_CONTEXT DOCKER_HOST DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH
[[ $# -le 1 ]]
profile=${1:-work}
case "$profile" in
    work) client_file=backup-client.cnf; cert_file=recipient.crt; metric=campus_meals_backup_snapshot_started_seconds; metric_file=backup.prom ;;
    benchmark) client_file=benchmark-backup-client.cnf; cert_file=recipient-benchmark.crt; metric=campus_meals_benchmark_backup_snapshot_started_seconds; metric_file=backup-benchmark.prom ;;
    *) echo 'Unsupported backup profile.' >&2; exit 2 ;;
esac
root=/srv/campus-meals-data
settings=/etc/campus-meals/p7
bash /opt/campus-meals/p7/check-volume.sh root
[[ "$(hostname -s)" == campus-meals-ops-01 && -d /var/lib/campus-meals-textfile ]]
install -d -m 0700 "$root" "$root/backups"
started=$(date +%s)
docker --host=unix:///var/run/docker.sock run --pull=never --rm --network host --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec \
    -v "$settings/$client_file:/run/secrets/source.cnf:ro" \
    -v "$settings/$cert_file:/run/secrets/recipient.crt:ro" \
    -v /opt/campus-meals/p7/backup.sh:/run/backup.sh:ro \
    -v "$root/backups:/archives:rw" --entrypoint bash mariadb:11.4.8 \
    /run/backup.sh /run/secrets/source.cnf /run/secrets/recipient.crt /archives "$profile"
metrics=/var/lib/campus-meals-textfile
temporary=$(mktemp "$metrics/.backup-XXXXXX")
trap 'rm -f -- "$temporary"' EXIT
printf '%s %s\n' "$metric" "$started" > "$temporary"
chmod 0644 "$temporary"
mv -f -- "$temporary" "$metrics/$metric_file"
