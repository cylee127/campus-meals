#!/usr/bin/env bash
# Git Bash: stream a consistent InnoDB dump through SSH into an encrypted PC archive.
set -euo pipefail
umask 077
export PATH="/usr/bin:$PATH" SHELL=/usr/bin/bash
[[ $# -ge 3 && $# -le 4 ]] || { echo 'Usage: export-pc.sh ssh-config public-recipient.crt existing-PC-archive-root [work|benchmark]' >&2; exit 2; }
cfg=$1
cert=$2
archives=$(cd "$3" && pwd)
profile=${4:-work}
case "$profile" in
    work) database=campus_meals; client=campus-export.cnf ;;
    benchmark) database=campus_meals_bench; client=campus-export_bench.cnf ;;
    *) echo 'Unsupported backup profile.' >&2; exit 2 ;;
esac
[[ -s "$cert" && -r "$cfg" ]]
[[ -r deploy/p7/account-grants.sh && -r deploy/p7/provision-backup-account.sh ]]
case "$archives/" in "$(pwd)/"*) echo 'Choose an archive directory outside the project repository.' >&2; exit 2 ;; esac
[[ ! -L "$archives/$profile" ]]
archives="$archives/$profile"
mkdir -p -- "$archives"
cat deploy/p7/account-grants.sh deploy/p7/provision-backup-account.sh | ssh -F "$cfg" db-primary "sudo bash -s -- localhost '$profile'"
dump_source() {
    ssh -o BatchMode=yes -F "$cfg" db-primary "sudo bash -s -- '$database' '$client' '$1'" <<'DUMP'
set -euo pipefail
[[ "$(hostname -s)" == campus-meals-db-primary ]]
database=$1; client=$2; mode=$3
case "$database:$client" in campus_meals:campus-export.cnf|campus_meals_bench:campus-export_bench.cnf) ;; *) exit 2 ;; esac
options=(--single-transaction --quick --skip-lock-tables --skip-add-drop-table --no-tablespaces --hex-blob)
if [[ "$mode" == schema ]]; then options+=(--no-data --skip-comments); elif [[ "$mode" != data ]]; then exit 2; fi
docker exec campus-meals-primary mariadb-dump --defaults-extra-file="/run/$client" "${options[@]}" "$database" \
    users sessions restaurants menus daily_inventory orders idempotency_requests order_events
DUMP
}
schema_hash() { dump_source schema | sed -E 's/AUTO_INCREMENT=[0-9]+/AUTO_INCREMENT=0/g' | sha256sum | awk '{print $1}'; }
work=$(mktemp -d "$archives/.partial-XXXXXX")
cleanup() {
    if [[ -d "$work" ]]; then
        rm -f -- "$work/database.cms" "$work/interval.txt" "$work/SHA256SUMS" "$work/metadata.txt"
        rmdir -- "$work"
    fi
}
trap cleanup EXIT
started=$(date -u +%Y%m%dT%H%M%SZ)
schema=$(schema_hash)
{
    printf -- '-- CAMPUS_BACKUP_PROFILE:%s\n-- CAMPUS_BACKUP_DATABASE:%s\n-- CAMPUS_BACKUP_SCHEMA_SHA256:%s\n-- CAMPUS_BACKUP_REVISION:unversioned\n' "$profile" "$database" "$schema"
    dump_source data
} |
    gzip -c | openssl cms -encrypt -binary -stream -aes-256-gcm -outform DER -recip "$cert" -out "$work/database.cms"
[[ "$(schema_hash)" == "$schema" ]] || { echo 'Schema changed during the export.' >&2; exit 1; }
finished=$(date -u +%Y%m%dT%H%M%SZ)
printf 'dump_started_utc=%s\ndump_finished_utc=%s\n' "$started" "$finished" > "$work/interval.txt"
printf 'format=2\nprofile=%s\nsource_database=%s\nschema_sha256=%s\ndataset_revision=unversioned\ntable_count=8\n' "$profile" "$database" "$schema" > "$work/metadata.txt"
(cd "$work" && sha256sum database.cms interval.txt metadata.txt > SHA256SUMS && sha256sum --status -c SHA256SUMS)
id="snapshot-${started}-${work##*-}"
mv -T "$work" "$archives/$id"
printf '%s\n' "$id"
