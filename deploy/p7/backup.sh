#!/usr/bin/env bash
# Run on Linux with a protected MariaDB client option file and a public recipient certificate.
set -euo pipefail
umask 077
[[ $# -ge 3 && $# -le 6 ]] || { echo 'Usage: backup.sh client.cnf recipient.crt archive-root [work|benchmark] [dataset-revision] [verification-recipient.crt]' >&2; exit 2; }
client=$1
certificate=$2
archive_root=$3
profile=${4:-work}
revision=${5:-unversioned}
case "$profile" in
    work) database=campus_meals ;;
    benchmark) database=campus_meals_bench ;;
    *) echo 'Unsupported backup profile.' >&2; exit 2 ;;
esac
[[ "$revision" == unversioned || "$revision" =~ ^[0-9a-f]{64}$ ]] || exit 2
[[ -r "$client" && -r "$certificate" && -d "$archive_root" && ! -L "$archive_root" ]]
recipients=(-recip "$certificate")
if [[ $# -eq 6 ]]; then
    verification_certificate=$6
    [[ -f "$verification_certificate" && -s "$verification_certificate" && -r "$verification_certificate" && ! -L "$verification_certificate" ]]
    [[ ! "$verification_certificate" -ef "$certificate" ]]
    openssl x509 -in "$verification_certificate" -noout >/dev/null
    recipients+=(-recip "$verification_certificate")
fi
archives="$archive_root/$profile"
[[ ! -L "$archives" ]]
mkdir -p -- "$archives"
tables=(users sessions restaurants menus daily_inventory orders idempotency_requests order_events)
expected_tables=$'daily_inventory\nidempotency_requests\nmenus\norder_events\norders\nrestaurants\nsessions\nusers'
actual_tables=$(mariadb --defaults-extra-file="$client" -NB -e "SELECT TABLE_NAME FROM information_schema.tables WHERE TABLE_SCHEMA='$database' AND TABLE_TYPE='BASE TABLE' ORDER BY BINARY TABLE_NAME")
[[ "$actual_tables" == "$expected_tables" ]] || { echo 'Backup schema does not have the reviewed eight tables.' >&2; exit 1; }
schema_hash() {
    mariadb-dump --defaults-extra-file="$client" --no-data --skip-comments --skip-add-drop-table --skip-lock-tables \
        --no-tablespaces --hex-blob "$database" "${tables[@]}" |
        sed -E 's/AUTO_INCREMENT=[0-9]+/AUTO_INCREMENT=0/g' | sha256sum | awk '{print $1}'
}
exec 9>"$archives/.backup.lock"
flock -n 9 || { echo 'Another backup is running.' >&2; exit 75; }
work=$(mktemp -d "$archives/.partial-XXXXXX")
cleanup() {
    if [[ -d "$work" ]]; then
        rm -f -- "$work/database.cms" "$work/SHA256SUMS" "$work/interval.txt" "$work/metadata.txt"
        rmdir -- "$work"
    fi
}
trap cleanup EXIT

started=$(date -u +%Y%m%dT%H%M%SZ)
schema=$(schema_hash)
{
    printf -- '-- CAMPUS_BACKUP_PROFILE:%s\n-- CAMPUS_BACKUP_DATABASE:%s\n-- CAMPUS_BACKUP_SCHEMA_SHA256:%s\n-- CAMPUS_BACKUP_REVISION:%s\n' "$profile" "$database" "$schema" "$revision"
    mariadb-dump --defaults-extra-file="$client" --single-transaction --quick \
        --skip-lock-tables --skip-add-drop-table --no-tablespaces --hex-blob "$database" "${tables[@]}"
} | gzip -c \
    | openssl cms -encrypt -binary -stream -aes-256-gcm -outform DER \
        "${recipients[@]}" -out "$work/database.cms"
[[ -s "$work/database.cms" ]]
[[ "$(schema_hash)" == "$schema" ]] || { echo 'Schema changed during the backup; candidate refused.' >&2; exit 1; }
finished=$(date -u +%Y%m%dT%H%M%SZ)
printf 'dump_started_utc=%s\ndump_finished_utc=%s\n' "$started" "$finished" > "$work/interval.txt"
printf 'format=2\nprofile=%s\nsource_database=%s\nschema_sha256=%s\ndataset_revision=%s\ntable_count=8\n' \
    "$profile" "$database" "$schema" "$revision" > "$work/metadata.txt"
(cd "$work" && sha256sum database.cms interval.txt metadata.txt > SHA256SUMS && sha256sum --status -c SHA256SUMS)
run="snapshot-${started}-${work##*-}"
mv -T -- "$work" "$archives/$run"
echo "$run"

# Retain three latest snapshots plus the latest of each of the two newest UTC dates.
mapfile -t runs < <(find "$archives" -mindepth 1 -maxdepth 1 -type d -name 'snapshot-*' -printf '%f\n' | LC_ALL=C sort -r)
declare -A kept_dates=()
index=0
for name in "${runs[@]}"; do
    [[ "$name" =~ ^snapshot-([0-9]{8})T[0-9]{6}Z-[A-Za-z0-9]{6}$ ]] || continue
    [[ -f "$archives/$name/SHA256SUMS" && -f "$archives/$name/database.cms" && -f "$archives/$name/interval.txt" && -f "$archives/$name/metadata.txt" ]] || continue
    grep -Fxq "profile=$profile" "$archives/$name/metadata.txt" || continue
    day=${BASH_REMATCH[1]}
    ((index+=1))
    if [[ ! -v "kept_dates[$day]" && ${#kept_dates[@]} -lt 2 ]]; then
        kept_dates[$day]=1
        continue
    fi
    if (( index > 3 )); then
        rm -- "$archives/$name/database.cms" "$archives/$name/interval.txt" "$archives/$name/metadata.txt" "$archives/$name/SHA256SUMS"
        rmdir -- "$archives/$name"
    fi
done
