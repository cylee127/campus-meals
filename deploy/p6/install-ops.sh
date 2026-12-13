#!/usr/bin/env bash
# Run only on the reviewed ops VM after its root storage has been verified.
set -Eeuo pipefail
umask 077
unset DOCKER_CONTEXT DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH
export DOCKER_HOST=unix:///var/run/docker.sock
[[ $# == 0 ]] || { echo 'Usage: install-ops.sh' >&2; exit 2; }
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$source_dir"
bash check-volume.sh root
root=/etc/campus-meals/observability
unit=/etc/systemd/system/campus-meals-observability.service
service=campus-meals-observability
[[ ! -L $root && ! -L $unit ]]
install -d -m 0700 "$root"
exec 9>"$root/.install.lock"
flock -n 9
candidate=$(mktemp -d "$root/.candidate.XXXXXXXX")
trap 'rm -rf -- "${candidate:?}"' EXIT
python3 ops_config.py prepare "$source_dir" "$candidate"
# Reject all candidates before touching active settings or generating a password.
docker compose -f "$candidate/compose.yml" config --quiet
docker run --rm --network none --pull never \
    -v "$candidate/config/prometheus:/etc/prometheus:ro" \
    --entrypoint /bin/promtool prom/prometheus:v3.5.0 \
    check config /etc/prometheus/prometheus.yml
python3 storage.py initialize

backup=$(mktemp -d "$root/.rollback.XXXXXXXX")
was_active=0
was_enabled=0
had_unit=0
systemctl is-active --quiet "$service" && was_active=1
systemctl is-enabled --quiet "$service" && was_enabled=1
if [[ -f $unit ]]; then cp -p "$unit" "$backup/original.service"; had_unit=1; fi
recreate=1
if [[ -f $root/compose.yml ]] && cmp -s "$root/compose.yml" "$candidate/compose.yml"; then recreate=0; fi
rollback() {
    local status=$1
    trap - ERR INT TERM
    set +e
    local failed=0
    if [[ -f $backup/manifest.json ]]; then
        python3 "$source_dir/ops_config.py" restore "$backup" "$root" || failed=1
    fi
    if [[ $had_unit == 1 ]]; then
        install -m 0644 "$backup/original.service" "$unit" || failed=1
    else
        systemctl stop "$service" >/dev/null 2>&1
        rm -f -- "$unit"
    fi
    systemctl daemon-reload || failed=1
    if [[ $was_active == 1 ]]; then
        systemctl restart "$service" || failed=1
        systemctl is-active --quiet "$service" || failed=1
    else
        systemctl stop "$service" >/dev/null 2>&1
    fi
    if [[ $was_enabled == 0 ]]; then
        systemctl disable "$service" >/dev/null 2>&1
        if systemctl is-enabled --quiet "$service"; then failed=1; fi
    else
        systemctl is-enabled --quiet "$service" || failed=1
    fi
    printf 'Rollback attempted; original active=%s enabled=%s, rollback errors=%s. Private recovery directory: %s\n' \
        "$was_active" "$was_enabled" "$failed" "$backup" >&2
    exit "$status"
}
trap 'rollback $?' ERR
trap 'rollback 130' INT TERM
python3 ops_config.py activate "$candidate" "$root" "$backup"
[[ ! -L $root/admin-password ]]
if [[ ! -s $root/admin-password ]]; then
    openssl rand -base64 32 > "$root/admin-password"
fi
chown 472:472 "$root/admin-password"
chmod 0400 "$root/admin-password"
cat > "$candidate/observability.service" <<UNIT
[Unit]
Description=Campus Meals monitoring with persistent Docker volumes
Requires=docker.service
After=docker.service
[Service]
WorkingDirectory=$root
Environment=DOCKER_HOST=unix:///var/run/docker.sock
UnsetEnvironment=DOCKER_CONTEXT DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH
ExecStartPre=/bin/bash $root/check-volume.sh ready
ExecStart=/usr/bin/docker compose -f $root/compose.yml up --abort-on-container-exit
ExecStop=/usr/bin/docker compose -f $root/compose.yml stop
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
install -m 0644 "$candidate/observability.service" "$unit"
systemctl daemon-reload
systemctl enable "$service"
if [[ $was_active == 0 || $recreate == 1 ]]; then
    # Compose replaces containers while retaining both explicitly named volumes.
    systemctl restart "$service"
    python3 ops_config.py verify "$root"
else
    previous_reload=$(python3 ops_config.py stamp "$root")
    docker compose -f "$root/compose.yml" kill -s HUP prometheus >/dev/null
    python3 ops_config.py reload "$root" --previous-reload "$previous_reload"
fi
trap - ERR INT TERM
printf 'Monitoring settings verified; rollback copy retained at %s (no passwords or data volumes).\n' "$backup"
