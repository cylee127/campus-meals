#!/usr/bin/env bash
# Prepare exporters independently of the persistent monitoring server.
set -euo pipefail
ssh_config=${SSH_CONFIG:-.local/p3-p10-ssh.conf}
ssh_args=(-F "$ssh_config" -o BatchMode=yes -o LogLevel=ERROR)
ip_for() { ssh -G "${ssh_args[@]}" "$1" 2>/dev/null | awk '$1=="hostname" {print $2}'; }
edge1=$(ip_for edge-app-01)
edge2=$(ip_for edge-app-02)
primary=$(ip_for db-primary)
replica=$(ip_for db-replica)
ops=$(ssh "${ssh_args[@]}" ops-01 "ip -4 route get '$edge1'" | awk '{for(i=1;i<NF;i++) if ($i=="src") print $(i+1)}')
python -c 'import ipaddress,sys; a=list(map(ipaddress.IPv4Address,sys.argv[1:])); assert len(set(a))==5 and all(x.is_private for x in a)' "$edge1" "$edge2" "$primary" "$replica" "$ops"
action=${1:-exporters}
roles=(edge-app-01 edge-app-02 db-primary db-replica ops-01)
extra_ip=''
if [[ ${!#} == --app-03 ]]; then
    extra_ip=$(ip_for app-03)
    python -c 'import ipaddress,sys; a=list(map(ipaddress.IPv4Address,sys.argv[1:])); assert len(set(a))==6 and a[-1].is_private' "$edge1" "$edge2" "$primary" "$replica" "$ops" "$extra_ip"
    [[ $(ssh "${ssh_args[@]}" app-03 hostname -s) == campus-meals-app-03 ]]
    if [[ $action == app03-exporter ]]; then
        roles=(app-03)
    else
        roles+=(app-03)
    fi
fi
case "$action" in
    exporters|app03-exporter)
        if [[ $action == app03-exporter ]]; then
            [[ $# == 2 && $2 == --app-03 && ${roles[*]} == app-03 ]] || exit 4
        fi
        bash deploy/p6/prepare-exporter.sh
        for role in "${roles[@]}"; do
            bind=$(ip_for "$role")
            if [[ $role == ops-01 ]]; then bind=$ops; fi
            [[ $(ssh "${ssh_args[@]}" "$role" hostname -s) == "campus-meals-$role" ]] || exit 3
            tar -czf - -C deploy/p6 edge_metrics.py install-exporter.sh -C "$(pwd)/.local/p6-package" SHA256SUMS "$(basename .local/p6-package/*.deb)" | ssh "${ssh_args[@]}" "$role" \
                "set -eu; umask 077; d=\$(mktemp -d); trap 'rm -rf \"\$d\"' EXIT; tar -xzf - -C \"\$d\"; bash \"\$d/install-exporter.sh\" '$role' '$bind' '$ops'"
            ssh "${ssh_args[@]}" ops-01 "curl -fsS --max-time 4 'http://$bind:9100/metrics' | grep -q '^node_cpu_seconds_total'" 2>/dev/null
            echo "$role: node CPU scrape from ops passed"
        done ;;
    ops)
        [[ $# == 1 || ( $# == 2 && $2 == --app-03 ) ]] || exit 4
        [[ $(ssh "${ssh_args[@]}" ops-01 hostname -s) == campus-meals-ops-01 ]] || exit 3
        ssh "${ssh_args[@]}" ops-01 'sudo python3 - root' < deploy/p6/storage.py
        if ! ssh "${ssh_args[@]}" ops-01 'sudo env -u DOCKER_CONTEXT -u DOCKER_HOST -u DOCKER_TLS -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH docker --host=unix:///var/run/docker.sock compose version >/dev/null 2>&1'; then
            pkg=.local/p4/docker-noble-amd64.tar
            [[ -s $pkg ]] || bash deploy/p4/offline-engine.sh
            ssh "${ssh_args[@]}" ops-01 'set -eu; test "$(hostname -s)" = campus-meals-ops-01; d=$(mktemp -d); trap '\''rm -rf "$d"'\'' EXIT; cd "$d"; tar -xf -; sha256sum --check --status SHA256SUMS; sudo env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l dpkg --install ./*.deb >/dev/null; sudo apt-get check >/dev/null; sudo systemctl enable --now docker' < "$pkg"
        fi
        for image in prom/prometheus:v3.5.0 grafana/grafana:12.3.0; do
            docker --context desktop-linux pull "$image" >/dev/null
            docker --context desktop-linux save "$image" | ssh "${ssh_args[@]}" ops-01 'sudo env -u DOCKER_CONTEXT -u DOCKER_HOST -u DOCKER_TLS -u DOCKER_TLS_VERIFY -u DOCKER_CERT_PATH docker --host=unix:///var/run/docker.sock load >/dev/null'
        done
        out=.local/p6-config
        mkdir -p "$out"
        sed -e "s/@EDGE1@/$edge1/g" -e "s/@EDGE2@/$edge2/g" -e "s/@PRIMARY@/$primary/g" \
            -e "s/@REPLICA@/$replica/g" -e "s/@OPS@/$ops/g" deploy/p6/prometheus.yml.in > "$out/prometheus.yml"
        if [[ -n $extra_ip ]]; then
            printf '      - targets: ["%s:9100"]\n        labels: {node: app-03}\n' "$extra_ip" >> "$out/prometheus.yml"
        fi
        tar -czf - -C "$out" prometheus.yml -C "$(pwd)/deploy/p6" alerts.yml datasource.yml dashboards.yml dashboard.json compose.yml check-volume.sh storage.py install-ops.sh ops_config.py dashboard_contract.py | \
            ssh "${ssh_args[@]}" ops-01 "set -eu; umask 077; d=\$(mktemp -d); trap 'rm -rf \"\$d\"' EXIT; tar -xzf - -C \"\$d\"; cd \"\$d\"; sudo bash install-ops.sh"
        ;;
    *) echo "usage: deploy.sh exporters | ops [--app-03] | app03-exporter --app-03" >&2; exit 2 ;;
esac
