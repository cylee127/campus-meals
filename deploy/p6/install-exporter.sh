#!/usr/bin/env bash
set -euo pipefail
role=${1:?role}
bind_ip=${2:?private IP}
ops_ip=${3:?scraper IP}
case "$role" in edge-app-01|edge-app-02|db-primary|db-replica|ops-01|app-03) ;; *) exit 2 ;; esac
[[ $(hostname -s) == "campus-meals-$role" ]] || exit 3
ip -4 -o addr show | awk '{print $4}' | cut -d/ -f1 | grep -Fxq "$bind_ip"
work=$(cd "$(dirname "$0")" && pwd)
cd "$work"
# Extract only Ubuntu's packaged exporter; its general-purpose default service is not installed.
if ! sudo test -x /usr/local/lib/campus-meals/node_exporter; then
    sha256sum --check SHA256SUMS >/dev/null
    [[ $(dpkg-deb -f ./prometheus-node-exporter_*.deb Architecture) == "$(dpkg --print-architecture)" ]]
    dpkg-deb -x ./prometheus-node-exporter_*.deb extracted
    sudo install -D -m 0755 extracted/usr/bin/prometheus-node-exporter /usr/local/lib/campus-meals/node_exporter
fi
sudo install -d -m 0755 /var/lib/campus-meals-textfile
sudo tee /etc/systemd/system/campus-meals-node-exporter.service >/dev/null <<UNIT
[Unit]
Description=Campus Meals node exporter for ops
After=network-online.target
Wants=network-online.target
[Service]
DynamicUser=yes
ExecStart=/usr/local/lib/campus-meals/node_exporter --web.listen-address=$bind_ip:9100 --collector.textfile.directory=/var/lib/campus-meals-textfile
NoNewPrivileges=yes
ProtectSystem=strict
IPAddressDeny=any
IPAddressAllow=localhost
IPAddressAllow=$ops_ip/32
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
if [[ $role == edge-app-* ]]; then
    sudo install -D -m 0644 "$work/edge_metrics.py" /usr/local/lib/campus-meals/edge_metrics.py
    sudo install -d -m 0700 /var/lib/campus-meals-metrics
    sudo tee /etc/systemd/system/campus-meals-edge-metrics.service >/dev/null <<UNIT
[Unit]
Description=Read sanitized ingress events for Prometheus
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/lib/campus-meals/edge_metrics.py /var/lib/campus-meals-metrics/state.json /var/lib/campus-meals-textfile/ingress.prom $role
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/campus-meals-metrics /var/lib/campus-meals-textfile
UNIT
    sudo tee /etc/systemd/system/campus-meals-edge-metrics.timer >/dev/null <<'UNIT'
[Unit]
Description=Update ingress counters every five seconds
[Timer]
OnBootSec=5s
OnUnitActiveSec=5s
AccuracySec=1s
[Install]
WantedBy=timers.target
UNIT
fi
sudo systemctl daemon-reload
sudo systemctl enable --now campus-meals-node-exporter.service >/dev/null
if [[ $role == edge-app-* ]]; then sudo systemctl enable --now campus-meals-edge-metrics.timer >/dev/null; fi
sudo systemctl is-active --quiet campus-meals-node-exporter
