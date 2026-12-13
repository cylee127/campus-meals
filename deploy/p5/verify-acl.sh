#!/usr/bin/env bash
# Check only the project endpoints present in the approved connectivity matrix.
set -euo pipefail
cfg=${SSH_CONFIG:-.local/p3-p10-ssh.conf}
ip_for() { ssh -G -F "$cfg" "$1" 2>/dev/null | awk '$1=="hostname"{print $2}'; }
edge=$(ip_for edge-app-01)
peer=$(ip_for edge-app-02)
db=$(ip_for db-primary)
nat=$(ip_for ops-01)
for port in 3000 3306 6379 9090 9100 15050; do
    python - "$nat" "$port" <<'PY'
import socket, sys
try:
    connection = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=1.2)
except OSError:
    print(f"VPN TCP {sys.argv[2]} blocked")
else:
    connection.close()
    raise SystemExit("unexpected public reachability")
PY
done
# Successful connection from the documented source and failed connection from another source.
while read -r source dest port verdict; do
    if ssh -n -F "$cfg" "$source" "timeout 2 bash -c 'exec 3<>/dev/tcp/$dest/$port'" 2>/dev/null; then observed=allow; else observed=deny; fi
    [[ $observed == "$verdict" ]] || { echo "$source port $port: unexpected $observed" >&2; exit 1; }
    echo "$source -> project TCP $port: $observed"
done <<MATRIX
edge-app-01 $peer 15050 allow
edge-app-02 $edge 15050 allow
edge-app-01 $db 3306 allow
ops-01 $edge 15050 deny
db-primary $peer 15050 deny
edge-app-02 $edge 6379 deny
ops-01 $edge 9100 allow
edge-app-02 $edge 9100 deny
MATRIX
