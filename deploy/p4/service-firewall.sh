#!/usr/bin/env bash
# A private endpoint gets its own INPUT chain, including after boot.
set -euo pipefail
source /etc/campus-meals/p4/network.env
case "$ROLE" in
  db-primary) port=3306; sources=("$EDGE1_IP" "$EDGE2_IP" "$REPLICA_IP" "$OPS_IP")
      if [[ -n "${APP3_IP:-}" ]]; then sources+=("$APP3_IP"); fi;;
  edge-app-01|edge-app-02) port=15050; sources=("$EDGE1_IP" "$EDGE2_IP");;
  app-03) port=15050; sources=("$EDGE1_IP" "$EDGE2_IP" "$NODE_IP");;
  *) exit 1;;
esac
chain="MEALS_P4_${port}"
{
    echo '*filter'
    echo ":$chain - [0:0]"
    echo "-F $chain"
    for source in "${sources[@]}"; do echo "-A $chain -s $source/32 -j ACCEPT"; done
    echo "-A $chain -j REJECT"
    echo COMMIT
} | iptables-restore -w --noflush
match=(-p tcp -d "$NODE_IP/32" --dport "$port" -j "$chain")
if ! iptables -w -C INPUT "${match[@]}" 2>/dev/null; then iptables -w -I INPUT 1 "${match[@]}"; fi
