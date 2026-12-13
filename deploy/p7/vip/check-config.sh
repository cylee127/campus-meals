#!/usr/bin/env bash
# Local parser run only. No SSH, guest credentials, host network or VIP assignment.
set -euo pipefail
cd "$(dirname "$0")"
pc=(docker --context desktop-linux)
image=campus-meals-keepalived-config:local
"${pc[@]}" build -t "$image" .
network="campus-meals-vip-check-$(date +%s)-$$"
"${pc[@]}" network create --internal --label campus-meals.check=vip "$network" >/dev/null
trap '"${pc[@]}" network rm "$network" >/dev/null' EXIT
MSYS_NO_PATHCONV=1 "${pc[@]}" run --rm --network "$network" --cap-drop NET_RAW --cap-drop NET_ADMIN \
    --read-only --tmpfs /tmp --tmpfs /run "$image"
