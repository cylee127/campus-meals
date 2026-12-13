#!/usr/bin/env bash
# Save an authenticated snapshot of both ingress journals for a measured run.
set -euo pipefail
umask 077
[[ $# == 2 ]] || { echo 'Usage: archive-run.sh UTC-START UTC-END' >&2; exit 2; }
since=${1:?UTC start, e.g. 2026-11-29T01:00:00Z}
until=${2:?UTC end}
for utc in "$since" "$until"; do [[ $utc =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]; done
duration=$(( $(date -ud "$until" +%s) - $(date -ud "$since" +%s) ))
((duration > 0 && duration <= 3600))
start_utc=$(date -ud "$since" '+%Y-%m-%d %H:%M:%S UTC')
end_utc=$(date -ud "$until" '+%Y-%m-%d %H:%M:%S UTC')
cfg=${SSH_CONFIG:-.local/p3-p10-ssh.conf}
ssh -F "$cfg" ops-01 'sudo python3 - root' < deploy/p6/storage.py
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for role in edge-app-01 edge-app-02; do
    [[ $(ssh -n -F "$cfg" "$role" hostname -s) == "campus-meals-$role" ]]
    ssh -n -F "$cfg" "$role" "sudo journalctl -t campus_edge --output=json --no-pager --since='$start_utc' --until='$end_utc' --output-fields=MESSAGE" |
        python -c 'import json,sys
for record in map(json.loads,sys.stdin):
    print(json.dumps({"us":record["__REALTIME_TIMESTAMP"],"event":json.loads(record["MESSAGE"])},separators=(",",":")))' |
        gzip > "$tmp/$role.jsonl.gz"
done
# A maximum of 168 UTC weekday/hour slots bounds retention. Replace a slot atomically.
slot=$(date -ud "$since" +%u-%H)
tar -C "$tmp" -cf - edge-app-01.jsonl.gz edge-app-02.jsonl.gz | ssh -F "$cfg" ops-01 \
    "sudo bash -ec 'set -o pipefail; bash /etc/campus-meals/observability/check-volume.sh ready; d=/srv/campus-meals-data/ingress; install -m 0700 -d \"\$d\"; umask 077; t=\$(mktemp \"\$d/.run-XXXXXX\"); trap \"rm -f \\\"\$t\\\"\" EXIT; cat > \"\$t\"; tar -tf \"\$t\" >/dev/null; mv -f \"\$t\" \"\$d/$slot.tar\"'"
echo "Archived both ingress logs in the private ops root directory for UTC slot $slot"
