#!/usr/bin/env bash
# Export only the project's structured ingress fields. No URL, cookie, token, user or IP is included.
set -euo pipefail
cfg=${SSH_CONFIG:-.local/p3-p10-ssh.conf}
for role in edge-app-01 edge-app-02; do
    ssh -n -F "$cfg" "$role" 'sudo journalctl --no-pager -o json -t campus_edge -n 20' | python -c '
import datetime,json,sys
role=sys.argv[1]
for line in sys.stdin:
    envelope=json.loads(line)
    item=json.loads(envelope["MESSAGE"])
    assert item["ingress"]==role
    assert item["app"] in {"edge-app-01","edge-app-02","app-03","-",""}
    assert item["route"] in {"menu","health","assets","orders","staff","authentication","other"}
    assert item["cache"] in {"HIT","MISS","BYPASS","-",""}
    method=item["method"] if item["method"] in {"GET","POST","PATCH","PUT","DELETE","HEAD"} else "other"
    stamp=datetime.datetime.fromtimestamp(int(envelope["__REALTIME_TIMESTAMP"])/1e6,datetime.timezone.utc)
    clean={"utc":stamp.isoformat(),"ingress":role,"app":item["app"],"route":item["route"],"method":method,"status":int(item["status"]),"seconds":float(item["seconds"]),"cache":item["cache"]}
    print(json.dumps(clean,separators=(",",":")))
' "$role"
done
