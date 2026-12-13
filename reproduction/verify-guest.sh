#!/usr/bin/env bash
# Exercise exactly the same loopback service and HTTP assertions without an account.
set -euo pipefail
here=$(cd "$(dirname "$0")/terraform/guest" && pwd)
if command -v cygpath >/dev/null; then here=$(cygpath -am "$here"); fi
export MSYS_NO_PATHCONV=1
case "$(docker context inspect "$(docker context show)" --format '{{.Endpoints.docker.Host}}')" in
  npipe://*|unix://*) ;;
  *) echo "A local Docker Engine is required" >&2; exit 1 ;;
esac
test -z "${DOCKER_HOST:-}"
docker run --pull=never --rm --network none --read-only --cap-drop ALL --security-opt=no-new-privileges \
  --user 65534:65534 --mount "type=bind,source=$here,target=/probe,readonly" \
  --workdir /probe python:3.13.9-slim-bookworm sh -ec '
    python -IB probe.py 2>/dev/null &
    pid=$!
    trap "kill $pid" EXIT
    python -B -c "import report; print(report.verify()); print(report.verify())"
  '
