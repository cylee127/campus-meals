#!/usr/bin/env bash
# W10 / W14. Disposable, internal Docker network. No exposed ports or cloud files.
set +x
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
case "$(docker context inspect "$(docker context show)" --format '{{.Endpoints.docker.Host}}')" in
  npipe://*|unix://*) ;;
  *) echo "Local Docker required" >&2; exit 1 ;;
esac
test -z "${DOCKER_HOST:-}"
app_image=${LAB_APP_IMAGE:-campus-meals-app:p4-build}
for image in mariadb:11.4.8 redis:7.4.7-alpine "$app_image"; do
  docker image inspect "$image" >/dev/null
done
base=$(pwd)
if command -v cygpath >/dev/null; then base=$(cygpath -am "$base"); fi
lab=cm-switch-$(openssl rand -hex 9)
tag=campus.meals.promotion
writer=$lab-primary
db2=$lab-replica
runner=$lab-probe
owned() { [[ $(docker inspect --type=container -f '{{index .Config.Labels "campus.meals.promotion"}}' "$1") == "$lab" ]]; }
cleanup() {
  code=$?
  trap - EXIT
  set +e
  for i in "$runner" "$db2" "$writer" "$lab-cache"; do
    if owned "$i" 2>/dev/null; then docker rm -fv "$i" >/dev/null || code=1; fi
  done
  if [[ $(docker network inspect "$lab" -f '{{index .Labels "campus.meals.promotion"}}') == "$lab" ]]; then
    docker network rm "$lab" >/dev/null || code=1
  else
    code=1
  fi
  test -z "$(docker ps -aq --filter "label=$tag=$lab")" || code=1
  test -z "$(docker network ls -q --filter "label=$tag=$lab")" || code=1
  exit "$code"
}
docker network create --internal --label "$tag=$lab" "$lab" >/dev/null
trap cleanup EXIT
trap 'exit 130' INT TERM
test "$(docker network inspect -f '{{.Internal}}' "$lab")" = true
common=(--pull=never --label "$tag=$lab" --network "$lab" --log-driver=none)
MARIADB_ROOT_PASSWORD=$(openssl rand -hex 32)
export MARIADB_ROOT_PASSWORD
dbopts=(--env MARIADB_ROOT_PASSWORD --env MARIADB_ROOT_HOST=% --tmpfs /var/lib/mysql:rw,noexec,nosuid,size=640m)
docker run -d "${common[@]}" "${dbopts[@]}" --name "$writer" --network-alias writer \
  mariadb:11.4.8 --server-id=1 --log-bin=mysql-bin --binlog-format=ROW >/dev/null
docker run -d "${common[@]}" "${dbopts[@]}" --name "$db2" --network-alias follower \
  mariadb:11.4.8 --server-id=2 --read-only=1 --relay-log=replica-relay --log-bin=mysql-bin \
  --binlog-format=ROW --log-slave-updates '--replicate-wild-do-table=campus\_meals.%' >/dev/null
docker run -d "${common[@]}" --name "$lab-cache" --network-alias cache --tmpfs /data \
  redis:7.4.7-alpine redis-server --appendonly no --save "" >/dev/null
for node in "$writer" "$db2"; do
  for _ in {1..60}; do
    if docker exec "$node" healthcheck.sh --connect --innodb_initialized >/dev/null 2>&1; then break; fi
    sleep 1
  done
  docker exec "$node" healthcheck.sh --connect --innodb_initialized >/dev/null
done
docker run -d "${common[@]}" --name "$runner" --read-only --tmpfs /tmp --user 65534:65534 \
  --env PYTHONPATH=/srv --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,source=$base/app,target=/srv/app,readonly" \
  --mount "type=bind,source=$base/reproduction/promotion.py,target=/probe.py,readonly" \
  --entrypoint sleep "$app_image" 240 >/dev/null
docker exec -e MARIADB_ROOT_PASSWORD "$runner" python -B /probe.py &
pid=$!
unset MARIADB_ROOT_PASSWORD
for _ in {1..150}; do
  if docker exec "$runner" test -e /tmp/fenced; then break; fi
  if ! kill -0 "$pid" 2>/dev/null; then wait "$pid"; exit 1; fi
  sleep 0.2
done
docker exec "$runner" test -e /tmp/fenced
owned "$writer"
docker stop --time 10 "$writer" >/dev/null
test "$(docker inspect --format '{{.State.Running}}' "$writer")" = false
docker exec "$runner" touch /tmp/was-stopped
wait "$pid"
