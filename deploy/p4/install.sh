#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
export SHELL=/usr/bin/bash PATH="/usr/bin:$PATH"
umask 077
cfg=${SSH_CONFIG:-.local/p3-p10-ssh.conf}
work=.local/p4
stage=/opt/campus-meals/p4
secrets_dir=/etc/campus-meals/p4
ssh_p4() { ssh -F "$cfg" "$role" "$@"; }
bootstrap_mode=${P4_BOOTSTRAP:-demo}
case "$bootstrap_mode" in demo|restore) :;; *) echo 'Expected demo or restore.' >&2; exit 2;; esac
case "${1:-}" in
  inventory-app03)
    version=${2:?Supply the deployed release tag.}
    [[ "$version" =~ ^p4-[0-9a-f]{16}$ && -s "$work/edge-$version.tar.gz" ]]
    terraform -chdir=terraform output -json inventory | python deploy/p4/prepare.py "$version" --app-03-only
    exit;;
  inventory)
    version=${2:?Supply the deployed release tag.}
    [[ "$version" =~ ^p4-[0-9a-f]{16}$ && -s "$work/edge-$version.tar.gz" ]]
    terraform -chdir=terraform output -json inventory | python deploy/p4/prepare.py "$version"
    exit;;
  prepare)
    mkdir -p "$work"
    # Bind tracked and untracked runtime inputs, then recheck after the build.
    python deploy/p4/release_manifest.py source --root . > "$work/source-manifest.json.part"
    version=$(python -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["version"])' "$work/source-manifest.json.part")
    source_sha=$(python -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["source_sha256"])' "$work/source-manifest.json.part")
    mv "$work/source-manifest.json.part" "$work/source-$version.json"
    terraform -chdir=terraform output -json inventory | python deploy/p4/prepare.py "$version"
    for image in redis:7.4.7-alpine mariadb:11.4.8; do
        docker --context desktop-linux image inspect "$image" >/dev/null 2>&1 || docker --context desktop-linux pull "$image"
    done
    docker --context desktop-linux build --target runtime --label "campus-meals.source-sha256=$source_sha" -t "campus-meals-app:$version" . >/dev/null
    python deploy/p4/release_manifest.py verify --root . --manifest "$work/source-$version.json"
    python - "$work" "$version" <<'PY'
import json
import subprocess
import sys
from pathlib import Path

folder, version = Path(sys.argv[1]), sys.argv[2]
source = json.loads((folder / f"source-{version}.json").read_text(encoding="utf-8"))
image = json.loads(subprocess.check_output([
    "docker", "--context", "desktop-linux", "image", "inspect", f"campus-meals-app:{version}"
], text=True))[0]
assert image["Config"]["Labels"]["campus-meals.source-sha256"] == source["source_sha256"]
record = {"version": version, "image_id": image["Id"],
          "repo_digests": image.get("RepoDigests", []), "source_sha256": source["source_sha256"]}
(folder / f"image-{version}.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
PY
    docker --context desktop-linux save "campus-meals-app:$version" redis:7.4.7-alpine | gzip -1 > "$work/edge-$version.tar.gz.part"
    mv "$work/edge-$version.tar.gz.part" "$work/edge-$version.tar.gz"
    if [[ ! -s "$work/mariadb-11.4.8.tar.gz" ]]; then
        docker --context desktop-linux save mariadb:11.4.8 | gzip -1 > "$work/mariadb-11.4.8.tar.gz.part"
        mv "$work/mariadb-11.4.8.tar.gz.part" "$work/mariadb-11.4.8.tar.gz"
    fi
    printf 'Release %s prepared.\n' "$version"
    exit;;
  engine|runtime) :;;
  *) echo 'Use prepare, inventory RELEASE, engine ROLE, or runtime ROLE' >&2; exit 2;;
esac
role=${2:?}
case "$role" in db-primary|edge-app-01|edge-app-02|app-03) :;; *) exit 2;; esac
source "$work/$role.env"
[[ $ROLE == "$role" && $NODE_NAME == "campus-meals-$role" ]]
if [[ $role == app-03 ]]; then
    [[ $NODE_IP == "$APP3_IP" && $NODE_IP == "${PRIMARY_IP%.*}.13" && $APP_NODE == app-03 ]]
    [[ $APP_VERSION =~ ^p4-[0-9a-f]{16}$ ]]
    if [[ $1 == runtime ]]; then
        [[ ${EXPECTED_WEB_ID:-} =~ ^sha256:[a-f0-9]{64}$ && ${EXPECTED_REDIS_ID:-} =~ ^sha256:[a-f0-9]{64}$ ]]
    fi
fi
actual=$(ssh_p4 'hostname -s')
[[ "$actual" == "$NODE_NAME" ]]
actual_id=$(ssh_p4 'cat /var/lib/cloud/data/instance-id')
[[ "${actual_id,,}" == "$NODE_UUID" ]]
ssh_p4 "ip -4 -o addr show | grep -Fq ' $NODE_IP/'"
if [[ "$1" == engine ]]; then
    if ! ssh_p4 'sudo -n docker compose version >/dev/null 2>&1'; then
        test -s "$work/docker-noble-amd64.tar"
        ssh_p4 'sudo -n bash -ec '\''umask 077; folder=$(mktemp -d /var/tmp/campus-meals-debs-XXXXXX); cd "$folder"; tar -xf -; sha256sum --check --status SHA256SUMS; DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l dpkg --install "$folder"/*.deb >install.log 2>&1; apt-get check >>install.log 2>&1; echo Installed'\''' < "$work/docker-noble-amd64.tar"
    fi
    ssh_p4 'sudo -n systemctl enable --now docker >/dev/null && sudo -n docker compose version --short'
    exit
fi
ssh_p4 "sudo -n install -d -m 755 '$stage'; sudo -n install -d -m 700 '$secrets_dir'"
# The transmitted archive is an explicit file allowlist, with no environment files.
tar -C deploy/p4 -cf - service-firewall.sh campus-meals-p4-network.service primary.yaml edge.yaml primary-init.sh initial-seed.py -C ../../app schema.sql |
    ssh_p4 "sudo -n tar -xf - -C '$stage'"
ssh_p4 "sudo -n install -m 600 /dev/stdin '$secrets_dir/network.env'" < "$work/$role.env"
ssh_p4 "sudo -n bash -ec 'target=$secrets_dir/runtime-db; if test -s \$target; then cmp -s - \$target; else install -m 400 /dev/stdin \$target; fi'" < "$work/runtime-db"
ssh_p4 "sudo -n chmod 755 '$stage/service-firewall.sh'; sudo -n install -m 644 '$stage/campus-meals-p4-network.service' /etc/systemd/system; sudo -n systemctl daemon-reload; sudo -n '$stage/service-firewall.sh'; sudo -n systemctl enable --now campus-meals-p4-network >/dev/null"
if [[ "$role" == db-primary ]]; then
    ssh_p4 'sudo -n docker image inspect mariadb:11.4.8 >/dev/null 2>&1' || ssh_p4 'sudo -n docker load' < "$work/mariadb-11.4.8.tar.gz"
    ssh_p4 "sudo -n bash '$stage/primary-init.sh' '$bootstrap_mode'"
else
    ssh_p4 'sudo -n chown 65534:65534 /etc/campus-meals/p4/runtime-db'
    ssh_p4 "sudo -n docker image inspect campus-meals-app:$APP_VERSION redis:7.4.7-alpine >/dev/null 2>&1" ||
        ssh_p4 'sudo -n docker load' < "$work/edge-$APP_VERSION.tar.gz"
    if [[ $role == app-03 ]]; then
        actual_images=$(ssh_p4 "sudo -n docker image inspect -f '{{.Id}}' campus-meals-app:$APP_VERSION redis:7.4.7-alpine")
        [[ $actual_images == "$EXPECTED_WEB_ID"$'
'"$EXPECTED_REDIS_ID" ]] || exit 5
    fi
    ssh_p4 "cd '$stage' && sudo -n docker compose --env-file '$secrets_dir/network.env' -f edge.yaml up -d --no-recreate --pull never --wait"
    if [[ $role == app-03 ]]; then
        active_images=$(ssh_p4 "sudo -n docker inspect -f '{{.Image}}' campus-meals-web campus-meals-redis")
        [[ $active_images == "$EXPECTED_WEB_ID"$'
'"$EXPECTED_REDIS_ID" ]] || exit 5
    fi
    actual_version=$(ssh_p4 "sudo -n docker inspect --format '{{.Config.Image}}' campus-meals-web")
    [[ "$actual_version" == "campus-meals-app:$APP_VERSION" ]] || { echo 'Stage a reviewed rollout of the existing release.'; exit 1; }
    if [[ "$role" == edge-app-01 && "$bootstrap_mode" == demo ]]; then
        # Feed the seed program as -c and credentials through a separate stdin stream.
        python -c 'import json,pathlib; p=pathlib.Path(".local/p4"); print(json.dumps({r:(p/r).read_text().strip() for r in ("student","staff")}))' |
            ssh_p4 "program=\$(sudo -n cat '$stage/initial-seed.py') && test -n \"\$program\" && sudo -n docker exec -i campus-meals-web python -c \"\$program\""
    fi
fi
