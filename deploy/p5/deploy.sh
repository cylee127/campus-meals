#!/usr/bin/env bash
# Run from the repository root in Git Bash after reviewing the five host aliases.
set -euo pipefail
umask 077
ssh_config=${SSH_CONFIG:-.local/p3-p10-ssh.conf}
ssh_args=(-F "$ssh_config" -o BatchMode=yes -o ConnectTimeout=6 -o LogLevel=ERROR)
mkdir -p .local/p5-tls
tls=$(cd .local/p5-tls && pwd)
# Prevent Git Bash from treating OpenSSL certificate subjects as Windows paths.
export MSYS2_ARG_CONV_EXCL='/CN='
if [[ ! -f "$tls/ca.crt" && ! -f "$tls/ca.key" ]]; then
    openssl req -new -newkey rsa:3072 -nodes -x509 -sha256 -days 365 \
        -subj '/CN=Campus Meals Lab CA' -addext 'basicConstraints=critical,CA:TRUE' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$tls/ca.key" -out "$tls/ca.crt" 2>/dev/null
fi
openssl x509 -checkend 86400 -noout -in "$tls/ca.crt" >/dev/null
ip_for() { ssh -G "${ssh_args[@]}" "$1" 2>/dev/null | awk '$1=="hostname" {print $2}'; }
first=$(ip_for edge-app-01)
second=$(ip_for edge-app-02)
python -c 'import ipaddress,sys; a,b=map(ipaddress.IPv4Address,sys.argv[1:]); assert a.is_private and b.is_private and a != b' "$first" "$second"
extra_server=''
case "${1:-}" in
    '') ;;
    --app-03)
        third=$(ip_for app-03)
        python -c 'import ipaddress,sys; a=list(map(ipaddress.IPv4Address,sys.argv[1:])); assert len(set(a))==3 and a[2].is_private' "$first" "$second" "$third"
        [[ $(ssh "${ssh_args[@]}" app-03 hostname -s) == campus-meals-app-03 ]]
        for role in edge-app-01 edge-app-02; do
            ssh "${ssh_args[@]}" "$role" "curl -fsS --max-time 4 'http://$third:15050/readyz' >/dev/null"
        done
        extra_server="server $third:15050 max_fails=2 fail_timeout=5s;" ;;
    *) echo 'usage: deploy.sh [--app-03]' >&2; exit 2 ;;
esac
asset=$(sha256sum app/static/meals.css | cut -c1-12)
docker --context desktop-linux pull nginx:1.28-alpine >/dev/null
image_id=$(docker --context desktop-linux image inspect -f '{{.Id}}' nginx:1.28-alpine)
for role in edge-app-01 edge-app-02; do
    dir="$tls/$role"
    mkdir -p "$dir/tls"
    if [[ ! -f "$dir/tls/edge.crt" && ! -f "$dir/tls/edge.key" ]]; then
        openssl req -new -newkey rsa:2048 -nodes -sha256 -subj '/CN=campus-meals.test' \
            -keyout "$dir/tls/edge.key" -out "$dir/edge.csr" 2>/dev/null
        cat > "$dir/extensions" <<'EXT'
subjectAltName=DNS:campus-meals.test
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EXT
        openssl x509 -req -in "$dir/edge.csr" -CA "$tls/ca.crt" -CAkey "$tls/ca.key" \
            -CAcreateserial -days 90 -sha256 -extfile "$dir/extensions" -out "$dir/tls/edge.crt" 2>/dev/null
    fi
    openssl verify -CAfile "$tls/ca.crt" -verify_hostname campus-meals.test "$dir/tls/edge.crt" >/dev/null
    sed -e "s/@EDGE1@/$first/g" -e "s/@EDGE2@/$second/g" -e "s/@NODE@/$role/g" \
        -e "s/@ASSET@/$asset/g" -e "s/@EXTRA_SERVER@/$extra_server/g" deploy/p5/nginx.conf.in > "$dir/nginx.conf"
    cp deploy/p5/install-edge.sh app/static/meals.css "$dir/"
    [[ $(ssh "${ssh_args[@]}" "$role" hostname -s) == "campus-meals-$role" ]] || exit 3
    loaded=$(ssh "${ssh_args[@]}" "$role" 'sudo docker image inspect -f "{{.Id}}" nginx:1.28-alpine' 2>/dev/null || :)
    if [[ $loaded != "$image_id" ]]; then
        docker --context desktop-linux save nginx:1.28-alpine | ssh "${ssh_args[@]}" "$role" 'sudo docker load >/dev/null'
        [[ $(ssh "${ssh_args[@]}" "$role" 'sudo docker image inspect -f "{{.Id}}" nginx:1.28-alpine') == "$image_id" ]]
    fi
    tar -C "$dir" -czf - nginx.conf install-edge.sh meals.css tls | ssh "${ssh_args[@]}" "$role" \
        "set -eu; umask 077; d=\$(mktemp -d); trap 'rm -rf \"\$d\"' EXIT; tar -xzf - -C \"\$d\"; bash \"\$d/install-edge.sh\" '$role'"
    echo "$role ingress configured"
done
