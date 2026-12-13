#!/usr/bin/env bash
# Download only Ubuntu's signed packages on the PC. Never change VPC egress.
set -euo pipefail
cd "$(dirname "$0")/../.."
export SHELL=/usr/bin/bash PATH="/usr/bin:$PATH"
umask 077
mkdir -p .local/p4
ssh -F .local/p3-p10-ssh.conf db-primary 'cat /var/lib/dpkg/status' > .local/p4/noble-dpkg-status
docker --context desktop-linux pull ubuntu:24.04 >/dev/null
scratch=$(mktemp -d .local/p4/engine-XXXXXX)
host_path=$(cd "$scratch" && pwd -W)
cp .local/p4/noble-dpkg-status "$scratch/target-status"
# CRLF never passes through a Windows pipeline: the archive is written in a bind mount.
MSYS_NO_PATHCONV=1 docker --context desktop-linux run --rm -v "$host_path:/out" ubuntu:24.04 sh -euc '
    apt-get -o APT::Update::Error-Mode=any update -qq
    cp /out/target-status /var/lib/dpkg/status
    apt-get install --yes --download-only --no-install-recommends docker.io docker-compose-v2
    cd /var/cache/apt/archives
    sha256sum ./*.deb > /out/SHA256SUMS
    tar -cf /out/docker-noble-amd64.tar ./*.deb -C /out SHA256SUMS
' > "$scratch/download.log" 2>&1
mv "$scratch/docker-noble-amd64.tar" .local/p4/docker-noble-amd64.tar
echo 'Ubuntu Docker/Compose package archive ready.'
