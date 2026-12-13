#!/usr/bin/env bash
set -euo pipefail
out=.local/p6-package
mkdir -p "$out"
if (cd "$out" && sha256sum --check SHA256SUMS >/dev/null 2>&1); then exit 0; fi
host_path=$(cd "$out" && pwd -W)
MSYS_NO_PATHCONV=1 docker --context desktop-linux run --rm --platform linux/amd64 -v "$host_path:/out" ubuntu:24.04 sh -ec '
    apt-get -o APT::Update::Error-Mode=any update -qq
    cd /out
    apt-get download prometheus-node-exporter
    sha256sum ./*.deb > SHA256SUMS
' > "$out/download.log" 2>&1
(cd "$out" && sha256sum --check SHA256SUMS >/dev/null)
echo "Ubuntu exporter package verified"
