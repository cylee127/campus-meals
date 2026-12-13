#!/usr/bin/env bash
set -euo pipefail
[[ $# == 1 && ( $1 == root || $1 == ready ) ]] || {
    echo 'Usage: check-volume.sh root|ready' >&2
    exit 2
}
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
exec python3 "$source_dir/storage.py" "$1"
