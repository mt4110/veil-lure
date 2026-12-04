#!/bin/sh
set -eu

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <dist-dir>" >&2
    exit 2
fi

dist_dir=$1
(
    cd "$dist_dir"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum *.tar.gz > SHA256SUMS
    else
        shasum -a 256 *.tar.gz > SHA256SUMS
    fi
)
