#!/bin/sh
set -eu

repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_root"

git config core.hooksPath .githooks
chmod +x .githooks/pre-commit
echo "Configured git core.hooksPath=.githooks"
