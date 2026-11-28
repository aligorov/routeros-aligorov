#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -lt 1 ]; then echo "Usage: $0 upstream-checkout [buildx options]" >&2; exit 2; fi
src=$1
shift
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git -C "$src" archive a1635610127fbaf1bfb0095a203c813107b407a1 package.json package-lock.json tsconfig.json src | tar -x -C "$tmp"
cp "$here"/image/{Dockerfile,start.sh,health.sh} "$tmp/"
cp "$here/image/container-options.ts" "$tmp/src/config/"
cd "$tmp"
git apply "$here/image/container-options.patch"
docker buildx build "$@" .
