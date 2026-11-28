#!/usr/bin/env bash
# Build the compatible v1 protocol executable from the exact source of the published image.
set -euo pipefail
if [ "$#" -ne 3 ]; then
    echo "Usage: $0 <local-openchat-git-repo> <arm64|amd64> <output-binary>" >&2
    exit 2
fi
case "$2" in arm64|amd64) ;; *) exit 2;; esac
here=$(cd "$(dirname "$0")" && pwd)
rev=6779727531b6a0134321741a423d2468600ebddb
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
out=$(cd "$(dirname "$3")" && pwd)/$(basename "$3")
git -C "$1" archive "$rev" go.mod go.sum cmd/push-gateway | tar -x -C "$tmp"
cp "$here"/image/build-support/profile.go "$tmp/cmd/push-gateway/"
cd "$tmp"
git apply "$here/image/build-support/profile.patch"
CGO_ENABLED=0 GOOS=linux GOARCH="$2" go build -mod=readonly -trimpath -o "$out" ./cmd/push-gateway
