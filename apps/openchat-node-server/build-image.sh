#!/bin/sh
# Usage: ./build-image.sh /path/to/openchat-checkout [docker buildx build options]
set -eu
if [ "$#" -eq 0 ]; then
    echo 'Usage: build-image.sh /path/to/openchat-checkout [docker buildx build options]' >&2
    exit 2
fi

source_repo=$1
shift
revision=9eed9f000d31a3e723699d7d9e4abbbf9dcf9cd6
package_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM

# Archive committed sources only. Never put the operator's checkout or data in the image context.
git -C "$source_repo" archive --format=tar -o "$stage/source.tar" "$revision:node-server"
mkdir "$stage/src" "$stage/image"
tar -xf "$stage/source.tar" -C "$stage/src"
cp "$package_dir/image/Dockerfile" "$package_dir/image/entrypoint.sh" "$stage/image/"
for arch in arm64 amd64; do
    (
        cd "$stage/src"
        CGO_ENABLED=0 GOOS=linux GOARCH="$arch" GOWORK=off \
            go build -mod=readonly -buildvcs=false -trimpath -ldflags='-s -w' \
            -o "$stage/image/openchat-node-linux-$arch" ./cmd/openchat-node
    )
done

if [ "$#" -eq 0 ]; then
    set -- --load --tag openchat-node-server:1.2.1-local
fi
docker buildx build "$@" "$stage/image"
