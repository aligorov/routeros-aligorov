#!/usr/bin/env bash
# Build an immutable version, then publish the verified multi-platform image as stable.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ $# != 1 || ! "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Usage: $0 <version>" >&2
    exit 2
fi
version="$1"
image="ghcr.io/aligorov/routeros-aligorov/amneziawg-mikrotik"
compiled=$(sed -n 's/^const AppVersion = "\([0-9][0-9.]*\)"$/\1/p' apps/a-amneziawg-mikrotik/image/awg-ctl/settings.go)
if [[ "$compiled" != "$version" ]]; then
    echo "Version differs from AppVersion: $compiled" >&2
    exit 1
fi
if inspect_output=$(docker buildx imagetools inspect "$image:$version" 2>&1); then
    echo "Version tag already exists; refusing to overwrite $image:$version" >&2
    exit 1
elif [[ "$inspect_output" != *"not found"* ]]; then
    printf '%s\n' "$inspect_output" >&2
    echo "Could not determine whether the version tag exists" >&2
    exit 1
fi

builder_args=()
if docker buildx inspect multiarch >/dev/null 2>&1; then
    builder_args=(--builder multiarch)
fi
docker buildx build "${builder_args[@]}" --platform linux/arm64,linux/amd64 \
    -t "$image:$version" --push apps/a-amneziawg-mikrotik/image
manifest=$(docker buildx imagetools inspect --raw "$image:$version")
printf '%s' "$manifest" | python3 -c 'import json,sys; m=json.load(sys.stdin); p={(x.get("platform", {}).get("os"), x.get("platform", {}).get("architecture")) for x in m.get("manifests", [])}; missing={ ("linux", "arm64"), ("linux", "amd64") }-p; sys.exit("Missing platforms: " + str(missing) if missing else 0)'
digest=$(docker buildx imagetools inspect --format '{{.Manifest.Digest}}' "$image:$version")
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "Invalid digest: $digest" >&2; exit 1; }
docker buildx imagetools create --prefer-index=false -t "$image:stable" "$image@$digest"
stable_digest=$(docker buildx imagetools inspect --format '{{.Manifest.Digest}}' "$image:stable")
[[ "$stable_digest" == "$digest" ]] || { echo "Stable digest mismatch" >&2; exit 1; }
echo "Published $image:$version and $image:stable ($digest)"
