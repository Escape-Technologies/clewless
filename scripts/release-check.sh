#!/usr/bin/env bash
set -euo pipefail

fail() { echo "release-check: $*" >&2; exit 1; }
tag= local_dir= private=false
while (($#)); do
  case "$1" in
    --local) local_dir=${2:?missing directory}; shift ;;
    --no-signature) private=true ;;
    v*) tag=$1 ;;
    *) fail "usage: $0 <tag> [--no-signature] [--local <dir>] or $0 --local dist/" ;;
  esac
  shift
done

repo=Escape-Technologies/clewless
image=ghcr.io/escape-technologies/clewless
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
dir=${local_dir:-$tmp}
if [[ -z $tag && -n $local_dir ]]; then
  tag=v$(jq -er .version "$dir/metadata.json")
fi
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$ ]] || fail "invalid or missing tag"
version=${tag#v}
if $private; then
  [[ $tag == *-rc.* ]] || fail "--no-signature requires a private RC"
  image+=-rc
  if [[ -z $local_dir ]]; then
    gh release download "$tag" -R "$repo" -D "$dir"
  fi
elif [[ -z $local_dir ]]; then
  mkdir "$tmp/docker"
  export DOCKER_CONFIG="$tmp/docker"
fi

fetch() {
  if [[ -z $local_dir && $private == false ]]; then
    curl -qfsSL "https://github.com/$repo/releases/download/$tag/$1" -o "$dir/$1"
  fi
  [[ -s $dir/$1 ]] || fail "missing $1"
}

fetch checksums.txt
identity=(--certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$tag"
          --certificate-oidc-issuer https://token.actions.githubusercontent.com)
if [[ -z $local_dir ]] && ! $private; then
  fetch checksums.sigstore.json
  cosign verify-blob "${identity[@]}" --bundle "$dir/checksums.sigstore.json" "$dir/checksums.txt"
fi

for os in linux darwin windows; do
  ext=tar.gz
  if [[ $os == windows ]]; then ext=zip; fi
  for arch in amd64 arm64; do
    archive=clewless_${version}_${os}_$arch.$ext
    for file in "$archive" "$archive.spdx.json"; do
      fetch "$file"
      actual=$(cd "$dir" && sha256sum "$file")
      [[ $(grep -Fxc "$actual" "$dir/checksums.txt") == 1 ]] || fail "checksum: $file"
    done
    jq -e '(.spdxVersion | startswith("SPDX-")) and (.packages | length > 0)' \
      "$dir/$archive.spdx.json" >/dev/null || fail "invalid SBOM: $archive"
    if [[ $os == windows ]]; then
      unzip -Z1 "$dir/$archive" > "$tmp/files"
      binary=clewless.exe
    else
      tar tzf "$dir/$archive" > "$tmp/files"
      binary=clewless
    fi
    for member in "$binary" LICENSE README.md THIRD_PARTY_NOTICES.md; do
      grep -Fxq "$member" "$tmp/files" || fail "$archive lacks $member"
    done
  done
done

if [[ -z $local_dir ]]; then
  docker buildx imagetools inspect "$image:$tag" > "$tmp/index"
  digest=$(awk '$1 == "Digest:" {print $2; exit}' "$tmp/index")
  [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || fail "missing image digest"
  if ! $private; then
    cosign verify "${identity[@]}" "$image@$digest"
  fi
  docker buildx imagetools inspect --raw "$image@$digest" > "$tmp/manifest"
  for arch in amd64 arm64; do
    manifest_digest=$(jq -er --arg arch "$arch" '[.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch) | .digest] | if length == 1 then .[0] else empty end' "$tmp/manifest") || fail "missing or ambiguous linux/$arch"
    [[ $manifest_digest =~ ^sha256:[0-9a-f]{64}$ ]] || fail "invalid digest for linux/$arch"
    docker pull --platform "linux/$arch" "$image@$manifest_digest"
    platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image@$manifest_digest")
    [[ $platform == "linux/$arch" ]] || fail "unexpected platform: $platform (expected linux/$arch)"
  done
fi

case $(uname -m) in
  x86_64) host=amd64 ;;
  aarch64|arm64) host=arm64 ;;
  *) fail "run on Linux amd64 or arm64" ;;
esac
tar xzf "$dir/clewless_${version}_linux_$host.tar.gz" -C "$tmp" clewless
output=$("$tmp/clewless" -version)
[[ $output == "clewless $version" ]] || fail "unexpected version: $output"
echo "$output: release checks passed"
