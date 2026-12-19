#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .tmp
tmp=$(mktemp -d "$PWD/.tmp/release-check-test.XXXXXX")
trap 'rm -rf "$tmp"; rmdir .tmp 2>/dev/null || true' EXIT
mkdir "$tmp/bin" "$tmp/release" "$tmp/files"
export TEST_DIR=$tmp
printf '#!/bin/sh\necho "clewless 1.2.3-rc.1"\n' > "$tmp/files/clewless"
chmod +x "$tmp/files/clewless"
cp "$tmp/files/clewless" "$tmp/files/clewless.exe"
touch "$tmp/files/LICENSE" "$tmp/files/README.md" "$tmp/files/THIRD_PARTY_NOTICES.md"
for os in linux darwin windows; do
  for arch in amd64 arm64; do
    name="clewless_1.2.3-rc.1_${os}_${arch}"
    if [[ $os == windows ]]; then
      python3 - "$tmp/files" "$tmp/release/$name.zip" <<'PYTHON'
import pathlib, sys, zipfile
with zipfile.ZipFile(sys.argv[2], "w") as archive:
    for name in ("clewless.exe", "LICENSE", "README.md", "THIRD_PARTY_NOTICES.md"):
        archive.write(pathlib.Path(sys.argv[1]) / name, name)
PYTHON
      name+=.zip
    else
      tar czf "$tmp/release/$name.tar.gz" -C "$tmp/files" clewless LICENSE README.md THIRD_PARTY_NOTICES.md
      name+=.tar.gz
    fi
    printf '{"spdxVersion":"SPDX-2.3","packages":[{}]}\n' > "$tmp/release/$name.spdx.json"
  done
done
(cd "$tmp/release" && sha256sum ./* | sed 's|  \./|  |' > checksums.txt)
cat > "$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
cp "$TEST_DIR"/release/* "${@: -1}/"
STUB
cat > "$tmp/bin/docker" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
index=sha256:$(printf 'a%.0s' {1..64})
amd=sha256:$(printf 'b%.0s' {1..64})
arm=sha256:$(printf 'c%.0s' {1..64})
case "$*" in
  'buildx imagetools inspect --raw '*)
    printf '{"manifests":[{"digest":"%s","platform":{"os":"linux","architecture":"amd64"}},{"digest":"%s","platform":{"os":"linux","architecture":"arm64"}}]}\n' "$amd" "$arm" ;;
  'buildx imagetools inspect '*) printf 'Digest: %s\n' "$index" ;;
  'pull --platform '*)
    digest=${4#*@}
    [[ $digest == "$amd" || $digest == "$arm" ]] || exit 1
    if grep -Fxq "$digest" "$TEST_DIR/pulls"; then echo "cannot overwrite digest $digest" >&2; exit 1; fi
    echo "$digest" >> "$TEST_DIR/pulls" ;;
  'image inspect --format '*)
    digest=${5#*@}
    if [[ ${WRONG_PLATFORM:-false} == true || $digest == "$amd" ]]; then echo linux/amd64; else echo linux/arm64; fi ;;
  *) echo "unexpected docker command: $*" >&2; exit 1 ;;
esac
STUB
chmod +x "$tmp/bin/gh" "$tmp/bin/docker"
export PATH="$tmp/bin:$PATH"
: > "$tmp/pulls"
bash scripts/release-check.sh v1.2.3-rc.1 --no-signature
[[ $(wc -l < "$tmp/pulls") -eq 2 ]]
: > "$tmp/pulls"
if WRONG_PLATFORM=true bash scripts/release-check.sh v1.2.3-rc.1 --no-signature > "$tmp/output" 2>&1; then
  echo 'release-check accepted a mismatched platform' >&2
  exit 1
fi
grep -Fq 'unexpected platform:' "$tmp/output"
echo 'release-check self-test: ok'
