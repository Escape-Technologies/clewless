#!/bin/sh
# Every tracked image, font and SVG in the public tree needs a notice row
# with an origin, an author and a licence. "Unknown" is not a licence.
# Paths listed in export/internal-paths.txt are not part of the public tree.
# Usage: scripts/check-assets.sh
set -eu
cd "$(dirname "$0")/.."

notices=THIRD_PARTY_NOTICES.md
if [ ! -f "$notices" ]; then
  echo "check-assets: missing $notices" >&2
  exit 1
fi

for section in "Python dependencies" "npm dependencies"; do
  if ! grep -q "^## $section$" "$notices"; then
    echo "check-assets: $notices has no section '$section'" >&2
    exit 1
  fi
done

# A directory entry covers itself and everything under it.
internal() {
  rel=$1
  list=$2
  [ -n "$list" ] || return 1
  old=$IFS
  IFS='
'
  for p in $list; do
    [ -n "$p" ] || continue
    case $rel in
      "$p" | "$p"/*) IFS=$old; return 0 ;;
    esac
  done
  IFS=$old
  return 1
}

paths=$(
  if [ -f export/internal-paths.txt ]; then
    sed -e 's/#.*//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' -e '/^$/d' export/internal-paths.txt
  fi
)

found=0
files=$(git ls-files '*.png' '*.jpg' '*.jpeg' '*.svg' '*.ttf' '*.woff' '*.woff2' '*.ico')
for f in $files; do
  if internal "$f" "$paths"; then
    continue
  fi
  row=$(grep -F "| \`$f\` |" "$notices" || true)
  if [ -z "$row" ]; then
    echo "check-assets: no notice row for $f" >&2
    found=1
    continue
  fi
  if [ "$(printf '%s\n' "$row" | wc -l)" -ne 1 ]; then
    echo "check-assets: more than one notice row for $f" >&2
    found=1
    continue
  fi
  # Columns: empty, path, origin, author, licence.
  origin=$(printf '%s\n' "$row" | awk -F'|' '{ gsub(/^[ \t]+|[ \t]+$/, "", $3); print $3 }')
  author=$(printf '%s\n' "$row" | awk -F'|' '{ gsub(/^[ \t]+|[ \t]+$/, "", $4); print $4 }')
  licence=$(printf '%s\n' "$row" | awk -F'|' '{ gsub(/^[ \t]+|[ \t]+$/, "", $5); print $5 }')
  if [ -z "$origin" ] || [ -z "$author" ] || [ -z "$licence" ]; then
    echo "check-assets: $f is missing an origin, an author or a licence" >&2
    found=1
    continue
  fi
  folded=$(printf '%s\n' "$licence" | tr '[:upper:]' '[:lower:]')
  case $folded in
    unknown | unknown.*)
      echo "check-assets: $f has no licence" >&2
      found=1
      ;;
  esac
done

exit "$found"
