#!/usr/bin/env bash
# Checks that the public tree of clewless is ready to be published.
#
#   --hygiene [--only m1|community]   the files a public repository needs
#   --safety [--tree] [--denylist <f>]
#                                     no line matching an expression of the
#                                     private denylist <f> (kept outside this
#                                     repository), then scripts/scan-secrets.sh
#                                     on the public working tree (uncommitted
#                                     files included); without --tree, every
#                                     commit message and blob of every ref is
#                                     read too, and the secret scan also covers
#                                     every ref. --denylist is required without
#                                     --tree. With --tree and no --denylist, the
#                                     private file
#                                     docs/plans/clewless/private/public-denylist.txt
#                                     is read from the planning checkout beside
#                                     this worktree. A missing file is an error:
#                                     the scan is not skipped and the patterns
#                                     are not embedded here. A finding from
#                                     either scan fails the check.
#   --bench, --live                   not implemented yet (exit 2)
#   --root <dir>                      the tree to check (default: this
#                                     repository); the paths listed in its
#                                     export/internal-paths.txt are left out
#
# Exit 0: ready. Exit 1: findings, printed as path and line only. Exit 2: usage
# or tool error.
set -euo pipefail

usage() {
  echo 'Usage: public-ready.sh --hygiene [--only m1|community] [--root dir] | --safety --denylist file [--root dir] | --safety --tree [--denylist file] [--root dir] | --bench | --live' >&2
  exit 2
}

# True when $1 is a file inside the tree under check.
under_root() {
  local path=$1 base
  base=$(cd "$root" && pwd)
  case $path/ in
    "$base"/*) return 0 ;;
  esac
  return 1
}

# Private denylist for --safety --tree when --denylist is omitted.
# The file stays outside this repository. A copy inside the tree is ignored.
# Beside a worktree <work>/clewless-wt/<name>, the planning checkout is
# <work>/escape.tech-wt/clewless-wt/<name>/, then
# <work>/escape.tech-wt/clewless/. Beside a primary checkout <work>/clewless,
# it is <work>/escape.tech-wt/clewless/.
tree_denylist() {
  local rel='docs/plans/clewless/private/public-denylist.txt'
  local start dir parent name work candidate found here
  here=$(cd "$(dirname "$0")/.." && pwd)
  if [[ -f $rel ]]; then
    found=$(cd "$(dirname -- "$rel")" && pwd)/$(basename -- "$rel")
    if ! under_root "$found"; then
      printf '%s\n' "$found"
      return 0
    fi
  fi
  for start in "$(pwd)" "$root" "$here"; do
    dir=$start
    while [[ -n $dir && $dir != / ]]; do
      if [[ -f $dir/$rel ]]; then
        found=$(cd "$dir" && pwd)/$rel
        if ! under_root "$found"; then
          printf '%s\n' "$found"
          return 0
        fi
      fi
      parent=$(dirname -- "$dir")
      name=$(basename -- "$dir")
      if [[ $(basename -- "$parent") == clewless-wt ]]; then
        work=$(dirname -- "$parent")
        for candidate in \
          "$work/escape.tech-wt/clewless-wt/$name/$rel" \
          "$work/escape.tech-wt/clewless/$rel"
        do
          if [[ -f $candidate ]]; then
            found=$(cd "$(dirname -- "$candidate")" && pwd)/$(basename -- "$candidate")
            if ! under_root "$found"; then
              printf '%s\n' "$found"
              return 0
            fi
          fi
        done
      fi
      if [[ $name == clewless ]]; then
        candidate=$parent/escape.tech-wt/clewless/$rel
        if [[ -f $candidate ]]; then
          found=$(cd "$(dirname -- "$candidate")" && pwd)/$(basename -- "$candidate")
          if ! under_root "$found"; then
            printf '%s\n' "$found"
            return 0
          fi
        fi
      fi
      dir=$parent
    done
  done
  return 1
}

mode= only= root="$(cd "$(dirname "$0")/.." && pwd)" denylist= tree=0
while (($#)); do
  case "$1" in
    --hygiene|--safety|--bench|--live) [[ -z "$mode" ]] || usage; mode=${1#--}; shift ;;
    --only) (($# >= 2)) || usage; only=$2; shift 2 ;;
    --root) (($# >= 2)) || usage; root=$2; shift 2 ;;
    --denylist) (($# >= 2)) || usage; denylist=$2; shift 2 ;;
    --tree) tree=1; shift ;;
    *) usage ;;
  esac
done
[[ -d "$root" ]] || usage
case "$mode" in
  bench|live) [[ -z "$only$denylist" && $tree == 0 ]] || usage; echo 'not implemented'; exit 2 ;;
  hygiene)
    [[ -z "$denylist" && $tree == 0 ]] || usage
    case "$only" in ''|m1|community) ;; *) usage ;; esac
    missing=0
    require() { if [[ ! -e "$root/$1" ]]; then echo "missing: $1"; missing=1; fi; }
    community() {
      for path in SECURITY.md CONTRIBUTING.md CODE_OF_CONDUCT.md .github/ISSUE_TEMPLATE .github/pull_request_template.md .github/dependabot.yml; do require "$path"; done
    }
    case "$only" in
      community) community ;;
      *)
        for path in LICENSE AUTHORS .gitignore; do require "$path"; done
        community
        if [[ -x "$root/scripts/check-spdx.sh" ]]; then "$root/scripts/check-spdx.sh" || missing=1; else echo 'missing: scripts/check-spdx.sh'; missing=1; fi
        if [[ -z "$only" ]]; then for path in CHANGELOG.md RELEASING.md; do require "$path"; done; fi ;;
    esac
    exit "$missing" ;;
  safety)
    [[ -z "$only" ]] || usage
    if [[ -z $denylist ]]; then
      [[ $tree == 1 ]] || usage
      denylist=$(tree_denylist) || {
        echo 'denylist not found: docs/plans/clewless/private/public-denylist.txt' >&2
        exit 2
      }
    fi
    [[ -n $denylist && -f $denylist ]] || usage
    result=0
    python3 - "$root" "$denylist" "$tree" <<'PYTHON' || result=$?
import fnmatch
import os
from pathlib import Path
import re
import subprocess
import sys

root = Path(sys.argv[1]).resolve()
try:
    patterns = [re.compile(line, re.IGNORECASE) for line in Path(sys.argv[2]).read_text().splitlines() if line and not line.startswith("#")]
except (OSError, re.error) as exc:
    print(f"invalid denylist: {exc}", file=sys.stderr)
    sys.exit(2)
if not patterns:
    print("denylist is empty", file=sys.stderr)
    sys.exit(2)
exclude_file = root / "export/internal-paths.txt"
excludes = [line.strip().rstrip("/") for line in exclude_file.read_text().splitlines() if line.strip() and not line.startswith("#")] if exclude_file.exists() else []
def excluded(path):
    return any(fnmatch.fnmatchcase(path, item) or path.startswith(item + "/") for item in excludes)
def inspect(label, content):
    global found
    for number, line in enumerate(content.decode("utf-8", "replace").splitlines(), 1):
        if any(pattern.search(line) for pattern in patterns):
            print(f"{label}:{number}")
            found = True
found = False
for directory, dirs, files in os.walk(root, followlinks=False):
    base = Path(directory)
    dirs[:] = [d for d in dirs if d != ".git" and not excluded((base / d).relative_to(root).as_posix())]
    for name in files:
        path = base / name
        relative = path.relative_to(root).as_posix()
        if not excluded(relative) and not path.is_symlink():
            try:
                inspect(relative, path.read_bytes())
            except OSError as exc:
                print(f"cannot read {relative}: {exc}", file=sys.stderr)
                sys.exit(2)
if sys.argv[3] != "1":
    # History: every commit message and every distinct blob reachable from any
    # ref, each blob read once and reported under the first path seen.
    def git(*args, **kwargs):
        return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, **kwargs).stdout
    try:
        blobs = {}
        for commit in git("rev-list", "--all").decode("ascii").split():
            inspect(f"commit {commit}", git("cat-file", "commit", commit))
            for entry in git("ls-tree", "-rz", "--full-tree", commit).split(b"\0"):
                if not entry:
                    continue
                meta, raw_path = entry.split(b"\t", 1)
                _, kind, oid = meta.split()
                if kind == b"blob" and oid not in blobs:
                    blobs[oid] = f"{commit}:{os.fsdecode(raw_path)}"
        if blobs:
            batch = git("cat-file", "--batch", input=b"\n".join(blobs) + b"\n")
            position = 0
            for oid, label in blobs.items():
                newline = batch.index(b"\n", position)
                size = int(batch[position:newline].split()[2])
                inspect(label, batch[newline + 1:newline + 1 + size])
                position = newline + 1 + size + 1
    except (subprocess.CalledProcessError, ValueError, IndexError):
        print("cannot inspect repository history", file=sys.stderr)
        sys.exit(2)
sys.exit(1 if found else 0)
PYTHON
    if [[ $result != 0 && $result != 1 ]]; then exit "$result"; fi
    scanner="$(cd "$(dirname "$0")" && pwd)/scan-secrets.sh"
    if [[ ! -x "$scanner" ]]; then
      echo 'secret scanner is missing' >&2
      exit 2
    fi
    # Working tree first, so a file not yet committed is covered. Without
    # --tree, every ref as well. Either finding fails the check.
    scan_result=0
    "$scanner" --root "$root" || scan_result=$?
    if [[ $scan_result != 0 && $scan_result != 1 ]]; then exit "$scan_result"; fi
    if [[ $tree == 0 ]]; then
      refs_result=0
      "$scanner" --root "$root" --all-refs || refs_result=$?
      if [[ $refs_result != 0 && $refs_result != 1 ]]; then exit "$refs_result"; fi
      if [[ $refs_result == 1 ]]; then scan_result=1; fi
    fi
    if [[ $result == 1 || $scan_result == 1 ]]; then exit 1; fi
    echo 'safety: ok'
    ;;
  *) usage ;;
esac
