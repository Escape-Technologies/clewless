#!/usr/bin/env bash
# Scan the public tree, or every ref of the history, for secrets with gitleaks
# and trufflehog, both run from pinned container images.
#
# Usage: scripts/scan-secrets.sh [--all-refs | --path <dir>] [--root <dir>]
#   (no mode)      the working tree: tracked and untracked files that git does
#                  not ignore. Only when --root is this repository are the
#                  paths of its export/internal-paths.txt left out; any other
#                  root is scanned whole, and no file of the scanned root
#                  decides what is skipped
#   --path <dir>   the same, limited to the files under <dir>
#   --all-refs     every commit reachable from any ref (branches, remotes, tags,
#                  stash); no path is left out of the history scan
#   --root <dir>   the tree to check (default: this repository); a directory
#                  that is not a git repository is scanned whole
#
# Exit 0: no finding outside the allowlist of .gitleaks.toml. Exit 1: at least
# one finding. Exit 2: usage or scanner error. Findings are printed as rule,
# path and line only; a secret value is never printed.
set -euo pipefail

GITLEAKS_IMAGE=ghcr.io/gitleaks/gitleaks:v8.30.1
TRUFFLEHOG_IMAGE=trufflesecurity/trufflehog:3.100.2

usage() {
  echo 'usage: scripts/scan-secrets.sh [--all-refs | --path <dir>] [--root <dir>]' >&2
  exit 2
}

here=$(cd "$(dirname "$0")/.." && pwd)
config="$here/.gitleaks.toml"
root=$here mode=tree path=
while (($#)); do
  case $1 in
    --all-refs) [[ $mode == tree && -z $path ]] || usage; mode=refs; shift ;;
    --path) (($# >= 2)) && [[ $mode == tree && -z $path ]] || usage; path=$2; shift 2 ;;
    --root) (($# >= 2)) || usage; root=$2; shift 2 ;;
    *) usage ;;
  esac
done
[[ -d $root ]] || { echo "not a directory: $root" >&2; exit 2; }
[[ -f $config ]] || { echo "missing allowlist: $config" >&2; exit 2; }
root=$(cd "$root" && pwd)
if [[ -n $path ]]; then
  [[ -d $path ]] || { echo "not a directory: $path" >&2; exit 2; }
  path=$(cd "$path" && pwd)
  case $path/ in "$root"/*) ;; *) echo "--path must be inside $root" >&2; exit 2 ;; esac
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/out"
user=(--user "$(id -u):$(id -g)" -e HOME=/tmp)

if [[ $mode == refs ]]; then
  git -C "$root" rev-parse --git-dir >/dev/null 2>&1 || { echo "not a git repository: $root" >&2; exit 2; }
  # A mirror holds every ref of the repository, also when $root is a linked
  # worktree whose .git is a file the containers cannot follow. It is placed
  # as the .git of an empty work tree because trufflehog needs one.
  git clone -q --mirror "$root" "$work/repo/.git"
  git -C "$work/repo/.git" config core.bare false
  git -C "$work/repo" read-tree --empty
  echo "==> scanning every ref: $(git -C "$work/repo/.git" rev-list --all | wc -l) commits, $(git -C "$work/repo/.git" for-each-ref | wc -l) refs"
  # `git log -p` shows no diff for a merge commit, so a blob that only a merge
  # introduces would go unread. gitleaks is asked for merge diffs with -m;
  # trufflehog cannot be, so each merge also becomes a plain commit per parent
  # (the merge's tree on top of that parent) under refs/scan/ of the scratch
  # mirror, which both scanners then read as an ordinary diff.
  export GIT_AUTHOR_NAME=scan GIT_AUTHOR_EMAIL=scan@invalid GIT_COMMITTER_NAME=scan GIT_COMMITTER_EMAIL=scan@invalid
  while read -r merge parents; do
    index=0
    for parent in $parents; do
      index=$((index + 1))
      synthetic=$(git -C "$work/repo/.git" commit-tree "$merge^{tree}" -p "$parent" -m "merge $merge against parent $index")
      git -C "$work/repo/.git" update-ref "refs/scan/$merge-$index" "$synthetic"
    done
  done < <(git -C "$work/repo/.git" rev-list --all --merges --parents)
  gitleaks_args=(git '--log-opts=--all -m' /repo)
  trufflehog_args=(git file:///repo)
else
  # Copy the tree, so that ignored files and .git are not scanned. The internal
  # paths listed in this repository's export/internal-paths.txt (D-45) are left
  # out only of a scan of this repository; a root that is not this repository
  # is public candidate material and its own files exempt nothing.
  python3 - "$root" "${path:-$root}" "$work/repo" "$here" <<'PYTHON'
import fnmatch
import os
from pathlib import Path
import shutil
import subprocess
import sys

root, scope, dest = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
here = Path(sys.argv[4])
listing = here / "export/internal-paths.txt"
excludes = []
if root.resolve() == here.resolve() and listing.exists():
    excludes = [line.strip().rstrip("/") for line in listing.read_text().splitlines()
                if line.strip() and not line.lstrip().startswith("#")]

def excluded(relative):
    return any(fnmatch.fnmatchcase(relative, item) or relative.startswith(item + "/") for item in excludes)

inside_git = subprocess.run(["git", "-C", str(root), "rev-parse", "--show-toplevel"],
                            capture_output=True, text=True)
if inside_git.returncode == 0 and Path(inside_git.stdout.strip()).resolve() == root.resolve():
    out = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"])
    files = [os.fsdecode(item) for item in out.split(b"\0") if item]
else:
    files = []
    for directory, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d != ".git"]
        base = Path(directory)
        files += [(base / name).relative_to(root).as_posix() for name in names]

scope_prefix = scope.relative_to(root).as_posix()
count = 0
for relative in sorted(set(files)):
    source = root / relative
    if scope_prefix != "." and not (relative + "/").startswith(scope_prefix + "/"):
        continue
    if excluded(relative) or source.is_symlink() or not source.is_file():
        continue
    target = dest / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    count += 1
dest.mkdir(parents=True, exist_ok=True)
print(f"==> scanning the public tree: {count} files, {len(excludes)} internal path entries left out")
PYTHON
  gitleaks_args=(dir /repo)
  trufflehog_args=(filesystem /repo)
fi

failed=0

echo "==> gitleaks ${GITLEAKS_IMAGE##*:}"
status=0
docker run --rm "${user[@]}" \
  -v "$work/repo":/repo:ro -v "$config":/cfg/gitleaks.toml:ro -v "$work/out":/out \
  "$GITLEAKS_IMAGE" "${gitleaks_args[@]}" \
  --config /cfg/gitleaks.toml --gitleaks-ignore-path /cfg/none --ignore-gitleaks-allow \
  --redact --no-banner --log-level error \
  --report-format json --report-path /out/gitleaks.json --exit-code 1 || status=$?
case $status in
  0|1) ;;
  *) echo "gitleaks failed (exit $status)" >&2; exit 2 ;;
esac
python3 - "$work/out/gitleaks.json" <<'PYTHON' || failed=1
import json
import sys

findings = json.load(open(sys.argv[1]))
for item in findings:
    where = f"{item['File'].removeprefix('/repo/')}:{item['StartLine']}"
    commit = f" commit {item['Commit'][:12]}" if item.get("Commit") else ""
    print(f"gitleaks: {item['RuleID']} {where}{commit}")
print(f"gitleaks: {len(findings)} finding(s) outside the allowlist")
sys.exit(1 if findings else 0)
PYTHON

echo "==> trufflehog ${TRUFFLEHOG_IMAGE##*:}"
status=0
docker run --rm "${user[@]}" -v "$work/repo":/repo:ro "$TRUFFLEHOG_IMAGE" \
  "${trufflehog_args[@]}" --no-verification --no-update --no-ignore-tag --json \
  --fail-on-scan-errors --log-level=-1 >"$work/out/trufflehog.jsonl" || status=$?
if [[ $status != 0 ]]; then echo "trufflehog failed (exit $status)" >&2; exit 2; fi
python3 - "$work/out/trufflehog.jsonl" <<'PYTHON' || failed=1
import json
import sys

count = 0
for line in open(sys.argv[1]):
    line = line.strip()
    if not line.startswith("{"):
        continue
    item = json.loads(line)
    if "DetectorName" not in item:
        continue
    data = next(iter(item.get("SourceMetadata", {}).get("Data", {}).values()), {})
    where = f"{str(data.get('file', '?')).removeprefix('/repo/')}:{data.get('line', '?')}"
    commit = f" commit {data['commit'][:12]}" if data.get("commit") else ""
    print(f"trufflehog: {item['DetectorName']} {where}{commit}")
    count += 1
print(f"trufflehog: {count} finding(s)")
sys.exit(1 if count else 0)
PYTHON

if [[ $failed != 0 ]]; then
  echo 'scan-secrets: findings above'
  exit 1
fi
echo 'scan-secrets: ok'
