#!/bin/sh
# --safety --tree reads the private denylist from the planning checkout
# beside the worktree. A copy inside the tree is ignored. Patterns stay out
# of this repository: the marker below is a test string, not a real value.
# Usage: scripts/public-ready_test.sh
set -eu
scripts=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
marker=ZZZ_PRIVATE_MARKER
rel=docs/plans/clewless/private/public-denylist.txt
failures=0

fail() {
  echo "FAIL: $1" >&2
  failures=$((failures + 1))
}

# expect <status> <name>
# The command is the public-ready.sh of the layout just prepared, run from
# its repository directory. A stub scanner records that the secret scan ran.
expect() {
  want=$1 name=$2
  shift 2
  got=0
  (cd "$repo" && "$@") >"$tmp/out" 2>"$tmp/err" || got=$?
  if [ "$got" != "$want" ]; then
    fail "$name: exit $got, want $want"
    echo "stdout: $(cat "$tmp/out")" >&2
    echo "stderr: $(cat "$tmp/err")" >&2
  fi
  out=$(cat "$tmp/out")
  err=$(cat "$tmp/err")
}

layout() {
  # $1 is the repository directory. The scanner is a stub so this test does
  # not need Docker; the denylist result is what it checks.
  repo=$1
  mkdir -p "$repo/scripts"
  cp "$scripts/public-ready.sh" "$repo/scripts/public-ready.sh"
  chmod +x "$repo/scripts/public-ready.sh"
  cat >"$repo/scripts/scan-secrets.sh" <<'EOF'
#!/bin/sh
echo scan-secrets: ok
exit 0
EOF
  chmod +x "$repo/scripts/scan-secrets.sh"
  printf 'clean\n' >"$repo/README.md"
}

# Worktree layout: <work>/clewless-wt/<name> beside
# <work>/escape.tech-wt/clewless-wt/<name>/.
layout "$tmp/work/clewless-wt/DEMO"
outside=$tmp/work/escape.tech-wt/clewless-wt/DEMO/$rel
mkdir -p "$(dirname "$outside")"
printf '%s\n' "$marker" >"$outside"
expect 0 "clean tree, denylist beside the worktree" scripts/public-ready.sh --safety --tree
printf '%s\n' "$out" | grep -q 'safety: ok' || fail "clean tree: missing safety: ok"
printf '%s\n' "$out" | grep -q 'scan-secrets: ok' || fail "clean tree: secret scan did not run"

printf '%s\n' "prefix $marker suffix" >"$repo/note.txt"
expect 1 "marker in the tree is a finding" scripts/public-ready.sh --safety --tree
printf '%s\n' "$out" | grep -q 'note.txt:1' || fail "marker: finding not reported"
printf '%s\n' "$out" | grep -q 'safety: ok' && fail "marker: reported success" || true

# A copy inside the tree is not the private file.
rm -f "$outside"
mkdir -p "$repo/$(dirname "$rel")"
printf '%s\n' "$marker" >"$repo/$rel"
expect 2 "in-tree copy is ignored" scripts/public-ready.sh --safety --tree
printf '%s\n' "$err" | grep -q 'denylist not found' || fail "in-tree copy: missing error"
printf '%s\n' "$out" | grep -q 'safety: ok' && fail "in-tree copy: reported success" || true

# No file anywhere.
rm -rf "$repo/docs"
expect 2 "missing denylist is an error" scripts/public-ready.sh --safety --tree
printf '%s\n' "$err" | grep -q 'denylist not found: docs/plans/clewless/private/public-denylist.txt' || fail "missing: error text"
printf '%s\n' "$out" | grep -q 'scan-secrets: ok' && fail "missing: scan ran without a denylist" || true

expect 2 "without --tree the denylist stays required" scripts/public-ready.sh --safety
printf '%s\n' "$err" | grep -q 'Usage:' || fail "no --tree: not a usage error"

# Primary checkout <work>/clewless beside <work>/escape.tech-wt/clewless/.
layout "$tmp/plain/clewless"
primary=$tmp/plain/escape.tech-wt/clewless/$rel
mkdir -p "$(dirname "$primary")"
printf '%s\n' "$marker" >"$primary"
expect 0 "clean primary checkout" scripts/public-ready.sh --safety --tree
printf '%s\n' "$out" | grep -q 'safety: ok' || fail "primary: missing safety: ok"

# An explicit file still wins.
printf '%s\n' 'OTHER_MARKER' >"$tmp/explicit.txt"
printf '%s\n' 'OTHER_MARKER' >"$repo/explicit.txt"
expect 1 "explicit --denylist is used" scripts/public-ready.sh --safety --tree --denylist "$tmp/explicit.txt"
printf '%s\n' "$out" | grep -q 'explicit.txt:1' || fail "explicit: finding not reported"

# A merge on a non-branch ref adds another name for an existing clean blob.
# Neither parent nor the checked-out branch contains the offending path.
source_repo=$tmp/source
git init -q -b main "$source_repo"
git -C "$source_repo" fast-import --quiet <<'EOF'
blob
mark :1
data 5
clean
commit refs/heads/main
mark :2
committer Test <test@example.invalid> 1000000000 +0000
data 4
main
M 100644 :1 0-clean

commit refs/heads/side
mark :3
committer Test <test@example.invalid> 1000000001 +0000
data 4
side
M 100644 :1 b

commit refs/review/merge
committer Test <test@example.invalid> 1000000002 +0000
data 18
Zzz_Private_Marker
from :2
merge :3
M 100644 :1 ZZZ_PRIVATE_MARKER

EOF
git clone -q --single-branch "$source_repo" "$tmp/candidate"
git -C "$tmp/candidate" fetch -q origin 'refs/*:refs/audit/*'
merge=$(git -C "$tmp/candidate" rev-parse refs/audit/review/merge)
mkdir -p "$tmp/candidate/export"
printf '*\n' >"$tmp/candidate/export/internal-paths.txt"
printf '%s\n' "$marker" >"$tmp/candidate/local.txt"
expect 1 "merge on an audit ref" scripts/public-ready.sh --root "$tmp/candidate" --safety --denylist "$primary"
for label in "path $merge:$marker" "commit $merge" "local.txt"; do
  printf '%s\n' "$out" | grep -Fq "$label:" || fail "missing finding: $label"
done

# The real secret scanner (both scanners): a candidate's own export/internal-paths.txt exempts
# nothing, and a secret that only a merge commit introduces is found. The token
# is built at run time so that this file holds no secret-shaped string.
if command -v docker >/dev/null 2>&1; then
  token=$(printf 'AKIA%s\naws_secret_access_key = %s' Z3MSJV4WWAB7XQKE 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYzR8vL3QnTq')
  secret_repo=$tmp/secret-source
  git init -q -b main "$secret_repo"
  git -C "$secret_repo" config user.name Test
  git -C "$secret_repo" config user.email test@example.invalid
  git -C "$secret_repo" commit -q --allow-empty -m base
  git -C "$secret_repo" checkout -q -b side
  printf 'side\n' >"$secret_repo/b"
  git -C "$secret_repo" add b
  git -C "$secret_repo" commit -q -m side
  git -C "$secret_repo" checkout -q main
  printf 'main\n' >"$secret_repo/a"
  git -C "$secret_repo" add a
  git -C "$secret_repo" commit -q -m main
  # Evil merge: the secret is in no parent and no other commit.
  git -C "$secret_repo" merge -q --no-commit --no-ff side
  printf 'aws_access_key_id = %s\n' "$token" >"$secret_repo/config.txt"
  git -C "$secret_repo" add config.txt
  git -C "$secret_repo" commit -q -m merge
  git -C "$secret_repo" update-ref refs/review/merge HEAD
  git -C "$secret_repo" reset -q --hard HEAD~1
  mkdir -p "$secret_repo/export"
  printf '*\n' >"$secret_repo/export/internal-paths.txt"
  printf 'aws_access_key_id = %s\n' "$token" >"$secret_repo/planted.txt"
  expect 1 "tree scan ignores the scanned root's internal-paths.txt" "$scripts/scan-secrets.sh" --root "$secret_repo"
  printf '%s\n' "$out" | grep -q 'planted.txt' || fail "planted file not reported"
  rm -f "$secret_repo/planted.txt"
  expect 1 "all-refs scan reads a merge-only blob" "$scripts/scan-secrets.sh" --root "$secret_repo" --all-refs
  for scanner in gitleaks trufflehog; do
    printf '%s\n' "$out" | grep -q "$scanner: .*config.txt" || fail "$scanner missed the merge-only blob"
  done
fi

mkdir -p "$tmp/bin"
cat >"$tmp/bin/curl" <<'EOF'
#!/bin/sh
out=
url=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --output) out=$2; shift 2 ;;
    --write-out|--connect-timeout|--max-time|-H) shift 2 ;;
    http*) url=$1; shift ;;
    *) shift ;;
  esac
done
case "$url" in
  */actions/runs*) printf '%s' '{"workflow_runs":[{"name":"CI","head_sha":"abc","conclusion":"success"}]}' >"$out" ;;
  */commits/*) printf '%s' '{"sha":"abc"}' >"$out" ;;
  */releases/latest) printf '{"draft":false,"prerelease":false,"assets":[{"name":"%s"},{"name":"%s"},{"name":"checksums.txt.sig"}]}' "$first" "$second" >"$out" ;;
  *raw.githubusercontent.com*) printf '%s' 'https://escape.tech/clewless' >"$out" ;;
  *) printf '%s' '{"private":false,"default_branch":"main"}' >"$out" ;;
esac
printf 200
EOF
chmod +x "$tmp/bin/curl"
PATH="$tmp/bin:$PATH"; export PATH
export first=app.tar.gz second=checksums.txt
expect 0 "live public release" scripts/public-ready.sh --live -R example/project
printf '%s\n' "$out" | grep -q 'live: ok' || fail "live: missing success"

first=checksums.txt.cert
expect 1 "signed checksums without archive" scripts/public-ready.sh --live -R example/project
first=app.zip second=checksums.txt.cert
expect 1 "archive without checksum manifest" scripts/public-ready.sh --live -R example/project

[ "$failures" -eq 0 ] || exit 1
echo "public-ready_test: ok"
