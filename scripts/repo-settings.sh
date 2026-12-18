#!/bin/sh
# GitHub settings for the clewless repository.
#
# Usage: scripts/repo-settings.sh [--dry-run|--apply|--verify] [-R owner/repo]
#
# --dry-run is the default. It prints every API call and sends nothing.
# --apply sends those calls. It never changes visibility and never deletes a
# repository, branch, tag, release or package. One refused call does not skip
# the rest; the exit status is 1 when any call failed.
# --verify reads the settings back and exits 1 when one differs. It sends no
# write.
#
# On a private repository of a free organisation GitHub refuses branch
# protection (HTTP 403) and leaves secret scanning unset. --apply still sends
# both, and launch-public runs it again after the repository is public. This
# script does not change visibility.
set -eu
# gh colorizes JSON when CLICOLOR_FORCE is set, even into a file. Plain JSON
# is what --verify reads. A forced terminal does the same.
unset CLICOLOR_FORCE GH_FORCE_TTY

usage() {
  echo 'usage: scripts/repo-settings.sh [--dry-run|--apply|--verify] [-R owner/repo]' >&2
  exit 2
}

mode= repo=Escape-Technologies/clewless
while [ $# -gt 0 ]; do
  case $1 in
    --dry-run|--apply|--verify)
      [ -z "$mode" ] || usage
      mode=${1#--}
      shift
      ;;
    -R)
      [ $# -ge 2 ] || usage
      repo=$2
      shift 2
      ;;
    *) usage ;;
  esac
done
[ -n "$mode" ] || mode=dry-run
case $repo in
  */*) ;;
  *) usage ;;
esac
owner=${repo%%/*}
name=${repo#*/}
case $owner in ''|*'/'*) usage ;; esac
case $name in ''|*'/'*) usage ;; esac

# The sentence is the repository's own description of what it does.
description='An open-source deception layer that sends autonomous pentest agents chasing a version of your app that does not exist.'
homepage='https://escape.tech/clewless'
# At least five. The list is the whole set --apply writes.
topics='security golang deception pentest cybersecurity open-source'
# Job ids of .github/workflows/ci.yml. The status-check context is the job
# name. The weekly link check does not run on a pull request, so it is not
# required. A pull request is required; a reviewer is not, because the
# maintainers team does not exist yet and code owners are not set.
checks='lint test race vuln secrets escrow'

comma() {
  out=
  for item in $1; do
    out=$out${out:+, }\"$item\"
  done
  printf '%s' "$out"
}

check_objs=
for item in $checks; do
  check_objs=$check_objs${check_objs:+, }"{\"context\": \"$item\"}"
done

meta=$(cat <<EOF
{
  "description": "$description",
  "homepage": "$homepage",
  "has_issues": true,
  "has_discussions": true
}
EOF
)

scanning=$(cat <<EOF
{
  "security_and_analysis": {
    "secret_scanning": {"status": "enabled"},
    "secret_scanning_push_protection": {"status": "enabled"}
  }
}
EOF
)

topics_body=$(cat <<EOF
{
  "names": [$(comma "$topics")]
}
EOF
)

workflow_body=$(cat <<EOF
{
  "default_workflow_permissions": "read",
  "can_approve_pull_request_reviews": false
}
EOF
)

protection_body=$(cat <<EOF
{
  "required_status_checks": {
    "strict": true,
    "contexts": [$(comma "$checks")],
    "checks": [$check_objs]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": {
    "required_approving_review_count": 0,
    "require_code_owner_reviews": false
  },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
EOF
)

# A body that names visibility is a bug in this script, not a request to send.
refuse_visibility() {
  if printf '%s\n' "$1" | grep -E -q '"visibility"|"private"'; then
    echo 'refusing a body that changes visibility' >&2
    exit 1
  fi
}
for body in "$meta" "$scanning" "$topics_body" "$workflow_body" "$protection_body"; do
  refuse_visibility "$body"
done

# send METHOD PATH [BODY]. METHOD is only PATCH or PUT.
send() {
  method=$1
  path=$2
  body=${3-}
  case $method in
    PATCH|PUT) ;;
    *) echo "refusing method $method" >&2; exit 1 ;;
  esac
  if [ "$mode" = dry-run ]; then
    echo "gh api --method $method $path"
    if [ -n "$body" ]; then
      printf '%s\n' "$body"
    fi
    echo
    return 0
  fi
  # A pipe would hide gh's status, because sh keeps the status of printf.
  status=0
  if [ -n "$body" ]; then
    payload=$(mktemp "/tmp/ANT-2782-repo-settings.XXXXXX")
    printf '%s\n' "$body" >"$payload"
    gh api --method "$method" "$path" --input "$payload" >/dev/null || status=$?
    rm -f "$payload"
  else
    gh api --method "$method" "$path" >/dev/null || status=$?
  fi
  [ "$status" -eq 0 ] || return "$status"
  echo "ok: $method $path"
}

# One refusal from GitHub must not skip the later calls.
failed=0
run() {
  if [ "$mode" = apply ]; then
    if ! send "$@"; then
      echo "failed: $1 $2" >&2
      failed=1
    fi
  else
    send "$@"
  fi
}

reads() {
  echo "gh api repos/$repo"
  echo "gh api repos/$repo/topics"
  echo "gh api repos/$repo/private-vulnerability-reporting"
  echo "gh api repos/$repo/actions/permissions"
  echo "gh api repos/$repo/actions/permissions/workflow"
  echo "gh api repos/$repo/branches/main/protection"
  echo "gh api orgs/$owner/packages?package_type=container&per_page=1"
  echo 'gh auth status'
}

if [ "$mode" = dry-run ] || [ "$mode" = apply ]; then
  if [ "$mode" = dry-run ]; then
    echo '# dry-run: no request is sent'
    echo
  fi
  run PATCH "repos/$repo" "$meta"
  run PATCH "repos/$repo" "$scanning"
  run PUT "repos/$repo/topics" "$topics_body"
  # No body: enabling private vulnerability reporting is the PUT itself.
  # The matching DELETE disables it and is never called.
  run PUT "repos/$repo/private-vulnerability-reporting"
  run PUT "repos/$repo/actions/permissions/workflow" "$workflow_body"
  run PUT "repos/$repo/branches/main/protection" "$protection_body"
  if [ "$mode" = dry-run ]; then
    echo '# reads'
    reads
  fi
  exit "$failed"
fi

# --verify. Reads only. Temp files are removed on exit.
tmp=$(mktemp -d "/tmp/ANT-2782-repo-settings.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

read_one() {
  name=$1
  path=$2
  if gh api "$path" >"$tmp/$name.json" 2>"$tmp/$name.err"; then
    rm -f "$tmp/$name.err"
  else
    rm -f "$tmp/$name.json"
  fi
}

read_one repo "repos/$repo"
read_one topics "repos/$repo/topics"
read_one vuln "repos/$repo/private-vulnerability-reporting"
read_one actions "repos/$repo/actions/permissions"
read_one workflow "repos/$repo/actions/permissions/workflow"
read_one protection "repos/$repo/branches/main/protection"
read_one packages "orgs/$owner/packages?package_type=container&per_page=1"
# The scopes line only. The token line of `gh auth status` is discarded.
gh auth status 2>&1 | sed -n 's/^.*Token scopes: //p' | tr -d "'" >"$tmp/scopes.txt"

python3 - "$tmp" "$description" "$homepage" "$topics" "$checks" <<'PY'
import json
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
description, homepage = sys.argv[2], sys.argv[3]
topics = set(sys.argv[4].split())
checks = sys.argv[5].split()
failed = 0


def bad(message):
    global failed
    print(message)
    failed = 1


def load(name):
    err = root / f"{name}.err"
    if err.exists():
        text = " ".join(err.read_text().split())
        bad(f"{name}: {text[:300]}")
        return None
    path = root / f"{name}.json"
    if not path.exists():
        bad(f"{name}: no response")
        return None
    try:
        return json.loads(path.read_text() or "null")
    except json.JSONDecodeError as exc:
        bad(f"{name}: {exc}")
        return None


def flag(value):
    if isinstance(value, dict):
        return value.get("enabled")
    if isinstance(value, bool):
        return value
    return None


repo = load("repo")
if isinstance(repo, dict):
    if repo.get("description") != description:
        bad("description differs")
    if repo.get("homepage") != homepage:
        bad(f"homepage: got {repo.get('homepage')!r}")
    if repo.get("has_issues") is not True:
        bad("issues are off")
    if repo.get("has_discussions") is not True:
        bad("discussions are off")
    scanning = repo.get("security_and_analysis") or {}
    for key in ("secret_scanning", "secret_scanning_push_protection"):
        status = (scanning.get(key) or {}).get("status")
        if status != "enabled":
            bad(f"{key}: {status or 'unset'}")
    if (repo.get("permissions") or {}).get("admin") is not True:
        bad("caller is not an admin of the repository")

got_topics = load("topics")
if isinstance(got_topics, dict) and set(got_topics.get("names") or []) != topics:
    have = sorted(got_topics.get("names") or [])
    bad("topics: got " + (" ".join(have) if have else "(none)"))

vuln = load("vuln")
if isinstance(vuln, dict) and vuln.get("enabled") is not True:
    bad("private vulnerability reporting is off")

actions = load("actions")
if isinstance(actions, dict) and actions.get("enabled") is not True:
    bad("Actions are disabled")

workflow = load("workflow")
if isinstance(workflow, dict):
    if workflow.get("default_workflow_permissions") != "read":
        bad(f"workflow token: {workflow.get('default_workflow_permissions')!r}")
    if workflow.get("can_approve_pull_request_reviews") is not False:
        bad("workflow token can approve pull requests")

protection = load("protection")
if isinstance(protection, dict):
    status = protection.get("required_status_checks") or {}
    if status.get("strict") is not True:
        bad("status checks are not strict")
    contexts = set(status.get("contexts") or [])
    for item in status.get("checks") or []:
        if isinstance(item, dict) and item.get("context"):
            contexts.add(item["context"])
    for name in checks:
        if name not in contexts:
            bad(f"required check missing: {name}")
    if not isinstance(protection.get("required_pull_request_reviews"), dict):
        bad("a pull request is not required")
    if flag(protection.get("enforce_admins")) is not True:
        bad("administrators can bypass branch protection")
    if flag(protection.get("allow_force_pushes")) is not False:
        bad("force push is allowed")
    if flag(protection.get("allow_deletions")) is not False:
        bad("deletion of the branch is allowed")

scopes = (root / "scopes.txt").read_text()
if any(marker in scopes for marker in ("gho_", "ghp_", "ghu_", "ghs_", "github_pat_")):
    bad("packages: refused to read token scopes")
elif "write:packages" not in scopes:
    shown = " ".join(scopes.split()) or "empty"
    bad(f"packages: token scopes lack write:packages ({shown})")

packages = load("packages")
if packages is not None and not isinstance(packages, list):
    bad("packages: the packages API did not return a list")

sys.exit(failed)
PY
