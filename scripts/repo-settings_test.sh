#!/bin/sh
# scripts/repo-settings.sh prints every call and sends none on --dry-run,
# and --verify compares reads with those settings. gh is a fake: no request
# leaves the machine.
# Usage: scripts/repo-settings_test.sh
set -eu

script=$(cd "$(dirname "$0")" && pwd)/repo-settings.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
failures=0

fail() {
  echo "FAIL: $1" >&2
  failures=$((failures + 1))
}

expect() {
  want=$1
  name=$2
  shift 2
  got=0
  "$@" >"$tmp/out" 2>"$tmp/err" || got=$?
  if [ "$got" != "$want" ]; then
    fail "$name: exit $got, want $want"
    cat "$tmp/err" >&2
    cat "$tmp/out" >&2
  fi
}

# Fake gh. Writes one record per invocation under $GH_DIR.
# GET bodies come from $GH_FIXTURES/<name>.json. $GH_SCOPES is the scopes line.
# $GH_FAIL_BODY makes a write whose stdin contains that string exit 1.
mkdir -p "$tmp/bin" "$tmp/fixtures" "$tmp/calls"
cat >"$tmp/bin/gh" <<'FAKE'
#!/bin/sh
set -eu
dir=${GH_DIR:?}
n=$(find "$dir" -name '*.path' | wc -l | tr -d ' ')
method=GET
path=
input=
prev=
for arg in "$@"; do
  if [ "$prev" = --method ]; then
    method=$arg
  fi
  if [ "$prev" = --input ]; then
    input=$arg
  fi
  case $arg in
    repos/*|orgs/*|user) path=$arg ;;
  esac
  prev=$arg
done
if [ "${1-}" = auth ]; then
  method=auth
  path=status
fi
printf '%s\n' "$method" >"$dir/$n.method"
printf '%s\n' "$path" >"$dir/$n.path"
body=
if [ -n "$input" ] && [ "$input" != - ]; then
  body=$(cat "$input")
elif [ "$method" != GET ] && [ "$method" != auth ]; then
  body=$(cat)
fi
printf '%s\n' "$body" >"$dir/$n.body"
if [ -n "${GH_FAIL_BODY-}" ] && [ "$method" != GET ] && [ "$method" != auth ]; then
  case $body in
    *"$GH_FAIL_BODY"*) echo "fake refusal" >&2; exit 1 ;;
  esac
fi
if [ "$method" != GET ] && [ "$method" != auth ]; then
  exit 0
fi
if [ "$method" = auth ]; then
  echo "  - Token scopes: '${GH_SCOPES:?}'"
  exit 0
fi
# case * matches slashes, so the specific suffixes come before the repository.
case $path in
  */topics) name=topics ;;
  */private-vulnerability-reporting) name=vuln ;;
  */actions/permissions/workflow) name=workflow ;;
  */actions/permissions) name=actions ;;
  */branches/main/protection) name=protection ;;
  orgs/*/packages*) name=packages ;;
  repos/*/*) name=repo ;;
  *) echo "fake gh: unknown $path" >&2; exit 1 ;;
esac
if [ ! -f "$GH_FIXTURES/$name.json" ]; then
  echo "fake gh: no fixture $name" >&2
  exit 1
fi
if [ -n "${CLICOLOR_FORCE-}" ]; then
  printf '\033[1;38m%s\033[m\n' "$(cat "$GH_FIXTURES/$name.json")"
else
  cat "$GH_FIXTURES/$name.json"
fi
FAKE
chmod +x "$tmp/bin/gh"

export GH_DIR="$tmp/calls" GH_FIXTURES="$tmp/fixtures" PATH="$tmp/bin:$PATH"
# The script must clear this. If it does not, the fake colorizes JSON and
# --verify cannot parse it.
export CLICOLOR_FORCE=1
unset GH_FAIL_BODY GH_SCOPES || true

reset_calls() {
  rm -rf "$GH_DIR"
  mkdir -p "$GH_DIR"
}

# --dry-run and the default send nothing and print the same calls.
reset_calls
expect 0 "dry-run exits 0" "$script" --dry-run
dry=$tmp/dry
cp "$tmp/out" "$dry"
if find "$GH_DIR" -name '*.path' | grep -q .; then
  fail "dry-run invoked gh"
fi
reset_calls
expect 0 "default is dry-run" "$script"
if ! cmp -s "$dry" "$tmp/out"; then
  fail "default output differs from --dry-run"
fi
if find "$GH_DIR" -name '*.path' | grep -q .; then
  fail "default invoked gh"
fi

python3 - "$dry" <<'PY' || fail "dry-run output does not match the contract"
import json, sys
text = open(sys.argv[1]).read()
assert text.startswith("# dry-run: no request is sent\n"), "missing dry-run banner"
assert "DELETE" not in text, "a delete is printed"
assert '"visibility"' not in text and '"private"' not in text, "visibility is printed"
writes, reads = text.split("\n# reads\n", 1)
wanted = [
    "gh api --method PATCH repos/Escape-Technologies/clewless",
    "gh api --method PUT repos/Escape-Technologies/clewless/topics",
    "gh api --method PUT repos/Escape-Technologies/clewless/private-vulnerability-reporting",
    "gh api --method PUT repos/Escape-Technologies/clewless/actions/permissions/workflow",
    "gh api --method PUT repos/Escape-Technologies/clewless/branches/main/protection",
]
for line in wanted:
    assert line in writes, line
for line in [
    "gh api repos/Escape-Technologies/clewless",
    "gh api repos/Escape-Technologies/clewless/topics",
    "gh api repos/Escape-Technologies/clewless/private-vulnerability-reporting",
    "gh api repos/Escape-Technologies/clewless/actions/permissions",
    "gh api repos/Escape-Technologies/clewless/actions/permissions/workflow",
    "gh api repos/Escape-Technologies/clewless/branches/main/protection",
    "gh api orgs/Escape-Technologies/packages?package_type=container&per_page=1",
    "gh auth status",
]:
    assert line in reads, line
decoder = json.JSONDecoder()
bodies = []
for chunk in writes.split("gh api --method "):
    start = chunk.find("{")
    if start == -1:
        continue
    body, _ = decoder.raw_decode(chunk[start:])
    bodies.append(body)
kinds = {}
for body in bodies:
    if "description" in body:
        kinds["meta"] = body
    elif "security_and_analysis" in body:
        kinds["scanning"] = body
    elif "names" in body:
        kinds["topics"] = body
    elif "default_workflow_permissions" in body:
        kinds["workflow"] = body
    elif "required_status_checks" in body:
        kinds["protection"] = body
missing = {"meta", "scanning", "topics", "workflow", "protection"} - set(kinds)
assert not missing, missing
meta = kinds["meta"]
assert meta["homepage"] == "https://escape.tech/clewless"
assert meta["has_issues"] is True and meta["has_discussions"] is True
assert "version of your app that does not exist" in meta["description"]
scan = kinds["scanning"]["security_and_analysis"]
assert scan["secret_scanning"]["status"] == "enabled"
assert scan["secret_scanning_push_protection"]["status"] == "enabled"
names = kinds["topics"]["names"]
assert len(names) >= 5, names
assert set(names) == {"security", "golang", "deception", "pentest", "cybersecurity", "open-source"}
assert kinds["workflow"] == {
    "default_workflow_permissions": "read",
    "can_approve_pull_request_reviews": False,
}
protection = kinds["protection"]
assert protection["allow_force_pushes"] is False
assert protection["allow_deletions"] is False
assert protection["enforce_admins"] is True
assert protection["restrictions"] is None
assert isinstance(protection["required_pull_request_reviews"], dict)
assert protection["required_pull_request_reviews"]["require_code_owner_reviews"] is False
status = protection["required_status_checks"]
assert status["strict"] is True
assert "contexts" not in status, status
jobs = ["lint", "test", "race", "vuln", "secrets"]
assert status["checks"] == [{"context": job} for job in jobs], status
PY
python3 - "$dry" "$tmp/bodies.json" <<'PY'
import json, sys
text = open(sys.argv[1]).read()
writes = text.split("\n# reads\n", 1)[0]
decoder = json.JSONDecoder()
kinds = {}
for chunk in writes.split("gh api --method "):
    start = chunk.find("{")
    if start == -1:
        continue
    body, _ = decoder.raw_decode(chunk[start:])
    if "description" in body:
        kinds["meta"] = body
    elif "security_and_analysis" in body:
        kinds["scanning"] = body
    elif "names" in body:
        kinds["topics"] = body
    elif "default_workflow_permissions" in body:
        kinds["workflow"] = body
    elif "required_status_checks" in body:
        kinds["protection"] = body
json.dump(kinds, open(sys.argv[2], "w"))
PY

# --apply sends the same bodies and nothing else. A refused scan still continues.
reset_calls
expect 0 "apply against a fake gh" "$script" --apply
python3 - "$GH_DIR" "$tmp/bodies.json" <<'PY' || fail "apply bodies differ from dry-run"
import json, pathlib, sys
calls = pathlib.Path(sys.argv[1])
want = json.load(open(sys.argv[2]))
sent = []
for path in sorted(calls.glob("*.path"), key=lambda p: int(p.name.split(".")[0])):
    n = path.name.split(".")[0]
    method = (calls / f"{n}.method").read_text().strip()
    target = path.read_text().strip()
    body = (calls / f"{n}.body").read_text()
    assert method in {"PATCH", "PUT"}, method
    assert "DELETE" not in method
    sent.append((method, target, body))
assert [item[1] for item in sent] == [
    "repos/Escape-Technologies/clewless",
    "repos/Escape-Technologies/clewless",
    "repos/Escape-Technologies/clewless/topics",
    "repos/Escape-Technologies/clewless/private-vulnerability-reporting",
    "repos/Escape-Technologies/clewless/actions/permissions/workflow",
    "repos/Escape-Technologies/clewless/branches/main/protection",
], [item[1] for item in sent]
parsed = [json.loads(item[2]) for item in sent if item[2].strip()]
assert parsed[0] == want["meta"]
assert parsed[1] == want["scanning"]
assert parsed[2] == want["topics"]
assert parsed[3] == want["workflow"]
assert parsed[4] == want["protection"]
assert sent[3][2].strip() == ""
for body in parsed:
    assert "visibility" not in body and "private" not in body
PY

export GH_FAIL_BODY=secret_scanning
reset_calls
expect 1 "a refused call does not skip the rest" "$script" --apply
unset GH_FAIL_BODY
python3 - "$GH_DIR" <<'PY' || fail "later calls were skipped after a refusal"
import pathlib, sys
calls = pathlib.Path(sys.argv[1])
paths = []
for path in sorted(calls.glob("*.path"), key=lambda p: int(p.name.split(".")[0])):
    paths.append(path.read_text().strip())
assert paths[-1].endswith("/branches/main/protection"), paths
assert any(item.endswith("/topics") for item in paths), paths
PY

# --verify accepts the GET shape of the settings dry-run prints.
python3 - "$tmp/bodies.json" "$tmp/fixtures" <<'PY'
import json, pathlib, sys
kinds = json.load(open(sys.argv[1]))
out = pathlib.Path(sys.argv[2])
meta, scanning = kinds["meta"], kinds["scanning"]
repo = {
    "description": meta["description"],
    "homepage": meta["homepage"],
    "has_issues": True,
    "has_discussions": True,
    "permissions": {"admin": True},
    "security_and_analysis": scanning["security_and_analysis"],
}
protection = dict(kinds["protection"])
protection["enforce_admins"] = {"enabled": True}
protection["allow_force_pushes"] = {"enabled": False}
protection["allow_deletions"] = {"enabled": False}
files = {
    "repo": repo,
    "topics": kinds["topics"],
    "vuln": {"enabled": True},
    "actions": {"enabled": True},
    "workflow": kinds["workflow"],
    "protection": protection,
    "packages": [],
}
for name, body in files.items():
    (out / f"{name}.json").write_text(json.dumps(body))
PY

export GH_SCOPES='repo, write:packages'
reset_calls
expect 0 "verify accepts the printed settings" "$script" --verify
if [ -n "$(cat "$tmp/out")" ]; then
  fail "verify printed findings on a match: $(cat "$tmp/out")"
fi

python3 - "$tmp/fixtures/repo.json" <<'PY'
import json, sys
path = sys.argv[1]
repo = json.load(open(path))
repo["description"] = "wrong"
json.dump(repo, open(path, "w"))
PY
reset_calls
expect 1 "verify rejects a different description" "$script" --verify
if ! grep -q '^description differs$' "$tmp/out"; then
  fail "verify did not name the description: $(cat "$tmp/out")"
fi

export GH_SCOPES='repo'
reset_calls
# Restore the description so the only miss is the scope.
python3 - "$tmp/bodies.json" "$tmp/fixtures/repo.json" <<'PY'
import json, sys
kinds = json.load(open(sys.argv[1]))
repo = json.load(open(sys.argv[2]))
repo["description"] = kinds["meta"]["description"]
json.dump(repo, open(sys.argv[2], "w"))
PY
expect 1 "verify rejects a token without write:packages" "$script" --verify
if ! grep -q 'write:packages' "$tmp/out"; then
  fail "verify did not name write:packages: $(cat "$tmp/out")"
fi

expect 2 "two modes" "$script" --dry-run --apply
expect 2 "a repo flag without owner/repo" "$script" -R clewless
expect 2 "an unknown flag" "$script" --push

reset_calls
expect 0 "another repository is only printed" "$script" --dry-run -R octocat/hello
if ! grep -q 'repos/octocat/hello' "$tmp/out"; then
  fail "-R did not change the printed repository"
fi
if find "$GH_DIR" -name '*.path' | grep -q .; then
  fail "-R dry-run invoked gh"
fi

if [ "$failures" -ne 0 ]; then
  echo "$failures failed" >&2
  exit 1
fi
echo "repo-settings: ok"
